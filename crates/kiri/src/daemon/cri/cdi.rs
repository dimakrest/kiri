//! Container Device Interface (CDI) spec loader and resolver for Kubernetes
//! CRI (`cdi_devices` and `cdi.k8s.io/*` annotations), supporting GPUs and
//! Dynamic Resource Allocation (DRA) without host runtime hooks.
//!
//! Follows the CNCF CDI specification (`tags.cncf.io/container-device-interface`):
//! - Scans `/etc/cdi` then `/var/run/cdi` (or `KIRI_CDI_SPEC_DIRS`), sorted
//!   lexicographically per directory; later specs override earlier ones for
//!   the same `<vendor>/<class>` kind.
//! - Validates qualified device names (`<vendor>/<class>=<name>`), clean paths,
//!   device permissions, and non-overflowing additional GIDs.
//! - Refuses CDI `hooks` explicitly, preserving Kiri's no-host-hooks boundary.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

/// Default CDI specification directories in ascending precedence order.
pub const DEFAULT_SPEC_DIRS: [&str; 2] = ["/etc/cdi", "/var/run/cdi"];

/// Maximum size of a single CDI specification file (4 MiB).
const MAX_SPEC_BYTES: u64 = 4 << 20;

/// Maximum number of CDI devices injected into a single container.
const MAX_CDI_DEVICES: usize = 256;

fn null_as_default<'de, D, T>(de: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(de)?.unwrap_or_default())
}

fn string_or_int<'de, D>(de: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(de)?;
    match val {
        serde_json::Value::Null => Ok(String::new()),
        serde_json::Value::String(s) => Ok(s),
        serde_json::Value::Number(n) => Ok(n.to_string()),
        other => Err(serde::de::Error::custom(format!("expected string or integer, got {other}"))),
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpecFile {
    #[serde(default, deserialize_with = "null_as_default")]
    cdi_version: String,
    #[serde(default, deserialize_with = "null_as_default")]
    kind: String,
    #[serde(default, deserialize_with = "null_as_default")]
    devices: Vec<SpecDevice>,
    #[serde(default, deserialize_with = "null_as_default")]
    container_edits: ContainerEdits,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpecDevice {
    #[serde(default, deserialize_with = "string_or_int")]
    name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    container_edits: ContainerEdits,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContainerEdits {
    #[serde(default, deserialize_with = "null_as_default")]
    env: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    device_nodes: Vec<SpecDeviceNode>,
    #[serde(default, deserialize_with = "null_as_default")]
    mounts: Vec<SpecMount>,
    #[serde(default, deserialize_with = "null_as_default")]
    hooks: Vec<serde_json::Value>,
    #[serde(default, deserialize_with = "null_as_default")]
    additional_gids: Vec<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpecDeviceNode {
    #[serde(default, deserialize_with = "null_as_default")]
    path: String,
    #[serde(default, deserialize_with = "null_as_default")]
    host_path: String,
    #[serde(default, deserialize_with = "null_as_default")]
    permissions: String,
    #[serde(default, rename = "type", deserialize_with = "null_as_default")]
    kind: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpecMount {
    #[serde(default, deserialize_with = "null_as_default")]
    host_path: String,
    #[serde(default, deserialize_with = "null_as_default")]
    container_path: String,
    #[serde(default, rename = "type", deserialize_with = "null_as_default")]
    kind: String,
    #[serde(default, deserialize_with = "null_as_default")]
    options: Vec<String>,
}

/// Validated device node resolved from CDI specs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDevice {
    pub host_path: String,
    pub container_path: String,
    pub permissions: String,
}

/// Validated mount resolved from CDI specs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMount {
    pub host_path: String,
    pub container_path: String,
    pub kind: String,
    pub options: Vec<String>,
}

/// Combined validated container edits from all requested CDI devices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedEdits {
    pub env: Vec<String>,
    pub devices: Vec<ResolvedDevice>,
    pub mounts: Vec<ResolvedMount>,
    pub additional_gids: Vec<i64>,
}

/// Configured CDI spec directories (`KIRI_CDI_SPEC_DIRS` colon-separated, or
/// [`DEFAULT_SPEC_DIRS`]).
pub fn spec_dirs() -> Vec<PathBuf> {
    if let Ok(raw) = std::env::var("KIRI_CDI_SPEC_DIRS") {
        let dirs: Vec<PathBuf> = raw.split(':').filter(|s| !s.is_empty()).map(PathBuf::from).collect();
        if !dirs.is_empty() {
            return dirs;
        }
    }
    DEFAULT_SPEC_DIRS.iter().map(PathBuf::from).collect()
}

/// Collects qualified CDI device names from CRI `cdi_devices` and `cdi.k8s.io/*`
/// annotations, deduplicating while preserving order.
pub fn collect_requested(
    cri_devices: &[String],
    annotations: &std::collections::HashMap<String, String>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |name: &str| {
        let trimmed = name.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    };
    for name in cri_devices {
        push(name);
    }
    let mut keys: Vec<&String> = annotations.keys().filter(|k| k.starts_with("cdi.k8s.io/")).collect();
    keys.sort();
    for k in keys {
        if let Some(val) = annotations.get(k) {
            for part in val.split(',') {
                push(part);
            }
        }
    }
    out
}

/// Parses and validates a qualified CDI device name `<vendor>/<class>=<name>`.
pub fn parse_qualified_name(raw: &str) -> Result<(&str, &str), String> {
    let Some((kind, dev_name)) = raw.split_once('=') else {
        return Err(format!("invalid CDI device {raw:?}: expected <vendor>/<class>=<name>"));
    };
    validate_kind(kind)?;
    validate_device_name(dev_name)?;
    Ok((kind, dev_name))
}

fn validate_vendor_or_class(s: &str, what: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 128 {
        return Err(format!("invalid CDI {what} {s:?}"));
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphabetic() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(format!("invalid CDI {what} {s:?}"));
    }
    if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
        return Err(format!("invalid CDI {what} {s:?}"));
    }
    Ok(())
}

fn validate_kind(kind: &str) -> Result<(), String> {
    let Some((vendor, class)) = kind.split_once('/') else {
        return Err(format!("invalid CDI kind {kind:?}: expected <vendor>/<class>"));
    };
    if class.contains('/') {
        return Err(format!("invalid CDI kind {kind:?}: unexpected extra '/'"));
    }
    validate_vendor_or_class(vendor, "vendor")?;
    validate_vendor_or_class(class, "class")
}

fn validate_device_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 128 {
        return Err(format!("invalid CDI device name {name:?}"));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!("invalid CDI device name {name:?}"));
    }
    if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':')) {
        return Err(format!("invalid CDI device name {name:?}"));
    }
    Ok(())
}

fn clean_abs_path(p: &str) -> bool {
    !p.is_empty()
        && p.starts_with('/')
        && !p.contains(['\t', '\n', '\r', '\0'])
        && !Path::new(p).components().any(|c| matches!(c, Component::ParentDir))
}

fn clean_under(p: &str, prefix: &str) -> bool {
    clean_abs_path(p) && p.starts_with(prefix) && p != prefix
}

fn check_perms(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Ok("rwm".to_owned());
    }
    let (mut r, mut w, mut m) = (false, false, false);
    for ch in raw.chars() {
        match ch {
            'r' if !r => r = true,
            'w' if !w => w = true,
            'm' if !m => m = true,
            _ => return Err(format!("invalid CDI device permissions {raw:?}")),
        }
    }
    Ok(raw.to_owned())
}

/// Resolves all `requested` CDI qualified device names using [`spec_dirs()`].
pub fn resolve(requested: &[String]) -> Result<ResolvedEdits, String> {
    if requested.is_empty() {
        return Ok(ResolvedEdits::default());
    }
    resolve_in(requested, &spec_dirs())
}

/// Snapshot of validated CDI specs loaded from one or more spec directories.
#[derive(Debug, Default)]
pub struct Registry {
    specs: BTreeMap<String, SpecFile>,
    skipped_errors: Vec<String>,
}

impl Registry {
    /// Loads all `.json`, `.yaml`, and `.yml` CDI spec files across `dirs` in
    /// ascending precedence order; later specs override earlier ones for the
    /// same `kind`, matching CNCF CDI registry semantics. Unrelated malformed
    /// specs are recorded and skipped so one broken vendor file does not break
    /// other kinds; world-writable spec directories are still refused.
    pub fn load_in(dirs: &[PathBuf]) -> Result<Self, String> {
        let mut specs: BTreeMap<String, SpecFile> = BTreeMap::new();
        let mut skipped_errors: Vec<String> = Vec::new();
        for dir in dirs {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                match fs::metadata(dir) {
                    Ok(md) if md.is_dir() => {
                        if md.mode() & 0o002 != 0 {
                            return Err(format!("CDI spec directory {} is world-writable", dir.display()));
                        }
                    }
                    _ => continue,
                }
            }
            let Ok(rd) = fs::read_dir(dir) else { continue };
            let mut files: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| {
                            e.eq_ignore_ascii_case("json")
                                || e.eq_ignore_ascii_case("yaml")
                                || e.eq_ignore_ascii_case("yml")
                        })
                })
                .collect();
            files.sort();
            for path in files {
                match read_spec_file(&path) {
                    Ok(Some(spec)) => {
                        specs.insert(spec.kind.clone(), spec);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        skipped_errors.push(err);
                    }
                }
            }
        }
        Ok(Self { specs, skipped_errors })
    }

    /// Lists available device names per `<vendor>/<class>` kind.
    pub fn list_devices(&self) -> BTreeMap<String, Vec<String>> {
        self.specs
            .iter()
            .map(|(kind, spec)| (kind.clone(), spec.devices.iter().map(|d| d.name.clone()).collect()))
            .collect()
    }

    /// Returns the sorted device-node paths declared by `kind=name` (used to
    /// deduplicate alias names such as `0` and `GPU-<uuid>` pointing to the
    /// same physical device).
    pub fn device_node_paths(&self, kind: &str, name: &str) -> Vec<String> {
        let Some(spec) = self.specs.get(kind) else { return Vec::new() };
        let Some(dev) = spec.devices.iter().find(|d| d.name == name) else { return Vec::new() };
        let mut paths: Vec<String> = dev
            .container_edits
            .device_nodes
            .iter()
            .map(|d| if d.host_path.is_empty() { d.path.clone() } else { d.host_path.clone() })
            .filter(|p| !p.is_empty())
            .collect();
        paths.sort();
        paths.dedup();
        paths
    }

    /// Parse/trust errors from skipped spec files (surfaced as hints when a
    /// requested kind is missing).
    pub fn skipped_errors(&self) -> &[String] {
        &self.skipped_errors
    }

    /// Resolves `requested` CDI qualified device names against this snapshot.
    pub fn resolve(&self, requested: &[String]) -> Result<ResolvedEdits, String> {
        if requested.is_empty() {
            return Ok(ResolvedEdits::default());
        }
        if requested.len() > MAX_CDI_DEVICES {
            return Err(format!("too many CDI devices requested ({} > {MAX_CDI_DEVICES})", requested.len()));
        }
        let mut parsed_req = Vec::with_capacity(requested.len());
        for raw in requested {
            parsed_req.push(parse_qualified_name(raw)?);
        }

        let mut out = ResolvedEdits::default();
        let mut applied_spec_kinds = HashSet::new();
        for (kind, dev_name) in parsed_req {
            let spec = self.specs.get(kind).ok_or_else(|| {
                if let Some(first) = self.skipped_errors.first() {
                    format!("CDI device {kind}={dev_name}: no valid spec found for kind {kind:?} (skipped spec error: {first})")
                } else {
                    format!("CDI device {kind}={dev_name}: no spec found for kind {kind:?}")
                }
            })?;
            let dev = spec
                .devices
                .iter()
                .find(|d| d.name == dev_name)
                .ok_or_else(|| format!("CDI device {kind}={dev_name}: device {dev_name:?} not found in spec"))?;
            if applied_spec_kinds.insert(kind.to_owned()) {
                apply_edits(&spec.container_edits, kind, &mut out)?;
            }
            apply_edits(&dev.container_edits, &format!("{kind}={dev_name}"), &mut out)?;
        }
        Ok(out)
    }
}

/// Opens a CDI spec file with `O_NOFOLLOW`, checks `fstat` on the open
/// descriptor (regular file, not world-writable, size cap), and parses JSON or
/// alias-free YAML from that exact descriptor.
fn read_spec_file(path: &Path) -> Result<Option<SpecFile>, String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK prevents opening a stray FIFO in `/etc/cdi` from hanging
        // GPU resolution before `fstat` rejects non-regular files.
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| format!("CDI spec {}: {e}", path.display()))?;
    let md = file.metadata().map_err(|e| format!("CDI spec {}: {e}", path.display()))?;
    if !md.is_file() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if md.mode() & 0o002 != 0 {
            return Err(format!("CDI spec {} is world-writable", path.display()));
        }
    }
    if md.len() > MAX_SPEC_BYTES {
        return Err(format!("CDI spec {} exceeds {} bytes", path.display(), MAX_SPEC_BYTES));
    }
    let mut bytes = Vec::new();
    file.take(MAX_SPEC_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read CDI spec {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_SPEC_BYTES {
        return Err(format!("CDI spec {} exceeds {} bytes", path.display(), MAX_SPEC_BYTES));
    }
    let is_yaml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"));
    let spec: SpecFile = if is_yaml {
        let text = std::str::from_utf8(&bytes)
            .map_err(|e| format!("CDI spec {} is not valid UTF-8: {e}", path.display()))?;
        let val = parse_yaml_value(text)
            .map_err(|e| format!("parse CDI YAML spec {}: {e}", path.display()))?;
        serde_json::from_value(val)
            .map_err(|e| format!("parse CDI YAML spec {}: {e}", path.display()))?
    } else {
        serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse CDI spec {}: {e}", path.display()))?
    };
    if !spec.cdi_version.starts_with("0.") {
        return Err(format!("CDI spec {}: unsupported cdiVersion {:?}", path.display(), spec.cdi_version));
    }
    validate_kind(&spec.kind).map_err(|e| format!("CDI spec {}: {e}", path.display()))?;
    Ok(Some(spec))
}

/// Parses a single-document YAML CDI spec into a `serde_json::Value` using
/// `saphyr_parser`. Rejects YAML aliases (`*foo`) and deep nesting (> 32) to
/// prevent billion-laughs / stack exhaustion DoS.
fn parse_yaml_value(text: &str) -> Result<serde_json::Value, String> {
    use saphyr_parser::{Event, Parser, ScalarStyle};
    use serde_json::{Map, Number, Value};

    const MAX_DEPTH: usize = 32;
    enum Frame {
        Seq(Vec<Value>),
        Map { map: Map<String, Value>, pending_key: Option<String> },
    }

    let scalar_to_value = |s: &str, style: ScalarStyle| -> Value {
        if style != ScalarStyle::Plain {
            return Value::String(s.to_owned());
        }
        match s {
            "" | "~" | "null" | "Null" | "NULL" => Value::Null,
            "true" | "True" | "TRUE" => Value::Bool(true),
            "false" | "False" | "FALSE" => Value::Bool(false),
            _ => {
                if let Ok(u) = s.parse::<u64>() {
                    Value::Number(Number::from(u))
                } else if let Ok(i) = s.parse::<i64>() {
                    Value::Number(Number::from(i))
                } else {
                    Value::String(s.to_owned())
                }
            }
        }
    };

    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Value> = None;
    let mut docs = 0usize;

    let push_val = |val: Value, stack: &mut Vec<Frame>, root: &mut Option<Value>| -> Result<(), String> {
        match stack.last_mut() {
            None => {
                if root.is_some() {
                    return Err("unexpected multiple YAML roots".to_owned());
                }
                *root = Some(val);
            }
            Some(Frame::Seq(items)) => items.push(val),
            Some(Frame::Map { map, pending_key }) => {
                if let Some(key) = pending_key.take() {
                    map.insert(key, val);
                } else {
                    let key = match val {
                        Value::String(s) => s,
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => return Err("CDI YAML mapping keys must be scalar strings".to_owned()),
                    };
                    *pending_key = Some(key);
                }
            }
        }
        Ok(())
    };

    for item in Parser::new_from_str(text.trim_start_matches('\u{feff}')) {
        let (event, _) = item.map_err(|e| format!("YAML syntax error: {e}"))?;
        match event {
            Event::StreamStart | Event::StreamEnd | Event::Nothing => {}
            Event::DocumentStart(_) => {
                docs += 1;
                if docs > 1 {
                    return Err("multi-document YAML CDI specs are not supported".to_owned());
                }
            }
            Event::DocumentEnd => {}
            Event::Alias(_) => {
                return Err("YAML aliases are not allowed in CDI specs".to_owned());
            }
            Event::Scalar(s, style, _, _) => {
                push_val(scalar_to_value(&s, style), &mut stack, &mut root)?;
            }
            Event::SequenceStart(_, _) => {
                if stack.len() >= MAX_DEPTH {
                    return Err("YAML nesting depth exceeds limit".to_owned());
                }
                stack.push(Frame::Seq(Vec::new()));
            }
            Event::SequenceEnd => {
                let Some(Frame::Seq(items)) = stack.pop() else {
                    return Err("unexpected YAML sequence end".to_owned());
                };
                push_val(Value::Array(items), &mut stack, &mut root)?;
            }
            Event::MappingStart(_, _) => {
                if stack.len() >= MAX_DEPTH {
                    return Err("YAML nesting depth exceeds limit".to_owned());
                }
                stack.push(Frame::Map { map: Map::new(), pending_key: None });
            }
            Event::MappingEnd => {
                let Some(Frame::Map { map, pending_key }) = stack.pop() else {
                    return Err("unexpected YAML mapping end".to_owned());
                };
                if pending_key.is_some() {
                    return Err("dangling YAML mapping key".to_owned());
                }
                push_val(Value::Object(map), &mut stack, &mut root)?;
            }
        }
    }
    if !stack.is_empty() {
        return Err("unclosed YAML container".to_owned());
    }
    root.ok_or_else(|| "empty YAML document".to_owned())
}

/// Resolves `requested` CDI qualified device names against `dirs` (in ascending
/// precedence order).
pub fn resolve_in(requested: &[String], dirs: &[PathBuf]) -> Result<ResolvedEdits, String> {
    if requested.is_empty() {
        return Ok(ResolvedEdits::default());
    }
    Registry::load_in(dirs)?.resolve(requested)
}

fn apply_edits(edits: &ContainerEdits, label: &str, out: &mut ResolvedEdits) -> Result<(), String> {
    if !edits.hooks.is_empty() {
        return Err(format!(
            "CDI {label}: hooks are not supported by Kiri (Kiri does not execute host runtime hooks)"
        ));
    }
    for e in &edits.env {
        let Some((k, _)) = e.split_once('=') else {
            return Err(format!("CDI {label}: invalid env entry {e:?}: expected KEY=VALUE"));
        };
        if k.is_empty() || e.contains(['\0', '\n', '\r']) {
            return Err(format!("CDI {label}: invalid env entry {e:?}"));
        }
        out.env.push(e.clone());
    }
    for d in &edits.device_nodes {
        let container_path = d.path.as_str();
        let host_path = if d.host_path.is_empty() { container_path } else { d.host_path.as_str() };
        if !clean_under(container_path, "/dev/") {
            return Err(format!("CDI {label}: device path {container_path:?} must be a clean path under /dev"));
        }
        if !clean_under(host_path, "/dev/") && !clean_under(host_path, "/var/lib/kubelet/") {
            return Err(format!(
                "CDI {label}: device hostPath {host_path:?} must be a clean path under /dev or /var/lib/kubelet"
            ));
        }
        if !d.kind.is_empty() && !matches!(d.kind.as_str(), "c" | "b" | "u" | "p") {
            return Err(format!("CDI {label}: unsupported device type {:?}", d.kind));
        }
        let permissions = check_perms(&d.permissions)?;
        let entry = ResolvedDevice {
            host_path: host_path.to_owned(),
            container_path: container_path.to_owned(),
            permissions,
        };
        if !out.devices.contains(&entry) {
            out.devices.push(entry);
        }
    }
    for m in &edits.mounts {
        if !clean_abs_path(&m.container_path) || m.container_path == "/" {
            return Err(format!("CDI {label}: invalid mount containerPath {:?}", m.container_path));
        }
        let kind = match m.kind.as_str() {
            "" | "bind" | "none" => "bind",
            "tmpfs" => "tmpfs",
            other => return Err(format!("CDI {label}: unsupported mount type {other:?}")),
        };
        if kind == "bind" && !clean_abs_path(&m.host_path) {
            return Err(format!("CDI {label}: invalid mount hostPath {:?}", m.host_path));
        }
        for opt in &m.options {
            if opt.contains(['\t', '\n', '\r', '\0']) {
                return Err(format!("CDI {label}: invalid mount option {opt:?}"));
            }
        }
        let entry = ResolvedMount {
            host_path: m.host_path.clone(),
            container_path: m.container_path.clone(),
            kind: kind.to_owned(),
            options: m.options.clone(),
        };
        if !out.mounts.contains(&entry) {
            out.mounts.push(entry);
        }
    }
    for &gid in &edits.additional_gids {
        if gid == u32::MAX {
            return Err(format!("CDI {label}: additionalGid {gid} is out of range"));
        }
        let g = i64::from(gid);
        if !out.additional_gids.contains(&g) {
            out.additional_gids.push(g);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kiri-cdi-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validates_qualified_names_and_collects_annotations() {
        assert_eq!(parse_qualified_name("nvidia.com/gpu=all").unwrap(), ("nvidia.com/gpu", "all"));
        assert_eq!(parse_qualified_name("vendor.io/fpga=dev:0").unwrap(), ("vendor.io/fpga", "dev:0"));
        for bad in ["", "nvidia.com/gpu", "nvidia.com/gpu=", "/gpu=0", "1bad.com/gpu=0", "a/b/c=0", "nvidia.com/gpu=-bad"] {
            assert!(parse_qualified_name(bad).is_err(), "{bad:?} must fail");
        }
        let anns = HashMap::from([
            ("cdi.k8s.io/gpu".into(), "nvidia.com/gpu=0, nvidia.com/gpu=1".into()),
            ("other.io/x".into(), "ignored".into()),
        ]);
        let req = collect_requested(&["nvidia.com/gpu=0".into()], &anns);
        assert_eq!(req, vec!["nvidia.com/gpu=0", "nvidia.com/gpu=1"]);
    }

    #[test]
    fn resolves_spec_precedence_and_merges_edits() {
        let base = tempdir("merge");
        let etc_dir = base.join("etc");
        let run_dir = base.join("run");
        fs::create_dir_all(&etc_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();

        fs::write(
            etc_dir.join("nvidia.json"),
            r#"{
              "cdiVersion": "0.6.0",
              "kind": "nvidia.com/gpu",
              "containerEdits": {
                "env": ["NVIDIA_VISIBLE_DEVICES=old"]
              },
              "devices": [{ "name": "0", "containerEdits": {} }]
            }"#,
        )
        .unwrap();
        // Higher-precedence /var/run/cdi overrides /etc/cdi for same kind.
        fs::write(
            run_dir.join("nvidia.json"),
            r#"{
              "cdiVersion": "0.7.0",
              "kind": "nvidia.com/gpu",
              "containerEdits": {
                "env": ["NVIDIA_DRIVER_CAPABILITIES=compute,utility"],
                "deviceNodes": [{"path": "/dev/nvidiactl", "permissions": "rw"}],
                "mounts": [{"hostPath": "/usr/lib/libcuda.so.1", "containerPath": "/usr/lib/libcuda.so.1", "options": ["ro", "nosuid", "nodev", "bind"]}],
                "additionalGids": [44]
              },
              "devices": [
                {
                  "name": "0",
                  "containerEdits": {
                    "env": ["GPU_ID=0"],
                    "deviceNodes": [{"path": "/dev/nvidia0", "hostPath": "/dev/nvidia0", "permissions": "rw"}]
                  }
                }
              ]
            }"#,
        )
        .unwrap();

        let edits = resolve_in(&["nvidia.com/gpu=0".into()], &[etc_dir, run_dir]).unwrap();
        assert_eq!(edits.env, vec!["NVIDIA_DRIVER_CAPABILITIES=compute,utility", "GPU_ID=0"]);
        assert_eq!(edits.devices.len(), 2);
        assert_eq!(edits.devices[0].container_path, "/dev/nvidiactl");
        assert_eq!(edits.devices[1].container_path, "/dev/nvidia0");
        assert_eq!(edits.mounts.len(), 1);
        assert_eq!(edits.mounts[0].container_path, "/usr/lib/libcuda.so.1");
        assert_eq!(edits.additional_gids, vec![44]);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn refuses_hooks_missing_devices_and_path_escapes() {
        let base = tempdir("refuse");
        fs::write(
            base.join("hook.json"),
            r#"{
              "cdiVersion": "0.6.0",
              "kind": "vendor.com/hooked",
              "devices": [{
                "name": "0",
                "containerEdits": {
                  "hooks": [{"hookName": "createContainer", "path": "/usr/bin/nvidia-cdi-hook"}]
                }
              }]
            }"#,
        )
        .unwrap();
        let err = resolve_in(&["vendor.com/hooked=0".into()], std::slice::from_ref(&base)).unwrap_err();
        assert!(err.contains("hooks"), "{err}");

        fs::write(
            base.join("badpath.json"),
            r#"{
              "cdiVersion": "0.6.0",
              "kind": "vendor.com/bad",
              "devices": [{
                "name": "0",
                "containerEdits": {
                  "deviceNodes": [{"path": "/dev/x", "hostPath": "/etc/shadow"}]
                }
              }]
            }"#,
        )
        .unwrap();
        assert!(resolve_in(&["vendor.com/bad=0".into()], std::slice::from_ref(&base)).is_err());
        assert!(resolve_in(&["vendor.com/missing=0".into()], std::slice::from_ref(&base)).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parses_yaml_specs_skips_unrelated_broken_files_and_refuses_aliases_and_symlinks() {
        let base = tempdir("yaml");
        // Unrelated malformed spec must not break valid specs.
        fs::write(base.join("broken.json"), "{not valid json").unwrap();
        // YAML alias bomb must be rejected/skipped.
        fs::write(
            base.join("alias.yaml"),
            "cdiVersion: \"0.6.0\"\nkind: alias.com/gpu\ndevices:\n  - name: &a \"0\"\n    containerEdits:\n      env: [*a]\n",
        )
        .unwrap();
        // Valid nvidia-ctk style YAML spec with unquoted numeric device name
        // (`name: 0`) and explicit null/empty optional fields (`hooks: null`).
        fs::write(
            base.join("nvidia.yaml"),
            r#"
cdiVersion: "0.6.0"
kind: nvidia.com/gpu
containerEdits:
  env:
    - NVIDIA_DRIVER_CAPABILITIES=compute,utility
  hooks: null
  deviceNodes:
    - path: /dev/nvidiactl
      permissions: rwm
  mounts:
    - hostPath: /usr/lib/libcuda.so.1
      containerPath: /usr/lib/libcuda.so.1
      options:
        - ro
        - nosuid
        - nodev
        - rbind
  additionalGids:
    - 44
devices:
  - name: 0
    containerEdits:
      env:
      deviceNodes:
        - path: /dev/nvidia0
"#,
        )
        .unwrap();

        #[cfg(unix)]
        {
            let real = base.join("outside.txt");
            fs::write(
                &real,
                r#"{"cdiVersion":"0.6.0","kind":"sym.com/gpu","devices":[{"name":"0","containerEdits":{}}]}"#,
            )
            .unwrap();
            std::os::unix::fs::symlink(&real, base.join("sym.json")).unwrap();
            // A stray FIFO in the CDI spec directory must not block loading.
            let fifo = std::ffi::CString::new(base.join("hang.json").to_str().unwrap()).unwrap();
            // SAFETY: mkfifo on a NUL-terminated path inside our private tempdir.
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0, "mkfifo must succeed");
        }

        let reg = Registry::load_in(std::slice::from_ref(&base)).unwrap();
        let edits = reg.resolve(&["nvidia.com/gpu=0".into()]).unwrap();
        assert_eq!(edits.devices.len(), 2);
        assert_eq!(edits.mounts.len(), 1);
        assert_eq!(edits.additional_gids, vec![44]);
        assert!(reg.resolve(&["alias.com/gpu=0".into()]).is_err());
        #[cfg(unix)]
        assert!(reg.resolve(&["sym.com/gpu=0".into()]).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
