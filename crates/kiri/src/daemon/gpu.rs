//! Cross-platform GPU device resolution for Docker API and Compose requests
//! (`--gpus`, `--device <vendor>/<class>=<name>`, and `DeviceRequests`).
//!
//! Three platform backends share one entry point ([`resolve_request`]), which
//! validates requests at `POST /containers/create` and resolves live edits on
//! every container `start` so host driver upgrades and revoked CDI specs take
//! effect immediately and runtime GPU env never leaks into `docker commit`:
//! - **Linux native (#922):** resolves `--gpus` and CDI `--device` entries
//!   against a single validated snapshot of the host's CNCF CDI specs
//!   (`.json`, `.yaml`, `.yml`) via [`super::cri::cdi`], preserving Kiri's
//!   no-host-hooks boundary.
//! - **Windows WSL2 (#922):** injects `/dev/dxg`, recursive read-only
//!   `/usr/lib/wsl`, and `LD_LIBRARY_PATH=/usr/lib/wsl/lib` directly without
//!   requiring `nvidia-ctk` or CDI hooks (while still supporting hook-free CDI
//!   specs passed explicitly via `--device` or `driver=cdi`).
//! - **macOS Apple Silicon (#356):** exposes a mount-namespace-isolated Unix
//!   socket (`/run/kiri/gpu.sock`, advertised via `KIRI_GPU_BRIDGE`) relayed
//!   over vsock (`kiri_proto::GPU_BRIDGE_PORT`) to a validated host GPU bridge
//!   at `~/.kiri/run/gpu.sock` (or `KIRI_GPU_SOCK`). Refuses `--gpus` cleanly
//!   when no host GPU bridge is listening so workloads never silently run on
//!   the CPU.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::cri::cdi;

/// Environment variable set inside `--gpus` containers on macOS Apple Silicon.
pub const GPU_BRIDGE_ENV: &str = "KIRI_GPU_BRIDGE";

/// Built-in virtual CDI prefix exposed by Kiri across macOS Apple Silicon,
/// Windows WSL2, and Linux (`gpu.runkiri.com/apple=metal`, `gpu.runkiri.com/apple=llama`,
/// `gpu.runkiri.com/wsl=all`, `gpu.runkiri.com/gpu=all`).
pub const VIRTUAL_CDI_PREFIX: &str = "gpu.runkiri.com/";

/// Parsed built-in virtual GPU CDI request (`gpu.runkiri.com/*`) mapped onto
/// Kiri's standard `HostConfig.DeviceRequests` pipeline so CRI pods and Docker
/// `--device gpu.runkiri.com/...` containers share the exact same live security
/// and isolation guarantees as `--gpus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualGpuRequest {
    pub device_requests: Value,
    pub env: Vec<String>,
}

/// Splits `names` into ordinary host file-based CDI names and an optional
/// Kiri built-in virtual GPU request (`gpu.runkiri.com/*`), validating platform
/// compatibility against `target`.
pub fn split_virtual_cdi(
    names: &[String],
    target: &Target,
) -> Result<(Vec<String>, Option<VirtualGpuRequest>), String> {
    let mut host_cdi = Vec::new();
    let mut want_gpu = false;
    let mut modes: Vec<&'static str> = Vec::new();

    for raw in names {
        let Some(rest) = raw.strip_prefix(VIRTUAL_CDI_PREFIX) else {
            host_cdi.push(raw.clone());
            continue;
        };
        match rest {
            "apple=metal" => {
                if !matches!(target, Target::MacAppleSilicon { .. }) {
                    return Err(format!(
                        "virtual CDI device {raw:?} is only available on Apple Silicon Macs"
                    ));
                }
                want_gpu = true;
                if !modes.contains(&"metal") {
                    modes.push("metal");
                }
            }
            "apple=llama" => {
                if !matches!(target, Target::MacAppleSilicon { .. }) {
                    return Err(format!(
                        "virtual CDI device {raw:?} is only available on Apple Silicon Macs"
                    ));
                }
                want_gpu = true;
                if !modes.contains(&"llama") {
                    modes.push("llama");
                }
            }
            "apple=all" => {
                if !matches!(target, Target::MacAppleSilicon { .. }) {
                    return Err(format!(
                        "virtual CDI device {raw:?} is only available on Apple Silicon Macs"
                    ));
                }
                want_gpu = true;
            }
            "wsl=all" => {
                if !matches!(target, Target::Wsl2 { .. }) {
                    return Err(format!(
                        "virtual CDI device {raw:?} is only available on Windows WSL2"
                    ));
                }
                want_gpu = true;
            }
            "gpu=all" => {
                if matches!(target, Target::MacIntel | Target::Unsupported) {
                    return Err(format!(
                        "virtual CDI device {raw:?} is not supported on this host"
                    ));
                }
                want_gpu = true;
            }
            _ => {
                return Err(format!(
                    "unknown Kiri virtual GPU CDI device {raw:?}; supported names are gpu.runkiri.com/apple=metal, gpu.runkiri.com/apple=llama, gpu.runkiri.com/apple=all, gpu.runkiri.com/wsl=all, gpu.runkiri.com/gpu=all"
                ));
            }
        }
    }

    if !want_gpu {
        return Ok((host_cdi, None));
    }
    let mut env = Vec::new();
    if modes.len() == 1 {
        env.push(format!("KIRI_GPU_MODE={}", modes[0]));
    }
    Ok((
        host_cdi,
        Some(VirtualGpuRequest {
            device_requests: serde_json::json!([{
                "Driver": "",
                "Count": -1,
                "Capabilities": [["gpu"]]
            }]),
            env,
        }),
    ))
}

/// Platform-aware wrapper around [`split_virtual_cdi`] using a cheap static
/// target probe (no socket I/O until `resolve_request_for_host` runs).
pub fn split_virtual_cdi_for_host(
    names: &[String],
) -> Result<(Vec<String>, Option<VirtualGpuRequest>), String> {
    if !names.iter().any(|n| n.starts_with(VIRTUAL_CDI_PREFIX)) {
        return Ok((names.to_vec(), None));
    }
    let target = {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            Target::MacAppleSilicon { bridge_available: true }
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            Target::MacIntel
        }
        #[cfg(target_os = "linux")]
        {
            if super::rofs::is_wsl() {
                Target::Wsl2 {
                    dxg_exists: true,
                    wsl_lib_exists: true,
                    spec_dirs: Vec::new(),
                }
            } else {
                Target::LinuxCdi { spec_dirs: Vec::new() }
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Target::Unsupported
        }
    };
    split_virtual_cdi(names, &target)
}

/// WSL2 DirectX / CUDA paravirtualization device and driver directory.
pub const WSL_DXG_DEV: &str = "/dev/dxg";
pub const WSL_LIB_ROOT: &str = "/usr/lib/wsl";
pub const WSL_LIB_DIR: &str = "/usr/lib/wsl/lib";

/// Request and edit caps to prevent unbounded work or memory growth from large
/// `POST /containers/create` payloads.
const MAX_DEVICE_REQUESTS: usize = 32;
const MAX_DEVICE_IDS_PER_REQUEST: usize = 64;
const MAX_CAPABILITY_GROUPS: usize = 16;
const MAX_CAPABILITIES_PER_GROUP: usize = 16;
const MAX_GPU_COUNT: i64 = 64;
const MAX_GPU_MOUNTS: usize = 512;

/// Platform environment used to resolve GPU requests. Exposed explicitly so
/// every backend is unit-tested on every build host without hardware GPUs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    LinuxCdi {
        spec_dirs: Vec<PathBuf>,
    },
    Wsl2 {
        dxg_exists: bool,
        wsl_lib_exists: bool,
        spec_dirs: Vec<PathBuf>,
    },
    MacAppleSilicon {
        bridge_available: bool,
    },
    MacIntel,
    Unsupported,
}

/// Resolved container edits produced by [`resolve_request`]. Applied to the
/// cloned runtime spec on each container `start` (never persisted into
/// `containers.json` or baked into `Config.Env`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuEdits {
    /// `(host_path, container_path, permissions)` device nodes.
    pub devices: Vec<(String, String, String)>,
    /// Guest mount lines (`src\tdst\topts`) appended at container start after
    /// user mount revalidation.
    pub mounts: Vec<String>,
    /// `KEY=VALUE` environment variables applied unless already set in the
    /// container's image or user env.
    pub env: Vec<String>,
    /// `(KEY, path_entry)` colon-separated path entries merged into existing
    /// env (e.g. `LD_LIBRARY_PATH` + `/usr/lib/wsl/lib`) without duplicating.
    pub env_append_path: Vec<(String, String)>,
    /// Numeric supplementary GIDs to add to the container process.
    pub groups: Vec<String>,
}

impl GpuEdits {
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
            && self.mounts.is_empty()
            && self.env.is_empty()
            && self.env_append_path.is_empty()
            && self.groups.is_empty()
    }

    /// Returns the guest `device\t...` and `group\t...` lines for container
    /// start (`engine::start`).
    pub fn guest_opt_lines(&self) -> Result<Vec<String>, String> {
        let mut out = Vec::with_capacity(self.devices.len() + self.groups.len());
        for (host, container, perms) in &self.devices {
            for p in [host, container] {
                if !p.starts_with('/')
                    || p.contains(['\t', '\n', '\r', '\0'])
                    || p.split('/').any(|c| c == "..")
                {
                    return Err(format!("invalid GPU device path {p:?}"));
                }
            }
            if !valid_device_perms(perms) {
                return Err(format!("invalid GPU device permissions {perms:?}"));
            }
            out.push(format!("device\t{host}\t{container}\t{perms}"));
        }
        for g in &self.groups {
            if g.is_empty() || !g.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid GPU supplementary group {g:?}"));
            }
            out.push(format!("group\t{g}"));
        }
        Ok(out)
    }

    /// Returns the guest `group\t...` lines for `docker exec` into a running
    /// GPU container.
    pub fn exec_group_lines(&self) -> Vec<String> {
        self.groups
            .iter()
            .filter(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_digit()))
            .map(|g| format!("group\t{g}"))
            .collect()
    }
}

fn valid_device_perms(perms: &str) -> bool {
    if perms.is_empty() || perms.len() > 3 {
        return false;
    }
    let (mut r, mut w, mut m) = (false, false, false);
    for ch in perms.chars() {
        match ch {
            'r' if !r => r = true,
            'w' if !w => w = true,
            'm' if !m => m = true,
            _ => return false,
        }
    }
    true
}

/// Returns the active [`Target`] for the current host.
pub fn host_target() -> Target {
    #[cfg(target_os = "linux")]
    {
        let spec_dirs = cdi::spec_dirs();
        if super::rofs::is_wsl() {
            Target::Wsl2 {
                dxg_exists: Path::new(WSL_DXG_DEV).exists(),
                wsl_lib_exists: Path::new(WSL_LIB_DIR).is_dir(),
                spec_dirs,
            }
        } else {
            Target::LinuxCdi { spec_dirs }
        }
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Target::MacAppleSilicon {
            bridge_available: super::ports::gpu_bridge_available(),
        }
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        Target::MacIntel
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Target::Unsupported
    }
}

/// Whether `raw` looks like a CNCF CDI qualified device name
/// (`<vendor>/<class>=<name>`), matching Docker's `--device` classification.
pub fn is_cdi_device_name(raw: &str) -> bool {
    !raw.starts_with('/') && raw.contains('/') && raw.contains('=')
}

/// Whether a CNCF CDI qualified name refers to a GPU device (`gpu.runkiri.com/*`
/// or `<vendor>/gpu=<name>`). Used so `kiri gpu disable` gates GPU CDI devices
/// consistently across Docker and CRI without blocking unrelated CDI devices.
pub fn is_gpu_cdi_name(raw: &str) -> bool {
    if raw.starts_with(VIRTUAL_CDI_PREFIX) {
        return true;
    }
    raw.split_once('=')
        .is_some_and(|(kind, _)| kind.ends_with("/gpu"))
}

/// Enforces the `gpu.json` `enabled` gate for any GPU CDI names in `names`.
pub fn check_gpu_enabled_for_cdi(names: &[String]) -> Result<(), String> {
    if names.iter().any(|n| is_gpu_cdi_name(n)) && !super::gpu_bridge::load_config().enabled {
        return Err("GPU support is disabled in Kiri; run `kiri gpu enable` to enable it".to_owned());
    }
    Ok(())
}

/// Lexically normalizes an absolute Unix path (collapsing `//`, `/./`, and `..`)
/// without touching the filesystem so reserved-path checks cannot be bypassed by
/// non-canonical spellings like `//run/kiri-gpu` or `/run/x/../kiri-gpu`.
fn lexical_abs_path(raw: &str) -> String {
    if !raw.starts_with('/') {
        return raw.to_owned();
    }
    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    if stack.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", stack.join("/"))
    }
}

/// Whether a bind-mount source path points at Kiri's internal VM GPU relay
/// directory (`/run/kiri-gpu` or `/var/run/kiri-gpu`), or (when inside the
/// macOS VM) an ancestor directory (`/run`, `/var`, `/var/run`) that would
/// expose the GPU bridge socket to a container without `--gpus`.
pub fn is_reserved_gpu_sock_path(raw: &str, mac_vm: bool) -> bool {
    let clean_abs = lexical_abs_path(raw);
    let dir = kiri_proto::GPU_BRIDGE_GUEST_SOCK
        .rsplit_once('/')
        .map_or("/run/kiri-gpu", |(d, _)| d);
    let var_dir = dir
        .strip_prefix("/run")
        .map(|rest| format!("/var/run{rest}"));
    if clean_abs == dir || clean_abs.starts_with(&format!("{dir}/")) {
        return true;
    }
    if let Some(vd) = var_dir
        && (clean_abs == vd || clean_abs.starts_with(&format!("{vd}/")))
    {
        return true;
    }
    if mac_vm && matches!(clean_abs.as_str(), "/" | "/run" | "/var" | "/var/run") {
        return true;
    }
    false
}

/// Returns short human-readable GPU request labels for a container's
/// `HostConfig` (`DeviceRequests` and GPU CDI `Devices`), without probing the
/// host filesystem. Empty when the container does not request any GPU.
pub fn requested_gpu_labels(host: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |s: String| {
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    };
    for d in host["Devices"].as_array().into_iter().flatten() {
        if let Some(p) = d["PathOnHost"].as_str()
            && is_cdi_device_name(p)
            && is_gpu_cdi_name(p)
        {
            push_unique(p.to_owned());
        }
    }
    for raw in host["DeviceRequests"].as_array().into_iter().flatten() {
        let Ok(req) = parse_device_request(raw) else { continue };
        if req.driver == "cdi" {
            for id in req.device_ids {
                if is_gpu_cdi_name(&id) {
                    push_unique(id);
                }
            }
            continue;
        }
        if !requests_gpu(&req) {
            continue;
        }
        if !req.device_ids.is_empty() {
            push_unique(format!("--gpus device={}", req.device_ids.join(",")));
        } else if req.count < 0 {
            push_unique("--gpus all".to_owned());
        } else if req.count > 0 {
            push_unique(format!("--gpus {}", req.count));
        }
    }
    out
}

/// Resolves GPU `DeviceRequests` and CDI `--device` entries against the
/// current host, skipping [`host_target()`] (and all filesystem / socket
/// probes) completely when the container requests neither GPUs nor CDI devices.
pub fn resolve_request_for_host(host: &Value, privileged: bool) -> Result<GpuEdits, String> {
    let device_cdi: Vec<&str> = host["Devices"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| d["PathOnHost"].as_str())
        .filter(|s| is_cdi_device_name(s))
        .collect();
    let has_cdi = !device_cdi.is_empty();
    let reqs = match &host["DeviceRequests"] {
        Value::Null => &[][..],
        Value::Array(a) => a.as_slice(),
        other => return Err(format!("invalid DeviceRequests: {other}")),
    };
    let has_reqs = !reqs.is_empty();
    if !has_cdi && !has_reqs {
        return Ok(GpuEdits::default());
    }
    let requests_any_gpu = device_cdi.iter().any(|s| is_gpu_cdi_name(s))
        || reqs.iter().any(|raw| {
            parse_device_request(raw).map_or(true, |r| {
                if r.driver == "cdi" {
                    r.device_ids.iter().any(|id| is_gpu_cdi_name(id))
                } else {
                    requests_gpu(&r)
                }
            })
        });
    if requests_any_gpu && !super::gpu_bridge::load_config().enabled {
        return Err("GPU support is disabled in Kiri; run `kiri gpu enable` to enable it".to_owned());
    }
    resolve_request(host, privileged, &host_target())
}

/// Resolves all GPU `DeviceRequests` and CDI `--device` entries in `host`
/// (`HostConfig`). Returns empty [`GpuEdits`] when nothing GPU/CDI-related is
/// requested, so non-GPU containers pay zero cost.
pub fn resolve_request(host: &Value, privileged: bool, target: &Target) -> Result<GpuEdits, String> {
    let mut cdi_from_devices = Vec::new();
    for d in host["Devices"].as_array().into_iter().flatten() {
        let host_path = d["PathOnHost"].as_str().unwrap_or("");
        if !is_cdi_device_name(host_path) {
            continue;
        }
        let container_path = d["PathInContainer"].as_str().unwrap_or("");
        let perms = d["CgroupPermissions"].as_str().unwrap_or("");
        // Accept Docker CLI's empty fields as well as SDKs (e.g. docker-py)
        // that populate PathInContainer == PathOnHost and CgroupPermissions == "rwm".
        if (!container_path.is_empty() && container_path != host_path)
            || (!perms.is_empty() && perms != "rwm")
        {
            return Err(format!(
                "CDI device {host_path:?} cannot override container path or cgroup permissions"
            ));
        }
        cdi::parse_qualified_name(host_path)?;
        cdi_from_devices.push(host_path.to_owned());
    }

    let requests = match &host["DeviceRequests"] {
        Value::Null => &[][..],
        Value::Array(a) => {
            if a.len() > MAX_DEVICE_REQUESTS {
                return Err(format!(
                    "too many DeviceRequests ({} > {MAX_DEVICE_REQUESTS})",
                    a.len()
                ));
            }
            a.as_slice()
        }
        other => return Err(format!("invalid DeviceRequests: {other}")),
    };

    if cdi_from_devices.is_empty() && requests.is_empty() {
        return Ok(GpuEdits::default());
    }

    let mut cdi_from_devices_and_reqs = cdi_from_devices;
    let mut non_cdi_requests: Vec<Value> = Vec::new();
    for raw in requests {
        let r = parse_device_request(raw)?;
        if r.driver == "cdi" {
            if r.device_ids.is_empty() {
                return Err("CDI device request requires at least one DeviceID (<vendor>/<class>=<name>)".to_owned());
            }
            for id in r.device_ids {
                cdi::parse_qualified_name(&id)?;
                cdi_from_devices_and_reqs.push(id);
            }
        } else {
            non_cdi_requests.push(raw.clone());
        }
    }

    let (cdi_from_devices, virtual_gpu) = split_virtual_cdi(&cdi_from_devices_and_reqs, target)?;
    let mut combined_requests: Vec<Value> = non_cdi_requests;
    let mut virtual_env: Vec<String> = Vec::new();
    if let Some(vgpu) = virtual_gpu {
        if let Some(arr) = vgpu.device_requests.as_array() {
            combined_requests.extend(arr.iter().cloned());
        }
        virtual_env = vgpu.env;
    }
    let requests = combined_requests.as_slice();

    let mut edits = match target {
        Target::MacIntel => Err(
            "Intel Macs do not support GPU passthrough or CDI devices".to_owned(),
        ),
        Target::Unsupported => Err(
            "GPU passthrough and CDI devices are not supported on this host".to_owned(),
        ),
        Target::MacAppleSilicon { bridge_available } => {
            if !cdi_from_devices.is_empty() {
                return Err(format!(
                    "CDI device {} is only supported on Linux hosts",
                    cdi_from_devices[0]
                ));
            }
            resolve_mac_apple_silicon(requests, *bridge_available)
        }
        Target::LinuxCdi { spec_dirs } => {
            resolve_linux_cdi(&cdi_from_devices, requests, privileged, spec_dirs)
        }
        Target::Wsl2 {
            dxg_exists,
            wsl_lib_exists,
            spec_dirs,
        } => resolve_wsl2(
            &cdi_from_devices,
            requests,
            privileged,
            *dxg_exists,
            *wsl_lib_exists,
            spec_dirs,
        ),
    }?;
    for kv in virtual_env {
        if !edits.env.contains(&kv) {
            edits.env.push(kv);
        }
    }
    Ok(edits)
}

struct ParsedRequest {
    driver: String,
    count: i64,
    device_ids: Vec<String>,
    capabilities: Vec<Vec<String>>,
}

fn parse_device_request(r: &Value) -> Result<ParsedRequest, String> {
    if !r.is_object() {
        return Err(format!("invalid device request: {r}"));
    }
    let driver = match &r["Driver"] {
        Value::Null => String::new(),
        Value::String(s) => s.trim().to_ascii_lowercase(),
        other => return Err(format!("invalid device request Driver: {other}")),
    };
    let count = match &r["Count"] {
        Value::Null => 0,
        Value::Number(n) => n.as_i64().ok_or_else(|| format!("invalid device request Count: {n}"))?,
        other => return Err(format!("invalid device request Count: {other}")),
    };
    if count < -1 || count > MAX_GPU_COUNT {
        return Err(format!("invalid device request Count: {count}"));
    }
    let device_ids = match &r["DeviceIDs"] {
        Value::Null => Vec::new(),
        Value::Array(a) => {
            if a.len() > MAX_DEVICE_IDS_PER_REQUEST {
                return Err(format!(
                    "too many DeviceIDs in a single device request ({} > {MAX_DEVICE_IDS_PER_REQUEST})",
                    a.len()
                ));
            }
            a.iter()
                .map(|v| {
                    v.as_str()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty() && !s.contains(['\0', '\n', '\r', '\t']))
                        .ok_or_else(|| format!("invalid device request DeviceID: {v}"))
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        other => return Err(format!("invalid device request DeviceIDs: {other}")),
    };
    if count != 0 && !device_ids.is_empty() {
        return Err("cannot set both Count and DeviceIDs in a device request".to_owned());
    }
    let capabilities = match &r["Capabilities"] {
        Value::Null => Vec::new(),
        Value::Array(groups) => {
            if groups.len() > MAX_CAPABILITY_GROUPS {
                return Err(format!(
                    "too many capability groups in device request ({} > {MAX_CAPABILITY_GROUPS})",
                    groups.len()
                ));
            }
            groups
                .iter()
                .map(|g| {
                    let arr = g
                        .as_array()
                        .ok_or_else(|| format!("invalid device request Capabilities entry: {g}"))?;
                    if arr.len() > MAX_CAPABILITIES_PER_GROUP {
                        return Err(format!(
                            "too many capabilities in group ({} > {MAX_CAPABILITIES_PER_GROUP})",
                            arr.len()
                        ));
                    }
                    arr.iter()
                        .map(|c| {
                            c.as_str()
                                .map(|s| s.trim().to_ascii_lowercase())
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| format!("invalid device request capability: {c}"))
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        other => return Err(format!("invalid device request Capabilities: {other}")),
    };
    Ok(ParsedRequest {
        driver,
        count,
        device_ids,
        capabilities,
    })
}

fn format_caps(r: &ParsedRequest) -> String {
    r.capabilities
        .iter()
        .map(|g| format!("[{}]", g.join(" ")))
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_known_gpu_cap(cap: &str) -> bool {
    matches!(
        cap,
        "gpu" | "nvidia" | "compute" | "utility" | "graphics" | "video" | "display" | "compat32" | "ngx" | "all"
    )
}

/// Docker treats `Capabilities` as an OR-list of AND-groups (`[["gpu", "compute"], ...]`).
/// A request matches a GPU driver if at least one non-empty group contains only
/// recognized GPU capabilities (rejecting partial matches like `["gpu", "tpu"]`),
/// or if `Capabilities` is empty with an explicit GPU driver name.
fn requests_gpu(r: &ParsedRequest) -> bool {
    let known_driver = matches!(r.driver.as_str(), "nvidia" | "amd" | "intel" | "apple" | "metal" | "kiri");
    if r.capabilities.is_empty() {
        return known_driver;
    }
    r.capabilities.iter().any(|group| {
        !group.is_empty() && group.iter().all(|c| is_known_gpu_cap(c))
    })
}

fn resolve_mac_apple_silicon(requests: &[Value], bridge_available: bool) -> Result<GpuEdits, String> {
    let mut want_bridge = false;
    for raw in requests {
        let r = parse_device_request(raw)?;
        let driver_ok = matches!(r.driver.as_str(), "" | "apple" | "metal" | "kiri");
        if !driver_ok || !requests_gpu(&r) {
            return Err(format!(
                "could not select device driver {:?} with capabilities: [{}]: on Apple Silicon, use `--gpus all` (or driver \"apple\" / \"metal\")",
                r.driver,
                format_caps(&r)
            ));
        }
        if r.count == 0 && r.device_ids.is_empty() {
            return Err("invalid GPU device request: specify Count (-1 or 1) or DeviceIDs".to_owned());
        }
        if r.count > 1 {
            return Err(format!(
                "requested {} GPUs, but Apple Silicon exposes 1 unified GPU channel",
                r.count
            ));
        }
        if !r.device_ids.is_empty()
            && !r.device_ids.iter().all(|id| matches!(id.as_str(), "0" | "all"))
        {
            return Err(format!(
                "unknown Apple Silicon GPU device id(s) {:?}: use \"all\" or \"0\"",
                r.device_ids
            ));
        }
        want_bridge = true;
    }

    if !want_bridge {
        return Ok(GpuEdits::default());
    }
    if !bridge_available {
        return Err(
            "Apple Silicon GPU passthrough requires a host GPU bridge listening at ~/.kiri/run/gpu.sock (or KIRI_GPU_SOCK); start a compatible GPU bridge service before using --gpus"
                .to_owned(),
        );
    }

    let mut edits = GpuEdits::default();
    edits.mounts.push(format!(
        "{}\t{}\tgpu_bridge",
        kiri_proto::GPU_BRIDGE_GUEST_SOCK,
        kiri_proto::GPU_BRIDGE_CONTAINER_SOCK
    ));
    edits.env.push(format!(
        "{GPU_BRIDGE_ENV}={}",
        kiri_proto::GPU_BRIDGE_CONTAINER_SOCK
    ));
    Ok(edits)
}

fn format_spec_dirs(spec_dirs: &[PathBuf]) -> String {
    if spec_dirs.is_empty() {
        return "/etc/cdi or /var/run/cdi".to_owned();
    }
    spec_dirs
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn driver_kind(driver: &str) -> Option<&'static str> {
    match driver {
        "nvidia" => Some("nvidia.com/gpu"),
        "amd" => Some("amd.com/gpu"),
        "intel" => Some("intel.com/gpu"),
        _ => None,
    }
}

/// Picks distinct physical GPU device names from a CDI spec for `--gpus N` so
/// alias entries (e.g. `0` and `GPU-<uuid>` referring to the same `/dev/nvidia0`)
/// are never counted twice.
pub(crate) fn distinct_individual_devices(reg: &cdi::Registry, kind: &str, devices: &[String]) -> Vec<String> {
    let non_all: Vec<&String> = devices.iter().filter(|d| d.as_str() != "all").collect();
    // If the spec defines plain decimal indices (`0`, `1`, ...), prefer them in
    // numeric order (matching Docker/nvidia-ctk ordering).
    let mut numeric: Vec<(u64, &String)> = non_all
        .iter()
        .filter_map(|&name| name.parse::<u64>().ok().map(|n| (n, name)))
        .collect();
    if !numeric.is_empty() {
        numeric.sort_by_key(|(n, _)| *n);
        return numeric.into_iter().map(|(_, name)| name.clone()).collect();
    }
    // Otherwise deduplicate by the sorted set of device nodes each entry maps.
    let mut seen_nodes: HashSet<Vec<String>> = HashSet::new();
    let mut out = Vec::new();
    for name in non_all {
        let nodes = reg.device_node_paths(kind, name);
        if nodes.is_empty() || seen_nodes.insert(nodes) {
            out.push(name.clone());
        }
    }
    out
}

fn resolve_linux_cdi(
    cdi_from_devices: &[String],
    requests: &[Value],
    privileged: bool,
    spec_dirs: &[PathBuf],
) -> Result<GpuEdits, String> {
    let mut qualified = cdi_from_devices.to_vec();
    let mut gpu_reqs = Vec::new();
    for raw in requests {
        let r = parse_device_request(raw)?;
        if r.driver == "cdi" {
            if r.device_ids.is_empty() {
                return Err("CDI device request requires at least one DeviceID (<vendor>/<class>=<name>)".to_owned());
            }
            for id in r.device_ids {
                cdi::parse_qualified_name(&id)?;
                qualified.push(id);
            }
            continue;
        }
        if !requests_gpu(&r) || !matches!(r.driver.as_str(), "" | "nvidia" | "amd" | "intel") {
            return Err(format!(
                "could not select device driver {:?} with capabilities: [{}]",
                r.driver,
                format_caps(&r)
            ));
        }
        if r.count == 0 && r.device_ids.is_empty() {
            return Err("invalid GPU device request: specify Count or DeviceIDs".to_owned());
        }
        gpu_reqs.push(r);
    }

    // Load a single validated CDI registry snapshot for both discovery and resolution.
    let registry = cdi::Registry::load_in(spec_dirs)?;

    if !gpu_reqs.is_empty() {
        let available = registry.list_devices();
        for r in &gpu_reqs {
            let kind = select_linux_gpu_kind(&r.driver, &available, spec_dirs, registry.skipped_errors())?;
            let devices = available.get(&kind).map(Vec::as_slice).unwrap_or(&[]);
            if !r.device_ids.is_empty() {
                for id in &r.device_ids {
                    if is_cdi_device_name(id) {
                        let (id_kind, _) = cdi::parse_qualified_name(id)?;
                        if let Some(expected) = driver_kind(&r.driver)
                            && id_kind != expected
                        {
                            return Err(format!(
                                "device id {id:?} does not match requested driver {:?} ({expected})",
                                r.driver
                            ));
                        }
                        qualified.push(id.clone());
                    } else if id == "all" && !devices.iter().any(|d| d == "all") {
                        let individuals = distinct_individual_devices(&registry, &kind, devices);
                        if individuals.is_empty() {
                            return Err(format!("CDI spec {kind:?} defines no devices"));
                        }
                        for d in individuals {
                            qualified.push(format!("{kind}={d}"));
                        }
                    } else {
                        qualified.push(format!("{kind}={id}"));
                    }
                }
            } else if r.count == -1 {
                if devices.iter().any(|d| d == "all") {
                    qualified.push(format!("{kind}=all"));
                } else {
                    let individuals = distinct_individual_devices(&registry, &kind, devices);
                    if individuals.is_empty() {
                        return Err(format!("CDI spec {kind:?} defines no devices"));
                    }
                    for d in individuals {
                        qualified.push(format!("{kind}={d}"));
                    }
                }
            } else {
                let want = usize::try_from(r.count)
                    .map_err(|_| format!("invalid GPU count: {}", r.count))?;
                let individuals = distinct_individual_devices(&registry, &kind, devices);
                if individuals.len() < want {
                    return Err(format!(
                        "requested {want} GPU(s) from {kind:?}, but only {} available in CDI specs",
                        individuals.len()
                    ));
                }
                for d in individuals.into_iter().take(want) {
                    qualified.push(format!("{kind}={d}"));
                }
            }
        }
    }

    let resolved = registry.resolve(&dedup_preserve(qualified))?;
    cdi_edits_to_gpu_edits(&resolved, privileged)
}

fn select_linux_gpu_kind(
    driver: &str,
    available: &BTreeMap<String, Vec<String>>,
    spec_dirs: &[PathBuf],
    skipped_errors: &[String],
) -> Result<String, String> {
    let dirs_text = format_spec_dirs(spec_dirs);
    let skipped_hint = skipped_errors
        .first()
        .map(|e| format!(" (skipped spec error: {e})"))
        .unwrap_or_default();
    if let Some(kind) = driver_kind(driver) {
        if available.contains_key(kind) {
            return Ok(kind.to_owned());
        }
        return Err(format!(
            "no CDI spec found for {kind:?} in {dirs_text}: install a hook-free JSON or YAML CDI spec for {kind}{skipped_hint}"
        ));
    }
    for candidate in ["nvidia.com/gpu", "amd.com/gpu", "intel.com/gpu"] {
        if available.contains_key(candidate) {
            return Ok(candidate.to_owned());
        }
    }
    if let Some(kind) = available.keys().find(|k| k.ends_with("/gpu")) {
        return Ok(kind.clone());
    }
    Err(format!(
        "no GPU CDI spec found in {dirs_text}: install a hook-free JSON or YAML CDI spec (Kiri does not execute CDI host hooks){skipped_hint}"
    ))
}

fn valid_wsl_device_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn resolve_wsl2(
    cdi_from_devices: &[String],
    requests: &[Value],
    privileged: bool,
    dxg_exists: bool,
    wsl_lib_exists: bool,
    spec_dirs: &[PathBuf],
) -> Result<GpuEdits, String> {
    let mut explicit_cdi = cdi_from_devices.to_vec();
    let mut want_dxg = false;
    let mut visible_ids: Vec<String> = Vec::new();
    let mut visible_seen: HashSet<String> = HashSet::new();
    let mut visible_all = false;
    let mut caps: Vec<String> = vec!["compute".to_owned(), "utility".to_owned()];
    let mut caps_seen: HashSet<String> = caps.iter().cloned().collect();
    let mut caps_all = false;

    for raw in requests {
        let r = parse_device_request(raw)?;
        if r.driver == "cdi" {
            if r.device_ids.is_empty() {
                return Err("CDI device request requires at least one DeviceID (<vendor>/<class>=<name>)".to_owned());
            }
            for id in r.device_ids {
                cdi::parse_qualified_name(&id)?;
                explicit_cdi.push(id);
            }
            continue;
        }
        if !requests_gpu(&r) || !matches!(r.driver.as_str(), "" | "nvidia" | "amd" | "intel") {
            return Err(format!(
                "could not select device driver {:?} with capabilities: [{}]",
                r.driver,
                format_caps(&r)
            ));
        }
        if r.count == 0 && r.device_ids.is_empty() {
            return Err("invalid GPU device request: specify Count or DeviceIDs".to_owned());
        }
        want_dxg = true;
        if r.count == -1 {
            visible_all = true;
        } else if r.count > 0 {
            for idx in 0..r.count {
                let id = idx.to_string();
                if visible_seen.insert(id.clone()) {
                    visible_ids.push(id);
                }
            }
        } else {
            for id in r.device_ids {
                if id == "all" {
                    visible_all = true;
                } else {
                    if !valid_wsl_device_id(&id) {
                        return Err(format!("invalid WSL2 GPU device id {id:?}"));
                    }
                    if visible_seen.insert(id.clone()) {
                        visible_ids.push(id);
                    }
                }
            }
        }
        // Collect driver capabilities only from matching GPU capability groups
        // (ignoring rejected alternative groups such as `["tpu", "graphics"]`).
        for group in &r.capabilities {
            if group.is_empty() || !group.iter().all(|c| is_known_gpu_cap(c)) {
                continue;
            }
            for cap in group {
                if cap == "all" {
                    caps_all = true;
                } else if matches!(cap.as_str(), "compute" | "utility" | "graphics" | "video" | "display" | "compat32" | "ngx")
                    && caps_seen.insert(cap.clone())
                {
                    caps.push(cap.clone());
                }
            }
        }
    }

    let mut edits = if !explicit_cdi.is_empty() {
        let registry = cdi::Registry::load_in(spec_dirs)?;
        let resolved = registry.resolve(&dedup_preserve(explicit_cdi))?;
        cdi_edits_to_gpu_edits(&resolved, privileged)?
    } else {
        GpuEdits::default()
    };

    if want_dxg {
        if !dxg_exists || !wsl_lib_exists {
            return Err(format!(
                "WSL2 GPU support requires {WSL_DXG_DEV} and {WSL_LIB_DIR} in the WSL distro (install the Windows GPU driver with WSL support)"
            ));
        }
        let dxg = (WSL_DXG_DEV.to_owned(), WSL_DXG_DEV.to_owned(), "rwm".to_owned());
        if !edits.devices.contains(&dxg) {
            edits.devices.push(dxg);
        }
        // Recursive read-only (`ro`, without `nro`) so submounts under
        // `/usr/lib/wsl` (such as `/usr/lib/wsl/lib` and `/usr/lib/wsl/drivers`)
        // are also read-only inside the container.
        let wsl_mount = format!("{WSL_LIB_ROOT}\t{WSL_LIB_ROOT}\tro");
        if !edits.mounts.contains(&wsl_mount) {
            edits.mounts.push(wsl_mount);
        }
        edits
            .env_append_path
            .push(("LD_LIBRARY_PATH".to_owned(), WSL_LIB_DIR.to_owned()));
        let visible = if visible_all || visible_ids.is_empty() {
            "all".to_owned()
        } else {
            visible_ids.join(",")
        };
        edits.env.push(format!("NVIDIA_VISIBLE_DEVICES={visible}"));
        if !visible_all && !visible_ids.is_empty() {
            // `/dev/dxg` exposes all host adapters at the kernel layer; set
            // `CUDA_VISIBLE_DEVICES` as well so CUDA workloads honor subsets.
            edits.env.push(format!("CUDA_VISIBLE_DEVICES={visible}"));
        }
        let driver_caps = if caps_all { "all".to_owned() } else { caps.join(",") };
        edits.env.push(format!("NVIDIA_DRIVER_CAPABILITIES={driver_caps}"));
    }

    Ok(edits)
}

fn cdi_edits_to_gpu_edits(resolved: &cdi::ResolvedEdits, privileged: bool) -> Result<GpuEdits, String> {
    let mut out = GpuEdits::default();
    let mut seen_devices: HashSet<(String, String, String)> = HashSet::new();
    for d in &resolved.devices {
        let entry = (d.host_path.clone(), d.container_path.clone(), d.permissions.clone());
        if seen_devices.insert(entry.clone()) {
            out.devices.push(entry);
        }
    }
    let mut seen_mounts: HashSet<String> = HashSet::new();
    for m in &resolved.mounts {
        let line = cdi_mount_to_guest_line(m, privileged)?;
        if seen_mounts.insert(line.clone()) {
            if out.mounts.len() >= MAX_GPU_MOUNTS {
                return Err(format!(
                    "CDI resolved too many mounts (> {MAX_GPU_MOUNTS})"
                ));
            }
            out.mounts.push(line);
        }
    }
    out.env = resolved.env.clone();
    let mut seen_groups: HashSet<String> = HashSet::new();
    for g in &resolved.additional_gids {
        let s = g.to_string();
        if seen_groups.insert(s.clone()) {
            out.groups.push(s);
        }
    }
    Ok(out)
}

fn cdi_mount_to_guest_line(m: &cdi::ResolvedMount, privileged: bool) -> Result<String, String> {
    if m.kind == "tmpfs" {
        let mut flags = vec!["tmpfs".to_owned()];
        for opt in &m.options {
            if opt.contains(',') {
                return Err(format!(
                    "CDI tmpfs mount {}: mount option {opt:?} cannot contain commas",
                    m.container_path
                ));
            }
            if matches!(opt.as_str(), "shared" | "rshared" | "slave" | "rslave") {
                return Err(format!(
                    "CDI tmpfs mount {} does not support {opt:?} propagation",
                    m.container_path
                ));
            }
            if !opt.is_empty() && opt != "tmpfs" {
                flags.push(opt.clone());
            }
        }
        return Ok(format!("tmpfs\t{}\t{}", m.container_path, flags.join(",")));
    }

    let mut ro = false;
    let mut rro = false;
    let mut nosuid = false;
    let mut nodev = false;
    let mut noexec = false;
    let mut prop: Option<&str> = None;
    for opt in &m.options {
        match opt.as_str() {
            "ro" => ro = true,
            "rro" => {
                ro = true;
                rro = true;
            }
            "nosuid" => nosuid = true,
            "nodev" => nodev = true,
            "noexec" => noexec = true,
            "rw" | "bind" | "rbind" | "atime" | "noatime" | "relatime" | "strictatime" => {}
            p @ ("private" | "rprivate" | "slave" | "rslave" | "shared" | "rshared") => {
                prop = Some(p);
            }
            other => {
                return Err(format!(
                    "CDI mount {}: unsupported mount option {other:?}",
                    m.container_path
                ));
            }
        }
    }
    if matches!(prop, Some("shared" | "rshared")) && !privileged {
        return Err(format!(
            "CDI mount {}: shared propagation requires a privileged container",
            m.container_path
        ));
    }
    if rro && matches!(prop, Some("shared" | "rshared" | "slave" | "rslave")) {
        return Err(format!(
            "CDI mount {}: recursive read-only mounts require private propagation",
            m.container_path
        ));
    }
    let mut flags = Vec::new();
    if ro {
        // Recursive read-only (`ro`, never `nro`) so submounts under CDI driver
        // trees cannot remain writable inside the container.
        flags.push("ro");
        if rro {
            flags.push("rro");
        }
    }
    if nosuid {
        flags.push("nosuid");
    }
    if nodev {
        flags.push("nodev");
    }
    if noexec {
        flags.push("noexec");
    }
    if let Some(p) = prop {
        flags.push(p);
    }
    Ok(format!("{}\t{}\t{}", m.host_path, m.container_path, flags.join(",")))
}

fn dedup_preserve(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

/// Merges GPU environment variables into runtime `env` without overwriting any
/// key already set by the image or the user, and appends colon-separated path
/// entries (e.g. `LD_LIBRARY_PATH`) without duplicating existing entries.
pub fn merge_env(env: &mut Vec<String>, edits: &GpuEdits) {
    let has_key = |env: &[String], key: &str| {
        env.iter()
            .any(|e| e.split_once('=').map_or(e.as_str(), |(k, _)| k) == key)
    };
    for entry in &edits.env {
        let Some((key, _)) = entry.split_once('=') else { continue };
        if has_key(env, key) {
            continue;
        }
        env.push(entry.clone());
    }
    for (key, path) in &edits.env_append_path {
        if let Some(pos) = env
            .iter()
            .position(|e| e.split_once('=').is_some_and(|(k, _)| k == key))
        {
            let cur = env[pos].split_once('=').map_or("", |(_, v)| v);
            let exists = cur.split(':').any(|p| p == path);
            if !exists {
                let next = if cur.is_empty() {
                    path.clone()
                } else {
                    format!("{cur}:{path}")
                };
                env[pos] = format!("{key}={next}");
            }
        } else {
            env.push(format!("{key}={path}"));
        }
    }
}

/// Detects raw host GPU device nodes on Linux (`/dev/nvidia*`, `/dev/kfd`,
/// `/dev/dri/renderD*`) for `GET /kiri/gpu` and `kiri gpu setup`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn detect_linux_host_gpus() -> Vec<String> {
    detect_linux_host_gpus_in(Path::new("/dev"))
}

fn valid_render_node(name: &str) -> bool {
    name.strip_prefix("renderD")
        .is_some_and(|digits| !digits.is_empty() && digits.len() <= 5 && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn yaml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn clean_regular_file_path(p: &Path) -> Option<String> {
    let real = std::fs::canonicalize(p).ok()?;
    let md = std::fs::metadata(&real).ok()?;
    if !md.is_file() {
        return None;
    }
    let s = real.to_str()?;
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(s.to_owned())
}

pub(crate) fn detect_linux_host_gpus_in(dev_dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for i in 0..64u32 {
        let p = dev_dir.join(format!("nvidia{i}"));
        if p.exists() {
            found.push(format!("/dev/nvidia{i}"));
        }
    }
    if dev_dir.join("kfd").exists() {
        found.push("/dev/kfd".to_owned());
    }
    if let Ok(rd) = std::fs::read_dir(dev_dir.join("dri")) {
        let mut renders: Vec<String> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_owned();
                valid_render_node(&name).then(|| format!("/dev/dri/{name}"))
            })
            .collect();
        renders.sort();
        found.extend(renders);
    }
    found
}

/// Generates a clean, hook-free YAML CNCF CDI spec from discovered Linux GPU
/// devices and libraries. Returns `(default_filename, yaml_text)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn generate_linux_cdi_yaml_from(
    dev_dir: &Path,
    bin_dirs: &[&Path],
    lib_dirs: &[&Path],
) -> Result<(String, String), String> {
    let mut nvidia_indices = Vec::new();
    for i in 0..64u32 {
        if dev_dir.join(format!("nvidia{i}")).exists() {
            nvidia_indices.push(i);
        }
    }
    if !nvidia_indices.is_empty() {
        let mut ctrl_nodes = Vec::new();
        for name in ["nvidiactl", "nvidia-uvm", "nvidia-uvm-tools", "nvidia-modeset"] {
            if dev_dir.join(name).exists() {
                ctrl_nodes.push(format!("/dev/{name}"));
            }
        }
        let mut mounts: Vec<(String, String)> = Vec::new();
        for bdir in bin_dirs {
            let smi = bdir.join("nvidia-smi");
            if let Some(s) = clean_regular_file_path(&smi) {
                mounts.push((s, "/usr/bin/nvidia-smi".to_owned()));
                break;
            }
        }
        let lib_names = [
            "libcuda.so.1",
            "libnvidia-ml.so.1",
            "libnvidia-ptxjitcompiler.so.1",
            "libnvidia-nvvm.so.4",
        ];
        let container_lib_dir = if cfg!(target_arch = "aarch64") {
            "/usr/lib/aarch64-linux-gnu"
        } else {
            "/usr/lib/x86_64-linux-gnu"
        };
        for lib in lib_names {
            for ldir in lib_dirs {
                let candidate = ldir.join(lib);
                if let Some(host_s) = clean_regular_file_path(&candidate) {
                    let ctr = format!("{container_lib_dir}/{lib}");
                    if !mounts.iter().any(|(_, c)| c == &ctr) {
                        mounts.push((host_s, ctr));
                    }
                    break;
                }
            }
        }
        let mut yaml = String::from(
            "# Managed by Kiri (kiri gpu setup)\ncdiVersion: \"0.6.0\"\nkind: nvidia.com/gpu\ncontainerEdits:\n  env:\n    - NVIDIA_DRIVER_CAPABILITIES=compute,utility\n  hooks: null\n",
        );
        if !ctrl_nodes.is_empty() {
            yaml.push_str("  deviceNodes:\n");
            for n in &ctrl_nodes {
                yaml.push_str(&format!("    - path: {}\n      permissions: rwm\n", yaml_quote(n)));
            }
        }
        if !mounts.is_empty() {
            yaml.push_str("  mounts:\n");
            for (h, c) in &mounts {
                yaml.push_str(&format!(
                    "    - hostPath: {}\n      containerPath: {}\n      options:\n        - ro\n        - nosuid\n        - nodev\n        - rbind\n",
                    yaml_quote(h),
                    yaml_quote(c)
                ));
            }
        }
        yaml.push_str("devices:\n");
        for idx in &nvidia_indices {
            yaml.push_str(&format!(
                "  - name: \"{idx}\"\n    containerEdits:\n      deviceNodes:\n        - path: \"/dev/nvidia{idx}\"\n          permissions: rwm\n"
            ));
        }
        yaml.push_str("  - name: \"all\"\n    containerEdits:\n      deviceNodes:\n");
        for idx in &nvidia_indices {
            yaml.push_str(&format!("        - path: \"/dev/nvidia{idx}\"\n          permissions: rwm\n"));
        }
        return Ok(("kiri-nvidia.yaml".to_owned(), yaml));
    }

    // AMD ROCm (`/dev/kfd` + `/dev/dri/renderD*`) or Intel (`/dev/dri/renderD*`).
    let has_kfd = dev_dir.join("kfd").exists();
    let mut renders = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dev_dir.join("dri")) {
        for e in rd.flatten() {
            if let Some(name) = e.file_name().to_str()
                && valid_render_node(name)
            {
                renders.push(name.to_owned());
            }
        }
    }
    renders.sort();
    if !renders.is_empty() {
        let (kind, file) = if has_kfd {
            ("amd.com/gpu", "kiri-amd.yaml")
        } else {
            ("intel.com/gpu", "kiri-intel.yaml")
        };
        let mut yaml = format!("# Managed by Kiri (kiri gpu setup)\ncdiVersion: \"0.6.0\"\nkind: {kind}\ncontainerEdits:\n  hooks: null\n");
        if has_kfd {
            yaml.push_str("  deviceNodes:\n    - path: \"/dev/kfd\"\n      permissions: rwm\n");
        }
        yaml.push_str("devices:\n");
        for (idx, r) in renders.iter().enumerate() {
            let p = format!("/dev/dri/{r}");
            yaml.push_str(&format!(
                "  - name: \"{idx}\"\n    containerEdits:\n      deviceNodes:\n        - path: {}\n          permissions: rwm\n",
                yaml_quote(&p)
            ));
        }
        yaml.push_str("  - name: \"all\"\n    containerEdits:\n      deviceNodes:\n");
        for r in &renders {
            let p = format!("/dev/dri/{r}");
            yaml.push_str(&format!(
                "        - path: {}\n          permissions: rwm\n",
                yaml_quote(&p)
            ));
        }
        return Ok((file.to_owned(), yaml));
    }

    Err("no supported Linux GPU devices (/dev/nvidia*, /dev/kfd, /dev/dri/renderD*) found on this host".to_owned())
}

/// Validates an API-supplied CDI output path (`POST /kiri/gpu/setup`) so a root
/// daemon never writes outside `/etc/cdi` or `/var/run/cdi`.
pub(crate) fn validate_api_cdi_output_path(p: &Path) -> Result<(), String> {
    if !p.is_absolute() || p.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err(format!("output path {} must be a clean absolute path", p.display()));
    }
    let parent = p
        .parent()
        .ok_or_else(|| format!("invalid output path {}", p.display()))?;
    if parent != Path::new("/etc/cdi") && parent != Path::new("/var/run/cdi") {
        return Err(format!(
            "API setup output path {} must be directly under /etc/cdi or /var/run/cdi",
            p.display()
        ));
    }
    let fname = p
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid output filename in {}", p.display()))?;
    let valid_ext = fname.ends_with(".yaml") || fname.ends_with(".yml");
    let valid_chars = !fname.starts_with('.')
        && !fname.starts_with('-')
        && fname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid_ext || !valid_chars {
        return Err(format!("invalid CDI filename {fname:?}: expected clean *.yaml or *.yml"));
    }
    Ok(())
}

/// Daemon API wrapper for [`setup_host_cdi`] that restricts `output` strictly
/// to `/etc/cdi/*.yaml` or `/var/run/cdi/*.yaml`.
pub fn setup_host_cdi_api(output: Option<&Path>, dry_run: bool, force: bool) -> Result<serde_json::Value, String> {
    if let Some(p) = output {
        validate_api_cdi_output_path(p)?;
    }
    setup_host_cdi(output, dry_run, force)
}

#[cfg(target_os = "linux")]
fn check_no_symlink_ancestors(target_parent: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in target_parent.components() {
        cur.push(comp);
        if cur == Path::new("/") {
            continue;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                // On modern Linux distros `/var/run` is a standard root-owned symlink to `/run`.
                if md.file_type().is_symlink() && cur != Path::new("/var/run") {
                    return Err(format!("refusing to write through symlink directory {}", cur.display()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("stat {}: {e}", cur.display())),
        }
    }
    Ok(())
}

/// Runs Linux hook-free CDI setup (or returns current status on macOS/WSL2).
pub fn setup_host_cdi(output: Option<&Path>, dry_run: bool, force: bool) -> Result<serde_json::Value, String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (output, dry_run, force);
        Ok(serde_json::json!({
            "action": "none",
            "message": "CDI file generation is only needed on native Linux hosts; macOS Apple Silicon and Windows WSL2 work automatically",
            "status": super::gpu_bridge::report(),
        }))
    }
    #[cfg(target_os = "linux")]
    {
        if super::rofs::is_wsl() {
            let _ = (output, dry_run, force);
            return Ok(serde_json::json!({
                "action": "none",
                "message": "Windows WSL2 injects /dev/dxg and /usr/lib/wsl automatically; no CDI file is required",
                "status": super::gpu_bridge::report(),
            }));
        }
        let bin_dirs = [Path::new("/usr/bin"), Path::new("/usr/local/bin")];
        let lib_dirs: [&Path; 4] = if cfg!(target_arch = "aarch64") {
            [
                Path::new("/usr/lib/aarch64-linux-gnu"),
                Path::new("/usr/lib64"),
                Path::new("/usr/lib"),
                Path::new("/usr/lib/x86_64-linux-gnu"),
            ]
        } else {
            [
                Path::new("/usr/lib/x86_64-linux-gnu"),
                Path::new("/usr/lib64"),
                Path::new("/usr/lib"),
                Path::new("/usr/lib/aarch64-linux-gnu"),
            ]
        };
        let (default_name, yaml) = generate_linux_cdi_yaml_from(Path::new("/dev"), &bin_dirs, &lib_dirs)?;
        let target_path = match output {
            Some(p) => {
                if !p.is_absolute()
                    || p.components().any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    return Err(format!("output path {} must be a clean absolute path", p.display()));
                }
                p.to_path_buf()
            }
            None => PathBuf::from("/etc/cdi").join(&default_name),
        };
        if dry_run {
            return Ok(serde_json::json!({
                "action": "dry-run",
                "path": target_path.display().to_string(),
                "yaml": yaml,
            }));
        }
        if let Some(parent) = target_path.parent() {
            check_no_symlink_ancestors(parent)?;
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {e} (try `sudo kiri gpu setup`)", parent.display()))?;
            check_no_symlink_ancestors(parent)?;
        }
        let mut had_existing_kiri_file = false;
        if let Ok(md) = std::fs::symlink_metadata(&target_path) {
            if md.file_type().is_symlink() {
                return Err(format!("refusing to overwrite symlink {}", target_path.display()));
            }
            if !force {
                let existing = std::fs::read_to_string(&target_path).unwrap_or_default();
                if !existing.starts_with("# Managed by Kiri") {
                    return Err(format!(
                        "refusing to overwrite existing administrator CDI file {} (pass --force or --output /etc/cdi/{default_name})",
                        target_path.display()
                    ));
                }
                had_existing_kiri_file = true;
            }
        }
        let tmp = target_path.with_extension(format!(
            "yaml.tmp.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .map_err(|e| format!("write {}: {e} (try `sudo kiri gpu setup`)", tmp.display()))?;
            if let Err(e) = f.write_all(yaml.as_bytes()).and_then(|()| f.sync_all()) {
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("write {}: {e}", tmp.display()));
            }
        }
        if !force && !had_existing_kiri_file {
            // Atomic no-replace install via hard link so a concurrently created
            // administrator file cannot be clobbered without `--force`.
            let link_res = std::fs::hard_link(&tmp, &target_path);
            let _ = std::fs::remove_file(&tmp);
            if let Err(e) = link_res {
                return Err(format!(
                    "install {} without overwriting existing file: {e} (pass --force to replace)",
                    target_path.display()
                ));
            }
        } else if let Err(e) = std::fs::rename(&tmp, &target_path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("install {}: {e}", target_path.display()));
        }
        let mut resp = serde_json::json!({
            "action": "written",
            "path": target_path.display().to_string(),
            "status": super::gpu_bridge::report(),
        });
        if target_path.starts_with("/etc/cdi")
            && let Ok(run_reg) = cdi::Registry::load_in(&[PathBuf::from("/var/run/cdi")])
            && let Some(kind) = yaml.lines().find_map(|l| l.strip_prefix("kind: ").map(str::trim))
            && run_reg.list_devices().contains_key(kind)
        {
            resp["warning"] = serde_json::json!(format!(
                "/var/run/cdi also defines {kind}, which takes precedence over /etc/cdi; remove or regenerate the /var/run/cdi spec if it contains unsupported hooks"
            ));
        }
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kiri-gpu-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    }

    fn write_nvidia_spec(dir: &Path) {
        fs::write(
            dir.join("nvidia.json"),
            r#"{
              "cdiVersion": "0.6.0",
              "kind": "nvidia.com/gpu",
              "containerEdits": {
                "env": ["NVIDIA_DRIVER_CAPABILITIES=compute,utility"],
                "deviceNodes": [
                  {"path": "/dev/nvidiactl", "permissions": "rwm"}
                ],
                "mounts": [
                  {"hostPath": "/usr/lib/x86_64-linux-gnu/libcuda.so.1", "containerPath": "/usr/lib/x86_64-linux-gnu/libcuda.so.1", "options": ["ro", "nosuid", "nodev", "bind"]}
                ],
                "additionalGids": [44]
              },
              "devices": [
                {
                  "name": "0",
                  "containerEdits": {
                    "deviceNodes": [{"path": "/dev/nvidia0", "permissions": "rwm"}]
                  }
                },
                {
                  "name": "GPU-aaa-000",
                  "containerEdits": {
                    "deviceNodes": [{"path": "/dev/nvidia0", "permissions": "rwm"}]
                  }
                },
                {
                  "name": "1",
                  "containerEdits": {
                    "deviceNodes": [{"path": "/dev/nvidia1", "permissions": "rwm"}]
                  }
                },
                {
                  "name": "all",
                  "containerEdits": {
                    "deviceNodes": [
                      {"path": "/dev/nvidia0", "permissions": "rwm"},
                      {"path": "/dev/nvidia1", "permissions": "rwm"}
                    ]
                  }
                }
              ]
            }"#,
        )
        .unwrap();
    }

    #[test]
    fn linux_cdi_resolves_gpus_all_count_ids_driver_cdi_yaml_and_docker_py() {
        let dir = tempdir("linux-cdi");
        write_nvidia_spec(&dir);
        let target = Target::LinuxCdi { spec_dirs: vec![dir.clone()] };

        // `--gpus all`
        let all = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "", "Count": -1, "Capabilities": [["gpu"]]}]}),
            false,
            &target,
        )
        .unwrap();
        assert_eq!(
            all.devices,
            vec![
                ("/dev/nvidiactl".into(), "/dev/nvidiactl".into(), "rwm".into()),
                ("/dev/nvidia0".into(), "/dev/nvidia0".into(), "rwm".into()),
                ("/dev/nvidia1".into(), "/dev/nvidia1".into(), "rwm".into()),
            ]
        );
        // Recursive read-only + preserved nosuid/nodev flags (never `nro`).
        assert_eq!(
            all.mounts,
            vec!["/usr/lib/x86_64-linux-gnu/libcuda.so.1\t/usr/lib/x86_64-linux-gnu/libcuda.so.1\tro,nosuid,nodev"]
        );
        assert_eq!(all.groups, vec!["44"]);
        assert_eq!(
            all.guest_opt_lines().unwrap(),
            vec![
                "device\t/dev/nvidiactl\t/dev/nvidiactl\trwm",
                "device\t/dev/nvidia0\t/dev/nvidia0\trwm",
                "device\t/dev/nvidia1\t/dev/nvidia1\trwm",
                "group\t44",
            ]
        );

        // `--gpus 2` selects 0 and 1, never picking alias `GPU-aaa-000` twice.
        let two = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "nvidia", "Count": 2, "Capabilities": [["gpu"]]}]}),
            false,
            &target,
        )
        .unwrap();
        assert_eq!(
            two.devices,
            vec![
                ("/dev/nvidiactl".into(), "/dev/nvidiactl".into(), "rwm".into()),
                ("/dev/nvidia0".into(), "/dev/nvidia0".into(), "rwm".into()),
                ("/dev/nvidia1".into(), "/dev/nvidia1".into(), "rwm".into()),
            ]
        );

        // `--gpus 3` fails even though 3 non-all names exist (0, GPU-aaa-000, 1).
        let err = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "nvidia", "Count": 3, "Capabilities": [["gpu"]]}]}),
            false,
            &target,
        )
        .unwrap_err();
        assert!(err.contains("only 2 available"), "{err}");

        // `--gpus '"device=GPU-aaa-000"'`
        let by_uuid = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "nvidia", "DeviceIDs": ["GPU-aaa-000"], "Capabilities": [["gpu"]]}]}),
            false,
            &target,
        )
        .unwrap();
        assert_eq!(
            by_uuid.devices,
            vec![
                ("/dev/nvidiactl".into(), "/dev/nvidiactl".into(), "rwm".into()),
                ("/dev/nvidia0".into(), "/dev/nvidia0".into(), "rwm".into()),
            ]
        );

        // Docker 25+ `Driver: "cdi"`
        let cdi_req = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "cdi", "DeviceIDs": ["nvidia.com/gpu=1"]}]}),
            false,
            &target,
        )
        .unwrap();
        assert_eq!(
            cdi_req.devices,
            vec![
                ("/dev/nvidiactl".into(), "/dev/nvidiactl".into(), "rwm".into()),
                ("/dev/nvidia1".into(), "/dev/nvidia1".into(), "rwm".into()),
            ]
        );

        // docker-py `--device nvidia.com/gpu=1` sets PathInContainer == PathOnHost and rwm
        let docker_py = resolve_request(
            &json!({"Devices": [{"PathOnHost": "nvidia.com/gpu=1", "PathInContainer": "nvidia.com/gpu=1", "CgroupPermissions": "rwm"}]}),
            false,
            &target,
        )
        .unwrap();
        assert_eq!(docker_py.devices, cdi_req.devices);

        // Overriding CDI container path or permissions is still refused.
        assert!(resolve_request(
            &json!({"Devices": [{"PathOnHost": "nvidia.com/gpu=0", "PathInContainer": "/dev/x", "CgroupPermissions": ""}]}),
            false,
            &target,
        )
        .is_err());

        // Count == -1 combined with DeviceIDs is refused.
        assert!(resolve_request(
            &json!({"DeviceRequests": [{"Driver": "nvidia", "Count": -1, "DeviceIDs": ["0"], "Capabilities": [["gpu"]]}]}),
            false,
            &target,
        )
        .is_err());

        // Partial capability match (`["gpu", "tpu"]`) is refused.
        assert!(resolve_request(
            &json!({"DeviceRequests": [{"Driver": "", "Count": -1, "Capabilities": [["gpu", "tpu"]]}]}),
            false,
            &target,
        )
        .is_err());

        // Qualified ID from another vendor under explicit `Driver: "nvidia"` is refused.
        assert!(resolve_request(
            &json!({"DeviceRequests": [{"Driver": "nvidia", "DeviceIDs": ["amd.com/gpu=0"], "Capabilities": [["gpu"]]}]}),
            false,
            &target,
        )
        .is_err());

        let _ = fs::remove_dir_all(&dir);

        // YAML-only CDI directory (no literal `all` entry) works for `--gpus all` and `DeviceIDs: ["all"]`.
        let ydir = tempdir("linux-yaml");
        fs::write(
            ydir.join("amd.yaml"),
            "cdiVersion: \"0.6.0\"\nkind: amd.com/gpu\ndevices:\n  - name: card0\n    containerEdits:\n      deviceNodes:\n        - path: /dev/dri/renderD128\n      mounts:\n        - hostPath: tmpfs\n          containerPath: /dev/shm/gpu\n          type: tmpfs\n          options:\n            - size=64m\n",
        )
        .unwrap();
        let ytarget = Target::LinuxCdi { spec_dirs: vec![ydir.clone()] };
        let y_all = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "amd", "DeviceIDs": ["all"], "Capabilities": [["gpu"]]}]}),
            false,
            &ytarget,
        )
        .unwrap();
        assert_eq!(y_all.devices, vec![("/dev/dri/renderD128".into(), "/dev/dri/renderD128".into(), "rwm".into())]);
        assert_eq!(y_all.mounts, vec!["tmpfs\t/dev/shm/gpu\ttmpfs,size=64m"]);
        let _ = fs::remove_dir_all(&ydir);
    }

    #[test]
    fn linux_cdi_refuses_hooks_bad_tmpfs_and_shared_mount_without_privileged() {
        let dir = tempdir("linux-hooks");
        fs::write(
            dir.join("hooked.json"),
            r#"{
              "cdiVersion": "0.6.0",
              "kind": "vendor.com/gpu",
              "containerEdits": {
                "hooks": [{"hookName": "createContainer", "path": "/usr/bin/nvidia-cdi-hook"}]
              },
              "devices": [{"name": "0", "containerEdits": {}}]
            }"#,
        )
        .unwrap();
        let target = Target::LinuxCdi { spec_dirs: vec![dir.clone()] };
        let err = resolve_request(
            &json!({"Devices": [{"PathOnHost": "vendor.com/gpu=0"}]}),
            false,
            &target,
        )
        .unwrap_err();
        assert!(err.contains("hooks are not supported"), "{err}");

        fs::write(
            dir.join("badtmpfs.json"),
            r#"{
              "cdiVersion": "0.6.0",
              "kind": "badtmpfs.com/gpu",
              "devices": [{
                "name": "0",
                "containerEdits": {
                  "mounts": [{"containerPath": "/tmp/g", "type": "tmpfs", "options": ["size=64m,shared"]}]
                }
              }]
            }"#,
        )
        .unwrap();
        assert!(resolve_request(
            &json!({"Devices": [{"PathOnHost": "badtmpfs.com/gpu=0"}]}),
            false,
            &target,
        )
        .is_err());

        fs::write(
            dir.join("shared.json"),
            r#"{
              "cdiVersion": "0.6.0",
              "kind": "shared.com/gpu",
              "devices": [{
                "name": "0",
                "containerEdits": {
                  "mounts": [{"hostPath": "/usr/lib/gpu", "containerPath": "/usr/lib/gpu", "options": ["bind", "rshared"]}]
                }
              }]
            }"#,
        )
        .unwrap();
        assert!(resolve_request(
            &json!({"Devices": [{"PathOnHost": "shared.com/gpu=0"}]}),
            false,
            &target,
        )
        .is_err());
        assert!(resolve_request(
            &json!({"Devices": [{"PathOnHost": "shared.com/gpu=0"}]}),
            true,
            &target,
        )
        .is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wsl2_injects_dxg_recursive_ro_and_preserves_existing_env() {
        let target = Target::Wsl2 {
            dxg_exists: true,
            wsl_lib_exists: true,
            spec_dirs: vec![],
        };
        let edits = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "nvidia", "Count": 1, "Capabilities": [["tpu", "graphics"], ["gpu", "video"]]}]}),
            false,
            &target,
        )
        .unwrap();
        assert_eq!(edits.devices, vec![("/dev/dxg".into(), "/dev/dxg".into(), "rwm".into())]);
        // Recursive read-only (`ro`, never `nro`).
        assert_eq!(edits.mounts, vec!["/usr/lib/wsl\t/usr/lib/wsl\tro"]);
        assert_eq!(edits.env_append_path, vec![("LD_LIBRARY_PATH".into(), "/usr/lib/wsl/lib".into())]);
        assert!(edits.env.contains(&"NVIDIA_VISIBLE_DEVICES=0".to_owned()), "{:?}", edits.env);
        assert!(edits.env.contains(&"CUDA_VISIBLE_DEVICES=0".to_owned()), "{:?}", edits.env);
        // Capabilities come only from the matching `["gpu", "video"]` group, not rejected `["tpu", "graphics"]`.
        assert!(edits.env.contains(&"NVIDIA_DRIVER_CAPABILITIES=compute,utility,video".to_owned()), "{:?}", edits.env);

        // Existing image/user env keys are preserved; LD_LIBRARY_PATH is appended cleanly.
        let mut env = vec![
            "LD_LIBRARY_PATH=/opt/cuda/lib".to_owned(),
            "NVIDIA_DRIVER_CAPABILITIES=all".to_owned(),
        ];
        merge_env(&mut env, &edits);
        assert!(env.contains(&"LD_LIBRARY_PATH=/opt/cuda/lib:/usr/lib/wsl/lib".to_owned()), "{env:?}");
        assert!(env.contains(&"NVIDIA_DRIVER_CAPABILITIES=all".to_owned()), "{env:?}");
        assert!(!env.contains(&"NVIDIA_DRIVER_CAPABILITIES=compute,utility,video".to_owned()), "{env:?}");

        // Invalid WSL2 device IDs containing commas or `=` are rejected.
        assert!(resolve_request(
            &json!({"DeviceRequests": [{"Driver": "nvidia", "DeviceIDs": ["0,1=bad"], "Capabilities": [["gpu"]]}]}),
            false,
            &target,
        )
        .is_err());

        // Missing /dev/dxg fails clearly.
        let missing = Target::Wsl2 {
            dxg_exists: false,
            wsl_lib_exists: true,
            spec_dirs: vec![],
        };
        let err = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "", "Count": -1, "Capabilities": [["gpu"]]}]}),
            false,
            &missing,
        )
        .unwrap_err();
        assert!(err.contains("/dev/dxg"), "{err}");
    }

    #[test]
    fn mac_apple_silicon_requires_bridge_and_intel_refuses() {
        // Without a host GPU bridge running, refuses cleanly instead of falling back to CPU.
        let err = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "", "Count": -1, "Capabilities": [["gpu"]]}]}),
            false,
            &Target::MacAppleSilicon { bridge_available: false },
        )
        .unwrap_err();
        assert!(err.contains("gpu.sock"), "{err}");

        // With a validated host GPU bridge running, emits the `gpu_bridge` mount and env.
        let edits = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "", "Count": -1, "Capabilities": [["gpu"]]}]}),
            false,
            &Target::MacAppleSilicon { bridge_available: true },
        )
        .unwrap();
        assert_eq!(
            edits.mounts,
            vec![format!(
                "{}\t{}\tgpu_bridge",
                kiri_proto::GPU_BRIDGE_GUEST_SOCK,
                kiri_proto::GPU_BRIDGE_CONTAINER_SOCK
            )]
        );
        assert_eq!(
            edits.env,
            vec![format!("{GPU_BRIDGE_ENV}={}", kiri_proto::GPU_BRIDGE_CONTAINER_SOCK)]
        );

        // Non-GPU drivers and multi-GPU counts are rejected cleanly.
        assert!(resolve_request(
            &json!({"DeviceRequests": [{"Driver": "nvidia", "Count": -1, "Capabilities": [["gpu"]]}]}),
            false,
            &Target::MacAppleSilicon { bridge_available: true },
        )
        .is_err());
        assert!(resolve_request(
            &json!({"DeviceRequests": [{"Driver": "", "Count": 2, "Capabilities": [["gpu"]]}]}),
            false,
            &Target::MacAppleSilicon { bridge_available: true },
        )
        .is_err());
        assert!(resolve_request(
            &json!({"Devices": [{"PathOnHost": "nvidia.com/gpu=0"}]}),
            false,
            &Target::MacAppleSilicon { bridge_available: true },
        )
        .is_err());

        // Intel Mac and Unsupported refuse GPU requests with accurate messages.
        let intel = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "", "Count": -1, "Capabilities": [["gpu"]]}]}),
            false,
            &Target::MacIntel,
        )
        .unwrap_err();
        assert!(intel.contains("Intel Macs"), "{intel}");
        let unsup = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "", "Count": -1, "Capabilities": [["gpu"]]}]}),
            false,
            &Target::Unsupported,
        )
        .unwrap_err();
        assert!(!unsup.contains("Intel Macs"), "{unsup}");
    }

    #[test]
    fn reserved_gpu_sock_path_blocks_direct_var_run_and_mac_ancestors() {
        for p in ["/run/kiri-gpu", "/run/kiri-gpu/gpu.sock", "/var/run/kiri-gpu", "/var/run/kiri-gpu/gpu.sock"] {
            assert!(is_reserved_gpu_sock_path(p, false), "{p} must be reserved everywhere");
            assert!(is_reserved_gpu_sock_path(p, true), "{p} must be reserved on mac");
        }
        for anc in ["/", "/run", "/var", "/var/run"] {
            assert!(is_reserved_gpu_sock_path(anc, true), "{anc} must be blocked in Mac VM");
            assert!(!is_reserved_gpu_sock_path(anc, false), "{anc} stays allowed on Linux host");
        }
        assert!(!is_reserved_gpu_sock_path("/run/kiri-gpu2/gpu.sock", true));
        assert!(!is_reserved_gpu_sock_path("/run/kiri/gpu.sock", true));
        assert!(!is_reserved_gpu_sock_path("/var/run/docker.sock", true));
    }

    #[test]
    fn linux_auto_cdi_generates_valid_hook_free_yaml_for_nvidia_amd_intel() {
        // 1. NVIDIA: generates nvidia.yaml that parses cleanly through cri::cdi::Registry.
        let nv = tempdir("auto-cdi-nv");
        let dev = nv.join("dev");
        let bin = nv.join("bin");
        let lib = nv.join("lib");
        let cdi_dir = nv.join("cdi");
        fs::create_dir_all(&dev).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&lib).unwrap();
        fs::create_dir_all(&cdi_dir).unwrap();
        for f in ["nvidia0", "nvidia1", "nvidiactl", "nvidia-uvm"] {
            fs::write(dev.join(f), b"").unwrap();
        }
        fs::write(bin.join("nvidia-smi"), b"").unwrap();
        fs::write(lib.join("libcuda.so.1"), b"").unwrap();

        let (fname, yaml) = generate_linux_cdi_yaml_from(&dev, &[&bin], &[&lib]).unwrap();
        assert_eq!(fname, "kiri-nvidia.yaml");
        assert!(yaml.contains("hooks: null"), "{yaml}");
        fs::write(cdi_dir.join(&fname), &yaml).unwrap();

        let reg = cdi::Registry::load_in(&[cdi_dir.clone()]).unwrap();
        let all = reg.resolve(&["nvidia.com/gpu=all".to_owned()]).unwrap();
        assert!(all.devices.iter().any(|d| d.container_path == "/dev/nvidia0"));
        assert!(all.devices.iter().any(|d| d.container_path == "/dev/nvidia1"));
        assert!(all.devices.iter().any(|d| d.container_path == "/dev/nvidiactl"));
        assert!(all.mounts.iter().any(|m| m.container_path == "/usr/bin/nvidia-smi"));
        let one = reg.resolve(&["nvidia.com/gpu=0".to_owned()]).unwrap();
        assert!(one.devices.iter().any(|d| d.container_path == "/dev/nvidia0"));
        assert!(!one.devices.iter().any(|d| d.container_path == "/dev/nvidia1"));
        let _ = fs::remove_dir_all(&nv);

        // 2. AMD ROCm (/dev/kfd + /dev/dri/renderD128).
        let amd = tempdir("auto-cdi-amd");
        let amd_dev = amd.join("dev");
        let amd_cdi = amd.join("cdi");
        fs::create_dir_all(amd_dev.join("dri")).unwrap();
        fs::create_dir_all(&amd_cdi).unwrap();
        fs::write(amd_dev.join("kfd"), b"").unwrap();
        fs::write(amd_dev.join("dri/renderD128"), b"").unwrap();
        let (fname, yaml) = generate_linux_cdi_yaml_from(&amd_dev, &[], &[]).unwrap();
        assert_eq!(fname, "kiri-amd.yaml");
        fs::write(amd_cdi.join(&fname), &yaml).unwrap();
        let reg = cdi::Registry::load_in(&[amd_cdi.clone()]).unwrap();
        let edits = reg.resolve(&["amd.com/gpu=all".to_owned()]).unwrap();
        assert!(edits.devices.iter().any(|d| d.container_path == "/dev/kfd"));
        assert!(edits.devices.iter().any(|d| d.container_path == "/dev/dri/renderD128"));
        let _ = fs::remove_dir_all(&amd);

        // 3. Intel (/dev/dri/renderD128 only).
        let intel = tempdir("auto-cdi-intel");
        let intel_dev = intel.join("dev");
        let intel_cdi = intel.join("cdi");
        fs::create_dir_all(intel_dev.join("dri")).unwrap();
        fs::create_dir_all(&intel_cdi).unwrap();
        fs::write(intel_dev.join("dri/renderD128"), b"").unwrap();
        let (fname, yaml) = generate_linux_cdi_yaml_from(&intel_dev, &[], &[]).unwrap();
        assert_eq!(fname, "kiri-intel.yaml");
        fs::write(intel_cdi.join(&fname), &yaml).unwrap();
        let reg = cdi::Registry::load_in(&[intel_cdi.clone()]).unwrap();
        let edits = reg.resolve(&["intel.com/gpu=0".to_owned()]).unwrap();
        assert!(edits.devices.iter().any(|d| d.container_path == "/dev/dri/renderD128"));
        let _ = fs::remove_dir_all(&intel);

        // 4. API output path validation restricts writes to /etc/cdi or /var/run/cdi *.yaml.
        assert!(validate_api_cdi_output_path(Path::new("/etc/cdi/nvidia.yaml")).is_ok());
        assert!(validate_api_cdi_output_path(Path::new("/var/run/cdi/amd.yml")).is_ok());
        for bad in [
            "/etc/passwd",
            "/tmp/evil.yaml",
            "/etc/cdi/../passwd",
            "/etc/cdi/sub/nv.yaml",
            "/etc/cdi/.hidden.yaml",
            "/etc/cdi/nvidia.conf",
        ] {
            assert!(validate_api_cdi_output_path(Path::new(bad)).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn virtual_cdi_routes_apple_wsl_and_generic_gpu_safely() {
        let mac = Target::MacAppleSilicon { bridge_available: true };
        let wsl = Target::Wsl2 { dxg_exists: true, wsl_lib_exists: true, spec_dirs: Vec::new() };
        let linux = Target::LinuxCdi { spec_dirs: Vec::new() };

        // Apple Silicon Metal & llama virtual CDI via Docker `--device` or CRI.
        let metal = resolve_request(
            &json!({"Devices": [{"PathOnHost": "gpu.runkiri.com/apple=metal"}]}),
            false,
            &mac,
        )
        .unwrap();
        assert_eq!(metal.mounts, vec!["/run/kiri-gpu/gpu.sock\t/run/kiri/gpu.sock\tgpu_bridge"]);
        assert!(metal.env.contains(&"KIRI_GPU_BRIDGE=/run/kiri/gpu.sock".to_owned()));
        assert!(metal.env.contains(&"KIRI_GPU_MODE=metal".to_owned()));

        let llama = resolve_request(
            &json!({"Devices": [{"PathOnHost": "gpu.runkiri.com/apple=llama"}]}),
            false,
            &mac,
        )
        .unwrap();
        assert!(llama.env.contains(&"KIRI_GPU_MODE=llama".to_owned()));

        // Docker CLI 29 sends `--device vendor/class=name` as Driver="cdi" in DeviceRequests.
        let cli_metal = resolve_request(
            &json!({"DeviceRequests": [{"Driver": "cdi", "DeviceIDs": ["gpu.runkiri.com/apple=metal"]}]}),
            false,
            &mac,
        )
        .unwrap();
        assert_eq!(cli_metal.mounts, vec!["/run/kiri-gpu/gpu.sock\t/run/kiri/gpu.sock\tgpu_bridge"]);
        assert!(cli_metal.env.contains(&"KIRI_GPU_MODE=metal".to_owned()));
        assert!(resolve_request(
            &json!({"DeviceRequests": [{"Driver": "cdi", "DeviceIDs": ["nvidia.com/gpu=0"]}]}),
            false,
            &mac,
        )
        .is_err());

        // Cross-platform mismatches and unknown virtual devices are rejected.
        assert!(split_virtual_cdi(&["gpu.runkiri.com/apple=metal".to_owned()], &linux).is_err());
        assert!(split_virtual_cdi(&["gpu.runkiri.com/wsl=all".to_owned()], &mac).is_err());
        assert!(split_virtual_cdi(&["gpu.runkiri.com/apple=bogus".to_owned()], &mac).is_err());

        // WSL2 virtual CDI works on WSL2.
        let (host_cdi, vgpu) = split_virtual_cdi(&["gpu.runkiri.com/wsl=all".to_owned()], &wsl).unwrap();
        assert!(host_cdi.is_empty());
        assert!(vgpu.is_some());

        // Generic gpu.runkiri.com/gpu=all works on macOS, WSL2, and Linux, but not Intel Mac.
        assert!(split_virtual_cdi(&["gpu.runkiri.com/gpu=all".to_owned()], &mac).unwrap().1.is_some());
        assert!(split_virtual_cdi(&["gpu.runkiri.com/gpu=all".to_owned()], &linux).unwrap().1.is_some());
        assert!(split_virtual_cdi(&["gpu.runkiri.com/gpu=all".to_owned()], &Target::MacIntel).is_err());
    }

    #[test]
    fn requested_gpu_labels_extracts_device_requests_and_gpu_cdi_only() {
        assert!(requested_gpu_labels(&json!({})).is_empty());
        assert!(requested_gpu_labels(&json!({
            "Devices": [
                {"PathOnHost": "/dev/kvm"},
                {"PathOnHost": "example.com/fpga=0"}
            ],
            "DeviceRequests": [
                {"Driver": "cdi", "DeviceIDs": ["example.com/fpga=0"]},
                {"Count": 0, "Capabilities": [["gpu"]]}
            ]
        }))
        .is_empty());

        assert_eq!(
            requested_gpu_labels(&json!({
                "DeviceRequests": [{"Count": -1, "Capabilities": [["gpu"]]}]
            })),
            vec!["--gpus all"]
        );
        assert_eq!(
            requested_gpu_labels(&json!({
                "DeviceRequests": [{"Count": 2, "Capabilities": [["gpu"]]}]
            })),
            vec!["--gpus 2"]
        );
        assert_eq!(
            requested_gpu_labels(&json!({
                "Devices": [{"PathOnHost": "nvidia.com/gpu=all"}],
                "DeviceRequests": [
                    {"Driver": "cdi", "DeviceIDs": ["gpu.runkiri.com/apple=metal", "nvidia.com/gpu=all", "example.com/fpga=0"]},
                    {"DeviceIDs": ["0", "1"], "Capabilities": [["gpu"]]}
                ]
            })),
            vec!["nvidia.com/gpu=all", "gpu.runkiri.com/apple=metal", "--gpus device=0,1"]
        );
    }
}
