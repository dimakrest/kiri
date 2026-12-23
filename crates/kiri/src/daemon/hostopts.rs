//! HostConfig settings the guest applies when a container starts:
//! `--ulimit`, `--sysctl`, `--device`, `--device-cgroup-rule`,
//! `--group-add`, `--cgroupns`, `MaskedPaths` and `ReadonlyPaths`. They are kept as the API gave them (for inspect), checked
//! at create with Docker's errors, and handed to the guest at every start as
//! the `opts` lines of `Run` and `Exec` (see [`kiri_proto::RunSpec::opts`]).

use serde_json::{Value, json};

/// The HostConfig keys kept with a container.
const KEYS: [&str; 18] = [
    "Ulimits",
    "Sysctls",
    "Devices",
    "DeviceRequests",
    "DeviceCgroupRules",
    "GroupAdd",
    "MaskedPaths",
    "ReadonlyPaths",
    "CgroupnsMode",
    "IpcMode",
    "UTSMode",
    "CgroupParent",
    "CriLog",
    "OomScoreAdj",
    "CgroupUnified",
    "SupplementalGroupsPolicy",
    "UsernsMap",
    "UsernsJoin",
];

/// Docker's default `MaskedPaths` and `ReadonlyPaths`, as inspect shows them.
const MASKED: [&str; 12] = [
    "/proc/acpi",
    "/proc/asound",
    "/proc/interrupts",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/sys/devices/virtual/powercap",
    "/sys/firmware",
];
const READONLY: [&str; 5] = ["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"];

/// `nofile` when the run sets none: what containers get on Docker Desktop
/// and on Docker Engine under containerd's `LimitNOFILE=infinity`. Without
/// it a container inherits the guest init's kernel default (1024:4096), and
/// Elasticsearch, OpenSearch and Cassandra refuse to start.
pub const DEFAULT_NOFILE: u64 = 1_048_576;

/// Soft `nofile` limit for `RUN` build steps when no `--ulimit nofile=...` is
/// passed: matches BuildKit / OCI `runc` (`1024` soft, `1048576` hard) so
/// tools that close `[3..sysconf(_SC_OPEN_MAX))` on fork (`dpkg`, `autoconf`,
/// `shtool`, `tar`, `rpm`, `fakeroot`) do 1,024 syscalls instead of 1,048,576,
/// while Go/Rust/JVM compilers can still raise `rlim_cur` up to `DEFAULT_NOFILE`.
pub const STEP_DEFAULT_NOFILE_SOFT: u64 = 1024;

/// Linux's RLIMIT_* numbers by Docker's ulimit names.
const RLIMITS: [(&str, u32); 16] = [
    ("cpu", 0),
    ("fsize", 1),
    ("data", 2),
    ("stack", 3),
    ("core", 4),
    ("rss", 5),
    ("nproc", 6),
    ("nofile", 7),
    ("memlock", 8),
    ("as", 9),
    ("locks", 10),
    ("sigpending", 11),
    ("msgqueue", 12),
    ("nice", 13),
    ("rtprio", 14),
    ("rttime", 15),
];

/// RLIM_INFINITY; Docker writes it as -1.
const UNLIMITED: u64 = u64::MAX;

/// What a container keeps of `host` (its HostConfig): the keys above, as given.
pub fn from_host(host: &Value) -> Value {
    let mut m = serde_json::Map::new();
    for k in KEYS {
        if !host[k].is_null() {
            m.insert(k.to_owned(), host[k].clone());
        }
    }
    let mut unconfined = host["Privileged"].as_bool().unwrap_or(false);
    for opt in strings(&host["SecurityOpt"]) {
        if let Some(v) = opt.strip_prefix("systempaths=").or_else(|| opt.strip_prefix("systempaths:")) {
            if v == "unconfined" {
                unconfined = true;
            } else {
                m.entry("SecurityOpt".to_owned()).or_insert_with(|| Value::String(opt));
            }
        }
    }
    if unconfined {
        for k in ["MaskedPaths", "ReadonlyPaths"] {
            m.insert(k.to_owned(), json!([]));
        }
    }
    Value::Object(m)
}

/// The value inspect shows for `key`: as given, else Docker's empty value.
pub fn inspect(opts: &Value, key: &str) -> Value {
    match (&opts[key], key) {
        (Value::Null, "Ulimits" | "Devices") => json!([]),
        (Value::Null, "CgroupnsMode" | "IpcMode") => json!("private"),
        (Value::String(s), "CgroupnsMode" | "IpcMode") if s.is_empty() => json!("private"),
        (Value::Null, "UTSMode") => json!(""),
        (Value::Null, _) => Value::Null,
        (v, _) => v.clone(),
    }
}

/// `MaskedPaths` or `ReadonlyPaths` for a containerd or CRI container:
/// Docker's defaults with `given` added, never fewer (a client's list adds
/// to them; only a privileged container goes without).
pub fn with_floor(key: &str, given: &[String]) -> Vec<String> {
    let floor: &[&str] = if key == "MaskedPaths" { &MASKED } else { &READONLY };
    let mut out: Vec<String> = floor.iter().map(|p| (*p).to_owned()).collect();
    for p in given {
        let clean = p.trim_end_matches('/');
        if !clean.is_empty() && !out.iter().any(|o| o == clean) {
            out.push(p.clone());
        }
    }
    out
}

/// `MaskedPaths` or `ReadonlyPaths` for inspect: empty for a privileged
/// container, else as given or Docker's defaults.
pub fn system_paths(opts: &Value, key: &str, privileged: bool) -> Value {
    if privileged {
        return json!([]);
    }
    match &opts[key] {
        Value::Null => json!(if key == "MaskedPaths" { &MASKED[..] } else { &READONLY[..] }),
        v => v.clone(),
    }
}

enum RlimitError {
    Name,
    Order,
}

/// The guest's `rlimit` line for one ulimit (RLIM_INFINITY as u64::MAX),
/// with its RLIMIT_* number.
fn rlimit_line(name: &str, soft: u64, hard: u64) -> Result<(u32, String), RlimitError> {
    let res = RLIMITS.iter().find(|(n, _)| *n == name).map(|(_, r)| *r).ok_or(RlimitError::Name)?;
    if soft > hard {
        return Err(RlimitError::Order);
    }
    Ok((res, format!("rlimit\t{res}\t{soft}\t{hard}")))
}

/// A build step's lines for its `--ulimit` values (-1 unlimited), plus
/// Docker's default `nofile` when the step does not set one (matching
/// [`guest_lines`] without raising `LimitNOFILE` on the unit or agent).
pub fn step_rlimit_lines(ulimits: &[crate::forge_rpc::Ulimit]) -> Result<Vec<String>, String> {
    let n = |v: i64| if v < 0 { UNLIMITED } else { v as u64 };
    let mut out = Vec::with_capacity(ulimits.len() + 1);
    let mut nofile = false;
    for u in ulimits {
        let (res, line) = rlimit_line(&u.name, n(u.soft), n(u.hard)).map_err(|e| match e {
            RlimitError::Name => format!("invalid ulimit type: {}", u.name),
            RlimitError::Order => format!("ulimit soft limit must be less than or equal to hard limit: {} > {}", u.soft, u.hard),
        })?;
        nofile |= res == 7;
        out.push(line);
    }
    if !nofile {
        out.push(format!("rlimit\t7\t{STEP_DEFAULT_NOFILE_SOFT}\t{DEFAULT_NOFILE}"));
    }
    Ok(out)
}

/// The guest's lines for `opts` (from [`from_host`]), or Docker's error for
/// the first bad setting. `net_host`: the container shares the host's (the
/// VM's) network namespace, so `net.*` sysctls are not its own.
pub fn guest_lines(opts: &Value, net_host: bool) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut nofile = false;
    for u in opts["Ulimits"].as_array().into_iter().flatten() {
        let name = u["Name"].as_str().unwrap_or("");
        let res = RLIMITS.iter().find(|(n, _)| *n == name).map(|(_, r)| *r).ok_or_else(|| format!("invalid ulimit type: {name}"))?;
        // Docker decodes Soft and Hard as int64: a missing one is 0, and a
        // string or fraction is refused rather than read as 0.
        let value = |k: &str| match (&u[k], u[k].as_i64()) {
            (_, Some(v)) if v < 0 => Ok(UNLIMITED),
            (_, Some(v)) => Ok(v as u64),
            (Value::Null, None) => Ok(0),
            (v, None) => v.as_u64().ok_or_else(|| format!("invalid ulimit {name} {k}: {v} is not an integer")),
        };
        let (soft, hard) = (value("Soft")?, value("Hard")?);
        if soft > hard {
            return Err(format!("ulimit soft limit must be less than or equal to hard limit: {} > {}", u["Soft"], u["Hard"]));
        }
        nofile |= res == 7;
        out.push(format!("rlimit\t{res}\t{soft}\t{hard}"));
    }
    if !nofile {
        out.push(format!("rlimit\t7\t{DEFAULT_NOFILE}\t{DEFAULT_NOFILE}"));
    }
    let mut ipc_line = None;
    let mut ipc_host = false;
    match &opts["IpcMode"] {
        Value::Null => {}
        Value::String(m) if m.is_empty() || m == "private" => {}
        Value::String(m) if m == "shareable" => ipc_line = Some("ipc\tshareable".to_owned()),
        Value::String(m) if m == "none" => ipc_line = Some("ipc\tnone".to_owned()),
        Value::String(m) if m == "host" => {
            ipc_host = true;
            ipc_line = Some("ipc\thost".to_owned());
        }
        Value::String(m) if m.strip_prefix("container:").is_some_and(|t| !t.is_empty() && !t.contains(['\t', '\n', '\r', '\0'])) => {
            ipc_line = Some(format!("ipc\tcontainer\t{}", &m["container:".len()..]));
        }
        Value::String(m) => return Err(format!("invalid IPC mode: {m}")),
        other => return Err(format!("invalid IPC mode: {other}")),
    }
    let mut uts_host = false;
    match &opts["UTSMode"] {
        Value::Null => {}
        Value::String(m) if m.is_empty() => {}
        Value::String(m) if m == "host" => uts_host = true,
        Value::String(m) => return Err(format!("invalid UTS mode: {m}")),
        other => return Err(format!("invalid UTS mode: {other}")),
    }
    if let Some(map) = opts["Sysctls"].as_object() {
        for (key, value) in map {
            let value = value.as_str().map(str::to_owned).unwrap_or_else(|| value.to_string());
            let (ns, path) = sysctl_for(key, net_host, ipc_host, uts_host)?;
            if value.contains(['\t', '\n']) {
                return Err(format!("invalid value for sysctl {key:?}"));
            }
            out.push(format!("sysctl\t{ns}\t{path}\t{value}"));
        }
    }
    for d in opts["Devices"].as_array().into_iter().flatten() {
        let host = d["PathOnHost"].as_str().unwrap_or("");
        // CDI qualified `--device <vendor>/<class>=<name>` entries are kept in
        // `Devices` for `docker inspect`; their resolved device nodes are
        // resolved live at container start by `daemon::gpu`.
        if super::gpu::is_cdi_device_name(host) {
            continue;
        }
        let container = d["PathInContainer"].as_str().filter(|p| !p.is_empty()).unwrap_or(host);
        let perms = d["CgroupPermissions"].as_str().filter(|p| !p.is_empty()).unwrap_or("rwm");
        for p in [host, container] {
            if !p.starts_with('/') {
                return Err(format!("{p} is not an absolute path"));
            }
            if p.contains(['\t', '\n']) || p.split('/').any(|c| c == "..") {
                return Err(format!("invalid device path {p:?}"));
            }
        }
        if !valid_perms(perms) {
            return Err(format!("invalid device mode: {perms}"));
        }
        out.push(format!("device\t{host}\t{container}\t{perms}"));
    }
    for rule in strings(&opts["DeviceCgroupRules"]) {
        let (t, major, minor, perms) = device_rule(&rule).ok_or_else(|| format!("invalid device cgroup format '{rule}'"))?;
        out.push(format!("devrule\t{t}\t{major}\t{minor}\t{perms}"));
    }
    for g in strings(&opts["GroupAdd"]) {
        if g.is_empty() || g.contains(['\t', '\n', ':']) {
            return Err(format!("invalid group {g:?}"));
        }
        out.push(format!("group\t{g}"));
    }
    if let Some(opt) = opts["SecurityOpt"].as_str() {
        return Err(format!("invalid --security-opt: {opt:?}"));
    }
    // `--security-opt systempaths=unconfined` and `--privileged` arrive as both set to [].
    for (key, kind) in [("MaskedPaths", "masked"), ("ReadonlyPaths", "readonly")] {
        let paths = match &opts[key] {
            Value::Null => continue,
            Value::Array(a) => a
                .iter()
                .map(|p| {
                    p.as_str().filter(|p| {
                        p.starts_with('/') && !p.contains(['\t', '\n', '\r', '\0']) && !p.split('/').any(|c| c == "..")
                    })
                })
                .collect::<Option<Vec<_>>>(),
            _ => None,
        };
        let paths = paths.ok_or_else(|| format!("invalid {key}: each entry must be an absolute path"))?;
        if paths.len() > 256 {
            return Err(format!("{key}: at most 256 paths"));
        }
        out.push(std::iter::once(kind).chain(paths).collect::<Vec<_>>().join("\t"));
    }
    match &opts["CgroupnsMode"] {
        Value::Null => {}
        Value::String(m) if m.is_empty() || m == "private" => {}
        Value::String(m) if m == "host" => out.push("cgroupns\thost".to_owned()),
        Value::String(m) => return Err(format!("invalid cgroup namespace mode: {m}")),
        other => return Err(format!("invalid cgroup namespace mode: {other}")),
    }
    if let Some(line) = ipc_line {
        out.push(line);
    }
    if uts_host {
        out.push("uts\thost".to_owned());
    }
    match &opts["CgroupParent"] {
        Value::Null => {}
        Value::String(s) if s.is_empty() => {}
        Value::String(s) => {
            let norm = normalize_cgroup_parent(s)?;
            out.push(format!("cgroup_parent\t{norm}"));
        }
        other => return Err(format!("invalid CgroupParent: {other}")),
    }
    match &opts["CriLog"] {
        Value::Null => {}
        Value::Object(m) => {
            let root = m.get("root").and_then(Value::as_str).unwrap_or("");
            let rel = m.get("rel").and_then(Value::as_str).unwrap_or("");
            let dev = m.get("dev").and_then(Value::as_u64);
            let ino = m.get("ino").and_then(Value::as_u64);
            let (Some(dev), Some(ino)) = (dev, ino) else {
                return Err("invalid CriLog: missing dev/ino".into());
            };
            if !root.starts_with('/')
                || root.contains(['\t', '\n', '\0'])
                || rel.is_empty()
                || rel.starts_with('/')
                || rel.contains(['\t', '\n', '\0'])
                || rel.split('/').any(|c| c.is_empty() || c == "." || c == "..")
            {
                return Err("invalid CriLog path".into());
            }
            out.push(format!("cri_log\t{root}\t{dev}\t{ino}\t{rel}"));
        }
        other => return Err(format!("invalid CriLog: {other}")),
    }
    match &opts["OomScoreAdj"] {
        Value::Null => {}
        Value::Number(n) => {
            let Some(adj) = n.as_i64() else {
                return Err(format!("invalid OomScoreAdj: {n}"));
            };
            if !(-1000..=1000).contains(&adj) {
                return Err(format!("OomScoreAdj {adj}: must be in [-1000, 1000]"));
            }
            out.push(format!("oom_score_adj\t{adj}"));
        }
        other => return Err(format!("invalid OomScoreAdj: {other}")),
    }
    match &opts["SupplementalGroupsPolicy"] {
        Value::Null => {}
        Value::String(p) if p == "merge" || p == "strict" => {
            // Only Linux host nodes run the matching kiri-init directly;
            // desktop VMs may boot an older prebuilt initrd.
            #[cfg(target_os = "linux")]
            out.push(format!("groups_policy\t{p}"));
        }
        other => return Err(format!("invalid SupplementalGroupsPolicy: {other}")),
    }
    match &opts["UsernsJoin"] {
        Value::Null | Value::Bool(false) => {}
        Value::Bool(true) => {
            #[cfg(target_os = "linux")]
            out.push("userns_join\t1".to_owned());
        }
        other => return Err(format!("invalid UsernsJoin: {other}")),
    }
    match &opts["UsernsMap"] {
        Value::Null => {}
        Value::Object(map) => {
            for (field, tag) in [("uids", "userns_uid"), ("gids", "userns_gid")] {
                let Some(arr) = map.get(field).and_then(Value::as_array) else {
                    return Err(format!("invalid UsernsMap.{field}: expected array"));
                };
                if arr.is_empty() || arr.len() > 340 {
                    return Err(format!("invalid UsernsMap.{field}: length out of range"));
                }
                for entry in arr {
                    let Some(triple) = entry.as_array().filter(|t| t.len() == 3) else {
                        return Err(format!("invalid UsernsMap.{field} entry: {entry}"));
                    };
                    let (Some(c), Some(h), Some(l)) = (
                        triple[0].as_u64().and_then(|v| u32::try_from(v).ok()),
                        triple[1].as_u64().and_then(|v| u32::try_from(v).ok()),
                        triple[2].as_u64().and_then(|v| u32::try_from(v).ok()),
                    ) else {
                        return Err(format!("invalid UsernsMap.{field} entry: {entry}"));
                    };
                    if l == 0 || c.checked_add(l).is_none() || h.checked_add(l).is_none() {
                        return Err(format!("invalid UsernsMap.{field} range: {entry}"));
                    }
                    #[cfg(target_os = "linux")]
                    out.push(format!("{tag}\t{c}\t{h}\t{l}"));
                    #[cfg(not(target_os = "linux"))]
                    let _ = tag;
                }
            }
        }
        other => return Err(format!("invalid UsernsMap: {other}")),
    }
    match &opts["CgroupUnified"] {
        Value::Null => {}
        Value::Object(map) => {
            for (k, v) in map {
                let Some(val) = v.as_str() else {
                    return Err(format!("invalid CgroupUnified.{k}: expected string"));
                };
                if !is_allowed_unified(k, val) {
                    return Err(format!("invalid CgroupUnified.{k}: {val:?}"));
                }
                // Only Linux host nodes run the matching kiri-init directly;
                // desktop VMs may boot an older prebuilt initrd.
                #[cfg(target_os = "linux")]
                out.push(format!("cgroup_unified\t{k}\t{val}"));
            }
        }
        other => return Err(format!("invalid CgroupUnified: {other}")),
    }
    Ok(out)
}

/// Validates a Linux cgroup v2 `cpuset.cpus` or `cpuset.mems` list such as
/// `"0"`, `"0-3"`, or `"0,2-3"`.
pub fn valid_cpuset(val: &str) -> bool {
    if val.is_empty() || val.len() > 256 {
        return false;
    }
    for part in val.split(',') {
        if part.is_empty() {
            return false;
        }
        if let Some((a, b)) = part.split_once('-') {
            if a.is_empty()
                || b.is_empty()
                || !a.bytes().all(|c| c.is_ascii_digit())
                || !b.bytes().all(|c| c.is_ascii_digit())
            {
                return false;
            }
            let (Ok(start), Ok(end)) = (a.parse::<u32>(), b.parse::<u32>()) else {
                return false;
            };
            if start > end {
                return false;
            }
        } else if !part.bytes().all(|c| c.is_ascii_digit()) || part.parse::<u32>().is_err() {
            return false;
        }
    }
    true
}

/// Validates a cgroup v2 hugetlb page size token such as `"64KB"`, `"2MB"`, or `"1GB"`.
pub fn valid_hugetlb_page_size(size: &str) -> bool {
    if size.is_empty() || size.len() > 16 {
        return false;
    }
    let Some(digits) = size
        .strip_suffix("KB")
        .or_else(|| size.strip_suffix("MB"))
        .or_else(|| size.strip_suffix("GB"))
    else {
        return false;
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u32>().is_ok_and(|n| n > 0)
}

/// Validates a cgroup v2 `hugetlb.<page_size>.max` key.
pub fn valid_hugetlb_key(key: &str) -> bool {
    key.strip_prefix("hugetlb.")
        .and_then(|rest| rest.strip_suffix(".max"))
        .is_some_and(valid_hugetlb_page_size)
}

pub fn is_allowed_unified(key: &str, val: &str) -> bool {
    match key {
        "memory.oom.group" => matches!(val, "0" | "1"),
        "memory.min" | "memory.low" | "memory.high" | "memory.swap.max" => val == "max" || val.parse::<u64>().is_ok(),
        "cpu.weight" => val.parse::<u64>().is_ok_and(|w| (1..=10_000).contains(&w)),
        "cpuset.cpus" | "cpuset.mems" => valid_cpuset(val),
        k if valid_hugetlb_key(k) => val == "max" || val.parse::<u64>().is_ok(),
        _ => false,
    }
}

/// Validates and normalizes an absolute cgroupfs parent path (Piece 3f-1b):
/// must start with `/`, stay strictly beneath `/sys/fs/cgroup` (no `.`, `..`,
/// control characters, or bare root `/`), and fit within 512 bytes.
pub fn normalize_cgroup_parent(raw: &str) -> Result<String, String> {
    if !raw.starts_with('/') {
        return Err(format!("cgroup_parent {raw:?}: must be an absolute path"));
    }
    if raw.len() > 512 || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("cgroup_parent {raw:?}: invalid characters or too long"));
    }
    let mut segs = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(format!("cgroup_parent {raw:?}: relative segment not allowed"));
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        return Err(format!("cgroup_parent {raw:?}: root cgroup '/' is not allowed"));
    }
    Ok(format!("/{}", segs.join("/")))
}

/// A list of strings, or one string, as the API sends either.
fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(|s| s.as_str().map(str::to_owned)).collect(),
        Value::String(s) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn valid_perms(p: &str) -> bool {
    !p.is_empty() && p.len() <= 3 && p.chars().all(|c| "rwm".contains(c))
}

/// `c 10:200 rwm`, `b 8:* r`, `a *:* rwm`: Docker's
/// `^([acb]) ([0-9]+|\*):([0-9]+|\*) ([rwm]{1,3})$`.
fn device_rule(rule: &str) -> Option<(&str, &str, &str, &str)> {
    let mut parts = rule.split(' ');
    let (t, numbers, perms) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !matches!(t, "a" | "b" | "c") || !valid_perms(perms) {
        return None;
    }
    let (major, minor) = numbers.split_once(':')?;
    let number = |n: &str| n == "*" || (!n.is_empty() && n.len() <= 10 && n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<u32>().is_ok());
    (number(major) && number(minor)).then_some((t, major, minor, perms))
}

/// Whether the `Sysctls` in `opts` turn IPv6 off on `ifname`:
/// `net.ipv6.conf.all`, `.default` or `.<ifname>` `.disable_ipv6` set to 1
/// (dots or slashes, as Docker takes both).
pub fn ipv6_disabled(opts: &Value, ifname: &str) -> bool {
    let Some(map) = opts["Sysctls"].as_object() else { return false };
    map.iter().any(|(key, value)| {
        let key = key.replace('/', ".");
        let on = value.as_str().map(str::trim) == Some("1") || value.as_i64() == Some(1);
        on && ["all", "default", ifname].iter().any(|i| key == format!("net.ipv6.conf.{i}.disable_ipv6"))
    })
}

/// Which namespace a sysctl belongs to (`net`, `ipc` or `uts`) and its path
/// under /proc/sys, or runc's error for one that is not namespaced: those
/// would change the whole VM (or, on Linux, the host).
fn sysctl_for(key: &str, net_host: bool, ipc_host: bool, uts_host: bool) -> Result<(&'static str, String), String> {
    let name = key.replace('/', ".");
    let path = if key.contains('/') { key.to_owned() } else { key.replace('.', "/") };
    if name.is_empty() || path.split('/').any(|c| c.is_empty() || c == "." || c == "..") || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-:@+".contains(&b)) {
        return Err(format!("invalid sysctl {key:?}"));
    }
    const IPC: [&str; 8] = ["kernel.msgmax", "kernel.msgmnb", "kernel.msgmni", "kernel.sem", "kernel.shmall", "kernel.shmmax", "kernel.shmmni", "kernel.shm_rmid_forced"];
    if IPC.contains(&name.as_str()) || name.starts_with("fs.mqueue.") {
        if ipc_host {
            return Err(format!("sysctl {name:?} not allowed in host ipc namespace"));
        }
        return Ok(("ipc", path));
    }
    if name == "kernel.domainname" {
        if uts_host {
            return Err(format!("sysctl {name:?} not allowed in host uts namespace"));
        }
        return Ok(("uts", path));
    }
    if name == "kernel.hostname" {
        return Err(format!("sysctl {name:?} is not allowed as it conflicts with the OCI \"hostname\" field"));
    }
    if name.starts_with("net.") {
        if net_host {
            return Err(format!("sysctl {name:?} not allowed in host network namespace"));
        }
        return Ok(("net", path));
    }
    Err(format!("sysctl {name:?} is not in a separate kernel namespace"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_steps_ulimits_and_the_nofile_default() {
        let u = |name: &str, soft, hard| crate::forge_rpc::Ulimit { name: name.into(), soft, hard };
        assert_eq!(step_rlimit_lines(&[]).unwrap(), ["rlimit\t7\t1024\t1048576"]);
        assert_eq!(step_rlimit_lines(&[u("nproc", 10, 20)]).unwrap(), ["rlimit\t6\t10\t20", "rlimit\t7\t1024\t1048576"]);
        assert_eq!(step_rlimit_lines(&[u("nofile", 1062, 1062), u("memlock", -1, -1)]).unwrap(), ["rlimit\t7\t1062\t1062", &format!("rlimit\t8\t{UNLIMITED}\t{UNLIMITED}")]);
        assert_eq!(step_rlimit_lines(&[u("bogus", 1, 1)]).unwrap_err(), "invalid ulimit type: bogus");
        assert!(step_rlimit_lines(&[u("nproc", 5, 4)]).is_err());
    }

    #[test]
    fn ulimits_and_the_nofile_default() {
        let lines = guest_lines(&json!({}), false).unwrap();
        assert_eq!(lines, ["rlimit\t7\t1048576\t1048576"]);
        let opts = json!({"Ulimits": [{"Name": "nofile", "Soft": 65536, "Hard": 65536}, {"Name": "memlock", "Soft": -1, "Hard": -1}]});
        assert_eq!(guest_lines(&opts, false).unwrap(), ["rlimit\t7\t65536\t65536", &format!("rlimit\t8\t{UNLIMITED}\t{UNLIMITED}")]);
        let opts = json!({"Ulimits": [{"Name": "nproc", "Soft": 10, "Hard": 20}]});
        assert_eq!(guest_lines(&opts, false).unwrap(), ["rlimit\t6\t10\t20", "rlimit\t7\t1048576\t1048576"]);
        assert_eq!(guest_lines(&json!({"Ulimits": [{"Name": "files", "Soft": 1, "Hard": 1}]}), false).unwrap_err(), "invalid ulimit type: files");
        assert_eq!(
            guest_lines(&json!({"Ulimits": [{"Name": "nofile", "Soft": 10, "Hard": 5}]}), false).unwrap_err(),
            "ulimit soft limit must be less than or equal to hard limit: 10 > 5"
        );
        // -1 soft under a finite hard is above it.
        assert!(guest_lines(&json!({"Ulimits": [{"Name": "core", "Soft": -1, "Hard": 5}]}), false).is_err());
    }

    #[test]
    fn ipv6_off_by_sysctl() {
        let on = |k: &str, v: serde_json::Value, i: &str| super::ipv6_disabled(&json!({"Sysctls": {k: v}}), i);
        assert!(on("net.ipv6.conf.all.disable_ipv6", json!("1"), "eth0"));
        assert!(on("net.ipv6.conf.default.disable_ipv6", json!("1"), "eth0"));
        assert!(on("net/ipv6/conf/eth1/disable_ipv6", json!("1"), "eth1"));
        assert!(!on("net.ipv6.conf.eth1.disable_ipv6", json!("1"), "eth0"));
        assert!(!on("net.ipv6.conf.all.disable_ipv6", json!("0"), "eth0"));
        assert!(!super::ipv6_disabled(&json!({}), "eth0"));
    }

    #[test]
    fn only_namespaced_sysctls() {
        let ok = |k: &str| guest_lines(&json!({"Sysctls": {k: "1"}}), false).map(|l| l[1].clone());
        assert_eq!(ok("net.core.somaxconn").unwrap(), "sysctl\tnet\tnet/core/somaxconn\t1");
        assert_eq!(ok("net.ipv4.ip_unprivileged_port_start").unwrap(), "sysctl\tnet\tnet/ipv4/ip_unprivileged_port_start\t1");
        assert_eq!(ok("kernel.shmmax").unwrap(), "sysctl\tipc\tkernel/shmmax\t1");
        assert_eq!(ok("kernel.sem").unwrap(), "sysctl\tipc\tkernel/sem\t1");
        assert_eq!(ok("fs.mqueue.msg_max").unwrap(), "sysctl\tipc\tfs/mqueue/msg_max\t1");
        assert_eq!(ok("kernel.domainname").unwrap(), "sysctl\tuts\tkernel/domainname\t1");
        // An interface name with a dot, given with slashes as runc allows.
        assert_eq!(ok("net/ipv4/conf/eth0.100/forwarding").unwrap(), "sysctl\tnet\tnet/ipv4/conf/eth0.100/forwarding\t1");
        assert_eq!(ok("kernel.core_pattern").unwrap_err(), "sysctl \"kernel.core_pattern\" is not in a separate kernel namespace");
        assert_eq!(ok("vm.overcommit_memory").unwrap_err(), "sysctl \"vm.overcommit_memory\" is not in a separate kernel namespace");
        assert!(ok("kernel.hostname").is_err());
        assert!(ok("net/../kernel/core_pattern").is_err());
        assert!(ok("net..core").is_err());
        assert_eq!(
            guest_lines(&json!({"Sysctls": {"net.core.somaxconn": "1024"}}), true).unwrap_err(),
            "sysctl \"net.core.somaxconn\" not allowed in host network namespace"
        );
        // kernel.sem's value has spaces; numbers given as numbers still work.
        assert_eq!(guest_lines(&json!({"Sysctls": {"kernel.sem": "250 32000 100 128"}}), false).unwrap()[1], "sysctl\tipc\tkernel/sem\t250 32000 100 128");
        assert_eq!(guest_lines(&json!({"Sysctls": {"net.core.somaxconn": 1024}}), false).unwrap()[1], "sysctl\tnet\tnet/core/somaxconn\t1024");
    }

    #[test]
    fn devices_rules_and_groups() {
        let opts = json!({
            "Devices": [
                {"PathOnHost": "/dev/fuse", "PathInContainer": "/dev/fuse", "CgroupPermissions": "rwm"},
                {"PathOnHost": "/dev/net/tun", "PathInContainer": "", "CgroupPermissions": ""},
                {"PathOnHost": "/dev/fuse", "PathInContainer": "/dev/myfuse", "CgroupPermissions": "r"},
            ],
            "DeviceCgroupRules": ["c 10:229 rwm", "b 8:* r", "a *:* m"],
            "GroupAdd": ["video", "1234"],
        });
        assert_eq!(
            guest_lines(&opts, false).unwrap()[1..],
            [
                "device\t/dev/fuse\t/dev/fuse\trwm",
                "device\t/dev/net/tun\t/dev/net/tun\trwm",
                "device\t/dev/fuse\t/dev/myfuse\tr",
                "devrule\tc\t10\t229\trwm",
                "devrule\tb\t8\t*\tr",
                "devrule\ta\t*\t*\tm",
                "group\tvideo",
                "group\t1234",
            ]
        );
        let bad = |o: Value| guest_lines(&o, false).unwrap_err();
        assert_eq!(bad(json!({"Devices": [{"PathOnHost": "/dev/fuse", "CgroupPermissions": "rwx"}]})), "invalid device mode: rwx");
        assert_eq!(bad(json!({"Devices": [{"PathOnHost": "dev/fuse"}]})), "dev/fuse is not an absolute path");
        assert_eq!(bad(json!({"Devices": [{"PathOnHost": "/dev/fuse", "PathInContainer": "/dev/../etc/x"}]})), "invalid device path \"/dev/../etc/x\"");
        for rule in ["c 10:229", "x 1:2 r", "c 1:2 rwmr", "c a:2 r", "c 1:2 q", "c  1:2 r", "c 1:2 r extra"] {
            assert_eq!(bad(json!({"DeviceCgroupRules": [rule]})), format!("invalid device cgroup format '{rule}'"));
        }
    }

    #[test]
    fn device_requests_and_cdi_devices_round_trip_through_hostopts() {
        let host = json!({
            "Devices": [
                {"PathOnHost": "nvidia.com/gpu=0", "PathInContainer": "", "CgroupPermissions": ""},
                {"PathOnHost": "/dev/fuse", "PathInContainer": "/dev/fuse", "CgroupPermissions": "rwm"}
            ],
            "DeviceRequests": [{"Driver": "", "Count": -1, "Capabilities": [["gpu"]]}],
            "UnknownKey": "dropped"
        });
        let kept = from_host(&host);
        assert_eq!(kept["DeviceRequests"], host["DeviceRequests"]);
        assert!(kept["UnknownKey"].is_null());
        // CDI entries stay in Devices for inspect, while guest_lines emits only `/dev/fuse`.
        let lines = guest_lines(&kept, false).unwrap();
        assert!(lines.contains(&"device\t/dev/fuse\t/dev/fuse\trwm".to_owned()), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("nvidia.com/gpu")), "{lines:?}");
    }

    #[test]
    fn masked_and_readonly_paths_add_to_the_floor() {
        let masked = with_floor("MaskedPaths", &["/bin/ls".to_owned(), "/proc/kcore".to_owned()]);
        assert_eq!(masked[..MASKED.len()], MASKED.map(str::to_owned));
        assert_eq!(masked[MASKED.len()..], ["/bin/ls"]);
        let readonly = with_floor("ReadonlyPaths", &["/tmp/".to_owned(), "/proc/sys".to_owned()]);
        assert_eq!(readonly[READONLY.len()..], ["/tmp/"]);
        for bad in ["relative", "/a/../etc", "/a\tb"] {
            assert!(guest_lines(&json!({"MaskedPaths": [bad]}), false).is_err(), "{bad}");
        }
    }

    #[test]
    fn kept_for_inspect() {
        let host = json!({"Ulimits": [{"Name": "nofile", "Soft": 1, "Hard": 2}], "Memory": 5});
        let kept = from_host(&host);
        assert_eq!(kept, json!({"Ulimits": [{"Name": "nofile", "Soft": 1, "Hard": 2}]}));
        assert_eq!(inspect(&kept, "Devices"), json!([]));
        assert_eq!(inspect(&kept, "GroupAdd"), Value::Null);
        assert_eq!(inspect(&Value::Null, "Ulimits"), json!([]));
    }

    #[test]
    fn masked_and_readonly_paths() {
        // Not set: no line, so the guest keeps its defaults.
        assert_eq!(guest_lines(&json!({}), false).unwrap().len(), 1);
        let kept = from_host(&json!({"MaskedPaths": [], "ReadonlyPaths": []}));
        assert_eq!(guest_lines(&kept, false).unwrap()[1..], ["masked", "readonly"]);
        for opt in ["systempaths=unconfined", "systempaths:unconfined"] {
            let kept = from_host(&json!({"SecurityOpt": [opt], "MaskedPaths": ["/proc/kcore"], "ReadonlyPaths": ["/proc/sys"]}));
            assert_eq!(kept, json!({"MaskedPaths": [], "ReadonlyPaths": []}));
            assert_eq!(guest_lines(&kept, false).unwrap()[1..], ["masked", "readonly"]);
        }
        let priv_kept = from_host(&json!({"Privileged": true, "MaskedPaths": ["/proc/kcore"], "ReadonlyPaths": ["/proc/sys"]}));
        assert_eq!(priv_kept, json!({"MaskedPaths": [], "ReadonlyPaths": []}));
        assert_eq!(guest_lines(&priv_kept, false).unwrap()[1..], ["masked", "readonly"]);
        let kept = from_host(&json!({"MaskedPaths": ["/proc/kcore", "/etc/secret"]}));
        assert_eq!(guest_lines(&kept, false).unwrap()[1..], ["masked\t/proc/kcore\t/etc/secret"]);
        for bad in [json!(["proc/kcore"]), json!(["/../etc"]), json!(["/proc/../etc"]), json!(["/a\tb"]), json!(["/a\rb"]), json!([1]), json!("/proc/kcore")] {
            assert!(guest_lines(&json!({"MaskedPaths": bad}), false).is_err(), "{bad}");
        }
        assert_eq!(
            guest_lines(&from_host(&json!({"SecurityOpt": ["systempaths=bogus"]})), false).unwrap_err(),
            "invalid --security-opt: \"systempaths=bogus\""
        );
        assert_eq!(system_paths(&json!({}), "ReadonlyPaths", false), json!(READONLY));
        assert_eq!(system_paths(&json!({}), "MaskedPaths", true), json!([]));
        assert_eq!(system_paths(&kept, "MaskedPaths", true), json!([]));
    }

    #[test]
    fn cgroupns_mode() {
        assert_eq!(inspect(&json!({}), "CgroupnsMode"), json!("private"));
        assert_eq!(inspect(&from_host(&json!({"CgroupnsMode": Value::Null})), "CgroupnsMode"), json!("private"));
        assert_eq!(inspect(&from_host(&json!({"CgroupnsMode": ""})), "CgroupnsMode"), json!("private"));
        assert_eq!(inspect(&from_host(&json!({"CgroupnsMode": "private"})), "CgroupnsMode"), json!("private"));
        assert_eq!(inspect(&from_host(&json!({"CgroupnsMode": "host"})), "CgroupnsMode"), json!("host"));
        assert_eq!(guest_lines(&from_host(&json!({"CgroupnsMode": Value::Null})), false).unwrap(), ["rlimit\t7\t1048576\t1048576"]);
        assert_eq!(guest_lines(&from_host(&json!({"CgroupnsMode": ""})), false).unwrap(), ["rlimit\t7\t1048576\t1048576"]);
        assert_eq!(guest_lines(&from_host(&json!({"CgroupnsMode": "private"})), false).unwrap(), ["rlimit\t7\t1048576\t1048576"]);
        assert_eq!(guest_lines(&from_host(&json!({"CgroupnsMode": "host"})), false).unwrap()[1..], ["cgroupns\thost"]);
        for bad in ["bogus", "container:abc", "none"] {
            assert_eq!(
                guest_lines(&from_host(&json!({"CgroupnsMode": bad})), false).unwrap_err(),
                format!("invalid cgroup namespace mode: {bad}")
            );
        }
        assert!(guest_lines(&from_host(&json!({"CgroupnsMode": 123})), false).is_err());
        assert!(guest_lines(&from_host(&json!({"CgroupnsMode": true})), false).is_err());
    }

    #[test]
    fn ipc_and_uts_modes() {
        assert_eq!(inspect(&json!({}), "IpcMode"), json!("private"));
        assert_eq!(inspect(&from_host(&json!({"IpcMode": Value::Null})), "IpcMode"), json!("private"));
        assert_eq!(inspect(&from_host(&json!({"IpcMode": ""})), "IpcMode"), json!("private"));
        for m in ["private", "shareable", "host", "none", "container:0123456789ab"] {
            assert_eq!(inspect(&from_host(&json!({"IpcMode": m})), "IpcMode"), json!(m));
        }
        assert_eq!(guest_lines(&from_host(&json!({"IpcMode": Value::Null})), false).unwrap(), ["rlimit\t7\t1048576\t1048576"]);
        assert_eq!(guest_lines(&from_host(&json!({"IpcMode": ""})), false).unwrap(), ["rlimit\t7\t1048576\t1048576"]);
        assert_eq!(guest_lines(&from_host(&json!({"IpcMode": "private"})), false).unwrap(), ["rlimit\t7\t1048576\t1048576"]);
        assert_eq!(guest_lines(&from_host(&json!({"IpcMode": "shareable"})), false).unwrap()[1..], ["ipc\tshareable"]);
        assert_eq!(guest_lines(&from_host(&json!({"IpcMode": "none"})), false).unwrap()[1..], ["ipc\tnone"]);
        assert_eq!(guest_lines(&from_host(&json!({"IpcMode": "host"})), false).unwrap()[1..], ["ipc\thost"]);
        assert_eq!(guest_lines(&from_host(&json!({"IpcMode": "container:0123456789ab"})), false).unwrap()[1..], ["ipc\tcontainer\t0123456789ab"]);
        for bad in ["bogus", "container", "container:", "container:a\tb"] {
            assert_eq!(guest_lines(&from_host(&json!({"IpcMode": bad})), false).unwrap_err(), format!("invalid IPC mode: {bad}"));
        }
        assert_eq!(guest_lines(&from_host(&json!({"IpcMode": 123})), false).unwrap_err(), "invalid IPC mode: 123");
        assert_eq!(
            guest_lines(&from_host(&json!({"IpcMode": "host", "Sysctls": {"kernel.shmmax": "1024"}})), false).unwrap_err(),
            "sysctl \"kernel.shmmax\" not allowed in host ipc namespace"
        );

        assert_eq!(inspect(&json!({}), "UTSMode"), json!(""));
        assert_eq!(inspect(&from_host(&json!({"UTSMode": Value::Null})), "UTSMode"), json!(""));
        assert_eq!(inspect(&from_host(&json!({"UTSMode": ""})), "UTSMode"), json!(""));
        assert_eq!(inspect(&from_host(&json!({"UTSMode": "host"})), "UTSMode"), json!("host"));
        assert_eq!(guest_lines(&from_host(&json!({"UTSMode": ""})), false).unwrap(), ["rlimit\t7\t1048576\t1048576"]);
        assert_eq!(guest_lines(&from_host(&json!({"UTSMode": "host"})), false).unwrap()[1..], ["uts\thost"]);
        for bad in ["private", "bogus", "container:abc"] {
            assert_eq!(guest_lines(&from_host(&json!({"UTSMode": bad})), false).unwrap_err(), format!("invalid UTS mode: {bad}"));
        }
        assert_eq!(
            guest_lines(&from_host(&json!({"UTSMode": "host", "Sysctls": {"kernel.domainname": "lan"}})), false).unwrap_err(),
            "sysctl \"kernel.domainname\" not allowed in host uts namespace"
        );
    }

    #[test]
    fn a_ulimit_that_is_not_an_integer_is_refused() {
        let opts = json!({"Ulimits": [{"Name": "nofile", "Soft": "65536", "Hard": "65536"}]});
        assert_eq!(guest_lines(&opts, false).unwrap_err(), "invalid ulimit nofile Soft: \"65536\" is not an integer");
        let opts = json!({"Ulimits": [{"Name": "nproc", "Soft": 10, "Hard": 65536.5}]});
        assert_eq!(guest_lines(&opts, false).unwrap_err(), "invalid ulimit nproc Hard: 65536.5 is not an integer");
        // A missing value is Docker's zero, as before.
        let opts = json!({"Ulimits": [{"Name": "core", "Hard": 0}]});
        assert_eq!(guest_lines(&opts, false).unwrap(), ["rlimit\t4\t0\t0", "rlimit\t7\t1048576\t1048576"]);
    }

    #[test]
    fn cgroup_parent_validation_and_guest_line() {
        assert_eq!(normalize_cgroup_parent("/kiri-pods").unwrap(), "/kiri-pods");
        assert_eq!(normalize_cgroup_parent("/kubepods//burstable/pod1/").unwrap(), "/kubepods/burstable/pod1");
        for bad in ["", "/", "///", "kubepods/p1", "/kubepods/../etc", "/kubepods/./p1", "/a\tb", "/a\nb"] {
            assert!(normalize_cgroup_parent(bad).is_err(), "{bad:?}");
        }
        let long = format!("/{}", "a".repeat(520));
        assert!(normalize_cgroup_parent(&long).is_err());

        let kept = from_host(&json!({"CgroupParent": "/kubepods/pod1/"}));
        assert_eq!(guest_lines(&kept, false).unwrap()[1..], ["cgroup_parent\t/kubepods/pod1"]);
        assert_eq!(guest_lines(&from_host(&json!({"CgroupParent": ""})), false).unwrap(), ["rlimit\t7\t1048576\t1048576"]);
        assert!(guest_lines(&from_host(&json!({"CgroupParent": "../escape"})), false).is_err());
        assert!(guest_lines(&from_host(&json!({"CgroupParent": 42})), false).is_err());
    }

    #[test]
    fn supplemental_groups_policy_cpuset_and_hugetlb() {
        for ok in ["0", "0-3", "0,2-3,7"] {
            assert!(valid_cpuset(ok), "{ok:?}");
        }
        for bad in ["", "3-1", "0,", ",0", "0-1-2", "abc", "0 1"] {
            assert!(!valid_cpuset(bad), "{bad:?}");
        }
        for ok in ["hugetlb.64KB.max", "hugetlb.2MB.max", "hugetlb.1GB.max"] {
            assert!(valid_hugetlb_key(ok), "{ok:?}");
        }
        for bad in ["hugetlb.2MB.current", "hugetlb.0MB.max", "hugetlb.2Mi.max", "hugetlb..max"] {
            assert!(!valid_hugetlb_key(bad), "{bad:?}");
        }
        assert!(is_allowed_unified("cpuset.cpus", "0-1"));
        assert!(is_allowed_unified("cpuset.mems", "0"));
        assert!(is_allowed_unified("hugetlb.2MB.max", "2097152"));
        assert!(is_allowed_unified("hugetlb.1GB.max", "max"));
        assert!(!is_allowed_unified("cpuset.cpus", "2-1"));
        assert!(!is_allowed_unified("hugetlb.2MB.max", "-1"));

        let strict = from_host(&json!({
            "SupplementalGroupsPolicy": "strict",
            "CgroupUnified": {"cpuset.cpus": "0-1", "hugetlb.2MB.max": "0"}
        }));
        let lines = guest_lines(&strict, false).unwrap();
        #[cfg(target_os = "linux")]
        {
            assert!(lines.contains(&"groups_policy\tstrict".to_owned()), "{lines:?}");
            assert!(lines.contains(&"cgroup_unified\tcpuset.cpus\t0-1".to_owned()), "{lines:?}");
            assert!(lines.contains(&"cgroup_unified\thugetlb.2MB.max\t0".to_owned()), "{lines:?}");
        }
        #[cfg(not(target_os = "linux"))]
        let _ = lines;
        assert!(guest_lines(&from_host(&json!({"SupplementalGroupsPolicy": "bogus"})), false).is_err());

        // UsernsMap and UsernsJoin validation and Linux guest lines.
        let un_opts = from_host(&json!({
            "UsernsMap": {
                "uids": [[0, 65536, 65536]],
                "gids": [[0, 65536, 65536]]
            },
            "UsernsJoin": true
        }));
        let lines = guest_lines(&un_opts, false).unwrap();
        #[cfg(target_os = "linux")]
        {
            assert!(lines.contains(&"userns_uid\t0\t65536\t65536".to_owned()), "{lines:?}");
            assert!(lines.contains(&"userns_gid\t0\t65536\t65536".to_owned()), "{lines:?}");
            assert!(lines.contains(&"userns_join\t1".to_owned()), "{lines:?}");
        }
        #[cfg(not(target_os = "linux"))]
        let _ = lines;
        assert!(guest_lines(&from_host(&json!({"UsernsMap": {"uids": [], "gids": []}})), false).is_err());
        assert!(guest_lines(&from_host(&json!({"UsernsJoin": "yes"})), false).is_err());
    }
}
