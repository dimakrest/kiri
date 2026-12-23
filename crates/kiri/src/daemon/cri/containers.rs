//! CRI containers: a containerd container record and snapshot in `k8s.io`
//! (so `ctr -n k8s.io` sees them, as with containerd), an OCI spec made
//! from the CRI config and lowered by `spec::lower` like every other
//! container (one policy point), and a task joined to its pod's holder.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kiri_api_proto::runtime::v1 as pb;
use serde_json::{json, Value};
use tonic::Status;

use super::logs::{Capture, CriLog};
use super::store::{self, CtrRec, MountRec, PodRec, Resources, CREATED, EXITED, RUNNING};
use super::NS;
use crate::daemon::containerd::taskio::{Opener, ProcIo, SinkRef, Target};
use crate::daemon::containerd::{status, tasks, Ctx};
use crate::daemon::engine::{self, PodJoin};
use crate::daemon::meta::{self, AnyRec, ContainerRec};
use crate::daemon::peer::Peer;

/// containerd's default capabilities (Docker's 14).
const DEFAULT_CAPS: [&str; 14] = [
    "CHOWN", "DAC_OVERRIDE", "FSETID", "FOWNER", "MKNOD", "NET_RAW", "SETGID", "SETUID", "SETFCAP", "SETPCAP", "NET_BIND_SERVICE", "SYS_CHROOT", "KILL", "AUDIT_WRITE",
];

/// containerd's default masked and read-only paths.
const MASKED: [&str; 11] = [
    "/proc/asound", "/proc/acpi", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/timer_list", "/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/sys/firmware",
    "/sys/devices/virtual/powercap",
];
const READONLY: [&str; 5] = ["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"];

/// The CRI's `Signal` enum as Linux signal numbers (the engine's).
pub fn signal_number(s: i32) -> Option<u32> {
    const TABLE: [u32; 35] = [0, 6, 14, 7, 17, 17, 18, 8, 1, 4, 2, 29, 6, 9, 13, 29, 27, 30, 3, 11, 16, 19, 31, 15, 5, 20, 21, 22, 23, 10, 12, 26, 28, 24, 25];
    match s {
        0..=34 => Some(TABLE[s as usize]),
        35..=50 => Some(34 + (s - 35) as u32),
        51..=65 => Some(64 - (65 - s) as u32),
        _ => None,
    }
}

fn kv(v: &std::collections::HashMap<String, String>) -> BTreeMap<String, String> {
    v.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn invalid(m: impl Into<String>) -> Status {
    Status::invalid_argument(m.into())
}

fn cap_name(c: &str) -> Result<String, Status> {
    let n = c.trim().to_ascii_uppercase();
    let n = n.strip_prefix("CAP_").unwrap_or(&n).to_owned();
    if n == "ALL" || crate::daemon::api::CAPS.contains(&n.as_str()) {
        Ok(n)
    } else {
        Err(invalid(format!("unknown capability {c:?}")))
    }
}

/// The capabilities a container keeps: containerd's defaults, then the
/// drops, then the adds (`ALL` in either).
fn capabilities(c: Option<&pb::Capability>, privileged: bool) -> Result<Vec<String>, Status> {
    if privileged {
        return Ok(crate::daemon::api::CAPS.iter().map(|c| c.to_string()).collect());
    }
    let mut set: Vec<String> = DEFAULT_CAPS.iter().map(|c| c.to_string()).collect();
    if let Some(c) = c {
        let drop: Vec<String> = c.drop_capabilities.iter().map(|x| cap_name(x)).collect::<Result<_, _>>()?;
        let add: Vec<String> = c.add_capabilities.iter().map(|x| cap_name(x)).collect::<Result<_, _>>()?;
        if drop.iter().any(|d| d == "ALL") {
            set.clear();
        }
        set.retain(|s| !drop.contains(s));
        if add.iter().any(|a| a == "ALL") {
            set = crate::daemon::api::CAPS.iter().map(|c| c.to_string()).collect();
        }
        for a in add {
            if a != "ALL" && !set.contains(&a) {
                set.push(a);
            }
        }
    }
    Ok(set)
}

/// Whether `s` looks like a numeric ID (optional leading `+`/`-` + ASCII digits).
fn looks_numeric_id(s: &str) -> bool {
    let rest = s.strip_prefix(['+', '-']).unwrap_or(s);
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

/// Validates a numeric-looking user/group token from `image_user` or
/// `run_as_username`: rejects signed (`-1`, `+1000`) and out-of-range
/// (`>= u32::MAX`) IDs instead of letting them fall back to `/etc/passwd`
/// lookups (CVE-2024-40635 / CVE-2026-46680).
#[allow(clippy::result_large_err)]
fn check_user_token(tok: &str, what: &str) -> Result<Option<i64>, Status> {
    if tok.is_empty() {
        return Ok(None);
    }
    if !looks_numeric_id(tok) {
        return Ok(None);
    }
    if tok.bytes().all(|b| b.is_ascii_digit())
        && let Ok(v) = tok.parse::<u32>()
        && v < u32::MAX
    {
        return Ok(Some(i64::from(v)));
    }
    Err(invalid(format!("{what} {tok:?} is out of range for an id")))
}

/// The user a container runs as, for the engine (`uid[:gid]`, or a name
/// the guest looks up in the image), and its numbers where known.
fn user(sc: Option<&pb::LinuxContainerSecurityContext>, image_user: &str) -> Result<(String, i64, i64), Status> {
    let id_ok = |v: i64, what: &str| if (0..=u32::MAX as i64 - 1).contains(&v) { Ok(v) } else { Err(invalid(format!("{what} {v} is out of range"))) };
    let group = sc.and_then(|s| s.run_as_group.as_ref()).map(|g| id_ok(g.value, "run_as_group")).transpose()?;
    let by_name = sc.map(|s| s.run_as_username.clone()).unwrap_or_default();
    let has_uid = sc.and_then(|s| s.run_as_user.as_ref()).is_some();
    if has_uid && !by_name.is_empty() {
        return Err(invalid("run_as_user and run_as_username cannot both be set"));
    }
    let (name, uid) = match sc.and_then(|s| s.run_as_user.as_ref()) {
        Some(u) => {
            let u = id_ok(u.value, "run_as_user")?;
            (u.to_string(), u)
        }
        None if !by_name.is_empty() => {
            // Reject ':' (which would smuggle a `:gid` into `kiri-init`'s
            // `resolve_user`), whitespace, and control bytes (M4).
            if by_name.contains(':') || by_name.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(invalid(format!("run_as_username {by_name:?} contains invalid characters")));
            }
            let uid = check_user_token(&by_name, "run_as_username")?.unwrap_or(0);
            (by_name, uid)
        }
        None => {
            if group.is_some() {
                return Err(invalid("run_as_group is specified without run_as_user or run_as_username"));
            }
            let mut parts = image_user.splitn(2, ':');
            let u = parts.next().unwrap_or_default();
            let g = parts.next().unwrap_or_default();
            let gid = check_user_token(g, "image group")?.unwrap_or(0);
            if u.is_empty() {
                if g.is_empty() {
                    return Ok((String::new(), 0, 0));
                }
                // Preserve `USER :nogroup` (uid 0 + named/numeric group).
                return Ok((format!("0:{g}"), 0, gid));
            }
            let uid = check_user_token(u, "image user")?.unwrap_or(0);
            return Ok((image_user.to_owned(), uid, gid));
        }
    };
    Ok(match group {
        Some(g) => (format!("{name}:{g}"), uid, g),
        None => (name, uid, 0),
    })
}

/// The container's seccomp profile as the spec's `linux.seccomp`; null is
/// Kiri's default filter. What each choice is in Kiri:
///
/// - **RuntimeDefault**, and no profile at all: Kiri's built-in filter, a
///   deny list modelled on Docker's default profile (kiri-init's
///   `seccomp.rs`), not Docker's allow list itself.
/// - **Unconfined**: no default filter. The host boundary stays, as for
///   `docker run --security-opt seccomp=unconfined`: io_uring and vsock
///   sockets are refused, and so is a call from another architecture
///   (32-bit compat, x32). So `/proc/self/status` says `Seccomp: 2`, not 0.
/// - **Localhost**: on a Linux host, the file the kubelet names, read from
///   a root `cri.toml` trusts and checked (`seccomp::localhost`). It is kept
///   in the container's spec, as containerd keeps it, compiled by the Docker
///   API's compiler at create to check it ([`lower_for_create`]), and given
///   to the engine at start ([`own_profile`], [`apply_start_spec`]). A missing
///   file, one outside the roots, or one Kiri cannot compile fails the
///   create. As in containerd and CRI-O, the profile replaces RuntimeDefault:
///   Kiri's default filter is not under it. It stacks with the host boundary
///   only, so a profile that allows every call is Unconfined (only the
///   boundary stays). The boundary is installed first and the profile after
///   it (just before the program starts, under no-new-privileges), and an
///   exec gets both. The kernel runs both on every call and the stricter
///   action wins; when both return an errno, the profile's is the one seen.
///   So a profile can narrow the boundary, never widen it, and the container
///   shows `Seccomp: 2` with two filters. `SECCOMP_FILTER_FLAG_SPEC_ALLOW`
///   goes with the profile only when its `flags` list it, as in runc. In
///   Kiri's VM (macOS) the kubelet's files are not the daemon's, so a
///   Localhost profile is refused there, as an AppArmor one is: applied or
///   refused, never weakened.
/// - A `localhost_ref` with any other type is refused, as in containerd.
/// - **privileged**: no profile is read or applied, as in containerd; the
///   host boundary stays.
fn seccomp(p: Option<&pb::SecurityProfile>, path: &str, privileged: bool, localhost: impl Fn(&str) -> Result<Value, String>) -> Result<Value, Status> {
    if privileged {
        return Ok(Value::Null);
    }
    let unconfined = json!({"defaultAction": "SCMP_ACT_ALLOW"});
    let localhost = |r: &str| localhost(r).map_err(|e| invalid(format!("seccomp: {e}")));
    match p {
        Some(p) if !p.localhost_ref.is_empty() && p.profile_type != pb::security_profile::ProfileType::Localhost as i32 => {
            Err(invalid(format!("seccomp: localhost_ref {:?} is set, but the profile type is not Localhost (it is only for Localhost profiles)", p.localhost_ref)))
        }
        Some(p) => match pb::security_profile::ProfileType::try_from(p.profile_type) {
            Ok(pb::security_profile::ProfileType::RuntimeDefault) => Ok(Value::Null),
            Ok(pb::security_profile::ProfileType::Unconfined) => Ok(unconfined),
            Ok(pb::security_profile::ProfileType::Localhost) => localhost(&p.localhost_ref),
            Err(_) => Err(invalid("seccomp: unknown profile type")),
        },
        None => match path {
            "" | "runtime/default" | "docker/default" => Ok(Value::Null),
            "unconfined" => Ok(unconfined),
            p if p.starts_with("localhost/") => localhost(&p["localhost/".len()..]),
            p => Err(invalid(format!("seccomp profile {p:?}: unknown"))),
        },
    }
}

/// The profile a CRI container's spec carries for the engine, as JSON: a
/// `linux.seccomp` that is neither absent nor allow-all. `spec::lower` maps
/// such a profile to Kiri's default filter for other clients' specs; a CRI
/// container's is one the kubelet asked for, so the CRI applies it.
/// An allow-all one is the engine's `seccomp=unconfined`, from the lowering
/// (`seccomp::allow_all` judges both).
fn own_profile(oci: &Value) -> Option<String> {
    let s = &oci["linux"]["seccomp"];
    (s.is_object() && !crate::daemon::seccomp::allow_all(s)).then(|| s.to_string())
}

/// At create: lower the OCI spec and compile any `linux.seccomp` profile for
/// the container's capabilities, so a refused config or a profile Kiri cannot
/// apply (or a malformed one, allow-all or not) fails the create.
#[allow(clippy::result_large_err)]
fn lower_for_create(oci: &Value, id: &str, image: &str) -> Result<crate::daemon::spec::Lowered, Status> {
    let lowered = crate::daemon::spec::lower(oci, engine::Owner { namespace: NS.into(), id: id.to_owned() }, image).map_err(|e| invalid(format!("container config refused: {e}")))?;
    let s = &oci["linux"]["seccomp"];
    if s.is_object() {
        crate::daemon::seccomp::compile(&s.to_string(), crate::daemon::api::profile_caps(lowered.spec.caps, lowered.spec.privileged)).map_err(|e| invalid(format!("seccomp: {e}")))?;
    }
    Ok(lowered)
}

/// At start: adjust the lowered engine spec with the pod's namespaces,
/// container user/stop-signal, and any CRI Localhost seccomp profile (which is
/// installed as runc installs one: see `seccomp_flags_as_listed`).
fn apply_start_spec(spec: &mut engine::Spec, oci: &Value, user: &str, pod_id: &str, ipc_join: bool, pid_join: Option<String>, stop_signal: Option<u32>) {
    if !user.is_empty() {
        spec.user = user.to_owned();
    }
    spec.network_mode = format!("container:{}", engine_key(pod_id));
    spec.hostname = String::new();
    if let Some(p) = own_profile(oci) {
        spec.security_opt.push(format!("seccomp={p}"));
        spec.seccomp_flags_as_listed = true;
    }
    spec.pod = Some(PodJoin { ipc: ipc_join.then(|| pod_id.to_owned()), uts: Some(pod_id.to_owned()), pid: pid_join });
    if stop_signal.is_some() {
        spec.stop_signal = stop_signal;
    }
}

/// A Localhost profile's `linux.seccomp`: the node's file on a Linux host;
/// refused in Kiri's VM (see [`seccomp`]).
fn node_profile(reference: &str) -> Result<Value, String> {
    #[cfg(target_os = "linux")]
    {
        use crate::daemon::seccomp::localhost;
        localhost::load(&localhost::config()?, reference)
    }
    #[cfg(not(target_os = "linux"))]
    Err(format!("profile {reference:?}: Localhost profiles are applied on a Linux host only; in Kiri's VM the kubelet's files are not the engine's, so it cannot be applied"))
}

fn apparmor(p: Option<&pb::SecurityProfile>, legacy: &str) -> Result<(), Status> {
    // The fields alone; what this host applies is `cri::apparmor::container_opt`.
    super::apparmor::want(p, legacy).map(drop).map_err(invalid)
}

/// The container's OCI process args: containerd's rules for command,
/// args and the image's entrypoint and cmd.
fn argv(c: &pb::ContainerConfig, img: &kiri_image::RunConfig) -> Vec<String> {
    if !c.command.is_empty() {
        return [c.command.clone(), c.args.clone()].concat();
    }
    if !c.args.is_empty() {
        return [img.entrypoint.clone(), c.args.clone()].concat();
    }
    [img.entrypoint.clone(), img.cmd.clone()].concat()
}

fn env(c: &pb::ContainerConfig, img: &kiri_image::RunConfig, hostname: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut set = |kv: String| {
        let k = kv.split('=').next().unwrap_or_default().to_owned();
        out.retain(|e| e.split('=').next() != Some(k.as_str()));
        out.push(kv);
    };
    for e in &img.env {
        set(e.clone());
    }
    if !hostname.is_empty() {
        set(format!("HOSTNAME={hostname}"));
    }
    for e in &c.envs {
        set(format!("{}={}", e.key, String::from_utf8_lossy(&e.value)));
    }
    out
}

/// What the CRI config asks for, checked: the OCI spec, and the record.
pub struct Made {
    pub oci: Value,
    pub rec: CtrRec,
}

/// Returns true on Linux if the host has pre-allocated any hugepages in
/// `/sys/kernel/mm/hugepages/*/nr_hugepages`. Standard Kubernetes nodes have 0
/// hugepages allocated, yet kubelet still sends `hugepage_limits` entries with
/// `limit == 0` on every container.
fn host_has_allocated_hugepages() -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(rd) = std::fs::read_dir("/sys/kernel/mm/hugepages") else {
            return false;
        };
        for entry in rd.flatten() {
            if let Ok(s) = std::fs::read_to_string(entry.path().join("nr_hugepages"))
                && s.trim().parse::<u64>().unwrap_or(0) > 0
            {
                return true;
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn resources(r: Option<&pb::LinuxContainerResources>) -> Result<(Value, Resources), Status> {
    let Some(r) = r else { return Ok((json!({}), Resources::default())) };
    let mut out = json!({});
    let mut mem = serde_json::Map::new();
    if r.memory_limit_in_bytes > 0 {
        mem.insert("limit".into(), json!(r.memory_limit_in_bytes));
    }
    if r.memory_swap_limit_in_bytes != 0 {
        mem.insert("swap".into(), json!(r.memory_swap_limit_in_bytes));
    }
    if !mem.is_empty() {
        out["memory"] = Value::Object(mem);
    }
    let mut cpu = serde_json::Map::new();
    if r.cpu_shares > 0 {
        cpu.insert("shares".into(), json!(r.cpu_shares));
    }
    if r.cpu_quota > 0 {
        cpu.insert("quota".into(), json!(r.cpu_quota));
    }
    if r.cpu_period > 0 {
        cpu.insert("period".into(), json!(r.cpu_period));
    }
    if !cpu.is_empty() {
        out["cpu"] = Value::Object(cpu);
    }
    let mut unified: std::collections::BTreeMap<String, String> =
        r.unified.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    if !r.cpuset_cpus.is_empty() {
        if !crate::daemon::hostopts::valid_cpuset(&r.cpuset_cpus) {
            return Err(invalid(format!("invalid cpuset_cpus {:?}", r.cpuset_cpus)));
        }
        unified.insert("cpuset.cpus".into(), r.cpuset_cpus.clone());
    }
    if !r.cpuset_mems.is_empty() {
        if !crate::daemon::hostopts::valid_cpuset(&r.cpuset_mems) {
            return Err(invalid(format!("invalid cpuset_mems {:?}", r.cpuset_mems)));
        }
        unified.insert("cpuset.mems".into(), r.cpuset_mems.clone());
    }
    let has_hugepages = host_has_allocated_hugepages();
    for h in &r.hugepage_limits {
        if !crate::daemon::hostopts::valid_hugetlb_page_size(&h.page_size) {
            return Err(invalid(format!("invalid hugepage_limits page_size {:?}", h.page_size)));
        }
        if h.limit > 0 || has_hugepages {
            unified.insert(format!("hugetlb.{}.max", h.page_size), h.limit.to_string());
        }
    }
    if !unified.is_empty() {
        out["unified"] = json!(unified);
    }
    Ok((out, record(r)))
}

/// What the CRI records of resources: CPU, memory, OOM score, cpuset,
/// hugepage limits, swap, and unified cgroup v2 settings.
pub(super) fn record(r: &pb::LinuxContainerResources) -> Resources {
    Resources {
        cpu_period: r.cpu_period,
        cpu_quota: r.cpu_quota,
        cpu_shares: r.cpu_shares,
        memory: r.memory_limit_in_bytes,
        oom_score_adj: r.oom_score_adj,
        cpuset_cpus: r.cpuset_cpus.clone(),
        cpuset_mems: r.cpuset_mems.clone(),
        hugepage_limits: r.hugepage_limits.iter().map(|h| store::HugepageLimit { page_size: h.page_size.clone(), limit: h.limit }).collect(),
        memory_swap: r.memory_swap_limit_in_bytes,
        unified: kv(&r.unified),
    }
}

/// Makes a container's OCI spec from its CRI config.
/// `localhost` reads a Localhost seccomp profile ([`node_profile`] but in
/// tests).
pub fn make(id: &str, pod: &PodRec, c: &pb::ContainerConfig, image: &kiri_image::Image, localhost: &dyn Fn(&str) -> Result<Value, String>) -> Result<Made, Status> {
    let md = c.metadata.as_ref().ok_or_else(|| invalid("container config must include metadata"))?;
    if md.name.is_empty() {
        return Err(invalid("container metadata must include a name"));
    }
    if c.windows.is_some() {
        return Err(invalid("Kiri runs Linux containers: windows settings are not accepted"));
    }
    let cdi_names: Vec<String> = c.cdi_devices.iter().map(|d| d.name.clone()).collect();
    let cdi_requested = super::cdi::collect_requested(&cdi_names, &c.annotations);
    let has_gpu_cdi = cdi_requested.iter().any(|n| crate::daemon::gpu::is_gpu_cdi_name(n));
    let (host_cdi, virtual_gpu) = crate::daemon::gpu::split_virtual_cdi_for_host(&cdi_requested).map_err(invalid)?;
    let cdi_edits = super::cdi::resolve(&host_cdi).map_err(invalid)?;
    let linux = c.linux.clone().unwrap_or_default();
    let sc = linux.security_context.as_ref();
    let privileged = sc.is_some_and(|s| s.privileged);
    let mut selinux_opts = Vec::new();
    let mut supplemental_groups_strict = false;
    if let Some(s) = sc {
        if let Some(se) = &s.selinux_options {
            // Validate field syntax strictly and convert to `label=...` options
            // so enforcing SELinux hosts apply them while non-SELinux hosts keep
            // `labels_for` as a no-op (H5).
            for (field, val) in [("user", &se.user), ("role", &se.role), ("type", &se.r#type)] {
                if !val.is_empty() {
                    crate::daemon::selinux::validate_ident(field, val)
                        .map_err(|e| invalid(format!("selinux options: {e}")))?;
                    selinux_opts.push(format!("label={field}:{val}"));
                }
            }
            if !se.level.is_empty() {
                crate::daemon::selinux::validate_level(&se.level)
                    .map_err(|e| invalid(format!("selinux options: {e}")))?;
                selinux_opts.push(format!("label=level:{}", se.level));
            }
            crate::daemon::selinux::validate_cri_options(&se.user, &se.role, &se.r#type, &se.level)
                .map_err(|e| invalid(format!("selinux options: {e}")))?;
        }
        supplemental_groups_strict = match pb::SupplementalGroupsPolicy::try_from(s.supplemental_groups_policy) {
            Ok(pb::SupplementalGroupsPolicy::Merge) => false,
            Ok(pb::SupplementalGroupsPolicy::Strict) => true,
            Err(_) => {
                return Err(invalid(format!("unknown supplemental_groups_policy {}", s.supplemental_groups_policy)));
            }
        };
        if let Some(n) = &s.namespace_options
            && let Some(u) = &n.userns_options
        {
            let (ctr_pod, ctr_uids, ctr_gids) = super::pods::validate_userns_options(
                u,
                n.pid == pb::NamespaceMode::Node as i32,
                n.ipc == pb::NamespaceMode::Node as i32,
            )?;
            if ctr_pod != pod.userns_pod {
                return Err(invalid("container userns_options mode must match pod sandbox userns_options"));
            }
            if ctr_pod && (ctr_uids != pod.userns_uids || ctr_gids != pod.userns_gids) {
                return Err(invalid("container userns_options mappings must match pod sandbox mappings"));
            }
        }
        #[allow(deprecated)]
        apparmor(s.apparmor.as_ref(), &s.apparmor_profile)?;
    }
    if privileged && pod.userns_pod {
        return Err(invalid("privileged containers are not allowed in a pod with user namespaces"));
    }
    let apparmor = super::apparmor::container_opt(sc, privileged)?;
    let ns = sc.and_then(|s| s.namespace_options.clone()).unwrap_or_default();
    if ns.pid == pb::NamespaceMode::Node as i32 && pod.ns[1] != pb::NamespaceMode::Node as i32 {
        return Err(invalid("host PID namespace requires a hostPID pod sandbox"));
    }
    if ns.ipc == pb::NamespaceMode::Node as i32 && pod.ns[2] != pb::NamespaceMode::Node as i32 {
        return Err(invalid("host IPC namespace requires a hostIPC pod sandbox"));
    }
    let pid_ns = match pb::NamespaceMode::try_from(ns.pid) {
        Ok(pb::NamespaceMode::Node) => "node".to_owned(),
        Ok(pb::NamespaceMode::Pod) => "pod".to_owned(),
        Ok(pb::NamespaceMode::Target) => {
            if ns.target_id.is_empty() {
                return Err(invalid("pid namespace TARGET needs a target_id"));
            }
            format!("target:{}", ns.target_id)
        }
        _ => String::new(),
    };
    let args = argv(c, &image.config);
    if args.is_empty() {
        return Err(invalid("no command specified"));
    }
    let cwd = if !c.working_dir.is_empty() {
        c.working_dir.clone()
    } else if !image.config.working_dir.is_empty() {
        image.config.working_dir.clone()
    } else {
        "/".into()
    };
    let (user_s, uid, gid) = user(sc, &image.config.user)?;
    let mut groups: Vec<i64> = sc.map(|s| s.supplemental_groups.clone()).unwrap_or_default();
    for g in &groups {
        if !(0..u32::MAX as i64).contains(g) {
            return Err(invalid(format!("supplemental group {g} is out of range")));
        }
    }
    for &g in &cdi_edits.additional_gids {
        if !groups.contains(&g) {
            groups.push(g);
        }
    }
    let caps = capabilities(sc.and_then(|s| s.capabilities.as_ref()), privileged)?;
    let caps: Vec<String> = caps.iter().map(|c| format!("CAP_{c}")).collect();
    let (res, res_rec) = resources(linux.resources.as_ref())?;
    #[allow(deprecated)]
    let legacy_seccomp = sc.map_or("", |s| s.seccomp_profile_path.as_str());
    let seccomp = seccomp(sc.and_then(|s| s.seccomp.as_ref()), legacy_seccomp, privileged, localhost)?;
    let masked: Vec<String> = match sc.map(|s| s.masked_paths.clone()) {
        _ if privileged => Vec::new(),
        Some(m) if !m.is_empty() => m,
        _ => MASKED.iter().map(|s| s.to_string()).collect(),
    };
    let readonly: Vec<String> = match sc.map(|s| s.readonly_paths.clone()) {
        _ if privileged => Vec::new(),
        Some(m) if !m.is_empty() => m,
        _ => READONLY.iter().map(|s| s.to_string()).collect(),
    };
    let mut mounts = Vec::new();
    let mut mount_recs = Vec::new();
    let mut rootfs_prop: Option<&'static str> = None;
    for m in &c.mounts {
        if !plain_container_path(&m.container_path) {
            return Err(invalid(format!("mount {:?}: the container path must be absolute, without tabs, newlines or NULs", m.container_path)));
        }
        if let Some(img) = m.image.as_ref().filter(|i| !i.image.is_empty()) {
            // An image volume (KEP-4639): the image's files, read-only.
            // Its layers are found in CreateContainer, mounted by the
            // guest at start, and go with the container's mount namespace.
            let sub = check_sub_path(&m.image_sub_path)?;
            if !m.host_path.is_empty() {
                return Err(invalid(format!("mount {}: an image volume takes no host path", m.container_path)));
            }
            if m.recursive_read_only {
                if !m.readonly {
                    return Err(invalid(format!("mount {}: recursive_read_only requires readonly: true", m.container_path)));
                }
                if m.propagation != pb::MountPropagation::PropagationPrivate as i32 {
                    return Err(invalid(format!("mount {}: recursive_read_only requires private mount propagation", m.container_path)));
                }
            }
            mount_recs.push(MountRec {
                container_path: m.container_path.clone(),
                readonly: true,
                propagation: m.propagation,
                recursive_read_only: m.recursive_read_only,
                image: img.image.clone(),
                image_sub_path: sub,
                ..Default::default()
            });
            continue;
        }
        if !m.image_sub_path.is_empty() {
            return Err(invalid(format!("mount {}: image_sub_path needs an image", m.container_path)));
        }
        let has_idmap = !m.uid_mappings.is_empty() || !m.gid_mappings.is_empty();
        if has_idmap {
            if !pod.userns_pod {
                return Err(invalid(format!(
                    "mount {}: id-mapped mounts require a pod user namespace",
                    m.container_path
                )));
            }
            let mu = super::pods::validate_id_mappings(&m.uid_mappings, "mount.uid_mappings")?;
            let mg = super::pods::validate_id_mappings(&m.gid_mappings, "mount.gid_mappings")?;
            if mu != pod.userns_uids || mg != pod.userns_gids {
                return Err(invalid(format!(
                    "mount {}: uid/gid mappings must match pod user namespace mappings",
                    m.container_path
                )));
            }
        }
        if m.host_path.is_empty() {
            return Err(invalid(format!("mount {}: a host path is required", m.container_path)));
        }
        if crate::daemon::gpu::is_reserved_gpu_sock_path(&m.host_path, false) {
            return Err(invalid(format!(
                "mount {}: host path {:?} is reserved for Kiri GPU passthrough; request a GPU via CDI/DRA instead",
                m.container_path, m.host_path
            )));
        }
        let prop_opt = match m.propagation {
            x if x == pb::MountPropagation::PropagationPrivate as i32 => "rprivate",
            x if x == pb::MountPropagation::PropagationHostToContainer as i32 => {
                check_host_mount_propagation(&m.host_path, false)
                    .map_err(|e| invalid(format!("mount {}: {e}", m.container_path)))?;
                if rootfs_prop != Some("rshared") {
                    rootfs_prop = Some("rslave");
                }
                "rslave"
            }
            x if x == pb::MountPropagation::PropagationBidirectional as i32 => {
                if !privileged {
                    return Err(invalid(format!(
                        "mount {}: bidirectional propagation requires a privileged container",
                        m.container_path
                    )));
                }
                check_host_mount_propagation(&m.host_path, true)
                    .map_err(|e| invalid(format!("mount {}: {e}", m.container_path)))?;
                rootfs_prop = Some("rshared");
                "rshared"
            }
            other => {
                return Err(invalid(format!("mount {}: unknown mount propagation mode {other}", m.container_path)));
            }
        };
        if m.recursive_read_only {
            if !m.readonly {
                return Err(invalid(format!("mount {}: recursive_read_only requires readonly: true", m.container_path)));
            }
            if m.propagation != pb::MountPropagation::PropagationPrivate as i32 {
                return Err(invalid(format!(
                    "mount {}: recursive_read_only requires private mount propagation",
                    m.container_path
                )));
            }
            if !super::supports_recursive_read_only() {
                return Err(invalid(format!(
                    "mount {}: recursive read-only mounts are not supported by this kernel",
                    m.container_path
                )));
            }
        }
        let ro = m.readonly;
        let mut opts = vec!["rbind", if ro { "ro" } else { "rw" }, prop_opt];
        if m.recursive_read_only {
            opts.push("rro");
        } else if ro {
            opts.push("nro");
        }
        // Privileged containers run unconfined (`spc_t`) unless explicit
        // `selinux_options` were set; skip `:Z` relabeling on privileged host
        // mounts matching containerd and CRI-O.
        if m.selinux_relabel && (!privileged || !selinux_opts.is_empty()) {
            opts.push("Z");
        }
        if has_idmap {
            opts.push("idmap");
        }
        mounts.push(json!({"destination": m.container_path, "type": "bind", "source": m.host_path, "options": opts}));
        mount_recs.push(MountRec {
            container_path: m.container_path.clone(),
            host_path: m.host_path.clone(),
            readonly: ro,
            propagation: m.propagation,
            recursive_read_only: m.recursive_read_only,
            selinux_relabel: m.selinux_relabel,
            ..Default::default()
        });
    }
    let mut devices = Vec::new();
    let mut device_specs = Vec::new();
    let clean_under = |p: &str, prefix: &str| {
        !p.is_empty()
            && p.starts_with(prefix)
            && p != prefix
            && !p.contains(['\t', '\n', '\r', '\0'])
            && !std::path::Path::new(p).components().any(|c| matches!(c, std::path::Component::ParentDir))
    };
    for d in &c.devices {
        let container_path = if d.container_path.is_empty() { d.host_path.as_str() } else { d.container_path.as_str() };
        if !clean_under(container_path, "/dev/") {
            return Err(invalid(format!("device container path {container_path:?}: must be a clean path under /dev")));
        }
        let valid_host = clean_under(&d.host_path, "/dev/") || clean_under(&d.host_path, "/var/lib/kubelet/");
        if !valid_host {
            return Err(invalid(format!(
                "device {:?}: host path must be a clean path under /dev or /var/lib/kubelet",
                d.host_path
            )));
        }
        let perms = check_device_permissions(&d.permissions)?;
        devices.push(json!({"path": container_path, "type": "c"}));
        device_specs.push((d.host_path.clone(), container_path.to_owned(), perms));
    }
    for cd in &cdi_edits.devices {
        devices.push(json!({"path": cd.container_path, "type": "c"}));
        let spec_entry = (cd.host_path.clone(), cd.container_path.clone(), cd.permissions.clone());
        if !device_specs.contains(&spec_entry) {
            device_specs.push(spec_entry);
        }
    }
    for cm in &cdi_edits.mounts {
        if cm.kind == "tmpfs" {
            mounts.push(json!({
                "destination": cm.container_path,
                "type": "tmpfs",
                "source": "tmpfs",
                "options": cm.options,
            }));
        } else {
            let mut opts: Vec<String> = cm.options.clone();
            if !opts.iter().any(|o| o == "bind" || o == "rbind") {
                opts.push("rbind".into());
            }
            let ro = opts.iter().any(|o| o == "ro" || o == "rro");
            let rro = opts.iter().any(|o| o == "rro");
            let prop = opts
                .iter()
                .rev()
                .find(|o| matches!(o.as_str(), "private" | "rprivate" | "slave" | "rslave" | "shared" | "rshared"))
                .cloned();
            if matches!(prop.as_deref(), Some("shared" | "rshared")) && !privileged {
                return Err(invalid(format!(
                    "CDI mount {}: shared propagation requires a privileged container",
                    cm.container_path
                )));
            }
            if matches!(prop.as_deref(), Some("shared" | "rshared")) {
                check_host_mount_propagation(&cm.host_path, true)
                    .map_err(|e| invalid(format!("CDI mount {}: {e}", cm.container_path)))?;
                rootfs_prop = Some("rshared");
            } else if matches!(prop.as_deref(), Some("slave" | "rslave")) {
                check_host_mount_propagation(&cm.host_path, false)
                    .map_err(|e| invalid(format!("CDI mount {}: {e}", cm.container_path)))?;
                if rootfs_prop != Some("rshared") {
                    rootfs_prop = Some("rslave");
                }
            } else if prop.is_none() {
                opts.push("rprivate".into());
            }
            if ro && !rro && !opts.iter().any(|o| o == "nro") {
                opts.push("nro".into());
            }
            let propagation = match prop.as_deref() {
                Some("shared" | "rshared") => pb::MountPropagation::PropagationBidirectional as i32,
                Some("slave" | "rslave") => pb::MountPropagation::PropagationHostToContainer as i32,
                _ => pb::MountPropagation::PropagationPrivate as i32,
            };
            mounts.push(json!({
                "destination": cm.container_path,
                "type": "bind",
                "source": cm.host_path,
                "options": opts,
            }));
            mount_recs.push(MountRec {
                container_path: cm.container_path.clone(),
                host_path: cm.host_path.clone(),
                readonly: ro,
                propagation,
                recursive_read_only: rro,
                ..Default::default()
            });
        }
    }
    let mut env_list = env(c, &image.config, &pod.hostname);
    for kv_str in &cdi_edits.env {
        if let Some((k, _)) = kv_str.split_once('=') {
            let prefix = format!("{k}=");
            if let Some(pos) = env_list.iter().position(|e| e.starts_with(&prefix)) {
                env_list[pos] = kv_str.clone();
            } else {
                env_list.push(kv_str.clone());
            }
        }
    }
    if let Some(ref vgpu) = virtual_gpu {
        for kv_str in &vgpu.env {
            if let Some((k, _)) = kv_str.split_once('=') {
                let prefix = format!("{k}=");
                if !env_list.iter().any(|e| e.starts_with(&prefix)) {
                    env_list.push(kv_str.clone());
                }
            }
        }
    }
    let mut process = json!({
        "terminal": c.tty,
        "user": {"uid": uid, "gid": gid},
        "args": args,
        "env": env_list,
        "cwd": cwd,
        "capabilities": {"bounding": caps, "effective": caps, "permitted": caps},
        "noNewPrivileges": sc.is_some_and(|s| s.no_new_privs),
    });
    if !groups.is_empty() {
        process["user"]["additionalGids"] = json!(groups);
    }
    // Always write explicit oomScoreAdj (0 when kubelet gives none) so CRI
    // containers never inherit a pod keeper's -999 score (design.md K7, 3f-2).
    process["oomScoreAdj"] = json!(res_rec.oom_score_adj.clamp(-999, 1000));
    let cg_parent = super::pods::effective_cgroup_parent(&pod.cgroup_parent)?;
    let mut res = res;
    if privileged {
        res["devices"] = json!([{"allow": true, "type": "a", "access": "rwm"}]);
    }
    let mut linux_v = json!({
        "namespaces": [{"type": "pid"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"}, {"type": "network"}],
        "cgroupsPath": format!("{cg_parent}/{id}"),
        "maskedPaths": masked,
        "readonlyPaths": readonly,
        "resources": res,
    });
    if !devices.is_empty() {
        linux_v["devices"] = json!(devices);
    }
    if !seccomp.is_null() {
        linux_v["seccomp"] = seccomp;
    }
    if let Some(rp) = rootfs_prop {
        linux_v["rootfsPropagation"] = json!(rp);
    }
    // containerd's CRI annotations, which tools read from the spec.
    let annotations = json!({
        "io.kubernetes.cri.container-type": "container",
        "io.kubernetes.cri.container-name": md.name,
        "io.kubernetes.cri.sandbox-id": pod.id,
        "io.kubernetes.cri.sandbox-name": pod.name,
        "io.kubernetes.cri.sandbox-namespace": pod.namespace,
        "io.kubernetes.cri.sandbox-uid": pod.uid,
        "io.kubernetes.cri.image-name": c.image.as_ref().map(|i| i.image.clone()).unwrap_or_default(),
    });
    let oci = json!({
        "ociVersion": "1.1.0",
        "annotations": annotations,
        "process": process,
        "root": {"path": "rootfs", "readonly": sc.is_some_and(|s| s.readonly_rootfs)},
        "mounts": mounts,
        "linux": linux_v,
    });
    if !c.log_path.is_empty() {
        validate_cri_rel_log_path(&c.log_path)?;
    }
    if !pod.log_dir.is_empty() {
        validate_cri_log_dir(&pod.log_dir)?;
    }
    let rec = CtrRec {
        id: id.to_owned(),
        pod: pod.id.clone(),
        name: md.name.clone(),
        attempt: md.attempt,
        labels: kv(&c.labels),
        annotations: kv(&c.annotations),
        image_id: image.config_digest.clone(),
        created: store::now(),
        state: CREATED,
        log_path: if pod.log_dir.is_empty() || c.log_path.is_empty() { String::new() } else { format!("{}/{}", pod.log_dir.trim_end_matches('/'), c.log_path) },
        mounts: mount_recs,
        tty: c.tty,
        stdin: c.stdin,
        stdin_once: c.stdin_once,
        user: user_s,
        uid,
        gid,
        groups,
        stop_signal: c.stop_signal,
        resources: res_rec,
        args: Vec::new(),
        pid_ns,
        ipc_pod: ns.ipc == pb::NamespaceMode::Pod as i32,
        ipc_host: ns.ipc == pb::NamespaceMode::Node as i32,
        apparmor,
        device_specs,
        supplemental_groups_strict,
        selinux_opts,
        gpu_device_requests: virtual_gpu.map(|v| v.device_requests),
        has_gpu_cdi,
        ..Default::default()
    };
    Ok(Made { oci, rec })
}

/// Checks that `host_path` sits on a mount with the propagation required by
/// CRI (`ensureShared` for Bidirectional, `ensureSharedOrSlave` for
/// HostToContainer), following containerd's `WithMounts`.
fn check_host_mount_propagation(host_path: &str, require_shared: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| format!("cannot read /proc/self/mountinfo: {e}"))?;
        let resolved = resolve_existing_mount_path(host_path);
        ensure_mount_propagation_in_mountinfo(&resolved, &mountinfo, require_shared)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = host_path;
        if require_shared {
            Err("bidirectional mount propagation is only supported on Linux hosts".into())
        } else {
            Ok(())
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn resolve_existing_mount_path(host_path: &str) -> String {
    let mut cur = std::path::Path::new(host_path);
    loop {
        if let Ok(canon) = std::fs::canonicalize(cur) {
            return canon.to_string_lossy().into_owned();
        }
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => return "/".to_owned(),
        }
    }
}

fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4].iter().all(|b| matches!(b, b'0'..=b'7'))
        {
            let v = ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Checks `/proc/self/mountinfo` optional fields for the deepest mount
/// containing `resolved_path`: `shared:` for Bidirectional (`require_shared`),
/// or `shared:`/`master:` for HostToContainer.
fn ensure_mount_propagation_in_mountinfo(resolved_path: &str, mountinfo: &str, require_shared: bool) -> Result<(), String> {
    let target = if resolved_path.len() > 1 {
        resolved_path.trim_end_matches('/')
    } else {
        resolved_path
    };
    let mut best_len = 0usize;
    let mut best_opts: Option<Vec<&str>> = None;
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() < 7 {
            continue;
        }
        let Some(sep) = fields.iter().position(|f| *f == "-") else { continue };
        let mp = unescape_mountinfo_path(fields[4]);
        let mp_norm = if mp.len() > 1 { mp.trim_end_matches('/') } else { mp.as_str() };
        let matches = mp_norm == "/"
            || target == mp_norm
            || target.strip_prefix(mp_norm).is_some_and(|rest| rest.starts_with('/'));
        if matches && mp_norm.len() >= best_len {
            best_len = mp_norm.len();
            best_opts = Some(fields[6..sep].to_vec());
        }
    }
    let Some(opts) = best_opts else {
        return Err(format!("host path {resolved_path:?} has no matching mount in mountinfo"));
    };
    let has_shared = opts.iter().any(|o| o.starts_with("shared:"));
    let has_slave = opts.iter().any(|o| o.starts_with("master:"));
    if require_shared {
        if !has_shared {
            return Err(format!("path {resolved_path:?} is mounted on a non-shared mount (requires shared propagation)"));
        }
    } else if !has_shared && !has_slave {
        return Err(format!("path {resolved_path:?} is mounted on a private mount (requires shared or slave propagation)"));
    }
    Ok(())
}

/// Validates CRI `Device.permissions`: empty defaults to `"rwm"`, otherwise
/// 1–3 unique characters from `{r, w, m}` (C1).
#[allow(clippy::result_large_err)]
fn check_device_permissions(raw: &str) -> Result<String, Status> {
    if raw.is_empty() {
        return Ok("rwm".to_owned());
    }
    let (mut r, mut w, mut m) = (false, false, false);
    for ch in raw.chars() {
        match ch {
            'r' if !r => r = true,
            'w' if !w => w = true,
            'm' if !m => m = true,
            _ => return Err(invalid(format!("device permissions {raw:?}: must be a non-empty subset of rwm"))),
        }
    }
    Ok(raw.to_owned())
}

/// Validates a CRI `ContainerConfig.log_path` (must be relative, non-empty,
/// no leading `/`, no `.` or `..` segments, no NULs; H8).
#[allow(clippy::result_large_err)]
fn validate_cri_rel_log_path(raw: &str) -> Result<(), Status> {
    if raw.starts_with('/') || raw.contains('\0') {
        return Err(invalid(format!("log_path {raw:?}: must be a relative path")));
    }
    let p = std::path::Path::new(raw);
    if p.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir | std::path::Component::RootDir)) {
        return Err(invalid(format!("log_path {raw:?}: . and .. segments are refused")));
    }
    Ok(())
}

/// Validates a CRI `PodSandboxConfig.log_directory` (absolute, no `..`, no NULs; H8).
#[allow(clippy::result_large_err)]
pub(super) fn validate_cri_log_dir(raw: &str) -> Result<(), Status> {
    if !raw.starts_with('/') || raw.contains('\0') {
        return Err(invalid(format!("log_directory {raw:?}: must be absolute")));
    }
    if std::path::Path::new(raw).components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err(invalid(format!("log_directory {raw:?}: .. segments are refused")));
    }
    Ok(())
}

/// Lexically normalizes an absolute container path (collapsing `//` and `/./`),
/// returning `None` if it contains `..`, control chars, or resolves to `/`.
fn clean_volume_path(p: &str) -> Option<String> {
    if !plain_container_path(p) || p.contains('\r') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return None,
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!("/{}", parts.join("/")))
}

/// A mount's destination: absolute, and nothing that re-shapes the guest's
/// tab-separated mount lines.
fn plain_container_path(p: &str) -> bool {
    p.starts_with('/') && !p.contains(['\t', '\n', '\r', '\0']) && p.len() <= 4096
}

fn check_sub_path(p: &str) -> Result<String, Status> {
    let p = p.trim_matches('/');
    if p.split('/').any(|c| c == "..") || p.contains([',', '\t', '\n', '\0']) || p.len() > 1024 {
        return Err(invalid(format!("image_sub_path {p:?} is not a relative path inside the image")));
    }
    Ok(p.split('/').filter(|c| !c.is_empty() && *c != ".").collect::<Vec<_>>().join("/"))
}

/// The guest's mount entries for a container's image volumes, and every
/// layer they use. The layers are sent to the guest first.
#[allow(clippy::result_large_err)]
fn image_volumes(ctx: &Ctx, mounts: &[MountRec]) -> Result<(Vec<String>, Vec<String>), Status> {
    let (mut entries, mut all) = (Vec::new(), Vec::new());
    for m in mounts.iter().filter(|m| !m.image.is_empty()) {
        ctx.engine.ensure_layers_of(&m.image_layers).map_err(tasks::engine_status)?;
        let mut flags = "image,ro".to_owned();
        if !m.image_sub_path.is_empty() {
            flags.push_str(&format!(",sub={}", m.image_sub_path));
        }
        entries.push(format!("{}\t{}\t{flags}", m.image_layers.join(","), m.container_path));
        all.extend(m.image_layers.iter().cloned());
    }
    Ok((entries, all))
}

/// The image config's VOLUME paths that no CRI mount covers. Normalizes paths
/// lexically and rejects `/`, `/proc`, `/sys`, and `/dev` (and their subpaths)
/// so an untrusted image cannot shadow hardened pseudo-filesystems or CRI RO
/// mounts (H2).
fn config_volumes(ctx: &Ctx, c: &CtrRec) -> serde_json::Map<String, Value> {
    let Ok(bytes) = ctx.engine.store.read_config(&c.image_id) else { return Default::default() };
    let Ok(cfg) = serde_json::from_slice::<Value>(&bytes) else { return Default::default() };
    filter_config_volumes(&cfg, &c.mounts)
}

fn filter_config_volumes(cfg: &Value, mounts: &[MountRec]) -> serde_json::Map<String, Value> {
    let cri_targets: Vec<String> = mounts.iter().filter_map(|m| clean_volume_path(&m.container_path)).collect();
    let mut out = serde_json::Map::new();
    for p in cfg["config"]["Volumes"].as_object().into_iter().flat_map(|m| m.keys()) {
        let Some(norm) = clean_volume_path(p) else { continue };
        if matches!(norm.as_str(), "/proc" | "/sys" | "/dev")
            || norm.starts_with("/proc/")
            || norm.starts_with("/sys/")
            || norm.starts_with("/dev/")
        {
            continue;
        }
        if !cri_targets.iter().any(|m| m == &norm) && !out.contains_key(&norm) && out.len() < 64 {
            out.insert(norm, json!({}));
        }
    }
    out
}

fn engine_key(id: &str) -> String {
    format!("{}{id}", engine::OWNED_KEY)
}

/// CreateContainer.
#[allow(clippy::result_large_err)]
pub fn create(ctx: &Ctx, r: pb::CreateContainerRequest, peer: Option<Peer>) -> Result<String, Status> {
    // Host paths go to the guest as given, the way a Docker bind source
    // does: a symbolic link is followed in the guest (under the Mac share),
    // never on the host, so CRI binds what Docker would and refuses what
    // Docker refuses.
    let config = r.config.ok_or_else(|| invalid("container config is required"))?;
    let spec = config.image.as_ref().map(|i| i.image.clone()).filter(|i| !i.is_empty()).ok_or_else(|| invalid("image is required"))?;
    let pod = {
        let recs = ctx.cri.store.lock();
        let pid = store::resolve(&recs.pods, &r.pod_sandbox_id).ok_or_else(|| Status::not_found(format!("sandbox {:?} not found", r.pod_sandbox_id)))?;
        let pod = recs.pods[pid].clone();
        if !pod.ready {
            return Err(Status::failed_precondition(format!("sandbox {} is not ready", pod.id)));
        }
        if recs.containers.len() >= store::MAX_CONTAINERS || recs.containers.values().filter(|c| c.pod == pod.id).count() >= store::MAX_PER_POD {
            return Err(Status::resource_exhausted("too many containers"));
        }
        let md = config.metadata.clone().unwrap_or_default();
        if recs.containers.values().any(|c| c.pod == pod.id && c.name == md.name && c.attempt == md.attempt) {
            return Err(Status::already_exists(format!("container name {:?} attempt {} is reserved in sandbox {}", md.name, md.attempt, pod.id)));
        }
        pod
    };
    let found = super::image::find(ctx, &spec).ok_or_else(|| Status::not_found(format!("image {spec:?} not found")))?;
    let id = engine::random_hex(32);
    let mut made = make(&id, &pod, &config, &found.image, &node_profile)?;
    for m in made.rec.mounts.iter_mut().filter(|m| !m.image.is_empty()) {
        let f = super::image::find(ctx, &m.image).ok_or_else(|| Status::not_found(format!("image volume {}: image {:?} not found", m.container_path, m.image)))?;
        let layers = crate::daemon::containerd::snapshots::image_layers(ctx, &f.image).map_err(status)?;
        if layers.is_empty() {
            return Err(invalid(format!("image volume {}: image {:?} has no layers", m.container_path, m.image)));
        }
        m.image_layers = layers.into_iter().rev().map(|(blob, _)| blob).collect();
    }
    made.rec.image = spec.clone();
    made.rec.user_image = config.image.as_ref().map(|i| i.user_specified_image.clone()).unwrap_or_default();
    made.rec.image_ref = found.names.iter().find(|n| n.contains('@')).cloned().unwrap_or_else(|| found.id.clone());
    made.rec.args = made.oci["process"]["args"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()).unwrap_or_default();
    // Lowered now, so a refused config fails here and not at start; so is
    // a seccomp profile Kiri cannot compile for the container's capabilities.
    let lowered = lower_for_create(&made.oci, &id, &found.image.name)?;
    let cdi_names_all: Vec<String> = config.cdi_devices.iter().map(|d| d.name.clone()).collect();
    let cdi_requested_all = super::cdi::collect_requested(&cdi_names_all, &config.annotations);
    crate::daemon::gpu::check_gpu_enabled_for_cdi(&cdi_requested_all).map_err(invalid)?;
    if let Some(ref reqs) = made.rec.gpu_device_requests {
        crate::daemon::gpu::resolve_request_for_host(
            &json!({"DeviceRequests": reqs}),
            lowered.spec.privileged,
        )
        .map_err(invalid)?;
    }
    host_dirs(&made.rec.mounts, peer.as_ref());

    // The snapshot: the image's chain, and a writable one on it. Under a
    // lease until the container record holds it, as containerd's CRI
    // does: a collection in between (any namespace's client can start
    // one) would take a snapshot nothing else refers to yet.
    let lease = TempLease::new(ctx, format!("cri-create-{id}"))?;
    let layers = crate::daemon::containerd::snapshots::image_layers(ctx, &found.image).map_err(status)?;
    let blobs: Vec<String> = layers.iter().map(|(blob, _)| blob.clone()).collect();
    let (passwd, group) = crate::daemon::containerd::snapshots::read_user_db(ctx, &blobs).map_err(status)?;
    let (eff_uid, eff_gid, eff_groups) = resolve_effective_user(
        &made.rec.user,
        made.rec.uid,
        made.rec.gid,
        &made.rec.groups,
        made.rec.supplemental_groups_strict,
        passwd.as_deref(),
        group.as_deref(),
    );
    made.rec.uid = eff_uid;
    made.rec.gid = eff_gid;
    made.rec.groups = eff_groups;
    let chain = crate::daemon::containerd::snapshots::unpack_chain(ctx, NS, &layers, Some(&lease.0)).map_err(status)?;
    crate::daemon::containerd::snapshots::prepare(ctx, NS, id.clone(), chain, Default::default(), false, Some(&lease.0), peer.as_ref()).map_err(status)?;
    let now = meta::now();
    // The image's labels, then the CRI's own (containerd's order); none
    // in containerd's reserved prefixes.
    let mut labels: meta::Labels = Default::default();
    let cfg = ctx.engine.store.read_config(&found.image.config_digest).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    for (k, v) in cfg.as_ref().and_then(|c| c["config"]["Labels"].as_object()).into_iter().flatten() {
        if let Some(v) = v.as_str()
            && !k.starts_with("containerd.io/")
            && !k.starts_with("io.cri-containerd.")
            && labels.len() < 128
            && k.len() + v.len() <= 4096
        {
            labels.insert(k.clone(), v.to_owned());
        }
    }
    labels.insert("io.cri-containerd.kind".into(), "container".into());
    labels.insert("io.kubernetes.pod.uid".into(), pod.uid.clone());
    labels.insert("io.kubernetes.container.name".into(), made.rec.name.clone());
    // Image volumes' layers stay stored while the container exists, as
    // containerd's gc references keep what a container names.
    for (i, m) in made.rec.mounts.iter().filter(|m| !m.image.is_empty()).enumerate() {
        for (j, d) in m.image_layers.iter().enumerate() {
            labels.insert(format!("containerd.io/gc.ref.content.iv.{i}.{j}"), d.clone());
        }
    }
    let crec = ContainerRec {
        labels,
        image: found.image.name.clone(),
        runtime: "io.containerd.runc.v2".into(),
        spec: Some(AnyRec { type_url: crate::daemon::containerd::containers::SPEC_TYPE.into(), value: serde_json::to_vec(&made.oci).unwrap_or_default() }),
        snapshotter: "overlayfs".into(),
        snapshot_key: id.clone(),
        created: now,
        updated: now,
        sandbox: pod.id.clone(),
        ..Default::default()
    };
    let put = ctx.meta.mutate(NS, |s| {
        if s.containers.contains_key(&id) {
            return Err(meta::Error::Exists(format!("container {id}: already exists")));
        }
        s.containers.insert(id.clone(), crec);
        Ok(())
    });
    if let Err(e) = put {
        let _ = crate::daemon::containerd::snapshots::remove(ctx, NS, &id);
        return Err(status(e));
    }
    let rec = made.rec;
    let stored = ctx.cri.store.mutate(|recs| {
        if !recs.pods.get(&pod.id).is_some_and(|p| p.ready) {
            return Err(Status::failed_precondition(format!("sandbox {} is not ready", pod.id)));
        }
        if recs.containers.values().any(|c| c.pod == rec.pod && c.name == rec.name && c.attempt == rec.attempt) {
            return Err(Status::already_exists(format!("container name {:?} is reserved", rec.name)));
        }
        recs.containers.insert(id.clone(), rec.clone());
        Ok(())
    });
    if let Err(e) = stored {
        drop_meta(ctx, &id, Some(&pod.id));
        return Err(e);
    }
    super::event(ctx, &id, pb::ContainerEventType::ContainerCreatedEvent);
    Ok(id)
}

/// A lease in k8s.io for one CreateContainer or PullImage, removed when
/// it ends: what the call makes is not collected before a record holds it.
pub(super) struct TempLease<'a>(pub(super) String, &'a Ctx);

impl<'a> TempLease<'a> {
    #[allow(clippy::result_large_err)]
    pub(super) fn new(ctx: &'a Ctx, name: String) -> Result<Self, Status> {
        let lease = meta::Lease { created: meta::now(), labels: Default::default(), resources: Default::default() };
        ctx.meta
            .mutate(NS, |s| {
                s.leases.insert(name.clone(), lease);
                Ok(())
            })
            .map_err(status)?;
        Ok(TempLease(name, ctx))
    }
}

impl Drop for TempLease<'_> {
    fn drop(&mut self) {
        let _ = self.1.meta.mutate(NS, |s| {
            s.leases.remove(&self.0);
            Ok(())
        });
    }
}

/// Resolves the container's effective `(uid, gid, supplemental_groups)` against
/// the image's `/etc/passwd` and `/etc/group` (KEP-3619) so `ContainerStatus`
/// reports the true primary GID and merged/strict supplementary group list.
fn resolve_effective_user(
    user_spec: &str,
    uid_hint: i64,
    gid_hint: i64,
    explicit_groups: &[i64],
    strict: bool,
    passwd_bytes: Option<&[u8]>,
    group_bytes: Option<&[u8]>,
) -> (i64, i64, Vec<i64>) {
    let parse_u32 = |s: &str| -> Option<i64> {
        if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse::<u32>().ok().filter(|&v| v < u32::MAX).map(i64::from)
        } else {
            None
        }
    };
    let passwd_text = passwd_bytes.map(|b| String::from_utf8_lossy(b)).unwrap_or_default();
    let group_text = group_bytes.map(|b| String::from_utf8_lossy(b)).unwrap_or_default();

    let (u_part, g_part) = user_spec.split_once(':').map_or((user_spec, ""), |(u, g)| (u, g));

    let mut eff_uid = uid_hint;
    let mut passwd_gid: Option<i64> = None;
    let mut username: Option<String> = None;

    if u_part.is_empty() {
        eff_uid = 0;
        for line in passwd_text.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 4 && parse_u32(f[2]) == Some(0) {
                username = Some(f[0].to_owned());
                passwd_gid = parse_u32(f[3]);
                break;
            }
        }
    } else if let Some(num_uid) = parse_u32(u_part) {
        eff_uid = num_uid;
        for line in passwd_text.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 4 && parse_u32(f[2]) == Some(num_uid) {
                username = Some(f[0].to_owned());
                passwd_gid = parse_u32(f[3]);
                break;
            }
        }
    } else {
        username = Some(u_part.to_owned());
        for line in passwd_text.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 4 && f[0] == u_part {
                if let Some(u) = parse_u32(f[2]) {
                    eff_uid = u;
                }
                passwd_gid = parse_u32(f[3]);
                break;
            }
        }
    }

    let eff_gid = if !g_part.is_empty() {
        if let Some(num_gid) = parse_u32(g_part) {
            num_gid
        } else {
            group_text
                .lines()
                .find_map(|line| {
                    let f: Vec<&str> = line.split(':').collect();
                    (f.len() >= 3 && f[0] == g_part).then(|| parse_u32(f[2])).flatten()
                })
                .unwrap_or(gid_hint)
        }
    } else {
        passwd_gid.unwrap_or(gid_hint)
    };

    let mut out = vec![eff_gid];
    for &g in explicit_groups {
        if !out.contains(&g) {
            out.push(g);
        }
    }
    if !strict
        && let Some(ref uname) = username
    {
        for line in group_text.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 4
                && f[3].split(',').any(|m| m.trim() == uname)
                && let Some(g) = parse_u32(f[2])
                && !out.contains(&g)
            {
                out.push(g);
            }
        }
    }
    (eff_uid, eff_gid, out)
}

/// Host paths of binds that do not exist are made, as directories, as
/// the client (containerd does the same).
fn host_dirs(mounts: &[MountRec], peer: Option<&Peer>) {
    let Some(peer) = peer else { return };
    if !matches!(peer.kind, crate::daemon::peer::Kind::HostOtherKernel | crate::daemon::peer::Kind::HostSameKernel) {
        return;
    }
    for m in mounts {
        let p = std::path::Path::new(&m.host_path);
        if p.is_absolute() && std::fs::symlink_metadata(p).is_err() {
            let _ = crate::daemon::containerd::taskio::as_peer(peer, || std::fs::create_dir_all(p));
        }
    }
}

fn drop_meta(ctx: &Ctx, id: &str, pod_id: Option<&str>) {
    #[cfg(target_os = "linux")]
    let snap_engine_id = if crate::node::node_mode() {
        ctx.meta.read(NS, |s| s.snapshots.get(id).map(|snap| snap.id.clone()))
    } else {
        None
    };
    let _ = ctx.meta.mutate(NS, |s| {
        s.containers.remove(id);
        Ok(())
    });
    let _ = crate::daemon::containerd::snapshots::remove(ctx, NS, id);
    #[cfg(target_os = "linux")]
    if crate::node::node_mode()
        && let (Some(pid), Some(eid)) = (pod_id, snap_engine_id)
    {
        // Piece 3o-3: send Remove{id} to the pod's keeper (never the node agent).
        ctx.keepers.remove_container_root(pid, &eid);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = pod_id;
}

#[allow(clippy::result_large_err)]
fn get(ctx: &Ctx, id: &str) -> Result<CtrRec, Status> {
    let recs = ctx.cri.store.lock();
    let k = store::resolve(&recs.containers, id).ok_or_else(|| Status::not_found(format!("container {id:?} not found")))?;
    Ok(recs.containers[k].clone())
}

/// StartContainer.
#[allow(clippy::result_large_err)]
pub fn start(ctx: &Ctx, id: &str, peer: Option<Peer>) -> Result<(), Status> {
    let c = get(ctx, id)?;
    if c.state != CREATED {
        return Err(Status::failed_precondition(format!("container {} is not in created state", c.id)));
    }
    let pod = ctx.cri.store.lock().pods.get(&c.pod).cloned().ok_or_else(|| Status::not_found("sandbox not found"))?;
    if !pod.ready || !super::pods::holder_running(ctx, &pod.id) {
        return Err(Status::failed_precondition(format!("sandbox {} is not ready", pod.id)));
    }
    let r = start_inner(ctx, &c, &pod, peer);
    let now = store::now();
    let _ = ctx.cri.store.mutate(|recs| {
        if let Some(rec) = recs.containers.get_mut(&c.id) {
            match &r {
                Ok(()) => {
                    if rec.state == CREATED {
                        rec.state = RUNNING;
                    }
                    rec.started = now;
                }
                Err(e) => {
                    rec.state = EXITED;
                    rec.started = now;
                    rec.finished = now;
                    rec.exit_code = 128;
                    rec.reason = "StartError".into();
                    rec.message = e.message().to_owned();
                }
            }
        }
        Ok(())
    });
    if r.is_ok() {
        super::event(ctx, &c.id, pb::ContainerEventType::ContainerStartedEvent);
    }
    r
}

/// Resolves the CRI log root once in Linux node mode (design.md K4, Piece 3l-1):
/// follows symlinks on the root (the parent of `pod.log_dir`, e.g. `/var/log/pods`,
/// or parent of `log_path` when `pod.log_dir` is empty), verifies/creates any
/// missing intermediate directories beneath the root without traversing symlinks,
/// and returns `(real_root, dev, ino, rel_path)` for the pod keeper to open via
/// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
#[cfg(target_os = "linux")]
#[allow(clippy::result_large_err)]
fn resolve_cri_log_target(pod_log_dir: &str, log_path: &str, peer: Option<&Peer>) -> Result<(String, u64, u64, String), Status> {
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, Path, PathBuf};

    let lp = Path::new(log_path);
    if !lp.is_absolute()
        || lp.components().any(|c| matches!(c, Component::ParentDir))
        || Path::new(pod_log_dir).components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(invalid(format!("log_path {log_path:?} must be a clean absolute path")));
    }
    let root_candidate: PathBuf = if !pod_log_dir.is_empty() {
        let pdir = Path::new(pod_log_dir);
        if let Some(parent) = pdir.parent()
            && !parent.as_os_str().is_empty()
            && lp.strip_prefix(parent).is_ok()
        {
            parent.to_path_buf()
        } else {
            lp.parent().map(Path::to_path_buf).ok_or_else(|| invalid(format!("invalid log_path {log_path:?}")))?
        }
    } else {
        lp.parent().map(Path::to_path_buf).ok_or_else(|| invalid(format!("invalid log_path {log_path:?}")))?
    };

    let rel_path = lp
        .strip_prefix(&root_candidate)
        .map_err(|_| invalid(format!("log_path {log_path:?} is not beneath log root {}", root_candidate.display())))?;
    let mut rel_parts: Vec<String> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(s) => {
                let Some(st) = s.to_str() else {
                    return Err(invalid("log_path contains non-UTF-8 component"));
                };
                if st.is_empty() || st.contains(['\t', '\n', '\0']) {
                    return Err(invalid("log_path contains invalid characters"));
                }
                rel_parts.push(st.to_owned());
            }
            _ => return Err(invalid(format!("log_path {log_path:?} contains invalid component"))),
        }
    }
    if rel_parts.is_empty() {
        return Err(invalid(format!("log_path {log_path:?} has no filename")));
    }

    // Ensure root exists (for crictl users whose log dir parent may not exist yet).
    if !root_candidate.exists()
        && let Some(p) = peer
        && matches!(p.kind, crate::daemon::peer::Kind::HostOtherKernel | crate::daemon::peer::Kind::HostSameKernel)
    {
        let _ = crate::daemon::containerd::taskio::as_peer(p, || std::fs::create_dir_all(&root_candidate));
    }
    let real_root = std::fs::canonicalize(&root_candidate)
        .map_err(|e| Status::failed_precondition(format!("resolve log root {}: {e}", root_candidate.display())))?;
    let root_md = std::fs::metadata(&real_root)
        .map_err(|e| Status::failed_precondition(format!("stat log root {}: {e}", real_root.display())))?;
    if !root_md.is_dir() {
        return Err(Status::failed_precondition(format!("log root {} is not a directory", real_root.display())));
    }
    let root_str = real_root.to_str().ok_or_else(|| invalid("log root is not UTF-8"))?.to_owned();
    if root_str.contains(['\t', '\n', '\0']) {
        return Err(invalid("log root contains invalid characters"));
    }

    // Ensure intermediate directories beneath `real_root` exist WITHOUT following
    // any symlink planted under `real_root`.
    let mut cur = real_root.clone();
    for dir_seg in &rel_parts[..rel_parts.len() - 1] {
        cur.push(dir_seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_dir() {
                    return Err(Status::permission_denied(format!(
                        "log directory component {} is not a real directory",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(p) = peer
                    && matches!(p.kind, crate::daemon::peer::Kind::HostOtherKernel | crate::daemon::peer::Kind::HostSameKernel)
                {
                    crate::daemon::containerd::taskio::as_peer(p, || std::fs::create_dir(&cur))
                        .map_err(|e| Status::failed_precondition(format!("mkdir {}: {e}", cur.display())))?;
                } else {
                    std::fs::create_dir(&cur)
                        .map_err(|e| Status::failed_precondition(format!("mkdir {}: {e}", cur.display())))?;
                }
            }
            Err(e) => return Err(Status::failed_precondition(format!("stat {}: {e}", cur.display()))),
        }
    }

    Ok((root_str, root_md.dev(), root_md.ino(), rel_parts.join("/")))
}

#[allow(clippy::result_large_err)]
fn start_inner(ctx: &Ctx, c: &CtrRec, pod: &PodRec, peer: Option<Peer>) -> Result<(), Status> {
    if (c.has_gpu_cdi || c.gpu_device_requests.is_some())
        && !crate::daemon::gpu_bridge::load_config().enabled
    {
        return Err(Status::failed_precondition(
            "GPU support is disabled in Kiri; run `kiri gpu enable` to enable it",
        ));
    }
    let opener = peer.clone().map(|peer| Opener { peer, engine: ctx.engine.clone() });
    if !c.log_path.is_empty() && opener.is_none() {
        return Err(Status::permission_denied("a log path from an unknown client"));
    }
    #[cfg(target_os = "linux")]
    let (log, keeper_cri_log) = if crate::node::node_mode() {
        let target = if !c.log_path.is_empty() {
            Some(resolve_cri_log_target(&pod.log_dir, &c.log_path, peer.as_ref())?)
        } else {
            None
        };
        (CriLog::attach_only(c.tty), target)
    } else {
        (CriLog::open(&c.log_path, opener.clone(), c.tty)?, None)
    };
    #[cfg(not(target_os = "linux"))]
    let (log, keeper_cri_log): (Arc<CriLog>, Option<(String, u64, u64, String)>) = (CriLog::open(&c.log_path, opener.clone(), c.tty)?, None);
    ctx.cri.logs.lock().unwrap_or_else(|e| e.into_inner()).insert(c.id.clone(), log.clone());
    let pid_host = c.pid_ns == "node" || (c.pid_ns == "pod" && pod.ns[1] == pb::NamespaceMode::Node as i32);
    let ipc_host = c.ipc_host || (c.ipc_pod && pod.ns[2] == pb::NamespaceMode::Node as i32);
    let pid_join = if pid_host { None } else { pid_target(ctx, c)? };
    let oci = ctx
        .meta
        .read(NS, |s| s.containers.get(&c.id).and_then(|r| crate::daemon::containerd::containers::spec_json(r).ok()))
        .ok_or_else(|| Status::not_found(format!("container {}: no spec", c.id)))?;
    let (image_mounts, volume_layers) = image_volumes(ctx, &c.mounts)?;
    let config_volumes = config_volumes(ctx, c);
    let engine = ctx.engine.clone();
    let ipc_join = !ipc_host && c.ipc_pod;
    let pod_id = pod.id.clone();
    let user = c.user.clone();
    let stop_signal = signal_number(c.stop_signal).filter(|s| *s != 0);
    let tty = c.tty;
    let apparmor = c.apparmor.clone();
    let device_specs: Vec<(String, String, String)> = if !c.device_specs.is_empty() {
        c.device_specs.clone()
    } else {
        c.device_perms.iter().map(|(p, perms)| (p.clone(), p.clone(), perms.clone())).collect()
    };
    let supplemental_groups_strict = c.supplemental_groups_strict;
    let selinux_opts = c.selinux_opts.clone();
    let gpu_device_requests = c.gpu_device_requests.clone();
    let userns_map = pod
        .userns_pod
        .then(|| super::pods::userns_map_json(&pod.userns_uids, &pod.userns_gids));
    let cg_parent = super::pods::effective_cgroup_parent(&pod.cgroup_parent)?;
    let cg_parent_saved = cg_parent.clone();
    let id = c.id.clone();
    #[cfg(target_os = "linux")]
    let (link_id, keeper_pod_id) = if crate::node::node_mode() {
        let lid = ctx
            .keepers
            .link_id(&pod.id)
            .ok_or_else(|| Status::failed_precondition(format!("sandbox {} has no active keeper", pod.id)))?;
        (lid, Some(pod.id.clone()))
    } else {
        (crate::daemon::vmlink::LinkId::AGENT, None)
    };
    #[cfg(not(target_os = "linux"))]
    let (link_id, keeper_pod_id): (crate::daemon::vmlink::LinkId, Option<String>) = (crate::daemon::vmlink::LinkId::AGENT, None);
    let own = tasks::Own {
        io: Box::new(move |eid: &str| {
            let Some(op) = opener else { return Ok(None) };
            let s: Arc<dyn crate::daemon::containerd::taskio::Sink> = log.clone();
            let targets = [None, Some(Target::Sink(SinkRef(s.clone(), kiri_proto::Stream::Stdout))), Some(Target::Sink(SinkRef(s, kiri_proto::Stream::Stderr)))];
            ProcIo::new(eid, targets, tty, op).map(Some)
        }),
        stdin: c.stdin,
        adjust: Box::new(move |spec: &mut engine::Spec| {
            apply_start_spec(spec, &oci, &user, &pod_id, ipc_join, pid_join, stop_signal);
            spec.pod_id = keeper_pod_id;
            if !spec.host_opts.is_object() {
                spec.host_opts = json!({});
            }
            spec.host_opts["CgroupParent"] = json!(cg_parent);
            if let Some((root, dev, ino, rel)) = keeper_cri_log {
                spec.host_opts["CriLog"] = json!({"root": root, "dev": dev, "ino": ino, "rel": rel});
            }
            if pid_host {
                spec.pid_mode = "host".into();
            }
            if ipc_host {
                spec.host_opts["IpcMode"] = json!("host");
            }
            spec.host_opts["SupplementalGroupsPolicy"] = json!(if supplemental_groups_strict { "strict" } else { "merge" });
            if let Some(umap) = userns_map {
                spec.host_opts["UsernsJoin"] = json!(true);
                spec.host_opts["UsernsMap"] = umap;
            }
            if !device_specs.is_empty() {
                spec.host_opts["Devices"] = json!(
                    device_specs
                        .iter()
                        .map(|(host, container, perms)| json!({"PathOnHost": host, "PathInContainer": container, "CgroupPermissions": perms}))
                        .collect::<Vec<_>>()
                );
            }
            if let Some(reqs) = gpu_device_requests {
                spec.host_opts["DeviceRequests"] = reqs;
            }
            // The image's VOLUMEs go BEFORE explicit CRI mounts and image
            // volumes (matching containerd and CRI-O) so explicit kubelet
            // read-only mounts always take precedence even through symlinks (H2).
            if !config_volumes.is_empty() {
                match crate::daemon::api::spec_mounts(&json!({"HostConfig": {}, "Volumes": config_volumes}), &engine) {
                    Ok(mut m) => {
                        m.guest.extend(std::mem::take(&mut spec.mounts));
                        spec.mounts = m.guest;
                        m.info.extend(std::mem::take(&mut spec.mount_info));
                        spec.mount_info = m.info;
                        spec.anon_volumes.extend(m.anon);
                    }
                    Err(e) => crate::diag::warn!("CRI container: image volumes not mounted", error = format!("{e:?}")),
                }
            }
            spec.mounts.extend(image_mounts);
            spec.volume_layers = volume_layers;
            // The AppArmor profile, for the start and every exec.
            if !apparmor.is_empty() {
                spec.security_opt.push(format!("apparmor={apparmor}"));
            }
            spec.security_opt.extend(selinux_opts);
        }),
        user: None,
        link_id,
    };
    if tasks::info(NS, &id, "").is_some() {
        // A task left from a failed start.
        let _ = tasks::remove(ctx, NS, &id);
    }
    tasks::create_own(ctx, NS, &id, c.tty, own, peer)?;
    // Piece 3r-1: persist the engine container's id, adjusted Spec, layers, and
    // cgroup in cri.json so a restarted daemon can rebuild Engine + tasks and
    // retain layers without touching running containers.
    if let Some(eid) = tasks::engine_id(NS, &id, "") {
        let key = format!("{}{eid}", engine::OWNED_KEY);
        if let Ok((saved_spec, saved_layers)) = ctx.engine.with(&key, |ec| (ec.spec.clone(), ec.layers.clone())) {
            let ctr_cg = crate::daemon::cgroups::container_cgroup_path(&cg_parent_saved, &eid);
            ctx.cgroups.register(&id, &ctr_cg);
            let _ = ctx.cri.store.mutate(|recs| {
                if let Some(rec) = recs.containers.get_mut(&id) {
                    rec.engine_id = eid.clone();
                    rec.engine_spec = Some(saved_spec);
                    rec.layers = saved_layers;
                    rec.cgroup = ctr_cg;
                }
                Ok(())
            });
        }
    }
    if let Err(e) = tasks::start_task(ctx, NS, &id) {
        let _ = tasks::signal(ctx, NS, &id, "", 9);
        let _ = tasks::remove(ctx, NS, &id);
        return Err(e);
    }
    Ok(())
}

/// The PID namespace a container joins: the pod's holder, a target
/// container's (strictly within the same pod, exact ID match; H4), or its own (None).
#[allow(clippy::result_large_err)]
fn pid_target(ctx: &Ctx, c: &CtrRec) -> Result<Option<String>, Status> {
    match Some(c.pid_ns.as_str()) {
        Some("pod") => Ok(Some(c.pod.clone())),
        Some(t) if t.starts_with("target:") => {
            let tid = &t["target:".len()..];
            let target = {
                let recs = ctx.cri.store.lock();
                recs.containers
                    .get(tid)
                    .filter(|cand| cand.pod == c.pod)
                    .cloned()
                    .ok_or_else(|| Status::not_found(format!("target container {tid:?} not found in pod {}", c.pod)))?
            };
            let eid = tasks::engine_id(NS, &target.id, "").filter(|_| tasks::info(NS, &target.id, "").is_some_and(|i| i.running));
            eid.map(Some).ok_or_else(|| Status::failed_precondition(format!("target container {} is not running", target.id)))
        }
        _ => Ok(None),
    }
}

/// The exit of a container's task (the exit listener).
pub fn exited(ctx: &Arc<Ctx>, id: &str, code: u32, oom: bool) {
    let now = store::now();
    let known = ctx
        .cri
        .store
        .mutate(|recs| {
            let Some(rec) = recs.containers.get_mut(id) else { return Ok(false) };
            if rec.state == EXITED {
                return Ok(false);
            }
            rec.state = EXITED;
            rec.finished = now;
            rec.exit_code = code as i32;
            rec.reason = if oom { "OOMKilled" } else if code == 0 { "Completed" } else { "Error" }.into();
            Ok(true)
        })
        .unwrap_or(false);
    if !known {
        return;
    }
    super::event(ctx, id, pb::ContainerEventType::ContainerStoppedEvent);
    // The task goes now, as containerd's CRI deletes it on exit; the
    // container (its record, snapshot and log) stays until RemoveContainer.
    let (ctx, id) = (ctx.clone(), id.to_owned());
    let _ = std::thread::Builder::new().name("kiri-cri-exit".into()).spawn(move || {
        // The output a moment to drain; a child holding it open is cut off.
        if matches!(tasks::wait_until(NS, &id, "", Instant::now() + Duration::from_secs(2)), Ok(None)) {
            tasks::cut_io(NS, &id);
            let _ = tasks::wait_until(NS, &id, "", Instant::now() + Duration::from_secs(10));
        }
        let _ = tasks::remove(&ctx, NS, &id);
        ctx.cri.logs.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    });
}

/// StopContainer: the stop signal, then SIGKILL after `timeout` seconds.
#[allow(clippy::result_large_err)]
pub fn stop(ctx: &Ctx, id: &str, timeout: i64) -> Result<(), Status> {
    let c = match get(ctx, id) {
        Ok(c) => c,
        // The CRI: a container that is not there is stopped already.
        Err(e) if e.code() == tonic::Code::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let Some(info) = tasks::info(NS, &c.id, "") else {
        // Piece 3c-2d: if the container's keeper is pending/silent so no task
        // entry is loaded yet, fall back to checked cgroup.kill on its cgroup.
        #[cfg(target_os = "linux")]
        if crate::node::node_mode() && c.state == RUNNING && !c.cgroup.is_empty() {
            if let Some(pod) = ctx.cri.store.lock().pods.get(&c.pod).cloned() {
                if let Ok(eff_parent) = super::pods::effective_cgroup_parent(&pod.cgroup_parent) {
                    let _ = crate::daemon::keepers::cgroup_kill_checked(&c.cgroup, &eff_parent);
                }
            }
        }
        return Ok(());
    };
    if !info.running && !info.created {
        return Ok(());
    }
    let sig = signal_number(c.stop_signal).filter(|s| *s != 0).unwrap_or(15);
    if timeout > 0 && info.running {
        let _ = tasks::signal(ctx, NS, &c.id, "", sig);
        let deadline = Instant::now() + Duration::from_secs(timeout.min(3600) as u64);
        if matches!(tasks::wait_until(NS, &c.id, "", deadline), Ok(Some(_)) | Err(_)) {
            settle(ctx, &c.id);
            return Ok(());
        }
    }
    let kill_res = tasks::signal(ctx, NS, &c.id, "", 9);
    let deadline = Instant::now() + Duration::from_secs(30);
    let waited = if kill_res.is_ok() {
        tasks::wait_until(NS, &c.id, "", deadline)
    } else {
        Ok(None)
    };
    match waited {
        Ok(None) => {
            // Piece 3c-2d (K6): silent-keeper fallback — write 1 to checked
            // cgroup.kill (never a bare PID); the keeper reaps when it wakes.
            #[cfg(target_os = "linux")]
            if crate::node::node_mode() && !c.cgroup.is_empty() {
                if let Some(pod) = ctx.cri.store.lock().pods.get(&c.pod).cloned()
                    && let Ok(eff_parent) = super::pods::effective_cgroup_parent(&pod.cgroup_parent)
                    && crate::daemon::keepers::cgroup_kill_checked(&c.cgroup, &eff_parent).is_ok()
                {
                    return Ok(());
                }
            }
            Err(Status::deadline_exceeded(format!("container {} did not stop", c.id)))
        }
        _ => {
            settle(ctx, &c.id);
            Ok(())
        }
    }
}

/// Waits a little for the exit listener's record of an exit seen.
fn settle(ctx: &Ctx, id: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if ctx.cri.store.lock().containers.get(id).is_none_or(|c| c.state != RUNNING) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// RemoveContainer: stops it if it runs; NotFound is success.
#[allow(clippy::result_large_err)]
pub fn remove(ctx: &Ctx, id: &str) -> Result<(), Status> {
    let c = match get(ctx, id) {
        Ok(c) => c,
        Err(e) if e.code() == tonic::Code::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if tasks::info(NS, &c.id, "").is_some() {
        stop(ctx, &c.id, 0)?;
        // The exit listener deletes the task; a never started one is ours.
        let deadline = Instant::now() + Duration::from_secs(10);
        while tasks::info(NS, &c.id, "").is_some() && Instant::now() < deadline {
            if tasks::info(NS, &c.id, "").is_some_and(|i| !i.running) {
                let _ = tasks::remove(ctx, NS, &c.id);
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        if tasks::info(NS, &c.id, "").is_some() {
            return Err(Status::deadline_exceeded(format!("container {}: its task did not go", c.id)));
        }
    }
    ctx.cri.logs.lock().unwrap_or_else(|e| e.into_inner()).remove(&c.id);
    drop_meta(ctx, &c.id, Some(&c.pod));
    ctx.cri.store.mutate(|recs| {
        recs.containers.remove(&c.id);
        Ok(())
    })?;
    super::event(ctx, &c.id, pb::ContainerEventType::ContainerDeletedEvent);
    Ok(())
}

pub fn to_pb(c: &CtrRec) -> pb::Container {
    pb::Container {
        id: c.id.clone(),
        pod_sandbox_id: c.pod.clone(),
        metadata: Some(pb::ContainerMetadata { name: c.name.clone(), attempt: c.attempt }),
        image: Some(pb::ImageSpec { image: c.image.clone(), user_specified_image: c.user_image.clone(), ..Default::default() }),
        image_ref: c.image_ref.clone(),
        image_id: c.image_id.clone(),
        state: c.state,
        created_at: c.created,
        labels: c.labels.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        annotations: c.annotations.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
    }
}

fn linux_resources(r: &Resources) -> pb::LinuxContainerResources {
    pb::LinuxContainerResources {
        cpu_period: r.cpu_period,
        cpu_quota: r.cpu_quota,
        cpu_shares: r.cpu_shares,
        memory_limit_in_bytes: r.memory,
        oom_score_adj: r.oom_score_adj,
        memory_swap_limit_in_bytes: r.memory_swap,
        unified: r.unified.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        ..Default::default()
    }
}

pub fn status_pb(c: &CtrRec) -> pb::ContainerStatus {
    pb::ContainerStatus {
        id: c.id.clone(),
        metadata: Some(pb::ContainerMetadata { name: c.name.clone(), attempt: c.attempt }),
        state: c.state,
        created_at: c.created,
        started_at: c.started,
        finished_at: c.finished,
        exit_code: c.exit_code,
        image: Some(pb::ImageSpec { image: c.image.clone(), user_specified_image: c.user_image.clone(), ..Default::default() }),
        image_ref: c.image_ref.clone(),
        image_id: c.image_id.clone(),
        reason: c.reason.clone(),
        message: c.message.clone(),
        labels: c.labels.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        annotations: c.annotations.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        mounts: c
            .mounts
            .iter()
            .map(|m| pb::Mount {
                container_path: m.container_path.clone(),
                host_path: m.host_path.clone(),
                readonly: m.readonly,
                propagation: m.propagation,
                recursive_read_only: m.recursive_read_only,
                selinux_relabel: m.selinux_relabel,
                image: (!m.image.is_empty()).then(|| pb::ImageSpec { image: m.image.clone(), ..Default::default() }),
                image_sub_path: m.image_sub_path.clone(),
                ..Default::default()
            })
            .collect(),
        log_path: c.log_path.clone(),
        resources: Some(pb::ContainerResources { linux: Some(linux_resources(&c.resources)), windows: None }),
        user: Some(pb::ContainerUser { linux: Some(pb::LinuxContainerUser { uid: c.uid, gid: c.gid, supplemental_groups: c.groups.clone() }) }),
        stop_signal: c.stop_signal,
    }
}

/// ContainerStatus.
#[allow(clippy::result_large_err)]
pub fn status_of(ctx: &Ctx, id: &str, verbose: bool) -> Result<pb::ContainerStatusResponse, Status> {
    let c = get(ctx, id)?;
    let mut info = std::collections::HashMap::new();
    if verbose {
        let t = tasks::info(NS, &c.id, "");
        let mut oci = ctx.meta.read(NS, |s| s.containers.get(&c.id).and_then(|r| crate::daemon::containerd::containers::spec_json(r).ok()));
        if let (Some(o), Some(p)) = (oci.as_mut(), super::apparmor::spec_profile(&c.apparmor)) {
            o["process"]["apparmorProfile"] = json!(p);
        }
        let v = json!({
            "sandboxID": c.pod,
            "pid": t.map_or(0, |t| t.pid),
            "removing": false,
            "snapshotKey": c.id,
            "snapshotter": "overlayfs",
            "runtimeType": "io.containerd.runc.v2",
            "config": {"metadata": {"name": c.name, "attempt": c.attempt}, "args": c.args, "tty": c.tty, "stdin": c.stdin, "log_path": c.log_path},
            "runtimeSpec": oci,
        });
        info.insert("info".to_owned(), v.to_string());
    }
    Ok(pb::ContainerStatusResponse { status: Some(status_pb(&c)), info })
}

/// ListContainers.
pub fn list(ctx: &Ctx, f: Option<pb::ContainerFilter>) -> Vec<pb::Container> {
    let recs = ctx.cri.store.lock();
    recs.containers
        .values()
        .filter(|c| {
            let Some(f) = &f else { return true };
            (f.id.is_empty() || c.id.starts_with(&f.id))
                && (f.pod_sandbox_id.is_empty() || c.pod.starts_with(&f.pod_sandbox_id))
                && f.state.as_ref().is_none_or(|s| s.state == c.state)
                && store::selects(&c.labels, &f.label_selector)
        })
        .map(to_pb)
        .collect()
}

/// The running task's engine key.
#[allow(clippy::result_large_err)]
fn running(ctx: &Ctx, id: &str) -> Result<(CtrRec, String), Status> {
    let c = get(ctx, id)?;
    let eid = tasks::engine_id(NS, &c.id, "").filter(|_| tasks::info(NS, &c.id, "").is_some_and(|i| i.running));
    let eid = eid.ok_or_else(|| Status::failed_precondition(format!("container {} is not running", c.id)))?;
    let _ = ctx;
    Ok((c, eid))
}

fn u64v(v: u64) -> Option<pb::UInt64Value> {
    Some(pb::UInt64Value { value: v })
}

/// One stats sample of a container; a stopped one has its attributes only.
pub fn stats_of(ctx: &Ctx, c: &CtrRec) -> pb::ContainerStats {
    let ts = store::now();
    let attributes = Some(pb::ContainerAttributes {
        id: c.id.clone(),
        metadata: Some(pb::ContainerMetadata { name: c.name.clone(), attempt: c.attempt }),
        labels: c.labels.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        annotations: c.annotations.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
    });
    let writable = Some(pb::FilesystemUsage {
        timestamp: ts,
        fs_id: Some(pb::FilesystemIdentifier { mountpoint: "/var/lib/kiri".into() }),
        used_bytes: u64v(0),
        inodes_used: u64v(0),
    });
    let eid = tasks::engine_id(NS, &c.id, "").filter(|_| tasks::info(NS, &c.id, "").is_some_and(|i| i.running));
    let Some(s) = eid.and_then(|e| ctx.engine.stats(&engine_key(&e)).ok()).map(|x| x.2) else {
        return pb::ContainerStats { attributes, writable_layer: writable, ..Default::default() };
    };
    let working = s.mem_current.saturating_sub(s.mem_inactive_file);
    let usage = s.cpu_usage_usec * 1000;
    // Cores in use: the change since this container's last sample.
    let nano_cores = {
        let mut cpu = ctx.cri.cpu.lock().unwrap_or_else(|e| e.into_inner());
        cpu.retain(|k, (t, _)| k == &c.id || ts - *t < 600_000_000_000);
        let prev = cpu.insert(c.id.clone(), (ts, usage));
        prev.filter(|(t, u)| ts > *t && usage >= *u).map(|(t, u)| ((usage - u) as u128 * 1_000_000_000 / (ts - t) as u128) as u64)
    };
    pb::ContainerStats {
        attributes,
        cpu: Some(pb::CpuUsage { timestamp: ts, usage_core_nano_seconds: u64v(usage), usage_nano_cores: nano_cores.map(|v| pb::UInt64Value { value: v }), psi: None }),
        memory: Some(pb::MemoryUsage {
            timestamp: ts,
            working_set_bytes: u64v(working),
            available_bytes: (s.mem_max > 0 && s.mem_max != u64::MAX).then(|| pb::UInt64Value { value: s.mem_max.saturating_sub(working) }),
            usage_bytes: u64v(s.mem_current),
            rss_bytes: u64v(working),
            page_faults: u64v(0),
            major_page_faults: u64v(0),
            psi: None,
        }),
        writable_layer: writable,
        swap: None,
        io: None,
    }
}

/// ContainerStats.
#[allow(clippy::result_large_err)]
pub fn stats(ctx: &Ctx, id: &str) -> Result<pb::ContainerStats, Status> {
    let c = get(ctx, id)?;
    Ok(stats_of(ctx, &c))
}

/// ListContainerStats.
pub fn list_stats(ctx: &Ctx, f: Option<pb::ContainerStatsFilter>) -> Vec<pb::ContainerStats> {
    let cs: Vec<CtrRec> = {
        let recs = ctx.cri.store.lock();
        recs.containers
            .values()
            .filter(|c| {
                c.state == RUNNING
                    && f.as_ref().is_none_or(|f| (f.id.is_empty() || c.id.starts_with(&f.id)) && (f.pod_sandbox_id.is_empty() || c.pod.starts_with(&f.pod_sandbox_id)) && store::selects(&c.labels, &f.label_selector))
            })
            .cloned()
            .collect()
    };
    cs.iter().map(|c| stats_of(ctx, c)).collect()
}

/// UpdateContainerResources.
#[allow(clippy::result_large_err)]
pub fn update(ctx: &Ctx, r: pb::UpdateContainerResourcesRequest) -> Result<(), Status> {
    if r.windows.is_some() {
        return Err(invalid("Kiri runs Linux containers: windows resources are not accepted"));
    }
    let c = get(ctx, &r.container_id)?;
    let Some(lr) = r.linux else { return Ok(()) };
    let (json, rec) = resources(Some(&lr))?;
    if let Some(eid) = tasks::engine_id(NS, &c.id, "") {
        let key = engine_key(&eid);
        let base = ctx.engine.with(&key, |c| c.spec.limits).map_err(|e| Status::internal(format!("{e:?}")))?;
        let limits = crate::daemon::spec::update_limits(&json, base).map_err(|e| invalid(format!("resources refused: {e}")))?;
        ctx.engine.update(&key, limits, None).map_err(|e| Status::failed_precondition(format!("{e:?}")))?;
        #[cfg(target_os = "linux")]
        if !c.cgroup.is_empty()
            && let Some(u) = json["unified"].as_object()
        {
            let cg = std::path::Path::new(&c.cgroup);
            if cg.is_dir() {
                for (k, v) in u {
                    if let Some(val) = v.as_str()
                        && crate::daemon::hostopts::is_allowed_unified(k, val)
                    {
                        let p = cg.join(k);
                        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).truncate(true).open(&p) {
                            use std::io::Write;
                            if let Err(e) = f.write_all(val.as_bytes())
                                && !matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::Unsupported)
                            {
                                return Err(Status::failed_precondition(format!("update {k}: {e}")));
                            }
                        }
                    }
                }
            }
        }
    }
    ctx.cri.store.mutate(|recs| {
        if let Some(x) = recs.containers.get_mut(&c.id) {
            x.resources = rec;
        }
        Ok(())
    })
}

/// ReopenContainerLog.
#[allow(clippy::result_large_err)]
pub fn reopen_log(ctx: &Ctx, id: &str) -> Result<(), Status> {
    let (c, eid) = running(ctx, id)?;
    #[cfg(target_os = "linux")]
    if crate::node::node_mode() {
        if c.log_path.is_empty() {
            return Err(Status::failed_precondition("the container has no log"));
        }
        let klink = ctx
            .keepers
            .link(&c.pod)
            .ok_or_else(|| Status::failed_precondition(format!("sandbox {} has no active keeper", c.pod)))?;
        return klink
            .reopen_log(&eid, Duration::from_secs(30))
            .map_err(|e| Status::internal(format!("keeper reopen log: {e}")));
    }
    let _ = eid;
    let log = ctx.cri.logs.lock().unwrap_or_else(|e| e.into_inner()).get(&c.id).cloned();
    log.ok_or_else(|| Status::failed_precondition("container is not running"))?.reopen()
}

/// The container's attach output.
#[allow(clippy::result_large_err)]
pub fn attach(ctx: &Ctx, id: &str) -> Result<(CtrRec, String, Arc<CriLog>), Status> {
    let (c, eid) = running(ctx, id)?;
    let log = ctx.cri.logs.lock().unwrap_or_else(|e| e.into_inner()).get(&c.id).cloned();
    let log = log.ok_or_else(|| Status::failed_precondition("container is not running"))?;
    Ok((c, eid, log))
}

/// An exec's output sinks.
pub struct ExecIo {
    pub out: Option<Arc<dyn crate::daemon::containerd::taskio::Sink>>,
    pub err: Option<Arc<dyn crate::daemon::containerd::taskio::Sink>>,
    pub stdin: bool,
    pub tty: bool,
}

/// Starts a process in a running container: (exec id, engine exec id).
#[allow(clippy::result_large_err)]
pub fn exec(ctx: &Ctx, id: &str, cmd: Vec<String>, io: ExecIo) -> Result<(String, String, String), Status> {
    if cmd.is_empty() {
        return Err(invalid("cmd must not be empty"));
    }
    let (c, _) = running(ctx, id)?;
    let oci = ctx
        .meta
        .read(NS, |s| s.containers.get(&c.id).and_then(|r| crate::daemon::containerd::containers::spec_json(r).ok()))
        .ok_or_else(|| Status::not_found(format!("container {}: no OCI spec metadata", c.id)))?;
    let mut process = oci["process"].clone();
    process["args"] = json!(cmd);
    process["terminal"] = json!(io.tty);
    let xid = format!("cri-{}", engine::random_hex(8));
    let peer = Peer { uid: 0, gid: 0, pid: None, kind: crate::daemon::peer::Kind::HostSameKernel };
    let opener = Opener { peer, engine: ctx.engine.clone() };
    let tty = io.tty;
    let (out, err) = (io.out, io.err);
    let own = tasks::Own {
        io: Box::new(move |eid: &str| {
            if out.is_none() && err.is_none() {
                return Ok(None);
            }
            let t = |s: Option<Arc<dyn crate::daemon::containerd::taskio::Sink>>, st| s.map(|s| Target::Sink(SinkRef(s, st)));
            ProcIo::new(eid, [None, t(out, kiri_proto::Stream::Stdout), t(err, kiri_proto::Stream::Stderr)], tty, opener).map(Some)
        }),
        stdin: io.stdin,
        adjust: Box::new(|_| {}),
        user: (!c.user.is_empty()).then(|| c.user.clone()),
        link_id: crate::daemon::vmlink::LinkId::AGENT,
    };
    tasks::exec_own(ctx, NS, &c.id, &xid, &process, io.tty, own)?;
    if let Err(e) = tasks::start_process(ctx, NS, &c.id, &xid) {
        let _ = tasks::remove_process(ctx, NS, &c.id, &xid);
        return Err(e);
    }
    let eid = tasks::engine_id(NS, &c.id, &xid).unwrap_or_default();
    Ok((c.id, xid, eid))
}

/// ExecSync: output capped at 16 MiB a stream, the timeout honoured; a
/// non-zero exit is the response's code, never an error. If `cancel` fires
/// (e.g. gRPC client disconnect or deadline), the exec process is SIGKILLed
/// and dropped so no worker thread or FD leaks (CVE-2026-53495).
#[allow(clippy::result_large_err)]
pub fn exec_sync(
    ctx: &Ctx,
    r: pb::ExecSyncRequest,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<pb::ExecSyncResponse, Status> {
    if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire)) {
        return Err(Status::cancelled("ExecSync cancelled"));
    }
    let cap = Arc::new(Capture::default());
    let io = ExecIo { out: Some(cap.clone()), err: Some(cap.clone()), stdin: false, tty: false };
    let (cid, xid, _) = exec(ctx, &r.container_id, r.cmd, io)?;
    let deadline = Instant::now() + if r.timeout > 0 { Duration::from_secs(r.timeout.min(86_400) as u64) } else { Duration::from_secs(86_400 * 365) };
    let res = tasks::wait_until_cancel(NS, &cid, &xid, deadline, cancel);
    let out = match res {
        Ok(Some((code, _))) => {
            let o = std::mem::take(&mut *cap.out.lock().unwrap_or_else(|e| e.into_inner()));
            Ok(pb::ExecSyncResponse { stdout: o.0, stderr: o.1, exit_code: code as i32 })
        }
        Ok(None) => {
            let _ = tasks::signal(ctx, NS, &cid, &xid, 9);
            Err(Status::deadline_exceeded(format!("command {:?} timed out after {}s", cid, r.timeout)))
        }
        Err(e) if e.code() == tonic::Code::Cancelled => {
            let _ = tasks::signal(ctx, NS, &cid, &xid, 9);
            Err(Status::cancelled("ExecSync cancelled"))
        }
        Err(e) => Err(e),
    };
    tasks::drop_process(ctx, NS, &cid, &xid);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_paths_cannot_reshape_the_guest_lines() {
        assert!(plain_container_path("/data"));
        assert!(!plain_container_path("/data\tx\trw"), "a tab in a CRI container path was taken");
        assert!(!plain_container_path("/a\nb"));
        assert!(!plain_container_path("/a\0"));
        assert!(!plain_container_path("rel"));
    }

    #[test]
    fn user_rejects_signed_and_overflow_numeric_ids() {
        // Valid forms still work.
        assert_eq!(user(None, "").unwrap(), (String::new(), 0, 0));
        assert_eq!(user(None, "1000:1001").unwrap(), ("1000:1001".to_owned(), 1000, 1001));
        assert_eq!(user(None, "www-data:staff").unwrap(), ("www-data:staff".to_owned(), 0, 0));
        let sc_num_name = pb::LinuxContainerSecurityContext { run_as_username: "1002".into(), ..Default::default() };
        assert_eq!(user(Some(&sc_num_name), "").unwrap(), ("1002".to_owned(), 1002, 0));

        // Signed / u32::MAX / overflow numeric IDs must fail closed rather than
        // falling back to /etc/passwd lookup (CVE-2024-40635 / CVE-2026-46680).
        for bad in ["-1", "+0", "+1000", "4294967295", "4294967296", "99999999999999999999", "1000:-1", "1000:4294967296"] {
            assert!(user(None, bad).is_err(), "image user {bad:?} must be refused");
        }
        for bad in ["-1", "+1000", "4294967295", "4294967296", "99999999999999999999"] {
            let sc = pb::LinuxContainerSecurityContext { run_as_username: bad.into(), ..Default::default() };
            assert!(user(Some(&sc), "").is_err(), "run_as_username {bad:?} must be refused");
        }
    }

    #[test]
    fn signals_are_linux_numbers() {
        assert_eq!(signal_number(pb::Signal::Sigterm as i32), Some(15));
        assert_eq!(signal_number(pb::Signal::Sigkill as i32), Some(9));
        assert_eq!(signal_number(pb::Signal::Sigusr1 as i32), Some(10));
        assert_eq!(signal_number(pb::Signal::Sigwinch as i32), Some(28));
        assert_eq!(signal_number(pb::Signal::Sigrtmin as i32), Some(34));
        assert_eq!(signal_number(pb::Signal::Sigrtmax as i32), Some(64));
        assert_eq!(signal_number(pb::Signal::RuntimeDefault as i32), Some(0));
        assert_eq!(signal_number(99), None);
    }

    #[test]
    fn caps_default_drop_add() {
        let c = capabilities(None, false).unwrap();
        assert_eq!(c.len(), 14);
        let c = capabilities(Some(&pb::Capability { add_capabilities: vec!["NET_ADMIN".into()], drop_capabilities: vec!["ALL".into()], ..Default::default() }), false).unwrap();
        assert_eq!(c, ["NET_ADMIN"]);
        assert!(capabilities(Some(&pb::Capability { add_capabilities: vec!["BOGUS".into()], ..Default::default() }), false).is_err());
        assert_eq!(capabilities(None, true).unwrap().len(), crate::daemon::api::CAPS.len());
    }

    #[test]
    fn image_volume_sub_paths() {
        assert_eq!(check_sub_path("").unwrap(), "");
        assert_eq!(check_sub_path("/etc/").unwrap(), "etc");
        assert_eq!(check_sub_path("./usr//share").unwrap(), "usr/share");
        assert!(check_sub_path("../etc").is_err());
        assert!(check_sub_path("a/../../b").is_err());
        assert!(check_sub_path("a,b").is_err());
        assert!(check_sub_path("a\tb").is_err());
    }

    #[test]
    fn users() {
        assert_eq!(user(None, "").unwrap(), (String::new(), 0, 0));
        assert_eq!(user(None, "nginx").unwrap(), ("nginx".into(), 0, 0));
        assert_eq!(user(None, "4321:4322").unwrap(), ("4321:4322".into(), 4321, 4322));
        let sc = pb::LinuxContainerSecurityContext { run_as_user: Some(pb::Int64Value { value: 1000 }), run_as_group: Some(pb::Int64Value { value: 2000 }), ..Default::default() };
        assert_eq!(user(Some(&sc), "nginx").unwrap(), ("1000:2000".into(), 1000, 2000));
        let big = pb::LinuxContainerSecurityContext { run_as_user: Some(pb::Int64Value { value: 4294967296 }), ..Default::default() };
        assert!(user(Some(&big), "").is_err());
        let group_only = pb::LinuxContainerSecurityContext { run_as_group: Some(pb::Int64Value { value: 1 }), ..Default::default() };
        assert!(user(Some(&group_only), "").is_err());
    }

    fn image() -> kiri_image::Image {
        kiri_image::Image {
            name: "x".into(),
            digest: String::new(),
            index_digest: None,
            config_digest: String::new(),
            layers: Vec::new(),
            size: 0,
            platform: String::new(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
            mirror: None,
        }
    }

    fn with_seccomp(profile: Option<pb::SecurityProfile>, legacy: &str) -> pb::ContainerConfig {
        #[allow(deprecated)]
        let sc = pb::LinuxContainerSecurityContext { seccomp: profile, seccomp_profile_path: legacy.into(), ..Default::default() };
        pb::ContainerConfig {
            metadata: Some(pb::ContainerMetadata { name: "c".into(), attempt: 0 }),
            command: vec!["/bin/true".into()],
            linux: Some(pb::LinuxContainerConfig { security_context: Some(sc), ..Default::default() }),
            ..Default::default()
        }
    }

    fn localhost(reference: &str) -> Option<pb::SecurityProfile> {
        Some(pb::SecurityProfile { profile_type: pb::security_profile::ProfileType::Localhost as i32, localhost_ref: reference.into() })
    }

    /// A loader with one file, `/k/p.json`, holding `file`.
    fn one_file(file: Value) -> impl Fn(&str) -> Result<Value, String> {
        move |r: &str| if r == "/k/p.json" { Ok(file.clone()) } else { Err(format!("seccomp profile {r:?}: no such file")) }
    }

    /// A Localhost profile the node does not have fails the create (M7),
    /// in both the field and the legacy path, and says why: never Kiri's
    /// default filter in its place.
    #[test]
    fn a_missing_localhost_profile_fails_the_create() {
        let pod = PodRec { id: "p".into(), ..Default::default() };
        let load = one_file(json!({"defaultAction": "SCMP_ACT_ERRNO"}));
        for c in [with_seccomp(localhost("/k/q.json"), ""), with_seccomp(None, "localhost//k/q.json")] {
            let e = make("c1", &pod, &c, &image(), &load).err().expect("refused");
            assert_eq!(e.code(), tonic::Code::InvalidArgument);
            assert_eq!(e.message(), "seccomp: seccomp profile \"/k/q.json\": no such file");
        }
    }

    /// The node's own loader, on a Linux host: a file that is not there is
    /// named as missing.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_nodes_missing_profile_is_named() {
        let pod = PodRec { id: "p".into(), ..Default::default() };
        let missing = "/var/lib/kubelet/seccomp/kiri-test-no-such-profile.json";
        for c in [with_seccomp(localhost(missing), ""), with_seccomp(None, &format!("localhost/{missing}"))] {
            let e = make("c1", &pod, &c, &image(), &node_profile).err().expect("refused").message().to_owned();
            assert!(e.starts_with(&format!("seccomp: seccomp profile {missing:?}: ")) && e.contains("no such file"), "{e}");
        }
    }

    /// In Kiri's VM the kubelet's files are not the engine's: a Localhost
    /// profile is refused there, never replaced by Kiri's default filter.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn a_localhost_profile_is_refused_in_the_vm() {
        let pod = PodRec { id: "p".into(), ..Default::default() };
        for c in [with_seccomp(localhost("/var/lib/kubelet/seccomp/p.json"), ""), with_seccomp(None, "localhost//var/lib/kubelet/seccomp/p.json")] {
            let e = make("c1", &pod, &c, &image(), &node_profile).err().expect("refused");
            assert_eq!(e.code(), tonic::Code::InvalidArgument);
            assert!(e.message().contains("Localhost profiles are applied on a Linux host only"), "{}", e.message());
        }
    }

    /// A `localhost_ref` is for a Localhost profile only, as in containerd.
    #[test]
    fn a_localhost_ref_with_another_type_is_refused() {
        let load = one_file(json!({"defaultAction": "SCMP_ACT_ALLOW"}));
        for t in [pb::security_profile::ProfileType::RuntimeDefault, pb::security_profile::ProfileType::Unconfined] {
            let p = pb::SecurityProfile { profile_type: t as i32, localhost_ref: "/k/p.json".into() };
            assert!(seccomp(Some(&p), "", false, &load).unwrap_err().message().contains("not Localhost"), "{t:?}");
        }
    }

    /// What create keeps and checks, and what start then gives the engine,
    /// for a container whose Localhost profile is `file`: the lowered spec
    /// adjusted by the same start path `start_inner` uses.
    fn create_then_start(file: Value) -> Result<engine::Spec, Status> {
        let pod = PodRec { id: "p".into(), ..Default::default() };
        let made = make("c1", &pod, &with_seccomp(localhost("/k/p.json"), ""), &image(), &one_file(file))?;
        let lowered = lower_for_create(&made.oci, "c1", "x")?;
        // Start reads the kept spec back, as `start_inner` does.
        let kept: Value = serde_json::from_str(&made.oci.to_string()).unwrap();
        let mut spec = lowered.spec;
        apply_start_spec(&mut spec, &kept, &made.rec.user, &pod.id, made.rec.ipc_pod, None, None);
        Ok(spec)
    }

    /// A Localhost profile goes from create to the engine at start, compiled
    /// at create: one Kiri cannot compile fails the create, and the start
    /// gives the engine the profile's own program, not Kiri's default.
    #[test]
    fn a_localhost_profile_goes_from_create_to_start() {
        use kiri_proto::run_flags::{NO_SECCOMP, PROFILE_NO_SPEC_ALLOW, READONLY_ROOTFS};
        let file = json!({"defaultAction": "SCMP_ACT_ALLOW", "syscalls": [{"names": ["sethostname"], "action": "SCMP_ACT_ERRNO"}]});
        let spec = create_then_start(file.clone()).unwrap();
        let program = spec.seccomp_program().unwrap();
        assert!(!program.is_empty(), "the profile, not Kiri's default filter");
        assert_eq!(program, crate::daemon::seccomp::compile(&file.to_string(), crate::daemon::api::profile_caps(spec.caps, spec.privileged)).unwrap());
        // Without SPEC_ALLOW in its flags it is installed without it, on
        // the run and each exec (exec passes `security_flags() & !READONLY_ROOTFS`).
        assert_eq!(spec.security_flags() & (PROFILE_NO_SPEC_ALLOW | NO_SECCOMP), PROFILE_NO_SPEC_ALLOW);
        assert_eq!((spec.security_flags() & !READONLY_ROOTFS) & (PROFILE_NO_SPEC_ALLOW | NO_SECCOMP), PROFILE_NO_SPEC_ALLOW, "exec flags");
        let mut listed = file.clone();
        listed["flags"] = json!(["SECCOMP_FILTER_FLAG_SPEC_ALLOW"]);
        let listed_spec = create_then_start(listed).unwrap();
        assert_eq!(listed_spec.security_flags() & PROFILE_NO_SPEC_ALLOW, 0);
        assert_eq!((listed_spec.security_flags() & !READONLY_ROOTFS) & PROFILE_NO_SPEC_ALLOW, 0, "exec flags");

        // One Kiri cannot compile fails the create.
        let e = create_then_start(json!({"defaultAction": "SCMP_ACT_NOPE"})).unwrap_err();
        assert!(e.message().starts_with("seccomp: ") && e.message().contains("SCMP_ACT_NOPE"), "{}", e.message());
        // Malformed rules fail it too: neither unconfined nor the default.
        for syscalls in [json!({}), json!("x")] {
            let e = create_then_start(json!({"defaultAction": "SCMP_ACT_ALLOW", "syscalls": syscalls})).unwrap_err();
            assert!(e.message().starts_with("seccomp: invalid seccomp profile"), "{syscalls}: {}", e.message());
        }
        // One that allows every call is Unconfined: the engine's
        // seccomp=unconfined, only the host boundary.
        let spec = create_then_start(json!({"defaultAction": "SCMP_ACT_ALLOW", "syscalls": []})).unwrap();
        assert!(spec.seccomp_program().unwrap().is_empty());
        assert_ne!(spec.security_flags() & NO_SECCOMP, 0);
        // RuntimeDefault: Kiri's filter, nothing of the CRI's own.
        let pod = PodRec { id: "p".into(), ..Default::default() };
        let made = make("c1", &pod, &with_seccomp(None, ""), &image(), &one_file(Value::Null)).unwrap();
        let mut rt = lower_for_create(&made.oci, "c1", "x").unwrap().spec;
        apply_start_spec(&mut rt, &made.oci, &made.rec.user, &pod.id, made.rec.ipc_pod, None, None);
        assert!(rt.seccomp_program().unwrap().is_empty());
        assert_eq!(rt.security_flags() & (PROFILE_NO_SPEC_ALLOW | NO_SECCOMP), 0);
        // Privileged reads no profile, as in containerd.
        let load = one_file(file);
        assert_eq!(seccomp(localhost("/k/q.json").as_ref(), "", true, &load).unwrap(), Value::Null);
        assert_eq!(seccomp(None, "localhost//k/p.json", false, &load).unwrap()["syscalls"][0]["names"][0], "sethostname");
    }

    /// A symlinked host path reaches the guest as the link, as a Docker
    /// bind source does (gate 5): never the target the link names on the host.
    #[cfg(unix)]
    #[test]
    fn symlinked_host_path_is_not_resolved_on_the_host() {
        let dir = std::env::temp_dir().join(format!("kiri-cri-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("target")).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(dir.join("target"), &link).unwrap();
        let link = link.to_str().unwrap().to_owned();
        let image = image();
        let c = pb::ContainerConfig {
            metadata: Some(pb::ContainerMetadata { name: "c".into(), attempt: 0 }),
            command: vec!["/bin/true".into()],
            mounts: vec![pb::Mount { container_path: "/host".into(), host_path: link.clone(), ..Default::default() }],
            ..Default::default()
        };
        let pod = PodRec { id: "p".into(), ..Default::default() };
        let made = make("c1", &pod, &c, &image, &node_profile).unwrap();
        assert_eq!(made.rec.mounts[0].host_path, link);
        let l = crate::daemon::spec::lower(&made.oci, engine::Owner { namespace: NS.into(), id: "c1".into() }, "x").unwrap();
        let binds = crate::daemon::spec::mounts_body(&l.mounts)["HostConfig"]["Mounts"].clone();
        assert!(binds.as_array().unwrap().iter().any(|m| m["Source"] == link.as_str() && m["Target"] == "/host"), "{binds}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn command_rules() {
        let img = kiri_image::RunConfig { entrypoint: vec!["/ep".into()], cmd: vec!["c".into()], ..Default::default() };
        let mut c = pb::ContainerConfig::default();
        assert_eq!(argv(&c, &img), ["/ep", "c"]);
        c.args = vec!["a".into()];
        assert_eq!(argv(&c, &img), ["/ep", "a"]);
        c.command = vec!["/x".into()];
        assert_eq!(argv(&c, &img), ["/x", "a"]);
    }

    #[test]
    fn host_pid_and_host_ipc_require_matching_pod_namespace() {
        let image = kiri_image::Image {
            name: "x".into(),
            digest: String::new(),
            index_digest: None,
            config_digest: String::new(),
            layers: Vec::new(),
            size: 0,
            platform: String::new(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
            mirror: None,
        };
        let node = pb::NamespaceMode::Node as i32;
        let pod_mode = pb::NamespaceMode::Pod as i32;
        let ctr_cfg = |pid: i32, ipc: i32| pb::ContainerConfig {
            metadata: Some(pb::ContainerMetadata { name: "c".into(), attempt: 0 }),
            command: vec!["/bin/true".into()],
            linux: Some(pb::LinuxContainerConfig {
                security_context: Some(pb::LinuxContainerSecurityContext {
                    namespace_options: Some(pb::NamespaceOption { pid, ipc, ..Default::default() }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let no_lh = |_: &str| Err("unused".into());
        let host_pod = PodRec { id: "p".into(), ns: [pod_mode, node, node], ..Default::default() };
        let made = make("c1", &host_pod, &ctr_cfg(node, node), &image, &no_lh).unwrap();
        assert_eq!(made.rec.pid_ns, "node");
        assert!(made.rec.ipc_host);
        assert!(!made.rec.ipc_pod);

        let isolated_pod = PodRec { id: "p".into(), ns: [pod_mode, pod_mode, pod_mode], ..Default::default() };
        assert!(make("c2", &isolated_pod, &ctr_cfg(node, pod_mode), &image, &no_lh).is_err());
        assert!(make("c3", &isolated_pod, &ctr_cfg(pod_mode, node), &image, &no_lh).is_err());
    }

    #[test]
    fn mount_propagation_mountinfo_checks_and_privileged_gate() {
        let mi = "20 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
                  30 20 8:2 / /mnt/slave rw,relatime master:2 - ext4 /dev/sdb1 rw\n\
                  40 20 8:3 / /mnt/priv rw,relatime - ext4 /dev/sdc1 rw\n\
                  50 20 8:4 / /mnt/with\\040space rw,relatime shared:9 - tmpfs tmpfs rw\n";

        // Shared mount satisfies both Bidirectional and HostToContainer.
        assert!(ensure_mount_propagation_in_mountinfo("/var/lib/kubelet", mi, true).is_ok());
        assert!(ensure_mount_propagation_in_mountinfo("/var/lib/kubelet", mi, false).is_ok());
        assert!(ensure_mount_propagation_in_mountinfo("/mnt/with space/sub", mi, true).is_ok());

        // Slave mount satisfies HostToContainer only, not Bidirectional.
        assert!(ensure_mount_propagation_in_mountinfo("/mnt/slave/data", mi, false).is_ok());
        assert!(ensure_mount_propagation_in_mountinfo("/mnt/slave/data", mi, true).is_err());

        // Private mount satisfies neither.
        assert!(ensure_mount_propagation_in_mountinfo("/mnt/priv/data", mi, false).is_err());
        assert!(ensure_mount_propagation_in_mountinfo("/mnt/priv/data", mi, true).is_err());

        // Non-privileged Bidirectional mount is always refused in make().
        let image = kiri_image::Image {
            name: "test:latest".into(),
            digest: "sha256:00".into(),
            index_digest: None,
            config_digest: "sha256:11".into(),
            layers: Vec::new(),
            size: 0,
            platform: String::new(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
            mirror: None,
        };
        let pod = PodRec { id: "p".into(), ..Default::default() };
        let no_lh = |_: &str| Err("unused".into());
        let unpriv_bidir = pb::ContainerConfig {
            metadata: Some(pb::ContainerMetadata { name: "c".into(), attempt: 0 }),
            command: vec!["/bin/true".into()],
            mounts: vec![pb::Mount {
                container_path: "/mnt".into(),
                host_path: "/tmp".into(),
                propagation: pb::MountPropagation::PropagationBidirectional as i32,
                ..Default::default()
            }],
            ..Default::default()
        };
        let Err(err) = make("c1", &pod, &unpriv_bidir, &image, &no_lh) else {
            panic!("expected non-privileged bidirectional mount to fail");
        };
        assert!(err.message().contains("privileged"), "unexpected error: {err}");

        // HostToContainer sets rslave on mount options and linux.rootfsPropagation.
        let slave_cfg = pb::ContainerConfig {
            metadata: Some(pb::ContainerMetadata { name: "c".into(), attempt: 0 }),
            command: vec!["/bin/true".into()],
            mounts: vec![pb::Mount {
                container_path: "/mnt".into(),
                host_path: "/tmp".into(),
                propagation: pb::MountPropagation::PropagationHostToContainer as i32,
                ..Default::default()
            }],
            ..Default::default()
        };
        if cfg!(not(target_os = "linux")) || ensure_mount_propagation_in_mountinfo(&resolve_existing_mount_path("/tmp"), &std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default(), false).is_ok() {
            let made = make("c2", &pod, &slave_cfg, &image, &no_lh).unwrap();
            assert_eq!(made.oci["linux"]["rootfsPropagation"], json!("rslave"));
            let opts = made.oci["mounts"][0]["options"].as_array().unwrap();
            assert!(opts.iter().any(|o| o == "rslave"), "{opts:?}");
        }
    }

    #[test]
    fn security_audit_cri_container_regressions() {
        let mut image = kiri_image::Image {
            name: "test:latest".into(),
            digest: "sha256:00".into(),
            index_digest: None,
            config_digest: "sha256:11".into(),
            layers: Vec::new(),
            size: 0,
            platform: String::new(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
            mirror: None,
        };
        let pod = PodRec { id: "p".into(), log_dir: "/var/log/pods/ns_p_uid".into(), ..Default::default() };
        let no_lh = |_: &str| Err("unused".into());
        let base_cfg = || pb::ContainerConfig {
            metadata: Some(pb::ContainerMetadata { name: "c".into(), attempt: 0 }),
            command: vec!["/bin/true".into()],
            ..Default::default()
        };

        // C1: unprivileged device path / permission validation.
        for (hp, cp, perms) in [
            ("/dev/", "/dev/x", "rwm"),
            ("/etc/passwd", "/dev/x", "r"),
            ("/dev/../etc/shadow", "/dev/x", "r"),
            ("/var/lib/kubelet/", "/dev/x", "rw"),
            ("/var/lib/kubelet/../dev/sda", "/dev/x", "rw"),
            ("/dev/null", "/etc/x", "r"),
            ("/dev/null", "/dev/x", "rwmx"),
            ("/dev/null", "/dev/x", "rr"),
        ] {
            let mut cfg = base_cfg();
            cfg.devices = vec![pb::Device {
                container_path: cp.into(),
                host_path: hp.into(),
                permissions: perms.into(),
            }];
            assert!(make("c1", &pod, &cfg, &image, &no_lh).is_err(), "device {hp}->{cp} {perms} must be rejected");
        }
        let mut ok_dev = base_cfg();
        ok_dev.devices = vec![pb::Device {
            container_path: "/dev/null".into(),
            host_path: "/dev/null".into(),
            permissions: "rw".into(),
        }];
        let made = make("c_dev", &pod, &ok_dev, &image, &no_lh).unwrap();
        assert_eq!(made.rec.device_specs, vec![("/dev/null".into(), "/dev/null".into(), "rw".into())]);

        // H2: image VOLUME cannot target /, /proc, /sys, /dev, or shadow CRI mounts
        // even with unnormalized paths like //mnt/ro or /mnt/./ro.
        let img_cfg = json!({
            "config": {
                "Volumes": {
                    "/": {},
                    "/proc": {},
                    "/sys/fs": {},
                    "/dev/shm": {},
                    "/../etc": {},
                    "//mnt/ro": {},
                    "/mnt/./ro": {},
                    "/data/": {}
                }
            }
        });
        let cri_mounts = vec![MountRec {
            container_path: "/mnt/ro".into(),
            host_path: "/tmp".into(),
            readonly: true,
            ..Default::default()
        }];
        let vols = filter_config_volumes(&img_cfg, &cri_mounts);
        let keys: Vec<&str> = vols.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["/data"], "unexpected filtered image volumes: {keys:?}");

        // H5: SELinux options are recorded on CtrRec.
        let mut cfg_se = base_cfg();
        cfg_se.linux = Some(pb::LinuxContainerConfig {
            security_context: Some(pb::LinuxContainerSecurityContext {
                selinux_options: Some(pb::SeLinuxOption {
                    user: "system_u".into(),
                    role: "system_r".into(),
                    r#type: "container_t".into(),
                    level: "s0:c1,c2".into(),
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        let made = make("c_se", &pod, &cfg_se, &image, &no_lh).unwrap();
        assert!(made.rec.selinux_opts.contains(&"label=type:container_t".to_owned()));
        assert!(made.rec.selinux_opts.contains(&"label=level:s0:c1,c2".to_owned()));

        // Strict SELinux field syntax rejects injection chars (colons, quotes, commas).
        for bad_se in [
            pb::SeLinuxOption { user: "system_u:extra".into(), ..Default::default() },
            pb::SeLinuxOption { r#type: "container_t,ro".into(), ..Default::default() },
            pb::SeLinuxOption { level: "s0\",ro".into(), ..Default::default() },
        ] {
            let mut cfg_bad_se = base_cfg();
            cfg_bad_se.linux = Some(pb::LinuxContainerConfig {
                security_context: Some(pb::LinuxContainerSecurityContext {
                    selinux_options: Some(bad_se),
                    ..Default::default()
                }),
                ..Default::default()
            });
            assert!(make("c_bad_se", &pod, &cfg_bad_se, &image, &no_lh).is_err());
        }

        // Privileged container without explicit selinux_options skips `:Z` relabeling.
        let mut cfg_priv_relabel = base_cfg();
        cfg_priv_relabel.mounts = vec![pb::Mount {
            container_path: "/hostvar".into(),
            host_path: "/var".into(),
            selinux_relabel: true,
            ..Default::default()
        }];
        cfg_priv_relabel.linux = Some(pb::LinuxContainerConfig {
            security_context: Some(pb::LinuxContainerSecurityContext {
                privileged: true,
                ..Default::default()
            }),
            ..Default::default()
        });
        let made_pr = make("c_pr", &pod, &cfg_priv_relabel, &image, &no_lh).unwrap();
        let pr_opts = made_pr.oci["mounts"][0]["options"].as_array().unwrap();
        assert!(!pr_opts.iter().any(|o| o == "Z"), "privileged without selinux_options must not emit Z: {pr_opts:?}");

        // H6: privileged container emits allow-all device cgroup rule.
        let mut cfg_priv = base_cfg();
        cfg_priv.linux = Some(pb::LinuxContainerConfig {
            security_context: Some(pb::LinuxContainerSecurityContext { privileged: true, ..Default::default() }),
            ..Default::default()
        });
        let made = make("c_priv", &pod, &cfg_priv, &image, &no_lh).unwrap();
        assert_eq!(made.oci["linux"]["resources"]["devices"], json!([{"allow": true, "type": "a", "access": "rwm"}]));

        // H8: log_path traversal is refused.
        for bad_log in ["../escape.log", "/etc/passwd", "a/../../b.log"] {
            let mut cfg_log = base_cfg();
            cfg_log.log_path = bad_log.into();
            assert!(make("c_log", &pod, &cfg_log, &image, &no_lh).is_err(), "log_path {bad_log:?} must fail");
        }

        // M4: run_as_username injection and image USER :nogroup handling.
        for bad_user in ["root:0", "a b", "root\n"] {
            let mut cfg_u = base_cfg();
            cfg_u.linux = Some(pb::LinuxContainerConfig {
                security_context: Some(pb::LinuxContainerSecurityContext {
                    run_as_username: bad_user.into(),
                    ..Default::default()
                }),
                ..Default::default()
            });
            assert!(make("c_u", &pod, &cfg_u, &image, &no_lh).is_err(), "username {bad_user:?} must fail");
        }
        let mut cfg_both = base_cfg();
        cfg_both.linux = Some(pb::LinuxContainerConfig {
            security_context: Some(pb::LinuxContainerSecurityContext {
                run_as_user: Some(pb::Int64Value { value: 1000 }),
                run_as_username: "nobody".into(),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(make("c_both", &pod, &cfg_both, &image, &no_lh).is_err());
        image.config.user = ":nogroup".into();
        let made = make("c_grp", &pod, &base_cfg(), &image, &no_lh).unwrap();
        assert_eq!(made.rec.user, "0:nogroup");
        image.config.user.clear();

        // Recursive read-only mounts: valid only with readonly + PropagationPrivate.
        let mut cfg_rro = base_cfg();
        cfg_rro.mounts = vec![pb::Mount {
            container_path: "/mnt".into(),
            host_path: "/tmp".into(),
            readonly: true,
            recursive_read_only: true,
            selinux_relabel: true,
            ..Default::default()
        }];
        let made_rro = make("c_rro", &pod, &cfg_rro, &image, &no_lh).unwrap();
        assert!(made_rro.rec.mounts[0].recursive_read_only);
        assert!(made_rro.rec.mounts[0].selinux_relabel);
        let m_opts = made_rro.oci["mounts"][0]["options"].as_array().unwrap();
        assert!(m_opts.iter().any(|o| o == "rro"), "expected rro in {m_opts:?}");
        assert!(m_opts.iter().any(|o| o == "Z"), "expected Z in {m_opts:?}");
        assert!(!m_opts.iter().any(|o| o == "nro"), "rro must not emit nro: {m_opts:?}");

        // Invalid recursive_read_only combinations are refused.
        let mut cfg_rro_rw = base_cfg();
        cfg_rro_rw.mounts = vec![pb::Mount {
            container_path: "/mnt".into(),
            host_path: "/tmp".into(),
            readonly: false,
            recursive_read_only: true,
            ..Default::default()
        }];
        assert!(make("c_rro_rw", &pod, &cfg_rro_rw, &image, &no_lh).is_err());

        let mut cfg_rro_prop = base_cfg();
        cfg_rro_prop.mounts = vec![pb::Mount {
            container_path: "/mnt".into(),
            host_path: "/tmp".into(),
            readonly: true,
            recursive_read_only: true,
            propagation: pb::MountPropagation::PropagationHostToContainer as i32,
            ..Default::default()
        }];
        assert!(make("c_rro_prop", &pod, &cfg_rro_prop, &image, &no_lh).is_err());

        // SupplementalGroupsPolicy: Strict and Merge accepted; unknown enum refused.
        let mut cfg_sg = base_cfg();
        cfg_sg.linux = Some(pb::LinuxContainerConfig {
            security_context: Some(pb::LinuxContainerSecurityContext {
                supplemental_groups_policy: pb::SupplementalGroupsPolicy::Strict as i32,
                ..Default::default()
            }),
            ..Default::default()
        });
        let made_sg = make("c_sg", &pod, &cfg_sg, &image, &no_lh).unwrap();
        assert!(made_sg.rec.supplemental_groups_strict);
        let mut cfg_sg_bad = base_cfg();
        cfg_sg_bad.linux = Some(pb::LinuxContainerConfig {
            security_context: Some(pb::LinuxContainerSecurityContext {
                supplemental_groups_policy: 99,
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(make("c_sg_bad", &pod, &cfg_sg_bad, &image, &no_lh).is_err());

        // runAsGroup without runAsUser or runAsUsername is rejected per CRI spec.
        let mut cfg_rag = base_cfg();
        cfg_rag.linux = Some(pb::LinuxContainerConfig {
            security_context: Some(pb::LinuxContainerSecurityContext {
                run_as_group: Some(pb::Int64Value { value: 2000 }),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(make("c_rag0", &pod, &cfg_rag, &image, &no_lh).is_err());

        // Effective ContainerUser resolution for KEP-3619 SupplementalGroupsPolicy (Merge vs Strict).
        let passwd = b"root:x:0:0:root:/root:/bin/sh\nguest:x:1000:1000::/home/guest:/bin/sh\n";
        let group = b"root:x:0:root\nguest:x:1000:\nextra:x:50000:guest\n";
        assert_eq!(
            resolve_effective_user("1000", 1000, 0, &[1234], false, Some(passwd), Some(group)),
            (1000, 1000, vec![1000, 1234, 50000])
        );
        assert_eq!(
            resolve_effective_user("1000", 1000, 0, &[1234], true, Some(passwd), Some(group)),
            (1000, 1000, vec![1000, 1234])
        );
        assert_eq!(
            resolve_effective_user("guest:2000", 0, 2000, &[], false, Some(passwd), Some(group)),
            (1000, 2000, vec![2000, 50000])
        );
        assert_eq!(
            resolve_effective_user("guest:2000", 0, 2000, &[], true, Some(passwd), Some(group)),
            (1000, 2000, vec![2000])
        );

        // Renamed devices and CSI raw block volumes under /var/lib/kubelet/.
        let mut cfg_dev = base_cfg();
        cfg_dev.devices = vec![
            pb::Device {
                host_path: "/dev/null".into(),
                container_path: "/dev/my-null".into(),
                permissions: "r".into(),
            },
            pb::Device {
                host_path: "/var/lib/kubelet/plugins/kubernetes.io/csi/volumeDevices/publish/pvc-1/pod-1".into(),
                container_path: "/dev/xvda".into(),
                permissions: "rw".into(),
            },
        ];
        let made_dev = make("c_dev", &pod, &cfg_dev, &image, &no_lh).unwrap();
        assert_eq!(made_dev.rec.device_specs.len(), 2);
        assert_eq!(made_dev.rec.device_specs[0], ("/dev/null".into(), "/dev/my-null".into(), "r".into()));
        assert_eq!(
            made_dev.rec.device_specs[1],
            ("/var/lib/kubelet/plugins/kubernetes.io/csi/volumeDevices/publish/pvc-1/pod-1".into(), "/dev/xvda".into(), "rw".into())
        );
        // Arbitrary host paths outside /dev and /var/lib/kubelet are still rejected.
        let mut cfg_dev_bad = base_cfg();
        cfg_dev_bad.devices = vec![pb::Device {
            host_path: "/etc/shadow".into(),
            container_path: "/dev/x".into(),
            permissions: "r".into(),
        }];
        assert!(make("c_dev_bad", &pod, &cfg_dev_bad, &image, &no_lh).is_err());

        // cpuset_cpus, cpuset_mems, and hugepage_limits flow through unified resources.
        let mut cfg_hp = base_cfg();
        cfg_hp.linux = Some(pb::LinuxContainerConfig {
            resources: Some(pb::LinuxContainerResources {
                cpuset_cpus: "0,2-3".into(),
                cpuset_mems: "0".into(),
                hugepage_limits: vec![pb::HugepageLimit { page_size: "2MB".into(), limit: 2 << 20 }],
                ..Default::default()
            }),
            ..Default::default()
        });
        let made_hp = make("c_hp", &pod, &cfg_hp, &image, &no_lh).unwrap();
        assert_eq!(made_hp.oci["linux"]["resources"]["unified"]["cpuset.cpus"], json!("0,2-3"));
        assert_eq!(made_hp.oci["linux"]["resources"]["unified"]["cpuset.mems"], json!("0"));
        assert_eq!(made_hp.oci["linux"]["resources"]["unified"]["hugetlb.2MB.max"], json!((2u64 << 20).to_string()));
        assert!(lower_for_create(&made_hp.oci, "c_hp", "alpine").is_ok());

        // Invalid cpuset and hugepage sizes are refused.
        for bad_cpu in ["3-1", "0,abc", "0-"] {
            let mut cfg_bad = base_cfg();
            cfg_bad.linux = Some(pb::LinuxContainerConfig {
                resources: Some(pb::LinuxContainerResources { cpuset_cpus: bad_cpu.into(), ..Default::default() }),
                ..Default::default()
            });
            assert!(make("c_bad_cpu", &pod, &cfg_bad, &image, &no_lh).is_err(), "{bad_cpu:?}");
        }
        for bad_ps in ["", "2Mi", "0MB", "../2MB"] {
            let mut cfg_bad = base_cfg();
            cfg_bad.linux = Some(pb::LinuxContainerConfig {
                resources: Some(pb::LinuxContainerResources {
                    hugepage_limits: vec![pb::HugepageLimit { page_size: bad_ps.into(), limit: 0 }],
                    ..Default::default()
                }),
                ..Default::default()
            });
            assert!(make("c_bad_ps", &pod, &cfg_bad, &image, &no_lh).is_err(), "{bad_ps:?}");
        }

        // Kubelet sends limit == 0 on every pod when /sys/kernel/mm/hugepages exists
        // with 0 allocated hugepages; accepted cleanly.
        let mut cfg_hp0 = base_cfg();
        cfg_hp0.linux = Some(pb::LinuxContainerConfig {
            resources: Some(pb::LinuxContainerResources {
                hugepage_limits: vec![pb::HugepageLimit { page_size: "2MB".into(), limit: 0 }],
                ..Default::default()
            }),
            ..Default::default()
        });
        let made_hp0 = make("c_hp0", &pod, &cfg_hp0, &image, &no_lh);
        assert!(made_hp0.is_ok());

        // User namespaces (`hostUsers: false`): matching POD userns and ID-mapped mounts.
        let userns_pod = PodRec {
            id: "pod-userns".into(),
            userns_pod: true,
            userns_uids: vec![store::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
            userns_gids: vec![store::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
            ..Default::default()
        };
        let mut cfg_un = base_cfg();
        cfg_un.mounts.push(pb::Mount {
            container_path: "/data".into(),
            host_path: "/var/lib/kubelet/pods/p1/volumes/v1".into(),
            readonly: false,
            uid_mappings: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
            gid_mappings: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
            ..Default::default()
        });
        cfg_un.linux = Some(pb::LinuxContainerConfig {
            security_context: Some(pb::LinuxContainerSecurityContext {
                namespace_options: Some(pb::NamespaceOption {
                    userns_options: Some(pb::UserNamespace {
                        mode: pb::NamespaceMode::Pod as i32,
                        uids: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
                        gids: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        let made_un = make("c_un", &userns_pod, &cfg_un, &image, &no_lh).unwrap();
        let data_mount = made_un.oci["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["destination"] == "/data")
            .unwrap();
        assert!(data_mount["options"].as_array().unwrap().contains(&json!("idmap")));
        let lowered_un = lower_for_create(&made_un.oci, "c_un", "alpine").unwrap();
        assert!(lowered_un.mounts.iter().any(|m| m["Target"] == "/data" && m["BindOptions"]["IdMap"] == true));

        // Privileged container inside a userns pod is refused.
        let mut cfg_un_priv = cfg_un.clone();
        cfg_un_priv.linux.as_mut().unwrap().security_context.as_mut().unwrap().privileged = true;
        assert!(make("c_un_priv", &userns_pod, &cfg_un_priv, &image, &no_lh).is_err());

        // Mismatched container userns mapping vs pod userns is refused.
        let mut cfg_un_mismatch = cfg_un.clone();
        cfg_un_mismatch.linux.as_mut().unwrap().security_context.as_mut().unwrap().namespace_options.as_mut().unwrap().userns_options.as_mut().unwrap().uids[0].host_id = 131072;
        assert!(make("c_un_mismatch", &userns_pod, &cfg_un_mismatch, &image, &no_lh).is_err());

        // Mount ID mapping that differs from the pod's userns mapping is refused.
        let mut cfg_un_bad_mnt = cfg_un.clone();
        cfg_un_bad_mnt.mounts[0].uid_mappings[0].host_id = 131072;
        assert!(make("c_un_bad_mnt", &userns_pod, &cfg_un_bad_mnt, &image, &no_lh).is_err());

        // Mount ID mapping on a non-userns pod is refused.
        let mut cfg_non_un_mnt = base_cfg();
        cfg_non_un_mnt.mounts.push(pb::Mount {
            container_path: "/data".into(),
            host_path: "/tmp/x".into(),
            uid_mappings: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
            gid_mappings: vec![pb::IdMapping { container_id: 0, host_id: 65536, length: 65536 }],
            ..Default::default()
        });
        assert!(make("c_non_un_mnt", &pod, &cfg_non_un_mnt, &image, &no_lh).is_err());

        // CDI (`cdi_devices`) injects env, deviceNodes, mounts, and additionalGids.
        let cdi_dir = std::env::temp_dir().join(format!("kiri-cri-cdi-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cdi_dir);
        std::fs::create_dir_all(&cdi_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cdi_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let spec_path = cdi_dir.join("gpu.json");
        std::fs::write(
            &spec_path,
            r#"{
                "cdiVersion": "0.6.0",
                "kind": "vendor.com/gpu",
                "containerEdits": {
                    "env": ["CDI_GLOBAL=1"],
                    "additionalGids": [44]
                },
                "devices": [{
                    "name": "gpu0",
                    "containerEdits": {
                        "env": ["NVIDIA_VISIBLE_DEVICES=0"],
                        "deviceNodes": [{"path": "/dev/null", "hostPath": "/dev/null", "permissions": "rw"}],
                        "mounts": [{"hostPath": "/tmp/cdi-lib", "containerPath": "/usr/lib/cdi", "options": ["ro", "bind"]}]
                    }
                }]
            }"#,
        )
        .unwrap();
        let prev_cdi = std::env::var_os("KIRI_CDI_SPEC_DIRS");
        // SAFETY: serialized within this unit test.
        unsafe { std::env::set_var("KIRI_CDI_SPEC_DIRS", &cdi_dir) };
        let mut cfg_cdi = base_cfg();
        cfg_cdi.cdi_devices = vec![pb::CdiDevice { name: "vendor.com/gpu=gpu0".into() }];
        let made_cdi = make("c_cdi", &pod, &cfg_cdi, &image, &no_lh);
        match prev_cdi {
            Some(v) => unsafe { std::env::set_var("KIRI_CDI_SPEC_DIRS", v) },
            None => unsafe { std::env::remove_var("KIRI_CDI_SPEC_DIRS") },
        }
        let _ = std::fs::remove_dir_all(&cdi_dir);
        let made_cdi = made_cdi.unwrap();
        let env: Vec<&str> = made_cdi.oci["process"]["env"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert!(env.contains(&"CDI_GLOBAL=1"), "{env:?}");
        assert!(env.contains(&"NVIDIA_VISIBLE_DEVICES=0"), "{env:?}");
        assert!(made_cdi.rec.device_specs.contains(&("/dev/null".into(), "/dev/null".into(), "rw".into())));
        assert!(made_cdi.oci["mounts"].as_array().unwrap().iter().any(|m| m["destination"] == "/usr/lib/cdi"));
        let gids: Vec<i64> = made_cdi.oci["process"]["user"]["additionalGids"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_i64())
            .collect();
        assert!(gids.contains(&44), "{gids:?}");

        // CRI rejects bind mounts targeting the reserved GPU bridge directory,
        // including non-normalized paths like `//run/kiri-gpu` or `/run/x/../kiri-gpu`.
        for bad in ["/run/kiri-gpu/gpu.sock", "//run/kiri-gpu/gpu.sock", "/run/./kiri-gpu", "/run/x/../kiri-gpu/gpu.sock"] {
            let mut cfg_gpu_smuggle = base_cfg();
            cfg_gpu_smuggle.mounts.push(pb::Mount {
                container_path: "/steal".into(),
                host_path: bad.into(),
                ..Default::default()
            });
            assert!(make("c_gpu_smuggle", &pod, &cfg_gpu_smuggle, &image, &no_lh).is_err(), "{bad}");
        }

        // Built-in Kiri virtual GPU CDI maps to CtrRec.gpu_device_requests cleanly.
        let mut cfg_vgpu = base_cfg();
        let want_cdi = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            "gpu.runkiri.com/apple=metal"
        } else {
            "gpu.runkiri.com/gpu=all"
        };
        cfg_vgpu.cdi_devices = vec![pb::CdiDevice { name: want_cdi.into() }];
        if !cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            let made_vgpu = make("c_vgpu", &pod, &cfg_vgpu, &image, &no_lh).unwrap();
            assert!(made_vgpu.rec.gpu_device_requests.is_some());
            if want_cdi == "gpu.runkiri.com/apple=metal" {
                let vgpu_env: Vec<&str> = made_vgpu.oci["process"]["env"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|v| v.as_str())
                    .collect();
                assert!(vgpu_env.contains(&"KIRI_GPU_MODE=metal"), "{vgpu_env:?}");
            }
        }
    }
}
