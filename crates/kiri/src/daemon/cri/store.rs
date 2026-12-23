//! The CRI's own records: pods and containers, kept in
//! `<data>/containerd/cri.json` (written whole, through a temp file and a
//! rename, after every change).
//!
//! A pod's holder and its containers' processes do not outlive the daemon
//! (DESIGN.md 11.10): after a restart its pods are not ready, and the
//! containers that ran have exited (255, reason `Unknown`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use tonic::Status;

/// Pods, containers in a pod, containers in all (DESIGN.md 9.5).
pub const MAX_PODS: usize = 4096;
pub const MAX_PER_POD: usize = 64;
pub const MAX_CONTAINERS: usize = 8192;

pub type Labels = BTreeMap<String, String>;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdMapping {
    pub container_id: u32,
    pub host_id: u32,
    pub length: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PodRec {
    pub id: String,
    pub name: String,
    pub uid: String,
    pub namespace: String,
    pub attempt: u32,
    pub labels: Labels,
    pub annotations: Labels,
    /// Unix nanoseconds.
    pub created: i64,
    /// Its holder was started and it has not been stopped.
    pub ready: bool,
    /// (network, pid, ipc) as the CRI's `NamespaceMode`, and TARGET's id.
    pub ns: [i32; 3],
    #[serde(default)]
    pub target_id: String,
    pub log_dir: String,
    pub ip: String,
    /// Additional pod IPs (e.g. IPv6 in dual-stack CNI pods; Piece 4d-2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_ips: Vec<String>,
    /// True while RunPodSandbox is mid-setup (CNI ADD / holder start; Piece 4d-1).
    /// A restarted daemon cleans up CREATING pods (Piece 4e-1).
    #[serde(default, skip_serializing_if = "is_false")]
    pub creating: bool,
    /// Pinned netns path (`/run/netns/kiri-<pod-id>`) for non-hostNetwork node pods.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub netns_path: String,
    /// Process group ID and `/proc/<pgid>/stat` starttime of an in-flight CNI
    /// plugin during `CREATING`, so a restarted daemon can kill it safely.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cni_pgid: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cni_pgid_starttime: u64,
    #[serde(default)]
    pub runtime_handler: String,
    #[serde(default)]
    pub hostname: String,
    /// The pod's resources (kubelet's pod overhead), as given.
    #[serde(default)]
    pub cgroup_parent: String,
    /// The pod-level overhead and resources from RunPodSandbox or the last
    /// UpdatePodSandboxResources call. In Kubernetes 1.36 and 1.37
    /// (`pkg/kubelet/kuberuntime/kuberuntime_manager.go`), the kubelet calls
    /// UpdatePodSandboxResources first, before setting the pod cgroup, and
    /// rejects the resize on any error except Unimplemented (calling again to
    /// roll back if setting the cgroup fails). Kiri records them here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overhead: Option<Resources>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Resources>,
    /// Holder engine Spec and effective cgroup saved at create for restart
    /// adoption (Piece 3r-1, design.md K13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_spec: Option<crate::daemon::engine::Spec>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub holder_cgroup: String,
    /// Kubernetes pod user namespace (`hostUsers: false`, KEP-127).
    #[serde(default, skip_serializing_if = "is_false")]
    pub userns_pod: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub userns_uids: Vec<IdMapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub userns_gids: Vec<IdMapping>,
}

impl PodRec {
    pub fn host_network(&self) -> bool {
        self.ns[0] == 2
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MountRec {
    pub container_path: String,
    pub host_path: String,
    pub readonly: bool,
    pub propagation: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub recursive_read_only: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub selinux_relabel: bool,
    /// An image volume: the image as asked for, its layers' blob digests
    /// (top first) and the directory inside it to mount.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub image: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_layers: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub image_sub_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HugepageLimit {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub page_size: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub limit: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Resources {
    pub cpu_period: i64,
    pub cpu_quota: i64,
    pub cpu_shares: i64,
    pub memory: i64,
    pub oom_score_adj: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cpuset_cpus: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cpuset_mems: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hugepage_limits: Vec<HugepageLimit>,
    #[serde(default)]
    pub memory_swap: i64,
    #[serde(default)]
    pub unified: Labels,
}

/// CRI container states (`ContainerState`).
pub const CREATED: i32 = 0;
pub const RUNNING: i32 = 1;
pub const EXITED: i32 = 2;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CtrRec {
    pub id: String,
    pub pod: String,
    pub name: String,
    pub attempt: u32,
    pub labels: Labels,
    pub annotations: Labels,
    /// The image as the request named it, its config id, and the
    /// reference status reports (a repo digest, else the id).
    pub image: String,
    pub image_id: String,
    pub image_ref: String,
    #[serde(default)]
    pub user_image: String,
    pub created: i64,
    pub started: i64,
    pub finished: i64,
    pub exit_code: i32,
    pub reason: String,
    pub message: String,
    pub state: i32,
    /// The log file as the client names it (`log_directory/log_path`).
    pub log_path: String,
    pub mounts: Vec<MountRec>,
    pub tty: bool,
    pub stdin: bool,
    pub stdin_once: bool,
    /// As the engine runs it: `uid[:gid]` or `name[:group]`.
    pub user: String,
    pub uid: i64,
    pub gid: i64,
    pub groups: Vec<i64>,
    pub stop_signal: i32,
    /// The engine's `apparmor=` option (`cri::apparmor`); empty leaves it to the engine.
    #[serde(default)]
    pub apparmor: String,
    pub resources: Resources,
    pub args: Vec<String>,
    /// The PID namespace: `node` (host), `pod` (the holder's), `target:<id>`,
    /// or empty (its own); and whether it shares the pod's or host's IPC namespace.
    #[serde(default)]
    pub pid_ns: String,
    #[serde(default)]
    pub ipc_pod: bool,
    #[serde(default)]
    pub ipc_host: bool,
    /// Per-device validated cgroup permissions (`(host_path, perms)`), kept for
    /// backwards compatibility with persisted records; new containers populate
    /// `device_specs` with `(host_path, container_path, perms)`.
    #[serde(default)]
    pub device_perms: Vec<(String, String)>,
    /// Per-device validated `(host_path, container_path, perms)` entries,
    /// propagated to `HostConfig.Devices` at start (C1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_specs: Vec<(String, String, String)>,
    /// Whether `SupplementalGroupsPolicy::Strict` was requested on this container.
    #[serde(default, skip_serializing_if = "is_false")]
    pub supplemental_groups_strict: bool,
    /// Validated SELinux `label=...` security_opt entries from CRI `selinux_options` (H5).
    #[serde(default)]
    pub selinux_opts: Vec<String>,
    /// Built-in Kiri virtual GPU CDI (`gpu.runkiri.com/*`) mapped to `HostConfig.DeviceRequests`,
    /// resolved live by `engine::start` with full Phase 1 GPU isolation guarantees.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_device_requests: Option<serde_json::Value>,
    /// Whether this container requested any GPU CDI device (`gpu.runkiri.com/*`
    /// or `*/gpu=*`) so `StartContainer` rechecks `gpu.json` `enabled`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_gpu_cdi: bool,
    /// Engine state persisted at create for restart adoption and layer
    /// retention (Piece 3r-1, design.md K13).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub engine_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_spec: Option<crate::daemon::engine::Spec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cgroup: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Records {
    pub pods: BTreeMap<String, PodRec>,
    pub containers: BTreeMap<String, CtrRec>,
}

#[derive(Debug, Default)]
pub struct Store {
    file: Option<PathBuf>,
    recs: Mutex<Records>,
}

fn read_nofollow(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

fn load_or_quarantine(path: &Path) -> Option<Records> {
    let bytes = match read_nofollow(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return None,
    };
    if let Ok(recs) = serde_json::from_slice::<Records>(&bytes) {
        return Some(recs);
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let corrupt = path.with_file_name(format!("{name}.corrupt-{}", now()));
        let _ = std::fs::rename(path, &corrupt);
    }
    None
}

impl Store {
    /// The records in `<data>/containerd/cri.json`; outside node mode nothing
    /// ran on: pods are not ready and running containers have exited.
    pub fn open(data: &Path) -> Store {
        Self::open_for(data, false)
    }

    /// Opens `<data>/containerd/cri.json`. When `adopt` is true (node mode,
    /// Piece 3d), preserves live pod/container state until keeper adoption
    /// reconciles each pod against its live keeper.
    pub fn open_for(data: &Path, adopt: bool) -> Store {
        let file = data.join("containerd").join("cri.json");
        let prev = file.with_extension("json.prev");
        let mut recs = load_or_quarantine(&file)
            .or_else(|| load_or_quarantine(&prev))
            .unwrap_or_default();
        if !adopt {
            let now = now();
            for p in recs.pods.values_mut() {
                p.ready = false;
            }
            for c in recs.containers.values_mut() {
                if c.state == RUNNING {
                    c.state = EXITED;
                    c.exit_code = 255;
                    c.finished = now;
                    c.reason = "Unknown".into();
                    c.message = "the runtime restarted".into();
                }
            }
        }
        let s = Store { file: Some(file), recs: Mutex::new(recs) };
        if !adopt {
            let _ = s.save(&s.lock());
        }
        s
    }

    pub fn lock(&self) -> MutexGuard<'_, Records> {
        self.recs.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Writes the records out atomically (the caller holds the lock),
    /// keeping the previous good copy at `cri.json.prev`.
    pub fn save(&self, r: &Records) -> Result<(), Status> {
        use std::io::Write;
        let Some(file) = &self.file else { return Ok(()) };
        let bytes = serde_json::to_vec(r).map_err(|e| Status::internal(format!("serialize cri store: {e}")))?;
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir).map_err(|e| Status::internal(format!("create cri store dir: {e}")))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        let tmp = file.with_extension("json.tmp");
        let prev = file.with_extension("json.prev");
        let write_tmp = (|| -> std::io::Result<()> {
            let _ = std::fs::remove_file(&tmp);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = opts.open(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            f.write_all(&bytes)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_tmp {
            let _ = std::fs::remove_file(&tmp);
            return Err(Status::internal(format!("write cri store: {e}")));
        }
        let backed_up = match std::fs::rename(file, &prev) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(Status::internal(format!("backup cri store: {e}")));
            }
        };
        if let Err(e) = std::fs::rename(&tmp, file) {
            if backed_up {
                let _ = std::fs::rename(&prev, file);
            }
            let _ = std::fs::remove_file(&tmp);
            return Err(Status::internal(format!("commit cri store: {e}")));
        }
        if let Some(dir) = file.parent()
            && let Ok(d) = std::fs::File::open(dir)
        {
            let _ = d.sync_all();
        }
        Ok(())
    }

    /// Changes the records and writes them out; on save failure, in-memory
    /// state stays unchanged.
    pub fn mutate<T>(&self, f: impl FnOnce(&mut Records) -> Result<T, Status>) -> Result<T, Status> {
        let mut r = self.lock();
        let mut next = r.clone();
        let out = f(&mut next)?;
        self.save(&next)?;
        *r = next;
        Ok(out)
    }

    /// Mutates records in memory without saving to disk; callers batching many
    /// updates (e.g. startup keeper adoption) call [`flush`] once at the end.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn mutate_deferred<T>(&self, f: impl FnOnce(&mut Records) -> T) -> T {
        let mut r = self.lock();
        f(&mut r)
    }

    /// Atomically persists the current in-memory records to disk.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn flush(&self) -> Result<(), Status> {
        let r = self.lock();
        self.save(&r)
    }
}

/// Unix nanoseconds now.
pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as i64)
}

/// A full id, or the one id a prefix names (as crictl's short ids).
pub fn resolve<'a, T>(map: &'a BTreeMap<String, T>, id: &str) -> Option<&'a str> {
    if id.is_empty() {
        return None;
    }
    if let Some((k, _)) = map.get_key_value(id) {
        return Some(k);
    }
    let mut hits = map.keys().filter(|k| k.starts_with(id));
    match (hits.next(), hits.next()) {
        (Some(k), None) => Some(k),
        _ => None,
    }
}

/// Whether `labels` has every pair of `selector`.
pub fn selects(labels: &Labels, selector: &std::collections::HashMap<String, String>) -> bool {
    selector.iter().all(|(k, v)| labels.get(k) == Some(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_name_one_id() {
        let mut m = BTreeMap::new();
        m.insert("abc1".to_owned(), ());
        m.insert("abd2".to_owned(), ());
        assert_eq!(resolve(&m, "abc"), Some("abc1"));
        assert_eq!(resolve(&m, "ab"), None);
        assert_eq!(resolve(&m, "abd2"), Some("abd2"));
        assert_eq!(resolve(&m, ""), None);
    }

    #[test]
    fn a_restart_ends_what_ran() {
        let dir = std::env::temp_dir().join(format!("kiri-cri-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let s = Store::open(&dir);
            s.mutate(|r| {
                r.pods.insert("p".into(), PodRec { id: "p".into(), ready: true, ..Default::default() });
                r.containers.insert("c".into(), CtrRec { id: "c".into(), state: RUNNING, ..Default::default() });
                Ok(())
            })
            .unwrap();
        }
        let s = Store::open(&dir);
        let r = s.lock();
        assert!(!r.pods["p"].ready);
        assert_eq!((r.containers["c"].state, r.containers["c"].exit_code), (EXITED, 255));
        drop(r);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A data directory of its own for one test.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kiri-cri-store-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn add_pod(s: &Store, id: &str) -> Result<(), Status> {
        s.mutate(|r| {
            r.pods.insert(id.into(), PodRec { id: id.into(), ..Default::default() });
            Ok(())
        })
    }

    fn pods(s: &Store) -> Vec<String> {
        s.lock().pods.keys().cloned().collect()
    }

    /// The files in `<data>/containerd` whose bytes are `bytes`.
    fn holding(dir: &Path, bytes: &[u8]) -> Vec<String> {
        let files = std::fs::read_dir(dir.join("containerd")).unwrap().flatten();
        files.filter(|e| std::fs::read(e.path()).is_ok_and(|b| b == bytes)).map(|e| e.file_name().to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn a_failed_write_is_an_error_and_changes_nothing() {
        let dir = scratch("write");
        let s = Store::open(&dir);
        add_pod(&s, "p1").unwrap();
        // The temp file's name taken by a directory: the write fails, as on
        // a full or read-only disk, for root too.
        let tmp = dir.join("containerd/cri.json.tmp");
        std::fs::create_dir(&tmp).unwrap();
        assert!(add_pod(&s, "p2").is_err(), "a change that was not saved was reported saved");
        assert_eq!(pods(&s), ["p1"], "memory holds a change that is not on the disk");
        std::fs::remove_dir(&tmp).unwrap();
        add_pod(&s, "p3").unwrap();
        drop(s);
        assert_eq!(pods(&Store::open(&dir)), ["p1", "p3"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_torn_cri_json_is_kept_aside_and_the_last_good_copy_used() {
        let dir = scratch("torn");
        let s = Store::open(&dir);
        add_pod(&s, "p1").unwrap();
        add_pod(&s, "p2").unwrap();
        drop(s);
        // What a power cut leaves when the disk loses the end of a write.
        let file = dir.join("containerd/cri.json");
        let whole = std::fs::read(&file).unwrap();
        let torn = whole[..whole.len() / 2].to_vec();
        std::fs::write(&file, &torn).unwrap();
        let s = Store::open(&dir);
        let kept = holding(&dir, &torn);
        assert_eq!(kept.len(), 1, "the torn file was written over");
        assert!(kept[0].starts_with("cri.json.corrupt-"), "kept as {}", kept[0]);
        // The copy from before the last change.
        assert_eq!(pods(&s), ["p1"]);
        add_pod(&s, "p3").unwrap();
        assert_eq!(holding(&dir, &torn), kept, "a save went over the kept file");
        drop(s);
        assert_eq!(pods(&Store::open(&dir)), ["p1", "p3"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn with_no_good_copy_it_starts_empty_and_keeps_both() {
        let dir = scratch("none");
        let cd = dir.join("containerd");
        std::fs::create_dir_all(&cd).unwrap();
        std::fs::write(cd.join("cri.json"), b"{\"pods\":{\"p").unwrap();
        std::fs::write(cd.join("cri.json.prev"), b"").unwrap();
        let s = Store::open(&dir);
        assert!(pods(&s).is_empty());
        add_pod(&s, "p1").unwrap();
        assert_eq!(holding(&dir, b"{\"pods\":{\"p").len(), 1, "the torn file was written over");
        let mut aside: Vec<String> = std::fs::read_dir(&cd).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.contains(".corrupt-")).collect();
        aside.sort();
        assert!(aside.len() == 2 && aside[0].starts_with("cri.json.corrupt-") && aside[1].starts_with("cri.json.prev.corrupt-"), "{aside:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_save_cut_between_its_renames_loses_nothing_saved() {
        let dir = scratch("cut");
        let s = Store::open(&dir);
        add_pod(&s, "p1").unwrap();
        add_pod(&s, "p2").unwrap();
        drop(s);
        // A crash once cri.json became cri.json.prev, before the new file
        // took its name.
        std::fs::rename(dir.join("containerd/cri.json"), dir.join("containerd/cri.json.prev")).unwrap();
        assert_eq!(pods(&Store::open(&dir)), ["p1", "p2"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
