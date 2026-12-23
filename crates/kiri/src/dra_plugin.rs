//! Built-in Kubernetes 1.37 Dynamic Resource Allocation (DRA) kubelet plugin
//! (`kiri gpu dra-plugin`) and validated `resource.k8s.io/v1` manifest emitter
//! (`kiri gpu dra-manifest`).
//!
//! Serves the two standard kubelet Unix-socket gRPC services using `tonic`:
//! - `pluginregistration.Registration` (`GetInfo`, `NotifyRegistrationStatus`)
//!   on `/var/lib/kubelet/plugins_registry/<driver>-reg.sock`
//! - `k8s.io.kubelet.pkg.apis.dra.v1.DRAPlugin` (`NodePrepareResources`,
//!   `NodeUnprepareResources`) on `/var/lib/kubelet/plugins/<driver>/dra.sock`
//!
//! Every `NodePrepareResources` call fetches the `ResourceClaim` from the
//! Kubernetes API (in-cluster ServiceAccount or `--kubeconfig`), verifies
//! `metadata.uid`, reads `status.allocation.devices.results`, maps each
//! allocated `(pool, device, request)` strictly against the live host GPU
//! inventory, and checkpoints prepared claims atomically to
//! `<state-dir>/claims.json`.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use kiri_api_proto::k8s::io::kubelet::pkg::apis::dra::v1 as dra_pb;
use kiri_api_proto::pluginregistration as reg_pb;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tonic::{Request, Response, Status};

pub const DEFAULT_DRIVER: &str = "gpu.runkiri.com";
pub const DRA_PLUGIN_TYPE: &str = "DRAPlugin";
pub const DRA_V1_VERSION: &str = "v1.DRAPlugin";

const MAX_CLAIMS_PER_REQUEST: usize = 64;
const MAX_STORED_CLAIMS: usize = 4096;
const MAX_DRA_ATTR_BYTES: usize = 64;
const MAX_SLICE_DEVICES: usize = 128;
const MAX_CLAIM_JSON_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CHECKPOINT_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) const USAGE: &str = "usage: kiri gpu dra-plugin [--driver NAME] [--node-name NAME]
                           [--kubeconfig PATH] [--cdi-dir PATH]
                           [--registrar-socket PATH] [--plugin-socket PATH]
                           [--state-dir PATH]";

static CHECKPOINT_SEQ: AtomicU64 = AtomicU64::new(1);
static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
}

fn install_shutdown_handlers() {
    SHUTDOWN_FLAG.store(false, Ordering::SeqCst);
    // SAFETY: `handle_shutdown_signal` is async-signal-safe (single atomic store).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

async fn shutdown_signal() {
    while !SHUTDOWN_FLAG.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginConfig {
    pub driver: String,
    pub node_name: String,
    pub kubeconfig: Option<PathBuf>,
    pub cdi_dir: Option<PathBuf>,
    pub registrar_socket: PathBuf,
    pub plugin_socket: PathBuf,
    pub state_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedDevice {
    #[serde(default)]
    pub request_names: Vec<String>,
    pub pool_name: String,
    pub device_name: String,
    pub cdi_device_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedClaim {
    pub uid: String,
    pub namespace: String,
    pub name: String,
    pub devices: Vec<PreparedDevice>,
}

pub fn default_node_name() -> String {
    if let Ok(n) = std::env::var("NODE_NAME")
        && valid_k8s_name(&n)
    {
        return n;
    }
    let mut buf = [0u8; 256];
    // SAFETY: gethostname writes a NUL-terminated string into `buf`.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0 {
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let raw = String::from_utf8_lossy(&buf[..len]).trim().to_ascii_lowercase();
        let clean: String = raw
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '-' })
            .take(253)
            .collect();
        let trimmed = clean.trim_matches(['-', '.']);
        if valid_k8s_name(trimmed) {
            return trimmed.to_owned();
        }
    }
    "kiri".to_owned()
}

fn valid_k8s_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn valid_k8s_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.as_bytes()[s.len() - 1].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_driver_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 63 && s.contains('.') && valid_k8s_name(s)
}

fn valid_claim_uid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_cdi_id(s: &str) -> bool {
    let Some((kind, name)) = s.split_once('=') else {
        return false;
    };
    let Some((vendor, class)) = kind.split_once('/') else {
        return false;
    };
    !vendor.is_empty()
        && !class.is_empty()
        && !name.is_empty()
        && s.len() <= 256
        && !s.bytes().any(|b| b < 0x21 || b == 0x7f)
}

fn validate_clean_abs_path(p: &str, flag: &str) -> Result<PathBuf, String> {
    let pb = PathBuf::from(p);
    if !pb.is_absolute() || pb.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("{flag} {p:?} must be a clean absolute path"));
    }
    Ok(pb)
}

pub fn parse_args(args: &[String]) -> Result<PluginConfig, String> {
    let mut driver = DEFAULT_DRIVER.to_owned();
    let mut node_name = default_node_name();
    let mut kubeconfig: Option<PathBuf> = None;
    let mut cdi_dir: Option<PathBuf> = None;
    let mut registrar_socket: Option<PathBuf> = None;
    let mut plugin_socket: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;

    let mut it = args.iter().map(String::as_str);
    while let Some(a) = it.next() {
        let (flag, inline) = a.split_once('=').map_or((a, None), |(f, v)| (f, Some(v)));
        let next_val = |flag: &str, inline: Option<&str>, it: &mut dyn Iterator<Item = &str>| -> Result<String, String> {
            inline
                .map(str::to_owned)
                .or_else(|| it.next().map(str::to_owned))
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match flag {
            "--driver" => {
                let v = next_val(flag, inline, &mut it)?;
                if !valid_driver_name(&v) {
                    return Err(format!("invalid DRA driver name {v:?}: expected DNS subdomain <= 63 chars"));
                }
                driver = v;
            }
            "--node-name" => {
                let v = next_val(flag, inline, &mut it)?;
                if !valid_k8s_name(&v) {
                    return Err(format!("invalid Kubernetes node name {v:?}"));
                }
                node_name = v;
            }
            "--kubeconfig" => {
                let v = next_val(flag, inline, &mut it)?;
                kubeconfig = Some(validate_clean_abs_path(&v, flag)?);
            }
            "--cdi-dir" => {
                let v = next_val(flag, inline, &mut it)?;
                cdi_dir = Some(validate_clean_abs_path(&v, flag)?);
            }
            "--registrar-socket" => {
                let v = next_val(flag, inline, &mut it)?;
                registrar_socket = Some(validate_clean_abs_path(&v, flag)?);
            }
            "--plugin-socket" => {
                let v = next_val(flag, inline, &mut it)?;
                plugin_socket = Some(validate_clean_abs_path(&v, flag)?);
            }
            "--state-dir" => {
                let v = next_val(flag, inline, &mut it)?;
                state_dir = Some(validate_clean_abs_path(&v, flag)?);
            }
            _ => return Err(USAGE.to_owned()),
        }
    }

    let reg = registrar_socket.unwrap_or_else(|| {
        PathBuf::from(format!("/var/lib/kubelet/plugins_registry/{driver}-reg.sock"))
    });
    let plug = plugin_socket.unwrap_or_else(|| {
        PathBuf::from(format!("/var/lib/kubelet/plugins/{driver}/dra.sock"))
    });
    let st = state_dir.unwrap_or_else(|| PathBuf::from(format!("/var/lib/kubelet/plugins/{driver}")));

    Ok(PluginConfig {
        driver,
        node_name,
        kubeconfig,
        cdi_dir,
        registrar_socket: reg,
        plugin_socket: plug,
        state_dir: st,
    })
}

type GpuProvider = Arc<dyn Fn() -> Value + Send + Sync>;
type ClaimFetcher = Arc<dyn Fn(&str, &str) -> Result<Value, String> + Send + Sync>;
type SlicePublisher = Arc<dyn Fn(&Value) -> Result<(), String> + Send + Sync>;
type SliceDeleter = Arc<dyn Fn(&str, &str, &str) -> Result<(), String> + Send + Sync>;

/// Derives a pure, order-independent RFC 1123 DNS label (<= 63 chars) from a
/// Linux CDI device ID by always appending an 8-char FNV-1a hash of the exact
/// CDI ID (`<slug>-<hash8>`). Adding or reordering devices never changes any
/// device's DRA identity, even for colliding slugs like `gpu=A_B` vs `gpu=A-B`.
fn linux_device_name_for_cdi(cdi: &str) -> String {
    let raw = cdi.to_ascii_lowercase();
    let short = if let Some((kind, dev)) = raw.split_once('=') {
        let vendor = kind
            .split('/')
            .next()
            .unwrap_or("gpu")
            .trim_end_matches(".com")
            .trim_end_matches(".io");
        let class = kind.split('/').nth(1).unwrap_or("gpu");
        format!("{vendor}-{class}-{dev}")
    } else {
        raw
    };
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in short.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            slug.push(ch);
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let hash = sha256_hex(cdi, 16);
    let cap = 63 - 1 - hash.len();
    let head: String = slug.trim_matches('-').chars().take(cap).collect();
    let head = head.trim_matches('-');
    if head.is_empty() {
        format!("gpu-{hash}")
    } else {
        format!("{head}-{hash}")
    }
}

/// Live host GPU inventory keyed by DRA `device_name` -> CNCF CDI device ID.
fn live_inventory(gpu: &Value, node_name: &str) -> Result<BTreeMap<String, String>, String> {
    if gpu["ready"].as_bool() != Some(true) {
        let hint = gpu["hint"]
            .as_str()
            .unwrap_or("host GPU is disabled or not ready");
        return Err(format!("GPU is not ready on node {node_name}: {hint}"));
    }
    let backend = gpu["backend"].as_str().unwrap_or("");
    let mut inv = BTreeMap::new();
    match backend {
        "apple-metal" => {
            inv.insert("apple-metal".to_owned(), "gpu.runkiri.com/apple=metal".to_owned());
            inv.insert("apple-llama".to_owned(), "gpu.runkiri.com/apple=llama".to_owned());
        }
        "wsl2" => {
            inv.insert("wsl-gpu".to_owned(), "gpu.runkiri.com/wsl=all".to_owned());
        }
        "linux-cdi" => {
            let devs = gpu["devices"]
                .as_array()
                .filter(|a| !a.is_empty())
                .ok_or_else(|| format!("no ready Linux CDI GPU devices on node {node_name}"))?;
            for (idx, d) in devs.iter().take(MAX_SLICE_DEVICES).enumerate() {
                let cdi = d["cdi_name"]
                    .as_str()
                    .filter(|s| valid_cdi_id(s))
                    .ok_or_else(|| format!("invalid or missing CDI device name for device {idx}"))?;
                let dev_name = linux_device_name_for_cdi(cdi);
                inv.insert(dev_name, cdi.to_owned());
            }
        }
        other => {
            return Err(format!("unsupported GPU backend {other:?} on node {node_name}"));
        }
    }
    if inv.is_empty() {
        return Err(format!("no GPU devices available on node {node_name}"));
    }
    Ok(inv)
}

/// Writes a hook-free CNCF CDI YAML spec for virtual backends (`apple-metal`
/// or `wsl2`) into `cdi_dir` so containerd on the node can resolve the
/// returned CDI device IDs natively.
fn ensure_virtual_cdi_spec(cdi_dir: &Path, gpu: &Value) -> io::Result<()> {
    let backend = gpu["backend"].as_str().unwrap_or("");
    let yaml = match backend {
        "apple-metal" => {
            let host_sock = "/run/kiri-gpu/gpu.sock";
            let ctr_sock = "/run/kiri/gpu.sock";
            format!(
                "# Managed by Kiri (kiri gpu dra-plugin)\ncdiVersion: \"0.6.0\"\nkind: gpu.runkiri.com/apple\ncontainerEdits:\n  hooks: null\ndevices:\n  - name: \"metal\"\n    containerEdits:\n      env:\n        - KIRI_GPU_SOCK={ctr_sock}\n        - KIRI_GPU_BRIDGE=1\n      mounts:\n        - hostPath: \"{host_sock}\"\n          containerPath: \"{ctr_sock}\"\n          options:\n            - bind\n            - ro\n            - nosuid\n            - nodev\n  - name: \"llama\"\n    containerEdits:\n      env:\n        - KIRI_GPU_SOCK={ctr_sock}\n        - KIRI_GPU_BRIDGE=1\n        - OPENAI_BASE_URL=http+unix://%2Frun%2Fkiri%2Fgpu.sock/v1\n      mounts:\n        - hostPath: \"{host_sock}\"\n          containerPath: \"{ctr_sock}\"\n          options:\n            - bind\n            - ro\n            - nosuid\n            - nodev\n"
            )
        }
        "wsl2" => String::from(
            "# Managed by Kiri (kiri gpu dra-plugin)\ncdiVersion: \"0.6.0\"\nkind: gpu.runkiri.com/wsl\ncontainerEdits:\n  hooks: null\ndevices:\n  - name: \"all\"\n    containerEdits:\n      env:\n        - LD_LIBRARY_PATH=/usr/lib/wsl/lib\n      deviceNodes:\n        - path: \"/dev/dxg\"\n          permissions: rwm\n      mounts:\n        - hostPath: \"/usr/lib/wsl/lib\"\n          containerPath: \"/usr/lib/wsl/lib\"\n          options:\n            - rbind\n            - ro\n            - nosuid\n            - nodev\n",
        ),
        _ => return Ok(()),
    };
    ensure_dir_safe(cdi_dir, 0o755, false)?;
    let dst = cdi_dir.join("kiri-gpu.yaml");
    if let Ok(md) = std::fs::symlink_metadata(&dst)
        && md.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to overwrite symlink CDI spec {}", dst.display()),
        ));
    }
    let seq = CHECKPOINT_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = cdi_dir.join(format!(".kiri-gpu.yaml.tmp.{}.{seq}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    if let Err(e) = f.write_all(yaml.as_bytes()).and_then(|()| f.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, &dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    sync_dir(cdi_dir);
    Ok(())
}

pub struct DraState {
    cfg: PluginConfig,
    gpu_provider: GpuProvider,
    claim_fetcher: ClaimFetcher,
    slice_publisher: SlicePublisher,
    slice_deleter: SliceDeleter,
    slice_notify: tokio::sync::Notify,
    claims: Mutex<BTreeMap<String, PreparedClaim>>,
    registered: AtomicBool,
}

impl DraState {
    pub fn new(
        cfg: PluginConfig,
        gpu_provider: GpuProvider,
        claim_fetcher: ClaimFetcher,
        slice_publisher: SlicePublisher,
        slice_deleter: SliceDeleter,
    ) -> io::Result<Self> {
        ensure_dir_safe(&cfg.state_dir, 0o700, true)?;
        cleanup_stale_temps(&cfg.state_dir);
        let claims = load_checkpoint(&cfg.state_dir)?;
        Ok(Self {
            cfg,
            gpu_provider,
            claim_fetcher,
            slice_publisher,
            slice_deleter,
            slice_notify: tokio::sync::Notify::new(),
            claims: Mutex::new(claims),
            registered: AtomicBool::new(false),
        })
    }

    #[cfg(test)]
    pub fn is_registered(&self) -> bool {
        self.registered.load(Ordering::Acquire)
    }

    /// Reconciles this node's `resource.k8s.io/v1` `ResourceSlice` against
    /// kubelet registration and live host GPU readiness: publishes only when
    /// registered and ready, and withdraws our driver's slice if registration
    /// fails or GPUs become disabled/unavailable.
    pub fn reconcile_node_slice(&self) -> Result<(), String> {
        let gpu = (self.gpu_provider)();
        if self.registered.load(Ordering::Acquire) && gpu["ready"].as_bool() == Some(true) {
            let slice = build_resource_slice_json(&gpu, &self.cfg.node_name, &self.cfg.driver)?;
            (self.slice_publisher)(&slice)
        } else {
            let slice_name = slice_name_for(&self.cfg.driver, &self.cfg.node_name);
            (self.slice_deleter)(&slice_name, &self.cfg.driver, &self.cfg.node_name)
        }
    }

    fn resolve_claim_devices(
        &self,
        claim: &dra_pb::Claim,
        gpu: &Value,
        inv: &BTreeMap<String, String>,
    ) -> Result<Vec<PreparedDevice>, String> {
        if !valid_k8s_label(&claim.namespace) || !valid_k8s_name(&claim.name) {
            return Err(format!(
                "invalid ResourceClaim identity {}/{}",
                claim.namespace, claim.name
            ));
        }
        let rc = (self.claim_fetcher)(&claim.namespace, &claim.name)?;
        let api_uid = rc["metadata"]["uid"]
            .as_str()
            .ok_or_else(|| "ResourceClaim response is missing metadata.uid".to_owned())?;
        if api_uid != claim.uid {
            return Err(format!(
                "ResourceClaim {}/{} uid mismatch (expected {}, got {api_uid})",
                claim.namespace, claim.name, claim.uid
            ));
        }
        let results = rc["status"]["allocation"]["devices"]["results"]
            .as_array()
            .ok_or_else(|| {
                format!(
                    "ResourceClaim {}/{} has no status.allocation.devices.results",
                    claim.namespace, claim.name
                )
            })?;

        // Group parent request names by `(pool, device)` preserving allocation order.
        let mut order: Vec<(String, String)> = Vec::new();
        let mut reqs_by_dev: HashMap<(String, String), Vec<String>> = HashMap::new();
        for entry in results {
            let Some(drv) = entry["driver"].as_str() else {
                continue;
            };
            if drv != self.cfg.driver {
                continue;
            }
            let pool = entry["pool"]
                .as_str()
                .filter(|s| valid_k8s_name(s))
                .ok_or_else(|| "allocated DRA device result has invalid pool name".to_owned())?;
            if pool != self.cfg.node_name {
                return Err(format!(
                    "allocated DRA device pool {pool:?} does not match this node {:?}",
                    self.cfg.node_name
                ));
            }
            let dev = entry["device"]
                .as_str()
                .filter(|s| valid_k8s_label(s))
                .ok_or_else(|| "allocated DRA device result has invalid device name".to_owned())?;
            let raw_req = entry["request"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 253)
                .ok_or_else(|| "allocated DRA device result is missing request name".to_owned())?;
            // Strip prioritized subrequest suffix (`request/subrequest` -> `request`)
            // to match Kubernetes kubelet DRA request matching.
            let parent_req = raw_req.split('/').next().unwrap_or(raw_req);
            if !valid_request_name(parent_req) {
                return Err(format!("allocated DRA device result has invalid request name {raw_req:?}"));
            }

            let key = (pool.to_owned(), dev.to_owned());
            let list = reqs_by_dev.entry(key.clone()).or_insert_with(|| {
                order.push(key);
                Vec::new()
            });
            if !list.iter().any(|r| r == parent_req) {
                list.push(parent_req.to_owned());
            }
        }

        if order.is_empty() {
            return Err(format!(
                "ResourceClaim {}/{} has no allocated devices for driver {}",
                claim.namespace, claim.name, self.cfg.driver
            ));
        }

        let mut prepared = Vec::with_capacity(order.len());
        for (pool, dev) in order {
            let cdi_id = inv.get(&dev).ok_or_else(|| {
                format!(
                    "allocated device {pool}/{dev} is not present in live GPU inventory on node {}",
                    self.cfg.node_name
                )
            })?;
            let request_names = reqs_by_dev.remove(&(pool.clone(), dev.clone())).unwrap_or_default();
            prepared.push(PreparedDevice {
                request_names,
                pool_name: pool,
                device_name: dev,
                cdi_device_ids: vec![cdi_id.clone()],
            });
        }

        if let Some(ref cdi_dir) = self.cfg.cdi_dir {
            ensure_virtual_cdi_spec(cdi_dir, gpu)
                .map_err(|e| format!("failed to write CDI spec in {}: {e}", cdi_dir.display()))?;
        }
        Ok(prepared)
    }

    fn prepare_claim(&self, claim: &dra_pb::Claim) -> dra_pb::NodePrepareResourceResponse {
        if !valid_claim_uid(&claim.uid) {
            return dra_pb::NodePrepareResourceResponse {
                devices: Vec::new(),
                error: format!("invalid ResourceClaim uid {:?}", claim.uid),
            };
        }

        // Always validate live host GPU readiness and current Kubernetes
        // ResourceClaim identity/allocation outside the claims mutex so
        // deleted, replaced, or reallocated claims never replay stale CDI IDs.
        let gpu = (self.gpu_provider)();
        let inv = match live_inventory(&gpu, &self.cfg.node_name) {
            Ok(i) => i,
            Err(e) => {
                return dra_pb::NodePrepareResourceResponse {
                    devices: Vec::new(),
                    error: e,
                };
            }
        };

        let devices = match self.resolve_claim_devices(claim, &gpu, &inv) {
            Ok(d) => d,
            Err(e) => {
                return dra_pb::NodePrepareResourceResponse {
                    devices: Vec::new(),
                    error: e,
                };
            }
        };

        let mut guard = self.claims.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(&claim.uid) {
            if existing.namespace != claim.namespace || existing.name != claim.name {
                return dra_pb::NodePrepareResourceResponse {
                    devices: Vec::new(),
                    error: format!(
                        "checkpoint identity mismatch for uid {} (cached {}/{}, got {}/{})",
                        claim.uid, existing.namespace, existing.name, claim.namespace, claim.name
                    ),
                };
            }
            if existing.devices == devices
                && existing.devices.iter().all(|d| d.pool_name == self.cfg.node_name)
            {
                return dra_pb::NodePrepareResourceResponse {
                    devices: existing.devices.iter().map(to_pb_device).collect(),
                    error: String::new(),
                };
            }
        } else if guard.len() >= MAX_STORED_CLAIMS {
            return dra_pb::NodePrepareResourceResponse {
                devices: Vec::new(),
                error: format!("prepared claims cap ({MAX_STORED_CLAIMS}) exceeded"),
            };
        }

        let prev = guard.insert(
            claim.uid.clone(),
            PreparedClaim {
                uid: claim.uid.clone(),
                namespace: claim.namespace.clone(),
                name: claim.name.clone(),
                devices: devices.clone(),
            },
        );
        if let Err(e) = save_checkpoint(&self.cfg.state_dir, &guard) {
            if let Some(old) = prev {
                guard.insert(claim.uid.clone(), old);
            } else {
                guard.remove(&claim.uid);
            }
            return dra_pb::NodePrepareResourceResponse {
                devices: Vec::new(),
                error: format!("failed to persist DRA claim checkpoint: {e}"),
            };
        }
        dra_pb::NodePrepareResourceResponse {
            devices: devices.iter().map(to_pb_device).collect(),
            error: String::new(),
        }
    }

    fn unprepare_claim(&self, claim: &dra_pb::Claim) -> dra_pb::NodeUnprepareResourceResponse {
        if !valid_claim_uid(&claim.uid) {
            return dra_pb::NodeUnprepareResourceResponse {
                error: format!("invalid ResourceClaim uid {:?}", claim.uid),
            };
        }
        let mut guard = self.claims.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = guard.remove(&claim.uid)
            && let Err(e) = save_checkpoint(&self.cfg.state_dir, &guard)
        {
            guard.insert(claim.uid.clone(), prev);
            return dra_pb::NodeUnprepareResourceResponse {
                error: format!("failed to update DRA claim checkpoint: {e}"),
            };
        }
        dra_pb::NodeUnprepareResourceResponse {
            error: String::new(),
        }
    }
}

fn to_pb_device(d: &PreparedDevice) -> dra_pb::Device {
    dra_pb::Device {
        request_names: d.request_names.clone(),
        pool_name: d.pool_name.clone(),
        device_name: d.device_name.clone(),
        cdi_device_ids: d.cdi_device_ids.clone(),
    }
}

fn current_euid() -> u32 {
    // SAFETY: geteuid cannot fail.
    unsafe { libc::geteuid() }
}

/// Validates every existing ancestor prefix is not a symlink, creates missing
/// trailing directories with `create_mode` (never mutating permissions of
/// pre-existing shared directories like `/tmp` or kubelet's registry dir), and
/// optionally verifies strict ownership + non-group/world-writable permissions.
fn ensure_dir_safe(dir: &Path, create_mode: u32, verify_owner: bool) -> io::Result<()> {
    if !dir.is_absolute() || dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("directory {} must be a clean absolute path", dir.display()),
        ));
    }
    let euid = current_euid();
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        cur.push(comp.as_os_str());
        if cur == Path::new("/") {
            continue;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    // Reject any symlink at the leaf directory itself, and reject
                    // any non-root ancestor symlink. Root-owned OS symlinks such
                    // as `/var -> private/var` (macOS) or `/var/run -> /run`
                    // (Linux) are permitted as ancestors only.
                    let is_leaf = cur == dir;
                    if is_leaf || md.uid() != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("refusing to traverse symlink directory {}", cur.display()),
                        ));
                    }
                    let target_md = std::fs::metadata(&cur)?;
                    if !target_md.file_type().is_dir() || target_md.uid() != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("refusing untrusted symlink directory {}", cur.display()),
                        ));
                    }
                } else if !md.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotADirectory,
                        format!("path component {} is not a directory", cur.display()),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur)?;
                std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(create_mode))?;
            }
            Err(e) => return Err(e),
        }
    }
    let md = std::fs::symlink_metadata(dir)?;
    if md.file_type().is_symlink() || !md.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a real directory", dir.display()),
        ));
    }
    if verify_owner {
        let uid = md.uid();
        if uid != euid && uid != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("state directory {} is owned by uid {uid}", dir.display()),
            ));
        }
        if md.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "state directory {} has unsafe group/world-writable mode {:o}",
                    dir.display(),
                    md.mode() & 0o7777
                ),
            ));
        }
    }
    Ok(())
}

struct SocketGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        if let Ok(md) = std::fs::symlink_metadata(&self.path)
            && md.file_type().is_socket()
            && md.dev() == self.dev
            && md.ino() == self.ino
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn bind_unix_socket(path: &Path) -> io::Result<(tokio::net::UnixListener, SocketGuard)> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent"))?;
    ensure_dir_safe(parent, 0o750, false)?;
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if !md.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("refusing to replace non-socket path {}", path.display()),
            ));
        }
        // Probe whether another DRA plugin instance is actively listening.
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("another DRA plugin is already listening on {}", path.display()),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(path)?;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("another DRA plugin is already listening on {}", path.display()),
                ));
            }
            Err(e) => return Err(e),
        }
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let md = std::fs::symlink_metadata(path)?;
    Ok((
        listener,
        SocketGuard {
            path: path.to_path_buf(),
            dev: md.dev(),
            ino: md.ino(),
        },
    ))
}

/// Inspects the Unix peer UID of an accepted connection and permits only root
/// (kubelet) or the plugin's own effective UID.
fn peer_uid_allowed(stream: &tokio::net::UnixStream) -> bool {
    let Ok(cred) = stream.peer_cred() else {
        return false;
    };
    let uid = cred.uid();
    uid == 0 || uid == current_euid()
}

struct PeerAuthUnixStream {
    listener: tokio::net::UnixListener,
}

impl tokio_stream::Stream for PeerAuthUnixStream {
    type Item = io::Result<tokio::net::UnixStream>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match self.listener.poll_accept(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok((stream, _))) => {
                    if peer_uid_allowed(&stream) {
                        return Poll::Ready(Some(Ok(stream)));
                    }
                    // Reject unauthorized peer and keep polling for valid kubelet connections.
                    drop(stream);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Some(Err(e))),
            }
        }
    }
}

fn checkpoint_path(state_dir: &Path) -> PathBuf {
    state_dir.join("claims.json")
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

fn cleanup_stale_temps(state_dir: &Path) {
    let Ok(rd) = std::fs::read_dir(state_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        if let Some(s) = name.to_str()
            && s.starts_with(".claims.json.tmp.")
            && let Ok(md) = std::fs::symlink_metadata(entry.path())
            && md.file_type().is_file()
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn valid_request_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.contains('/')
        && !s.chars().any(char::is_control)
        && valid_k8s_label(s)
}

fn validate_checkpoint_record(key: &str, rec: &PreparedClaim) -> Result<(), String> {
    if key != rec.uid || !valid_claim_uid(&rec.uid) {
        return Err(format!("invalid claim uid {key:?}"));
    }
    if !valid_k8s_label(&rec.namespace) || !valid_k8s_name(&rec.name) {
        return Err(format!("invalid claim identity {}/{}", rec.namespace, rec.name));
    }
    if rec.devices.is_empty() || rec.devices.len() > MAX_SLICE_DEVICES {
        return Err(format!("invalid device count for claim {}", rec.uid));
    }
    for d in &rec.devices {
        if !valid_k8s_name(&d.pool_name) || !valid_k8s_label(&d.device_name) {
            return Err(format!("invalid pool/device in claim {}", rec.uid));
        }
        if d.request_names.is_empty() || !d.request_names.iter().all(|r| valid_request_name(r)) {
            return Err(format!("invalid request_names in claim {}", rec.uid));
        }
        if d.cdi_device_ids.is_empty() || !d.cdi_device_ids.iter().all(|id| valid_cdi_id(id)) {
            return Err(format!("invalid CDI device ID in claim {}", rec.uid));
        }
    }
    Ok(())
}

fn load_checkpoint(state_dir: &Path) -> io::Result<BTreeMap<String, PreparedClaim>> {
    let p = checkpoint_path(state_dir);
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&p)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e),
    };
    let md = f.metadata()?;
    if !md.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DRA checkpoint {} is not a regular file", p.display()),
        ));
    }
    let euid = current_euid();
    if md.uid() != euid && md.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("DRA checkpoint {} is owned by uid {}", p.display(), md.uid()),
        ));
    }
    if md.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "DRA checkpoint {} has unsafe mode {:o}",
                p.display(),
                md.mode() & 0o7777
            ),
        ));
    }
    if md.len() > MAX_CHECKPOINT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DRA checkpoint {} exceeds {MAX_CHECKPOINT_BYTES} bytes", p.display()),
        ));
    }
    let mut buf = Vec::with_capacity(md.len() as usize);
    f.take(MAX_CHECKPOINT_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_CHECKPOINT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DRA checkpoint {} exceeds {MAX_CHECKPOINT_BYTES} bytes", p.display()),
        ));
    }
    let claims: BTreeMap<String, PreparedClaim> = serde_json::from_slice(&buf).map_err(|e| {
        crate::diag::warn!("corrupt DRA checkpoint", path = p.display(), error = e);
        io::Error::new(io::ErrorKind::InvalidData, format!("corrupt DRA checkpoint {}: {e}", p.display()))
    })?;
    if claims.len() > MAX_STORED_CLAIMS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DRA checkpoint exceeds max stored claims ({MAX_STORED_CLAIMS})"),
        ));
    }
    for (k, v) in &claims {
        validate_checkpoint_record(k, v)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    }
    Ok(claims)
}

fn save_checkpoint(state_dir: &Path, claims: &BTreeMap<String, PreparedClaim>) -> io::Result<()> {
    let dst = checkpoint_path(state_dir);
    let seq = CHECKPOINT_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = state_dir.join(format!(".claims.json.tmp.{}.{seq}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(claims).map_err(io::Error::other)?;
    if bytes.len() as u64 > MAX_CHECKPOINT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DRA checkpoint size {} exceeds {MAX_CHECKPOINT_BYTES} bytes", bytes.len()),
        ));
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    if let Err(e) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, &dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    sync_dir(state_dir);
    Ok(())
}

/// Validates a Kubernetes API server URL: allows any `https://` authority, and
/// permits plaintext `http://` ONLY for exact loopback hosts (`127.0.0.1` or
/// `[::1]`) with no userinfo (`@`), preventing credential exfiltration.
fn valid_kube_api_server_url(server: &str) -> Result<String, String> {
    let trimmed = server.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_control) {
            return Err(format!("invalid Kubernetes API URL {server:?}"));
        }
        return Ok(trimmed.to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_control) {
            return Err(format!("refusing insecure Kubernetes API URL {server:?}"));
        }
        let is_v4_loop = authority == "127.0.0.1"
            || authority
                .strip_prefix("127.0.0.1:")
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0));
        let is_v6_loop = authority == "[::1]"
            || authority
                .strip_prefix("[::1]:")
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0));
        if is_v4_loop || is_v6_loop {
            return Ok(trimmed.to_owned());
        }
    }
    Err(format!("refusing insecure non-loopback Kubernetes API URL {server:?}"))
}

/// Minimal Kubernetes API client supporting both in-cluster ServiceAccount
/// credentials (with live projected-token reload on every request) and standard
/// kubeconfig YAML files (`--kubeconfig`, `$KUBECONFIG`, `~/.kube/config`).
struct KubeClient {
    server: String,
    agent: ureq::Agent,
    bearer: Option<String>,
    token_path: Option<PathBuf>,
}

impl KubeClient {
    fn from_env_or_kubeconfig(kubeconfig: Option<&Path>) -> Result<Self, String> {
        if let Some(kc) = kubeconfig {
            return Self::from_kubeconfig_file(kc);
        }
        if let (Ok(host), Ok(port)) = (
            std::env::var("KUBERNETES_SERVICE_HOST"),
            std::env::var("KUBERNETES_SERVICE_PORT"),
        ) && !host.is_empty()
            && !port.is_empty()
        {
            let sa_dir = Path::new("/var/run/secrets/kubernetes.io/serviceaccount");
            if sa_dir.join("token").exists() && sa_dir.join("ca.crt").exists() {
                return Self::from_in_cluster(sa_dir, &host, &port);
            }
        }
        if let Ok(kc_env) = std::env::var("KUBECONFIG")
            && let Some(first) = kc_env.split(':').find(|p| !p.trim().is_empty())
        {
            return Self::from_kubeconfig_file(Path::new(first));
        }
        if let Ok(home) = std::env::var("HOME") {
            let def = PathBuf::from(home).join(".kube/config");
            if def.exists() {
                return Self::from_kubeconfig_file(&def);
            }
        }
        Err("no Kubernetes API credentials found: pass --kubeconfig PATH or run inside a cluster with a ServiceAccount".to_owned())
    }

    fn from_in_cluster(sa_dir: &Path, host: &str, port: &str) -> Result<Self, String> {
        let token_path = sa_dir.join("token");
        let _ = std::fs::read_to_string(&token_path)
            .map_err(|e| format!("failed reading serviceaccount token: {e}"))?;
        let ca_pem = std::fs::read(sa_dir.join("ca.crt"))
            .map_err(|e| format!("failed reading serviceaccount ca.crt: {e}"))?;
        let host_fmt = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        let server = format!("https://{host_fmt}:{port}");
        Self::build(server, Some(&ca_pem), None, Some(token_path), None, None)
    }

    fn from_kubeconfig_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed reading kubeconfig {}: {e}", path.display()))?;
        let kc = parse_kubeconfig_yaml(&raw)?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("/"));
        let ca_pem = if let Some(b64) = kc.ca_data {
            Some(crate::daemon::gpu_bridge::b64_decode(&b64).map_err(|e| format!("invalid kubeconfig certificate-authority-data: {e}"))?)
        } else if let Some(p) = kc.ca_file {
            let full = if Path::new(&p).is_absolute() { PathBuf::from(p) } else { base_dir.join(p) };
            Some(std::fs::read(&full).map_err(|e| format!("failed reading CA file {}: {e}", full.display()))?)
        } else {
            None
        };
        let client_cert_pem = if let Some(b64) = kc.client_cert_data {
            Some(crate::daemon::gpu_bridge::b64_decode(&b64).map_err(|e| format!("invalid kubeconfig client-certificate-data: {e}"))?)
        } else if let Some(p) = kc.client_cert_file {
            let full = if Path::new(&p).is_absolute() { PathBuf::from(p) } else { base_dir.join(p) };
            Some(std::fs::read(&full).map_err(|e| format!("failed reading client cert {}: {e}", full.display()))?)
        } else {
            None
        };
        let client_key_pem = if let Some(b64) = kc.client_key_data {
            Some(crate::daemon::gpu_bridge::b64_decode(&b64).map_err(|e| format!("invalid kubeconfig client-key-data: {e}"))?)
        } else if let Some(p) = kc.client_key_file {
            let full = if Path::new(&p).is_absolute() { PathBuf::from(p) } else { base_dir.join(p) };
            Some(std::fs::read(&full).map_err(|e| format!("failed reading client key {}: {e}", full.display()))?)
        } else {
            None
        };
        Self::build(
            kc.server,
            ca_pem.as_deref(),
            kc.token,
            None,
            client_cert_pem.as_deref(),
            client_key_pem.as_deref(),
        )
    }

    fn build(
        server: String,
        ca_pem: Option<&[u8]>,
        bearer: Option<String>,
        token_path: Option<PathBuf>,
        client_cert_pem: Option<&[u8]>,
        client_key_pem: Option<&[u8]>,
    ) -> Result<Self, String> {
        let server = valid_kube_api_server_url(&server)?;
        let mut tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()));
        if let Some(pem) = ca_pem {
            let mut certs = Vec::new();
            for item in ureq::tls::parse_pem(pem) {
                if let Ok(ureq::tls::PemItem::Certificate(c)) = item {
                    certs.push(c.to_owned());
                }
            }
            if certs.is_empty() {
                return Err("no X.509 certificates found in Kubernetes CA bundle".to_owned());
            }
            tls = tls.root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)));
        }
        if let (Some(cert_pem), Some(key_pem)) = (client_cert_pem, client_key_pem) {
            let mut certs = Vec::new();
            for item in ureq::tls::parse_pem(cert_pem) {
                if let Ok(ureq::tls::PemItem::Certificate(c)) = item {
                    certs.push(c.to_owned());
                }
            }
            let mut key: Option<ureq::tls::PrivateKey<'static>> = None;
            for item in ureq::tls::parse_pem(key_pem) {
                if let Ok(ureq::tls::PemItem::PrivateKey(k)) = item {
                    key = Some(k.to_owned());
                    break;
                }
            }
            let key = key.ok_or_else(|| "no private key found in kubeconfig client key".to_owned())?;
            if certs.is_empty() {
                return Err("no certificate found in kubeconfig client cert".to_owned());
            }
            tls = tls.client_cert(Some(ureq::tls::ClientCert::new_with_certs(&certs, key)));
        }
        let cfg = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(3)))
            .timeout_global(Some(Duration::from_secs(5)))
            .tls_config(tls.build())
            .build();
        Ok(Self {
            server,
            agent: cfg.into(),
            bearer,
            token_path,
        })
    }

    fn current_bearer(&self) -> Result<Option<String>, String> {
        if let Some(ref tp) = self.token_path {
            let tok = std::fs::read_to_string(tp)
                .map_err(|e| format!("failed reloading serviceaccount token {}: {e}", tp.display()))?
                .trim()
                .to_owned();
            return Ok(Some(tok));
        }
        Ok(self.bearer.clone())
    }

    fn fetch_resource_claim(&self, namespace: &str, name: &str) -> Result<Value, String> {
        if !valid_k8s_label(namespace) || !valid_k8s_name(name) {
            return Err(format!("invalid ResourceClaim path {namespace}/{name}"));
        }
        let url = format!(
            "{}/apis/resource.k8s.io/v1/namespaces/{namespace}/resourceclaims/{name}",
            self.server
        );
        let mut req = self.agent.get(&url).header("Accept", "application/json");
        if let Some(tok) = self.current_bearer()? {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let resp = req
            .call()
            .map_err(|e| format!("Kubernetes API request for ResourceClaim {namespace}/{name} failed: {e}"))?;
        let mut body = Vec::new();
        resp.into_body()
            .into_reader()
            .take(MAX_CLAIM_JSON_BYTES + 1)
            .read_to_end(&mut body)
            .map_err(|e| format!("failed reading ResourceClaim response: {e}"))?;
        if body.len() as u64 > MAX_CLAIM_JSON_BYTES {
            return Err("ResourceClaim response exceeded 2 MiB cap".to_owned());
        }
        serde_json::from_slice(&body)
            .map_err(|e| format!("invalid ResourceClaim JSON from API server: {e}"))
    }

    /// Creates or updates a `resource.k8s.io/v1` `ResourceSlice` so kubelet
    /// restarts or deregistration wipes automatically restore this node's GPUs.
    /// Re-reads rotated ServiceAccount tokens before each HTTP request and
    /// advances `spec.pool.generation` whenever the device inventory changes.
    fn upsert_resource_slice(&self, slice: &Value) -> Result<(), String> {
        let name = slice["metadata"]["name"]
            .as_str()
            .filter(|s| valid_k8s_label(s))
            .ok_or_else(|| "invalid ResourceSlice metadata.name".to_owned())?;
        let item_url = format!("{}/apis/resource.k8s.io/v1/resourceslices/{name}", self.server);
        let list_url = format!("{}/apis/resource.k8s.io/v1/resourceslices", self.server);

        // Fetch existing ResourceSlice (with a fresh bearer token).
        let mut get_req = self.agent.get(&item_url).header("Accept", "application/json");
        if let Some(tok) = self.current_bearer()? {
            get_req = get_req.header("Authorization", &format!("Bearer {tok}"));
        }
        let existing = match get_req.call() {
            Ok(resp) => {
                let mut buf = Vec::new();
                let _ = resp
                    .into_body()
                    .into_reader()
                    .take(MAX_CLAIM_JSON_BYTES)
                    .read_to_end(&mut buf);
                Some(
                    serde_json::from_slice::<Value>(&buf)
                        .map_err(|e| format!("invalid existing ResourceSlice JSON for {name}: {e}"))?,
                )
            }
            Err(ureq::Error::StatusCode(404)) => None,
            Err(e) => {
                return Err(format!("failed checking ResourceSlice {name}: {e}"));
            }
        };

        let mut payload = slice.clone();
        if let Some(cur) = existing {
            if cur["spec"]["driver"] != payload["spec"]["driver"]
                || cur["spec"]["nodeName"] != payload["spec"]["nodeName"]
            {
                return Err(format!(
                    "refusing to update ResourceSlice {name}: owned by ({:?}, {:?}), expected ({:?}, {:?})",
                    cur["spec"]["driver"].as_str(),
                    cur["spec"]["nodeName"].as_str(),
                    payload["spec"]["driver"].as_str(),
                    payload["spec"]["nodeName"].as_str(),
                ));
            }
            if devices_equivalent(&cur["spec"]["devices"], &payload["spec"]["devices"]) {
                return Ok(());
            }
            let rv = cur["metadata"]["resourceVersion"]
                .as_str()
                .ok_or_else(|| format!("existing ResourceSlice {name} missing resourceVersion"))?;
            let prev_gen = cur["spec"]["pool"]["generation"].as_i64().unwrap_or(1).max(1);
            let next_gen = prev_gen.saturating_add(1);
            payload["metadata"]["resourceVersion"] = Value::String(rv.to_owned());
            payload["spec"]["pool"]["generation"] = Value::from(next_gen);
            let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
            let mut put_req = self
                .agent
                .put(&item_url)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json");
            if let Some(tok) = self.current_bearer()? {
                put_req = put_req.header("Authorization", &format!("Bearer {tok}"));
            }
            put_req
                .send(bytes.as_slice())
                .map_err(|e| format!("failed updating ResourceSlice {name}: {e}"))?;
        } else {
            let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
            let mut post_req = self
                .agent
                .post(&list_url)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json");
            if let Some(tok) = self.current_bearer()? {
                post_req = post_req.header("Authorization", &format!("Bearer {tok}"));
            }
            post_req
                .send(bytes.as_slice())
                .map_err(|e| format!("failed creating ResourceSlice {name}: {e}"))?;
        }
        Ok(())
    }

    /// Deletes a stale `ResourceSlice` only after verifying it belongs to
    /// `(expected_driver, expected_node)` so a custom driver never deletes
    /// another driver's slice on the same node.
    fn delete_resource_slice(
        &self,
        name: &str,
        expected_driver: &str,
        expected_node: &str,
    ) -> Result<(), String> {
        if !valid_k8s_label(name) {
            return Err(format!("invalid ResourceSlice name {name:?}"));
        }
        let item_url = format!("{}/apis/resource.k8s.io/v1/resourceslices/{name}", self.server);
        let mut get_req = self.agent.get(&item_url).header("Accept", "application/json");
        if let Some(tok) = self.current_bearer()? {
            get_req = get_req.header("Authorization", &format!("Bearer {tok}"));
        }
        let existing = match get_req.call() {
            Ok(resp) => {
                let mut buf = Vec::new();
                let _ = resp
                    .into_body()
                    .into_reader()
                    .take(MAX_CLAIM_JSON_BYTES)
                    .read_to_end(&mut buf);
                serde_json::from_slice::<Value>(&buf)
                    .map_err(|e| format!("invalid ResourceSlice JSON for {name}: {e}"))?
            }
            Err(ureq::Error::StatusCode(404)) => return Ok(()),
            Err(e) => return Err(format!("failed checking ResourceSlice {name} before delete: {e}")),
        };
        if existing["spec"]["driver"].as_str() != Some(expected_driver)
            || existing["spec"]["nodeName"].as_str() != Some(expected_node)
        {
            return Err(format!(
                "refusing to delete ResourceSlice {name}: owned by ({:?}, {:?}), expected ({expected_driver:?}, {expected_node:?})",
                existing["spec"]["driver"].as_str(),
                existing["spec"]["nodeName"].as_str(),
            ));
        }
        let uid = existing["metadata"]["uid"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("existing ResourceSlice {name} missing metadata.uid"))?;
        let del_body = serde_json::to_vec(&serde_json::json!({
            "apiVersion": "v1",
            "kind": "DeleteOptions",
            "preconditions": { "uid": uid }
        }))
        .map_err(|e| e.to_string())?;
        let mut del_req = self
            .agent
            .delete(&item_url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json");
        if let Some(tok) = self.current_bearer()? {
            del_req = del_req.header("Authorization", &format!("Bearer {tok}"));
        }
        match del_req.force_send_body().send(del_body.as_slice()) {
            Ok(_) | Err(ureq::Error::StatusCode(404)) => Ok(()),
            Err(e) => Err(format!("failed deleting stale ResourceSlice {name}: {e}")),
        }
    }
}

/// Parses a Kubernetes integer resource quantity (binary Ki/Mi/Gi/Ti/Pi/Ei or
/// decimal k/M/G/T/P/E or plain bytes) into bytes for canonical comparison.
fn parse_k8s_quantity_bytes(s: &str) -> Option<u128> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let idx = s
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(s.len());
    let num: u128 = s[..idx].parse().ok()?;
    let unit = &s[idx..];
    let mult: u128 = match unit {
        "" => 1,
        "Ki" => 1024,
        "Mi" => 1024u128.pow(2),
        "Gi" => 1024u128.pow(3),
        "Ti" => 1024u128.pow(4),
        "Pi" => 1024u128.pow(5),
        "Ei" => 1024u128.pow(6),
        "k" => 1000,
        "M" => 1000u128.pow(2),
        "G" => 1000u128.pow(3),
        "T" => 1000u128.pow(4),
        "P" => 1000u128.pow(5),
        "E" => 1000u128.pow(6),
        _ => return None,
    };
    num.checked_mul(mult)
}

fn canonicalize_device_for_compare(dev: &Value) -> Value {
    let mut out = dev.clone();
    if let Some(cap) = out.get_mut("capacity").and_then(Value::as_object_mut) {
        for entry in cap.values_mut() {
            if let Some(s) = entry.get("value").and_then(Value::as_str)
                && let Some(bytes) = parse_k8s_quantity_bytes(s)
            {
                entry["value"] = Value::String(bytes.to_string());
            }
        }
    }
    out
}

fn devices_equivalent(a: &Value, b: &Value) -> bool {
    let (Some(va), Some(vb)) = (a.as_array(), b.as_array()) else {
        return a == b;
    };
    if va.len() != vb.len() {
        return false;
    }
    va.iter()
        .zip(vb.iter())
        .all(|(x, y)| canonicalize_device_for_compare(x) == canonicalize_device_for_compare(y))
}

struct ParsedKubeconfig {
    server: String,
    ca_data: Option<String>,
    ca_file: Option<String>,
    token: Option<String>,
    client_cert_data: Option<String>,
    client_cert_file: Option<String>,
    client_key_data: Option<String>,
    client_key_file: Option<String>,
}

fn parse_kubeconfig_yaml(raw: &str) -> Result<ParsedKubeconfig, String> {
    let val = yaml_to_json(raw)?;
    let cur = val["current-context"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "kubeconfig is missing current-context; refusing to guess target cluster".to_owned()
        })?;
    let contexts = val["contexts"]
        .as_array()
        .ok_or_else(|| "kubeconfig has no contexts".to_owned())?;
    let ctx_entry = contexts
        .iter()
        .find(|c| c["name"].as_str() == Some(cur))
        .ok_or_else(|| {
            format!("kubeconfig current-context {cur:?} not found in contexts; refusing to guess target cluster")
        })?;
    let cluster_name = ctx_entry["context"]["cluster"]
        .as_str()
        .ok_or_else(|| "kubeconfig context missing cluster".to_owned())?;
    let user_name = ctx_entry["context"]["user"].as_str().unwrap_or("");

    let cluster = val["clusters"]
        .as_array()
        .and_then(|a| a.iter().find(|c| c["name"].as_str() == Some(cluster_name)))
        .map(|c| &c["cluster"])
        .ok_or_else(|| format!("kubeconfig missing cluster {cluster_name:?}"))?;
    let server = cluster["server"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "kubeconfig cluster missing server URL".to_owned())?
        .to_owned();
    let user = val["users"]
        .as_array()
        .and_then(|a| a.iter().find(|u| u["name"].as_str() == Some(user_name)))
        .map(|u| &u["user"]);

    let str_opt = |v: Option<&Value>, k: &str| -> Option<String> {
        v.and_then(|o| o[k].as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    Ok(ParsedKubeconfig {
        server,
        ca_data: str_opt(Some(cluster), "certificate-authority-data"),
        ca_file: str_opt(Some(cluster), "certificate-authority"),
        token: str_opt(user, "token"),
        client_cert_data: str_opt(user, "client-certificate-data"),
        client_cert_file: str_opt(user, "client-certificate"),
        client_key_data: str_opt(user, "client-key-data"),
        client_key_file: str_opt(user, "client-key"),
    })
}

fn yaml_to_json(raw: &str) -> Result<Value, String> {
    use saphyr_parser::{Event, Parser};
    enum Frame {
        Seq(Vec<Value>),
        Map(serde_json::Map<String, Value>, Option<String>),
    }
    let parser = Parser::new_from_str(raw);
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Value> = None;

    let push_val = |stack: &mut Vec<Frame>, root: &mut Option<Value>, val: Value| -> Result<(), String> {
        match stack.last_mut() {
            None => *root = Some(val),
            Some(Frame::Seq(v)) => v.push(val),
            Some(Frame::Map(m, key)) => {
                if let Some(k) = key.take() {
                    m.insert(k, val);
                } else {
                    let s = val.as_str().ok_or_else(|| "non-string YAML map key".to_owned())?;
                    *key = Some(s.to_owned());
                }
            }
        }
        Ok(())
    };

    for ev in parser {
        let (ev, _) = ev.map_err(|e| format!("invalid YAML: {e}"))?;
        match ev {
            Event::Alias(_) => return Err("YAML aliases are not allowed in kubeconfig".to_owned()),
            Event::SequenceStart(_, _) => {
                if stack.len() >= 32 {
                    return Err("YAML nesting depth exceeded".to_owned());
                }
                stack.push(Frame::Seq(Vec::new()));
            }
            Event::SequenceEnd => {
                let Some(Frame::Seq(v)) = stack.pop() else {
                    return Err("unbalanced YAML sequence".to_owned());
                };
                push_val(&mut stack, &mut root, Value::Array(v))?;
            }
            Event::MappingStart(_, _) => {
                if stack.len() >= 32 {
                    return Err("YAML nesting depth exceeded".to_owned());
                }
                stack.push(Frame::Map(serde_json::Map::new(), None));
            }
            Event::MappingEnd => {
                let Some(Frame::Map(m, key)) = stack.pop() else {
                    return Err("unbalanced YAML mapping".to_owned());
                };
                if key.is_some() {
                    return Err("dangling YAML map key".to_owned());
                }
                push_val(&mut stack, &mut root, Value::Object(m))?;
            }
            Event::Scalar(s, _, _, _) => {
                push_val(&mut stack, &mut root, Value::String(s.into_owned()))?;
            }
            Event::StreamStart
            | Event::StreamEnd
            | Event::DocumentStart(_)
            | Event::DocumentEnd
            | Event::Nothing => {}
        }
    }
    root.ok_or_else(|| "empty kubeconfig YAML".to_owned())
}

pub struct RegistrationService {
    state: Arc<DraState>,
}

#[tonic::async_trait]
impl reg_pb::registration_server::Registration for RegistrationService {
    async fn get_info(
        &self,
        _request: Request<reg_pb::InfoRequest>,
    ) -> Result<Response<reg_pb::PluginInfo>, Status> {
        Ok(Response::new(reg_pb::PluginInfo {
            r#type: DRA_PLUGIN_TYPE.to_owned(),
            name: self.state.cfg.driver.clone(),
            endpoint: self.state.cfg.plugin_socket.display().to_string(),
            supported_versions: vec![DRA_V1_VERSION.to_owned()],
        }))
    }

    async fn notify_registration_status(
        &self,
        request: Request<reg_pb::RegistrationStatus>,
    ) -> Result<Response<reg_pb::RegistrationStatusResponse>, Status> {
        let st = request.into_inner();
        self.state
            .registered
            .store(st.plugin_registered, Ordering::Release);
        if st.plugin_registered {
            crate::diag::info!(
                "DRA plugin registered with kubelet",
                driver = self.state.cfg.driver,
                endpoint = self.state.cfg.plugin_socket.display()
            );
        } else {
            crate::diag::warn!(
                "DRA plugin registration failed",
                driver = self.state.cfg.driver,
                error = st.error
            );
        }
        // Wake reconciliation asynchronously without blocking kubelet's 5s RPC
        // deadline: publishes when registered+ready, withdraws on failure.
        self.state.slice_notify.notify_one();
        Ok(Response::new(reg_pb::RegistrationStatusResponse {}))
    }
}

pub struct DraPluginService {
    state: Arc<DraState>,
}

#[tonic::async_trait]
impl dra_pb::dra_plugin_server::DraPlugin for DraPluginService {
    async fn node_prepare_resources(
        &self,
        request: Request<dra_pb::NodePrepareResourcesRequest>,
    ) -> Result<Response<dra_pb::NodePrepareResourcesResponse>, Status> {
        let claims = request.into_inner().claims;
        if claims.len() > MAX_CLAIMS_PER_REQUEST {
            return Err(Status::invalid_argument(format!(
                "too many claims in NodePrepareResources ({} > {MAX_CLAIMS_PER_REQUEST})",
                claims.len()
            )));
        }
        let state = self.state.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut out = HashMap::with_capacity(claims.len());
            for claim in &claims {
                out.insert(claim.uid.clone(), state.prepare_claim(claim));
            }
            out
        })
        .await
        .map_err(|e| Status::internal(format!("DRA prepare worker failed: {e}")))?;
        Ok(Response::new(dra_pb::NodePrepareResourcesResponse { claims: out }))
    }

    async fn node_unprepare_resources(
        &self,
        request: Request<dra_pb::NodeUnprepareResourcesRequest>,
    ) -> Result<Response<dra_pb::NodeUnprepareResourcesResponse>, Status> {
        let claims = request.into_inner().claims;
        if claims.len() > MAX_CLAIMS_PER_REQUEST {
            return Err(Status::invalid_argument(format!(
                "too many claims in NodeUnprepareResources ({} > {MAX_CLAIMS_PER_REQUEST})",
                claims.len()
            )));
        }
        let state = self.state.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut out = HashMap::with_capacity(claims.len());
            for claim in &claims {
                out.insert(claim.uid.clone(), state.unprepare_claim(claim));
            }
            out
        })
        .await
        .map_err(|e| Status::internal(format!("DRA unprepare worker failed: {e}")))?;
        Ok(Response::new(dra_pb::NodeUnprepareResourcesResponse { claims: out }))
    }
}

fn live_host_gpu_report() -> Value {
    if crate::client::alive()
        && let Ok(v) = crate::client::get("/kiri/gpu")
    {
        return v;
    }
    crate::daemon::gpu_bridge::report()
}

/// Entrypoint for `kiri gpu dra-plugin`. Runs both the kubelet registration
/// and `DRAPlugin` gRPC servers until terminated by SIGINT/SIGTERM.
pub fn run(args: &[String]) -> io::Result<()> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
        || matches!(args.first().map(String::as_str), Some("help"))
    {
        println!("{USAGE}");
        return Ok(());
    }
    let cfg = parse_args(args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let kube = Arc::new(
        KubeClient::from_env_or_kubeconfig(cfg.kubeconfig.as_deref())
            .map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))?,
    );
    let kube_fetch = kube.clone();
    let claim_fetcher: ClaimFetcher =
        Arc::new(move |ns, name| kube_fetch.fetch_resource_claim(ns, name));
    let kube_pub = kube.clone();
    let slice_publisher: SlicePublisher =
        Arc::new(move |slice| kube_pub.upsert_resource_slice(slice));
    let kube_del = kube.clone();
    let slice_deleter: SliceDeleter = Arc::new(move |name, drv, node| {
        kube_del.delete_resource_slice(name, drv, node)
    });
    install_shutdown_handlers();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(serve(
        cfg,
        Arc::new(live_host_gpu_report),
        claim_fetcher,
        slice_publisher,
        slice_deleter,
    ))
}

async fn reconcile_slices_loop(state: Arc<DraState>) {
    let mut backoff_secs = 2u64;
    loop {
        if SHUTDOWN_FLAG.load(Ordering::Acquire) {
            return;
        }
        let st = state.clone();
        let res = tokio::task::spawn_blocking(move || st.reconcile_node_slice()).await;
        let wait_secs = match res {
            Ok(Ok(())) => {
                backoff_secs = 2;
                30
            }
            Ok(Err(e)) => {
                crate::diag::warn!(
                    "DRA ResourceSlice reconciliation failed, will retry",
                    driver = state.cfg.driver,
                    error = e,
                    retry_secs = backoff_secs
                );
                let cur = backoff_secs;
                backoff_secs = (backoff_secs * 2).min(30);
                cur
            }
            Err(e) => {
                crate::diag::warn!(
                    "DRA ResourceSlice reconciliation task panicked",
                    driver = state.cfg.driver,
                    error = e
                );
                30
            }
        };
        tokio::select! {
            _ = shutdown_signal() => return,
            _ = state.slice_notify.notified() => {
                backoff_secs = 2;
            }
            _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
        }
    }
}

async fn serve(
    cfg: PluginConfig,
    gpu_provider: GpuProvider,
    claim_fetcher: ClaimFetcher,
    slice_publisher: SlicePublisher,
    slice_deleter: SliceDeleter,
) -> io::Result<()> {
    let reg_sock = cfg.registrar_socket.clone();
    let plug_sock = cfg.plugin_socket.clone();
    let state = Arc::new(DraState::new(
        cfg,
        gpu_provider,
        claim_fetcher,
        slice_publisher,
        slice_deleter,
    )?);

    let (reg_listener, _reg_guard) = bind_unix_socket(&reg_sock)?;
    let (plug_listener, _plug_guard) = bind_unix_socket(&plug_sock)?;

    let reg_svc = reg_pb::registration_server::RegistrationServer::new(RegistrationService {
        state: state.clone(),
    });
    let dra_svc = dra_pb::dra_plugin_server::DraPluginServer::new(DraPluginService {
        state: state.clone(),
    });

    eprintln!(
        "kiri DRA plugin listening: driver={} registrar={} plugin={}",
        state.cfg.driver,
        reg_sock.display(),
        plug_sock.display()
    );

    let reg_stream = PeerAuthUnixStream {
        listener: reg_listener,
    };
    let plug_stream = PeerAuthUnixStream {
        listener: plug_listener,
    };

    let reg_fut = tonic::transport::Server::builder()
        .add_service(reg_svc)
        .serve_with_incoming_shutdown(reg_stream, shutdown_signal());
    let plug_fut = tonic::transport::Server::builder()
        .add_service(dra_svc)
        .serve_with_incoming_shutdown(plug_stream, shutdown_signal());
    let rec_fut = reconcile_slices_loop(state.clone());

    let (r1, r2, ()) = tokio::join!(reg_fut, plug_fut, rec_fut);
    r1.map_err(io::Error::other)?;
    r2.map_err(io::Error::other)?;
    Ok(())
}

fn yaml_quote_capped(raw: &str, max_bytes: usize) -> String {
    let mut clipped = String::new();
    for ch in raw.chars() {
        let clean = if ch.is_control() { ' ' } else { ch };
        if clipped.len() + clean.len_utf8() > max_bytes {
            break;
        }
        clipped.push(clean);
    }
    let mut out = String::with_capacity(clipped.len() + 2);
    out.push('"');
    for ch in clipped.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn yaml_attr_string(raw: &str) -> String {
    yaml_quote_capped(raw, MAX_DRA_ATTR_BYTES)
}

fn sha256_hex(input: &str, hex_chars: usize) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(hex_chars);
    for b in digest {
        if out.len() >= hex_chars {
            break;
        }
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out.truncate(hex_chars);
    out
}

/// Builds a unique RFC 1123 DNS-label-valid (`<= 63` chars) `ResourceSlice`
/// `metadata.name` scoped to BOTH `driver` and `node_name`. Always includes
/// a 24-hex-char (96-bit) SHA-256 digest of `"{driver}\0{node_name}"` so
/// distinct nodes or distinct drivers on the same node never collide.
fn slice_name_for(driver: &str, node_name: &str) -> String {
    let prefix = "kiri-gpu-";
    let key = format!("{driver}\0{node_name}");
    let hash = sha256_hex(&key, 24);
    let max_slug = 63 - prefix.len() - 1 - hash.len();
    let slug: String = node_name
        .chars()
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' { c } else { '-' })
        .take(max_slug)
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        format!("{prefix}{hash}")
    } else {
        format!("{prefix}{trimmed}-{hash}")
    }
}

fn format_k8s_mem_mib(mem_mib: u64) -> String {
    if mem_mib > 0 && mem_mib % 1024 == 0 {
        format!("{}Gi", mem_mib / 1024)
    } else {
        format!("{mem_mib}Mi")
    }
}

fn attr_str_capped(raw: &str) -> String {
    let mut clipped = String::new();
    for ch in raw.chars() {
        let clean = if ch.is_control() { ' ' } else { ch };
        if clipped.len() + clean.len_utf8() > MAX_DRA_ATTR_BYTES {
            break;
        }
        clipped.push(clean);
    }
    clipped
}

/// Builds the `resource.k8s.io/v1` `ResourceSlice` JSON object published by
/// `kiri gpu dra-plugin` upon kubelet registration.
fn build_resource_slice_json(gpu: &Value, node_name: &str, driver: &str) -> Result<Value, String> {
    use serde_json::json;
    if !valid_k8s_name(node_name) {
        return Err(format!("invalid Kubernetes node name {node_name:?}"));
    }
    if !valid_driver_name(driver) {
        return Err(format!("invalid DRA driver name {driver:?}"));
    }
    if gpu["ready"].as_bool() != Some(true) {
        let hint = gpu["hint"].as_str().unwrap_or("GPU is not ready");
        return Err(format!("GPU is not ready on node {node_name}: {hint}"));
    }
    let backend = gpu["backend"].as_str().unwrap_or("");
    let devices = gpu["devices"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "no ready GPU devices reported".to_owned())?;
    let slice_name = slice_name_for(driver, node_name);

    let slice_devices: Vec<Value> = if backend == "apple-metal" {
        let dev0 = &devices[0];
        let model = attr_str_capped(
            dev0["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("Apple Silicon GPU"),
        );
        let mem_mib = dev0["memory_mib"].as_u64().unwrap_or(0);
        let inf_configured = gpu["inference"]["configured"].as_bool().unwrap_or(false);
        let mut metal_dev = json!({
            "name": "apple-metal",
            "attributes": {
                "vendor": { "string": "apple" },
                "mode": { "string": "metal" },
                "model": { "string": model },
                "cdi": { "string": "gpu.runkiri.com/apple=metal" }
            }
        });
        if mem_mib > 0 {
            metal_dev["capacity"] = json!({ "memory": { "value": format_k8s_mem_mib(mem_mib) } });
        }
        let llama_dev = json!({
            "name": "apple-llama",
            "attributes": {
                "vendor": { "string": "apple" },
                "mode": { "string": "llama" },
                "model": { "string": model },
                "inferenceConfigured": { "bool": inf_configured },
                "cdi": { "string": "gpu.runkiri.com/apple=llama" }
            }
        });
        vec![metal_dev, llama_dev]
    } else {
        let inv = live_inventory(gpu, node_name)?;
        let mut out = Vec::new();
        for (dev_name, cdi) in inv {
            let meta = devices
                .iter()
                .find(|d| d["cdi_name"].as_str() == Some(cdi.as_str()));
            let vendor = attr_str_capped(meta.and_then(|d| d["vendor"].as_str()).unwrap_or("gpu"));
            let model = attr_str_capped(meta.and_then(|d| d["name"].as_str()).unwrap_or(&cdi));
            out.push(json!({
                "name": dev_name,
                "attributes": {
                    "vendor": { "string": vendor },
                    "model": { "string": model },
                    "cdi": { "string": attr_str_capped(&cdi) }
                }
            }));
        }
        out
    };

    Ok(json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceSlice",
        "metadata": {
            "name": slice_name
        },
        "spec": {
            "driver": driver,
            "nodeName": node_name,
            "pool": {
                "name": node_name,
                "generation": 1,
                "resourceSliceCount": 1
            },
            "devices": slice_devices
        }
    }))
}

/// Renders properly-indented Kubernetes 1.37 `resource.k8s.io/v1` `DeviceClass`
/// and `ResourceSlice` manifests for a node running `kiri gpu dra-plugin`.
pub fn render_dra_manifest(gpu: &Value, node_name: &str, driver: &str) -> Result<String, String> {
    if !valid_k8s_name(node_name) {
        return Err(format!("invalid Kubernetes node name {node_name:?}"));
    }
    if !valid_driver_name(driver) {
        return Err(format!("invalid DRA driver name {driver:?}"));
    }
    if gpu["ready"].as_bool() != Some(true) {
        let hint = gpu["hint"].as_str().unwrap_or("GPU is not ready");
        return Err(format!("cannot generate DRA manifest while GPU is not ready: {hint}"));
    }
    let backend = gpu["backend"].as_str().unwrap_or("");
    let devices = gpu["devices"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "no ready GPU devices reported".to_owned())?;

    // Preserve the full valid DNS nodeName and pool name (up to 253 bytes).
    let node_q = yaml_quote_capped(node_name, 253);
    let slice_name = slice_name_for(driver, node_name);

    if backend == "apple-metal" {
        let dev0 = &devices[0];
        let model = dev0["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("Apple Silicon GPU");
        let model_q = yaml_attr_string(model);
        let mem_mib = dev0["memory_mib"].as_u64().unwrap_or(0);
        let inf_configured = gpu["inference"]["configured"].as_bool().unwrap_or(false);
        let mem_block = if mem_mib > 0 {
            format!("      capacity:\n        memory:\n          value: \"{}\"\n", format_k8s_mem_mib(mem_mib))
        } else {
            String::new()
        };
        let yaml = format!(
r#"# Generated by Kiri (`kiri gpu dra-manifest`) for Kubernetes 1.37 DRA.
# Run `kiri gpu dra-plugin --driver {driver}` on the kubelet node so kubelet can call NodePrepareResources.
# Required RBAC for in-cluster ServiceAccount: resource.k8s.io resourceslices (get,create,update,delete) and resourceclaims (get).
apiVersion: resource.k8s.io/v1
kind: DeviceClass
metadata:
  name: {driver}
spec:
  selectors:
    - cel:
        expression: "device.driver == '{driver}' && device.attributes['{driver}'].mode == 'metal'"
---
apiVersion: resource.k8s.io/v1
kind: DeviceClass
metadata:
  name: metal.{driver}
spec:
  selectors:
    - cel:
        expression: "device.driver == '{driver}' && device.attributes['{driver}'].mode == 'metal'"
---
apiVersion: resource.k8s.io/v1
kind: DeviceClass
metadata:
  name: llama.{driver}
spec:
  selectors:
    - cel:
        expression: "device.driver == '{driver}' && device.attributes['{driver}'].mode == 'llama'"
---
apiVersion: resource.k8s.io/v1
kind: ResourceSlice
metadata:
  name: {slice_name}
spec:
  driver: {driver}
  nodeName: {node_q}
  pool:
    name: {node_q}
    generation: 1
    resourceSliceCount: 1
  devices:
    - name: apple-metal
      attributes:
        vendor:
          string: "apple"
        mode:
          string: "metal"
        model:
          string: {model_q}
        cdi:
          string: "gpu.runkiri.com/apple=metal"
{mem_block}    - name: apple-llama
      attributes:
        vendor:
          string: "apple"
        mode:
          string: "llama"
        model:
          string: {model_q}
        inferenceConfigured:
          bool: {inf_configured}
        cdi:
          string: "gpu.runkiri.com/apple=llama"
"#
        );
        return Ok(yaml);
    }

    let mut yaml = format!(
r#"# Generated by Kiri (`kiri gpu dra-manifest`) for Kubernetes 1.37 DRA.
# Run `kiri gpu dra-plugin --driver {driver}` on the kubelet node so kubelet can call NodePrepareResources.
# Required RBAC for in-cluster ServiceAccount: resource.k8s.io resourceslices (get,create,update,delete) and resourceclaims (get).
apiVersion: resource.k8s.io/v1
kind: DeviceClass
metadata:
  name: {driver}
spec:
  selectors:
    - cel:
        expression: "device.driver == '{driver}'"
---
apiVersion: resource.k8s.io/v1
kind: ResourceSlice
metadata:
  name: {slice_name}
spec:
  driver: {driver}
  nodeName: {node_q}
  pool:
    name: {node_q}
    generation: 1
    resourceSliceCount: 1
  devices:
"#
    );
    let inv = live_inventory(gpu, node_name)?;
    for (dev_name, cdi) in inv {
        let meta = devices
            .iter()
            .find(|d| d["cdi_name"].as_str() == Some(cdi.as_str()));
        let vendor = meta.and_then(|d| d["vendor"].as_str()).unwrap_or("gpu");
        let model = meta.and_then(|d| d["name"].as_str()).unwrap_or(&cdi);
        yaml.push_str(&format!(
            "    - name: {dev_name}\n      attributes:\n        vendor:\n          string: {}\n        model:\n          string: {}\n        cdi:\n          string: {}\n",
            yaml_attr_string(vendor),
            yaml_attr_string(model),
            yaml_attr_string(&cdi),
        ));
    }
    Ok(yaml)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dra_pb::dra_plugin_server::DraPlugin;
    use reg_pb::registration_server::Registration;
    use serde_json::json;

    #[test]
    fn dra_plugin_handles_registration_prepare_checkpoint_and_unprepare() {
        let dir = PathBuf::from(format!("/tmp/kiri-dra-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_dir = dir.join("state");
        let cdi_dir = dir.join("cdi");

        let cfg = PluginConfig {
            driver: DEFAULT_DRIVER.to_owned(),
            node_name: "gpu-node-01".to_owned(),
            kubeconfig: None,
            cdi_dir: Some(cdi_dir.clone()),
            registrar_socket: dir.join("reg.sock"),
            plugin_socket: dir.join("dra.sock"),
            state_dir: state_dir.clone(),
        };

        let ready_flag = Arc::new(AtomicBool::new(true));
        let rf = ready_flag.clone();
        let gpu_provider: GpuProvider = Arc::new(move || {
            json!({
                "backend": "linux-cdi",
                "enabled": rf.load(Ordering::Acquire),
                "ready": rf.load(Ordering::Acquire),
                "devices": [
                    { "name": "nvidia.com/gpu=0", "vendor": "nvidia", "cdi_name": "nvidia.com/gpu=0" },
                    { "name": "nvidia.com/gpu=1", "vendor": "nvidia", "cdi_name": "nvidia.com/gpu=1" }
                ]
            })
        });

        let dev0_name = linux_device_name_for_cdi("nvidia.com/gpu=0");
        let dev1_name = linux_device_name_for_cdi("nvidia.com/gpu=1");
        let d0 = dev0_name.clone();
        let d1 = dev1_name.clone();
        let claim_reallocated = Arc::new(AtomicBool::new(false));
        let cr = claim_reallocated.clone();
        let claim_fetcher: ClaimFetcher = Arc::new(move |ns, name| {
            match (ns, name) {
                ("default", "claim-gpu1") => {
                    if cr.load(Ordering::Acquire) {
                        return Err("claim default/claim-gpu1 was deleted".to_owned());
                    }
                    Ok(json!({
                        "metadata": { "uid": "uid-gpu1", "namespace": "default", "name": "claim-gpu1" },
                        "status": {
                            "allocation": {
                                "devices": {
                                    "results": [
                                        { "driver": "gpu.runkiri.com", "pool": "gpu-node-01", "device": d1, "request": "worker-gpu/sub-0" }
                                    ]
                                }
                            }
                        }
                    }))
                }
                ("default", "claim-both") => Ok(json!({
                    "metadata": { "uid": "uid-both", "namespace": "default", "name": "claim-both" },
                    "status": {
                        "allocation": {
                            "devices": {
                                "results": [
                                    { "driver": "gpu.runkiri.com", "pool": "gpu-node-01", "device": d0, "request": "train-0" },
                                    { "driver": "gpu.runkiri.com", "pool": "gpu-node-01", "device": d1, "request": "train-1" }
                                ]
                            }
                        }
                    }
                })),
                ("default", "claim-wrong-pool") => Ok(json!({
                    "metadata": { "uid": "uid-wrong-pool", "namespace": "default", "name": "claim-wrong-pool" },
                    "status": {
                        "allocation": {
                            "devices": {
                                "results": [
                                    { "driver": "gpu.runkiri.com", "pool": "other-node", "device": d0, "request": "main" }
                                ]
                            }
                        }
                    }
                })),
                _ => Err(format!("claim {ns}/{name} not found")),
            }
        });

        let published_slices: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let ps = published_slices.clone();
        let slice_publisher: SlicePublisher = Arc::new(move |slice| {
            ps.lock().unwrap().push(slice.clone());
            Ok(())
        });
        let deleted_slices: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let ds = deleted_slices.clone();
        let slice_deleter: SliceDeleter = Arc::new(move |name, drv, node| {
            ds.lock().unwrap().push((name.to_owned(), drv.to_owned(), node.to_owned()));
            Ok(())
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let state = Arc::new(
                DraState::new(
                    cfg.clone(),
                    gpu_provider.clone(),
                    claim_fetcher.clone(),
                    slice_publisher.clone(),
                    slice_deleter.clone(),
                )
                .unwrap(),
            );

            // 1. Registration GetInfo & NotifyRegistrationStatus returns immediately (non-blocking) and reconcile publishes/deletes slices.
            let reg_svc = RegistrationService { state: state.clone() };
            let info = reg_svc
                .get_info(Request::new(reg_pb::InfoRequest {}))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(info.r#type, DRA_PLUGIN_TYPE);
            assert_eq!(info.name, DEFAULT_DRIVER);
            assert_eq!(info.endpoint, cfg.plugin_socket.display().to_string());
            assert_eq!(info.supported_versions, vec![DRA_V1_VERSION]);

            // Before registration succeeds, reconcile withdraws rather than publishing.
            state.reconcile_node_slice().unwrap();
            assert!(published_slices.lock().unwrap().is_empty(), "must not publish before registration");
            assert_eq!(deleted_slices.lock().unwrap().len(), 1);

            reg_svc
                .notify_registration_status(Request::new(reg_pb::RegistrationStatus {
                    plugin_registered: true,
                    error: String::new(),
                }))
                .await
                .unwrap();
            assert!(state.is_registered());
            state.reconcile_node_slice().unwrap();
            {
                let slices = published_slices.lock().unwrap();
                assert_eq!(slices.len(), 1, "reconcile must publish node ResourceSlice when registered and ready");
                assert_eq!(slices[0]["kind"], "ResourceSlice");
                assert_eq!(slices[0]["spec"]["nodeName"], "gpu-node-01");
            }
            // Disabling GPU reconciles by withdrawing our driver's slice (checking owner tuple).
            ready_flag.store(false, Ordering::Release);
            state.reconcile_node_slice().unwrap();
            assert_eq!(
                deleted_slices.lock().unwrap().last().cloned(),
                Some((
                    slice_name_for(DEFAULT_DRIVER, "gpu-node-01"),
                    DEFAULT_DRIVER.to_owned(),
                    "gpu-node-01".to_owned(),
                ))
            );
            // Rejected registration withdraws inventory even when GPU is ready.
            ready_flag.store(true, Ordering::Release);
            reg_svc
                .notify_registration_status(Request::new(reg_pb::RegistrationStatus {
                    plugin_registered: false,
                    error: "rejected".to_owned(),
                }))
                .await
                .unwrap();
            assert!(!state.is_registered());
            state.reconcile_node_slice().unwrap();
            assert_eq!(deleted_slices.lock().unwrap().len(), 3);
            reg_svc
                .notify_registration_status(Request::new(reg_pb::RegistrationStatus {
                    plugin_registered: true,
                    error: String::new(),
                }))
                .await
                .unwrap();

            // Canonical quantity comparison treats 36864Mi and 36Gi as equal (no spurious PUTs).
            assert!(devices_equivalent(
                &json!([{"name": "apple-metal", "capacity": {"memory": {"value": "36864Mi"}}}]),
                &json!([{"name": "apple-metal", "capacity": {"memory": {"value": "36Gi"}}}]),
            ));

            // 2. NodePrepareResources resolves pure order-independent CDI-derived device names and strips request/subrequest.
            assert_ne!(
                linux_device_name_for_cdi("vendor.io/gpu=A_B"),
                linux_device_name_for_cdi("vendor.io/gpu=A-B")
            );
            let dra_svc = DraPluginService { state: state.clone() };
            let prep = dra_svc
                .node_prepare_resources(Request::new(dra_pb::NodePrepareResourcesRequest {
                    claims: vec![
                        dra_pb::Claim {
                            namespace: "default".to_owned(),
                            uid: "uid-gpu1".to_owned(),
                            name: "claim-gpu1".to_owned(),
                        },
                        dra_pb::Claim {
                            namespace: "default".to_owned(),
                            uid: "uid-both".to_owned(),
                            name: "claim-both".to_owned(),
                        },
                        dra_pb::Claim {
                            namespace: "default".to_owned(),
                            uid: "uid-wrong-pool".to_owned(),
                            name: "claim-wrong-pool".to_owned(),
                        },
                    ],
                }))
                .await
                .unwrap()
                .into_inner();
            let r1 = prep.claims.get("uid-gpu1").unwrap();
            assert!(r1.error.is_empty(), "unexpected error: {}", r1.error);
            assert_eq!(r1.devices.len(), 1);
            assert_eq!(r1.devices[0].device_name, dev1_name);
            assert_eq!(r1.devices[0].request_names, vec!["worker-gpu"]);
            assert_eq!(r1.devices[0].cdi_device_ids, vec!["nvidia.com/gpu=1"]);

            let r2 = prep.claims.get("uid-both").unwrap();
            assert!(r2.error.is_empty(), "unexpected error: {}", r2.error);
            assert_eq!(r2.devices.len(), 2);
            assert_eq!(r2.devices[0].cdi_device_ids, vec!["nvidia.com/gpu=0"]);
            assert_eq!(r2.devices[1].cdi_device_ids, vec!["nvidia.com/gpu=1"]);

            // Allocation for another node's pool is rejected.
            let r_bad_pool = prep.claims.get("uid-wrong-pool").unwrap();
            assert!(r_bad_pool.error.contains("does not match this node"), "{}", r_bad_pool.error);

            // 3. UID mismatch is rejected fail-closed.
            let bad_uid = dra_svc
                .node_prepare_resources(Request::new(dra_pb::NodePrepareResourcesRequest {
                    claims: vec![dra_pb::Claim {
                        namespace: "default".to_owned(),
                        uid: "uid-spoofed".to_owned(),
                        name: "claim-gpu1".to_owned(),
                    }],
                }))
                .await
                .unwrap()
                .into_inner();
            assert!(bad_uid.claims["uid-spoofed"].error.contains("uid mismatch"));

            // 4. Reload from atomic checkpoint enforces live readiness AND refuses deleted/reallocated claims.
            let reloaded = Arc::new(
                DraState::new(
                    cfg.clone(),
                    gpu_provider.clone(),
                    claim_fetcher.clone(),
                    slice_publisher.clone(),
                    slice_deleter.clone(),
                )
                .unwrap(),
            );
            let dra_reloaded = DraPluginService { state: reloaded.clone() };
            ready_flag.store(false, Ordering::Release);
            let disabled = dra_reloaded
                .node_prepare_resources(Request::new(dra_pb::NodePrepareResourcesRequest {
                    claims: vec![dra_pb::Claim {
                        namespace: "default".to_owned(),
                        uid: "uid-gpu1".to_owned(),
                        name: "claim-gpu1".to_owned(),
                    }],
                }))
                .await
                .unwrap()
                .into_inner();
            assert!(disabled.claims["uid-gpu1"].error.contains("not ready"));

            ready_flag.store(true, Ordering::Release);
            claim_reallocated.store(true, Ordering::Release);
            let deleted = dra_reloaded
                .node_prepare_resources(Request::new(dra_pb::NodePrepareResourcesRequest {
                    claims: vec![dra_pb::Claim {
                        namespace: "default".to_owned(),
                        uid: "uid-gpu1".to_owned(),
                        name: "claim-gpu1".to_owned(),
                    }],
                }))
                .await
                .unwrap()
                .into_inner();
            assert!(deleted.claims["uid-gpu1"].error.contains("deleted"));
            claim_reallocated.store(false, Ordering::Release);

            // 5. Unprepare removes claim from checkpoint.
            let unprep = dra_reloaded
                .node_unprepare_resources(Request::new(dra_pb::NodeUnprepareResourcesRequest {
                    claims: vec![dra_pb::Claim {
                        namespace: "default".to_owned(),
                        uid: "uid-gpu1".to_owned(),
                        name: "claim-gpu1".to_owned(),
                    }],
                }))
                .await
                .unwrap()
                .into_inner();
            assert!(unprep.claims["uid-gpu1"].error.is_empty());

            // 6. Live socket refuses second bind (never unlinks live listener) and pre-existing parent dir mode is untouched.
            let shared_dir = dir.join("shared");
            std::fs::create_dir(&shared_dir).unwrap();
            std::fs::set_permissions(&shared_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            let sock = shared_dir.join("test.sock");
            let (_l1, _g1) = bind_unix_socket(&sock).unwrap();
            assert_eq!(std::fs::metadata(&shared_dir).unwrap().mode() & 0o777, 0o755);
            assert!(bind_unix_socket(&sock).is_err(), "live socket must not be unlinked");
            assert!(sock.exists());

            // 7. Corrupt checkpoint fails closed on load.
            std::fs::write(checkpoint_path(&state_dir), b"{not valid json").unwrap();
            assert!(load_checkpoint(&state_dir).is_err());

            // 8. Plaintext Kubernetes API URL validator rejects prefix spoofing & userinfo tricks.
            assert!(valid_kube_api_server_url("https://10.96.0.1:443").is_ok());
            assert!(valid_kube_api_server_url("http://127.0.0.1:6443").is_ok());
            assert!(valid_kube_api_server_url("http://[::1]:6443").is_ok());
            for bad in [
                "http://127.0.0.1.evil.example:6443",
                "http://127.0.0.1@evil.example:6443",
                "http://[::1]@evil.example:6443",
                "http://192.168.1.10:6443",
            ] {
                assert!(valid_kube_api_server_url(bad).is_err(), "{bad:?} must be rejected");
            }

            // 9. Kubeconfig without valid current-context fails closed (never guesses cluster).
            let kc_no_ctx = "clusters:\n  - name: prod\n    cluster:\n      server: https://10.0.0.1:6443\ncontexts:\n  - name: prod\n    context:\n      cluster: prod\n";
            assert!(parse_kubeconfig_yaml(kc_no_ctx).is_err());
            let kc_bad_ctx = "current-context: missing\nclusters:\n  - name: prod\n    cluster:\n      server: https://10.0.0.1:6443\ncontexts:\n  - name: prod\n    context:\n      cluster: prod\n";
            assert!(parse_kubeconfig_yaml(kc_bad_ctx).is_err());
        });

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dra_manifest_parses_cleanly_as_valid_yaml_documents() {
        use saphyr_parser::{Event, Parser};

        let apple_gpu = json!({
            "backend": "apple-metal",
            "enabled": true,
            "ready": true,
            "devices": [{
                "name": "Apple Silicon GPU",
                "vendor": "apple",
                "backend": "metal",
                "memory_mib": 36864,
                "cdi_name": "gpu.runkiri.com/apple=metal"
            }],
            "inference": { "configured": true, "upstream": "http://127.0.0.1:11434", "reachable": true }
        });
        let long_node = "worker-node-alpha-01.us-east-cluster-prod-very-long-subdomain-name.example.internal";
        let yaml_a = render_dra_manifest(&apple_gpu, long_node, "custom.gpu.runkiri.com").unwrap();
        let yaml_b = render_dra_manifest(&apple_gpu, "worker-node-beta-02.example.internal", "custom.gpu.runkiri.com").unwrap();
        assert!(yaml_b.contains("worker-node-beta-02.example.internal"));
        assert!(yaml_a.contains(&format!("nodeName: \"{long_node}\"")), "must preserve full >64-char DNS nodeName");
        assert!(yaml_a.contains("driver: custom.gpu.runkiri.com"));
        let slice_long = slice_name_for("custom.gpu.runkiri.com", long_node);
        assert!(valid_k8s_label(&slice_long), "ResourceSlice name must be <=63-char RFC 1123 label: {slice_long}");
        assert_ne!(slice_long, slice_name_for("custom.gpu.runkiri.com", "worker-node-beta-02.example.internal"));
        assert_ne!(
            slice_name_for("custom.gpu.runkiri.com", "node-1"),
            slice_name_for(DEFAULT_DRIVER, "node-1"),
            "distinct drivers on the same node must get distinct ResourceSlice names"
        );
        // Distinct nodes whose dot-sanitized slug collides with a pre-hashed name still get distinct slice names.
        let s_dot = slice_name_for(DEFAULT_DRIVER, "node.a");
        let s_crafted = slice_name_for(DEFAULT_DRIVER, s_dot.trim_start_matches("kiri-gpu-"));
        assert_ne!(s_dot, s_crafted);
        assert!(valid_k8s_label(&s_dot));
        assert!(valid_k8s_label(&s_crafted));
        assert!(yaml_a.contains("value: \"36Gi\""));

        let mut docs = 0usize;
        for ev in Parser::new_from_str(&yaml_a) {
            let (ev, _) = ev.expect("generated Apple DRA YAML must parse without errors");
            if matches!(ev, Event::DocumentStart(_)) {
                docs += 1;
            }
        }
        assert_eq!(docs, 4, "expected 3 DeviceClasses + 1 ResourceSlice");

        let linux_gpu = json!({
            "backend": "linux-cdi",
            "enabled": true,
            "ready": true,
            "devices": [
                { "name": "nvidia.com/gpu=0", "vendor": "nvidia", "cdi_name": "nvidia.com/gpu=0" },
                { "name": "nvidia.com/gpu=1", "vendor": "nvidia", "cdi_name": "nvidia.com/gpu=1" }
            ]
        });
        let yaml2 = render_dra_manifest(&linux_gpu, "linux-node-01", DEFAULT_DRIVER).unwrap();
        assert!(yaml2.contains(&format!("name: {}", slice_name_for(DEFAULT_DRIVER, "linux-node-01"))));
        assert!(yaml2.contains(&format!("name: {}", linux_device_name_for_cdi("nvidia.com/gpu=1"))));
        let mut docs2 = 0usize;
        for ev in Parser::new_from_str(&yaml2) {
            let (ev, _) = ev.expect("generated Linux DRA YAML must parse without errors");
            if matches!(ev, Event::DocumentStart(_)) {
                docs2 += 1;
            }
        }
        assert_eq!(docs2, 2, "expected 1 DeviceClass + 1 ResourceSlice");

        // Unready GPU refuses manifest generation.
        let unready = json!({"backend": "linux-cdi", "enabled": false, "ready": false, "devices": []});
        assert!(render_dra_manifest(&unready, "node-1", DEFAULT_DRIVER).is_err());
    }
}
