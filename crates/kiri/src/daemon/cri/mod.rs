//! The Kubernetes CRI (`runtime.v1`), served on cri.sock in
//! namespace `k8s.io`, as containerd's CRI plugin is (DESIGN.md section 8).
//!
//! The RuntimeService: pods (pods.rs: a record and a namespace holder),
//! containers (containers.rs: a containerd container and task in
//! `k8s.io`), their logs (logs.rs), ExecSync, and the streaming server
//! for exec, attach and port-forward (stream.rs). The ImageService
//! (image.rs): pull, list, status, remove and ImageFsInfo, over the same
//! blobs Docker's images use. Each list call has a Stream* twin (KEP-5825)
//! that sends the same list in messages of at most 100 items and under 4 MiB.
//!
//! Seccomp, per container (`containers.rs`, `seccomp()`):
//! - RuntimeDefault, or no profile: Kiri's built-in filter, a deny list
//!   modelled on Docker's default profile.
//! - Unconfined: no filter but the host boundary, which every container
//!   keeps (no vsock sockets, no io_uring, no calls from another
//!   architecture).
//! - Localhost: the node's file, read from a root `/etc/kiri/cri.toml`
//!   trusts (`seccomp_root`, by default `/var/lib/kubelet/seccomp`, and any
//!   `[[seccomp_trusted_root]]`, such as the Security Profiles Operator's;
//!   see `seccomp::localhost`). As in containerd and CRI-O, the profile
//!   replaces RuntimeDefault: it does not stack with Kiri's built-in filter,
//!   only with the host boundary. So a profile can narrow the boundary but
//!   never widen it, and one that allows every call is the same as
//!   Unconfined. A profile that is missing, outside the roots or that Kiri
//!   cannot compile fails the create; on macOS, where the kubelet's files
//!   are not the engine's, a Localhost profile is refused.

mod apparmor;
pub(crate) mod cdi;
mod containers;
mod image;
mod logs;
mod metrics;
pub(crate) mod pods;
mod spdy;
pub(crate) mod store;
mod stream;
mod ws;
pub use image::Images;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use kiri_api_proto::runtime::v1 as pb;
use kiri_api_proto::runtime::v1::{
    runtime_service_server, RuntimeCondition, RuntimeFeatures, RuntimeHandler, RuntimeHandlerFeatures, RuntimeStatus, StatusRequest, StatusResponse, UpdateRuntimeConfigRequest, UpdateRuntimeConfigResponse, VersionRequest,
    VersionResponse,
};
use tonic::codegen::BoxStream;
use tonic::{Request, Response, Status};

use super::containerd::{blocking, Ctx};
use super::peer::Peer;

/// The containerd namespace the CRI's images, containers and tasks are in.
pub const NS: &str = "k8s.io";
/// GetContainerEvents subscribers, and events queued for each.
const MAX_SUBSCRIBERS: usize = 64;
const EVENT_QUEUE: usize = 1024;

/// Items and encoded byte cap per message of the Stream* list calls (KEP-5825).
/// Every message holds at least one item; an empty list is no message at all.
const STREAM_CHUNK: usize = 100;
const STREAM_MAX_BYTES: usize = 4 << 20;

/// The CRI version Kiri speaks, and the kubelet's own `Version` field.
const API_VERSION: &str = "v1";
const KUBELET_API_VERSION: &str = "0.1.0";

/// What the CRI keeps between calls.
#[derive(Default)]
pub struct State {
    /// The pod range the kubelet last gave (`UpdateRuntimeConfig`); pods
    /// will take their addresses from it.
    pod_cidr: Mutex<String>,
    store: store::Store,
    /// Running containers' output (log and attach streams).
    logs: Mutex<HashMap<String, Arc<logs::CriLog>>>,
    subscribers: Mutex<Vec<tokio::sync::mpsc::Sender<pb::ContainerEventResponse>>>,
    streams: stream::Server,
    /// Each container's last CPU sample (time, usage), for usage_nano_cores.
    cpu: Mutex<HashMap<String, (i64, u64)>>,
    /// On a node, its CNI: `NetworkReady` comes from it. `None` on the
    /// desktop and VM path, which keeps Kiri's bridge.
    cni: Option<Arc<super::cni::Cni>>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cri::State")
    }
}

impl State {
    /// The CRI's records in `<data>/containerd/cri.json`. In Linux node mode,
    /// preserves live pod/container state until keeper adoption reconciles it (3d).
    pub fn open(data: &std::path::Path) -> State {
        let cni = super::cni::node_settings().map(|s| Arc::new(super::cni::Cni::new(s, super::cni::config::Trust::root())));
        #[cfg(target_os = "linux")]
        let adopt = crate::node::node_mode();
        #[cfg(not(target_os = "linux"))]
        let adopt = false;
        State { store: store::Store::open_for(data, adopt), cni, ..Default::default() }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn store(&self) -> &store::Store {
        &self.store
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn cni(&self) -> Option<&Arc<super::cni::Cni>> {
        self.cni.as_ref()
    }

    /// Re-attaches an attach-only log sink for an adopted node-mode container.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn attach_adopted_log(&self, id: &str, tty: bool) {
        self.logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(id.to_owned())
            .or_insert_with(|| logs::CriLog::attach_only(tty));
    }
}

/// Hears the CRI containers' exits, starts node-mode keeper adoption & CNI workers.
pub fn install(ctx: &Arc<Ctx>) {
    #[cfg(target_os = "linux")]
    if crate::node::node_mode() {
        // Provide CRI pod layer digests (cri.json + keeper inventories) to Engine::retained_layers() (R1).
        let weak_layers = Arc::downgrade(ctx);
        ctx.engine.set_pod_layers_fn(Box::new(move || {
            let Some(ctx) = weak_layers.upgrade() else { return Vec::new() };
            let mut out: Vec<String> = ctx
                .cri
                .store
                .lock()
                .containers
                .values()
                .flat_map(|c| c.layers.iter().cloned())
                .collect();
            out.extend(ctx.keepers.inventory_layers());
            out
        }));
        // Handle closed keeper links via liveness-check + live re-attach or dead cleanup (3c-2c, K6).
        let weak_closed = Arc::downgrade(ctx);
        ctx.engine.set_keeper_closed_fn(Arc::new(move |link_id| {
            if let Some(ctx) = weak_closed.upgrade() {
                ctx.keepers.handle_closed_link(&ctx, link_id);
            }
        }));
        // Run initial keeper adoption in a dedicated startup thread; Status waits
        // on is_adoption_ready() and CNI GC waits on wait_adoption_ready().
        let adopt_ctx = ctx.clone();
        let _ = std::thread::Builder::new().name("kiri-keeper-adopt".into()).spawn(move || {
            adopt_ctx.keepers.adopt_all(&adopt_ctx);
        });
    }
    #[cfg(target_os = "linux")]
    if let Some(cni) = &ctx.cri.cni {
        super::cni::watch(Arc::downgrade(cni));
        super::cni::gc::start_background_tasks(ctx);
    }
    let weak = Arc::downgrade(ctx);
    super::containerd::tasks::on_exit(Box::new(move |ns, id, code, oom| {
        if ns != NS {
            return;
        }
        if let Some(ctx) = weak.upgrade() {
            containers::exited(&ctx, id, code, oom);
        }
    }));
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn emit_event(ctx: &Ctx, id: &str, kind: pb::ContainerEventType) {
    event(ctx, id, kind);
}

/// Counts for the leak checks: pods, containers, streaming sessions.
pub fn counts(ctx: &Ctx) -> serde_json::Value {
    let r = ctx.cri.store.lock();
    serde_json::json!({
        "pods": r.pods.len(),
        "containers": r.containers.len(),
        "logs": ctx.cri.logs.lock().unwrap_or_else(|e| e.into_inner()).len(),
        "event_subscribers": ctx.cri.subscribers.lock().unwrap_or_else(|e| e.into_inner()).len(),
        "stream": ctx.cri.streams.counts(),
    })
}

/// Tells GetContainerEvents subscribers of a container's change.
fn event(ctx: &Ctx, id: &str, kind: pb::ContainerEventType) {
    let mut subs = ctx.cri.subscribers.lock().unwrap_or_else(|e| e.into_inner());
    subs.retain(|s| !s.is_closed());
    if subs.is_empty() {
        return;
    }
    let (c, pod) = {
        let r = ctx.cri.store.lock();
        let c = r.containers.get(id).cloned();
        let pod = c.as_ref().and_then(|c| r.pods.get(&c.pod).cloned());
        (c, pod)
    };
    let ev = pb::ContainerEventResponse {
        container_id: id.to_owned(),
        container_event_type: kind as i32,
        created_at: store::now(),
        pod_sandbox_status: pod.map(|p| pods::status_pb(ctx, &p)),
        containers_statuses: c.map(|c| vec![containers::status_pb(&c)]).unwrap_or_default(),
    };
    // A subscriber that fell behind loses events, never the runtime's time.
    for s in subs.iter() {
        let _ = s.try_send(ev.clone());
    }
}

struct Events(tokio::sync::mpsc::Receiver<pb::ContainerEventResponse>);

impl tokio_stream::Stream for Events {
    type Item = Result<pb::ContainerEventResponse, Status>;
    fn poll_next(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx).map(|o| o.map(Ok))
    }
}

/// A list cut into messages of at most `STREAM_CHUNK` items and at most
/// `STREAM_MAX_BYTES` encoded bytes, in order. A single item larger than
/// `STREAM_MAX_BYTES` still gets a message of its own.
fn chunks<T: prost::Message>(items: Vec<T>) -> Vec<Vec<T>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut bytes = 0usize;
    for item in items {
        let len = item.encoded_len();
        // Every Stream*Response carries its repeated field as tag 1: 1-byte tag + varint len + payload.
        let wire = 1 + prost::encoding::encoded_len_varint(len as u64) + len;
        if !cur.is_empty() && (cur.len() >= STREAM_CHUNK || bytes.saturating_add(wire) > STREAM_MAX_BYTES) {
            out.push(std::mem::take(&mut cur));
            bytes = 0;
        }
        bytes = bytes.saturating_add(wire);
        cur.push(item);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// A Stream* call's answer: the list its List twin gives, each message
/// made by `wrap`, then the end of the stream.
fn chunked<T: prost::Message, R: Send + 'static>(items: Vec<T>, wrap: impl Fn(Vec<T>) -> R) -> BoxStream<R> {
    let msgs: Vec<Result<R, Status>> = chunks(items).into_iter().map(|c| Ok(wrap(c))).collect();
    Box::pin(tokio_stream::iter(msgs))
}

/// ListPodSandboxMetrics' list.
fn pod_metrics(ctx: &Ctx) -> Vec<pb::PodSandboxMetrics> {
    pods::list_stats(ctx, None).iter().map(|s| metrics::of_pod_ctx(ctx, s)).collect()
}

fn peer_of<T>(req: &Request<T>) -> Option<Peer> {
    req.extensions().get::<Peer>().cloned()
}

/// Runs a blocking CRI call with the context, waiting for startup keeper
/// adoption on Linux nodes so clients never observe a half-adopted snapshot.
async fn run<T: Send + 'static>(ctx: &Arc<Ctx>, f: impl FnOnce(&Ctx) -> Result<T, Status> + Send + 'static) -> Result<Response<T>, Status> {
    let ctx = ctx.clone();
    blocking(move || {
        #[cfg(target_os = "linux")]
        if crate::node::node_mode() {
            ctx.keepers.wait_adoption_ready();
        }
        f(&ctx)
    })
    .await?
    .map(Response::new)
}

#[derive(Debug)]
pub struct Runtime(pub Arc<Ctx>);

/// The two conditions the kubelet needs: the runtime can run containers
/// (Kiri is not stopped from its window; a sleeping VM wakes on demand), and
/// its network is up, or the reason and message why not. On the desktop and
/// VM path that is Kiri's bridge, `kiri0`; on a node, its CNI network.
fn conditions(stopped: bool, network: Result<(), (&str, String)>) -> Vec<RuntimeCondition> {
    let cond = |t: &str, ok: bool, reason: &str, message: &str| RuntimeCondition {
        r#type: t.into(),
        status: ok,
        reason: if ok { String::new() } else { reason.into() },
        message: if ok { String::new() } else { message.into() },
    };
    const STOPPED: &str = "Kiri is stopped: start it from its window";
    let (net_ok, reason, message) = match (stopped, network) {
        (true, _) => (false, "KiriStopped", STOPPED.to_owned()),
        (false, Ok(())) => (true, "", String::new()),
        (false, Err((reason, message))) => (false, reason, message),
    };
    vec![cond("RuntimeReady", !stopped, "KiriStopped", STOPPED), cond("NetworkReady", net_ok, reason, &message)]
}

/// The bridge's absence, as a `NetworkReady` reason.
fn bridge_ready(bridge: bool) -> Result<(), (&'static str, String)> {
    if bridge { Ok(()) } else { Err(("NoBridge", "Kiri's bridge network is missing".into())) }
}

/// A node's CNI network, as a `NetworkReady` reason (containerd's), factoring
/// in both conflist/binary readiness and CNI 1.1.0 `STATUS` polling (Piece 4e-2).
fn cni_ready(cni: &super::cni::Cni, net: &Result<Arc<super::cni::Network>, String>) -> Result<(), (&'static str, String)> {
    net.as_ref().map_err(|why| ("NetworkPluginNotReady", why.clone()))?;
    if let Some(why) = cni.status_error() {
        return Err(("NetworkPluginNotReady", why));
    }
    Ok(())
}

/// Sets `flag` (and optionally wakes task waiters) if tonic drops the RPC
/// future due to gRPC client disconnect or deadline expiry.
struct RpcCancelGuard {
    flag: Arc<AtomicBool>,
    done: bool,
    wake_tasks: bool,
}

impl RpcCancelGuard {
    fn new(wake_tasks: bool) -> (Self, Arc<AtomicBool>) {
        let flag = Arc::new(AtomicBool::new(false));
        (Self { flag: flag.clone(), done: false, wake_tasks }, flag)
    }

    fn finish(mut self) {
        self.done = true;
    }
}

impl Drop for RpcCancelGuard {
    fn drop(&mut self) {
        if !self.done {
            self.flag.store(true, Ordering::Release);
            if self.wake_tasks {
                super::containerd::tasks::notify_changed();
            }
        }
    }
}

/// Returns whether the runtime supports strict recursive read-only mounts
/// (`mount_setattr(AT_RECURSIVE, MOUNT_ATTR_RDONLY)` on Linux 5.12+, or inside
/// Kiri's Linux 6.x guest VM on non-Linux hosts).
pub(super) fn supports_recursive_read_only() -> bool {
    #[cfg(target_os = "linux")]
    {
        static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *SUPPORTED.get_or_init(|| {
            // Probe `mount_setattr` with invalid fd `-1`; a kernel that
            // implements it returns EBADF/EINVAL/EFAULT rather than ENOSYS.
            // SAFETY: passing invalid fd and null pointers triggers immediate
            // kernel validation without accessing user memory.
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_mount_setattr,
                    -1 as libc::c_int,
                    std::ptr::null::<libc::c_char>(),
                    0 as libc::c_uint,
                    std::ptr::null::<libc::c_void>(),
                    0 as libc::size_t,
                )
            };
            ret == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Returns whether the runtime supports Kubernetes pod user namespaces
/// (`hostUsers: false`, KEP-127): requires Linux 5.12+ ID-mapped mounts
/// (`open_tree`, `move_mount`, `mount_setattr`) and enabled user namespaces.
pub(super) fn supports_user_namespaces() -> bool {
    #[cfg(target_os = "linux")]
    {
        static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *SUPPORTED.get_or_init(|| {
            if !supports_recursive_read_only() || !std::path::Path::new("/proc/self/ns/user").exists() {
                return false;
            }
            if let Ok(raw) = std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
                && raw.trim().parse::<u64>().unwrap_or(0) == 0
            {
                return false;
            }
            // Probe `open_tree` and `move_mount` (ENOSYS means kernel < 5.2).
            let probe = |nr: libc::c_long| {
                // SAFETY: invalid fd triggers immediate EBADF/EINVAL when syscall exists.
                let ret = unsafe { libc::syscall(nr, -1 as libc::c_int, std::ptr::null::<libc::c_char>(), 0 as libc::c_uint) };
                ret == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
            };
            probe(libc::SYS_open_tree) && probe(libc::SYS_move_mount)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[tonic::async_trait]
impl runtime_service_server::RuntimeService for Runtime {
    async fn version(&self, _: Request<VersionRequest>) -> Result<Response<VersionResponse>, Status> {
        Ok(Response::new(VersionResponse {
            version: KUBELET_API_VERSION.into(),
            runtime_name: "kiri".into(),
            runtime_version: env!("CARGO_PKG_VERSION").into(),
            runtime_api_version: API_VERSION.into(),
        }))
    }

    async fn status(&self, req: Request<StatusRequest>) -> Result<Response<StatusResponse>, Status> {
        let engine = &self.0.engine;
        let stopped = engine.is_stopped();
        let bridge = engine.lock_net().find("bridge").map(|n| (n.bridge.clone(), format!("{}/{}", ip(n.subnet), n.prefix)));
        let cni = match &self.0.cri.cni {
            Some(cni) => {
                let c = cni.clone();
                Some((cni.clone(), blocking(move || c.network()).await?))
            }
            None => None,
        };
        let network = match &cni {
            Some((c, net)) => cni_ready(c, net),
            None => bridge_ready(bridge.is_some()),
        };
        let adopting = !self.0.keepers.is_adoption_ready();
        let mut conds = conditions(stopped, network);
        if adopting && !stopped {
            if let Some(rt) = conds.iter_mut().find(|c| c.r#type == "RuntimeReady") {
                rt.status = false;
                rt.reason = "AdoptionInProgress".into();
                rt.message = "adopting existing pod keepers".into();
            }
        }
        let mut info = HashMap::new();
        if req.get_ref().verbose {
            let pod_cidr = self.0.cri.pod_cidr.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let config = serde_json::json!({
                "runtime": "kiri",
                "runtimeVersion": env!("CARGO_PKG_VERSION"),
                "containerdAPI": super::containerd::version::version(),
                "namespace": "k8s.io",
                "awake": engine.is_awake(),
                "network": {"bridge": bridge.as_ref().map(|b| &b.0), "subnet": bridge.as_ref().map(|b| &b.1), "podCIDR": pod_cidr},
                "cgroupDriver": if crate::daemon::cgroups::systemd_driver_active() { "systemd" } else { "cgroupfs" },
                "keepers": self.0.keepers.metrics_json(),
                "cni": cni.as_ref().map(|(c, net)| serde_json::json!({
                    "confDir": c.settings.conf_dir,
                    "binDirs": c.settings.bin_dirs,
                    "network": net.as_ref().ok().map(|n| serde_json::json!({
                        "name": n.conf.name, "file": n.conf.file, "cniVersion": n.conf.version,
                        "plugins": n.plugins.iter().map(|p| serde_json::json!({"type": p.kind, "path": p.path})).collect::<Vec<_>>(),
                    })),
                    "error": net.as_ref().err(),
                    "statusError": c.status_error(),
                })),
            });
            info.insert("config".to_owned(), config.to_string());
        }
        Ok(Response::new(StatusResponse {
            status: Some(RuntimeStatus { conditions: conds }),
            info,
            // Default runtime handler: recursive read-only mounts are advertised
            // when the kernel supports `mount_setattr(AT_RECURSIVE)` (Linux 5.12+).
            // SupplementalGroupsPolicy (Merge/Strict) is supported natively.
            runtime_handlers: vec![RuntimeHandler {
                name: String::new(),
                features: Some(RuntimeHandlerFeatures {
                    recursive_read_only_mounts: supports_recursive_read_only(),
                    user_namespaces: supports_user_namespaces(),
                }),
            }],
            features: Some(RuntimeFeatures {
                supplemental_groups_policy: true,
                user_namespaces_host_network: false,
                mount_options: false,
            }),
        }))
    }

    async fn run_pod_sandbox(&self, req: Request<pb::RunPodSandboxRequest>) -> Result<Response<pb::RunPodSandboxResponse>, Status> {
        let r = req.into_inner();
        let (guard, cancel) = RpcCancelGuard::new(false);
        let res = run(&self.0, move |ctx| pods::run(ctx, r, Some(&cancel)).map(|pod_sandbox_id| pb::RunPodSandboxResponse { pod_sandbox_id })).await;
        guard.finish();
        res
    }

    async fn stop_pod_sandbox(&self, req: Request<pb::StopPodSandboxRequest>) -> Result<Response<pb::StopPodSandboxResponse>, Status> {
        let id = req.into_inner().pod_sandbox_id;
        run(&self.0, move |ctx| match pods::stop(ctx, &id) {
            Err(e) if e.code() == tonic::Code::NotFound => Ok(pb::StopPodSandboxResponse {}),
            r => r.map(|()| pb::StopPodSandboxResponse {}),
        })
        .await
    }

    async fn remove_pod_sandbox(&self, req: Request<pb::RemovePodSandboxRequest>) -> Result<Response<pb::RemovePodSandboxResponse>, Status> {
        let id = req.into_inner().pod_sandbox_id;
        run(&self.0, move |ctx| pods::remove(ctx, &id).map(|()| pb::RemovePodSandboxResponse {})).await
    }

    async fn pod_sandbox_status(&self, req: Request<pb::PodSandboxStatusRequest>) -> Result<Response<pb::PodSandboxStatusResponse>, Status> {
        let r = req.into_inner();
        run(&self.0, move |ctx| pods::status(ctx, &r.pod_sandbox_id, r.verbose)).await
    }

    async fn list_pod_sandbox(&self, req: Request<pb::ListPodSandboxRequest>) -> Result<Response<pb::ListPodSandboxResponse>, Status> {
        let f = req.into_inner().filter;
        run(&self.0, move |ctx| Ok(pb::ListPodSandboxResponse { items: pods::list(ctx, f) })).await
    }

    async fn stream_pod_sandboxes(&self, req: Request<pb::StreamPodSandboxesRequest>) -> Result<Response<BoxStream<pb::StreamPodSandboxesResponse>>, Status> {
        let f = req.into_inner().filter;
        run(&self.0, move |ctx| Ok(chunked(pods::list(ctx, f), |pod_sandboxes| pb::StreamPodSandboxesResponse { pod_sandboxes }))).await
    }

    async fn create_container(&self, req: Request<pb::CreateContainerRequest>) -> Result<Response<pb::CreateContainerResponse>, Status> {
        let peer = peer_of(&req);
        let r = req.into_inner();
        run(&self.0, move |ctx| containers::create(ctx, r, peer).map(|container_id| pb::CreateContainerResponse { container_id })).await
    }

    async fn start_container(&self, req: Request<pb::StartContainerRequest>) -> Result<Response<pb::StartContainerResponse>, Status> {
        let peer = peer_of(&req);
        let id = req.into_inner().container_id;
        run(&self.0, move |ctx| containers::start(ctx, &id, peer).map(|()| pb::StartContainerResponse {})).await
    }

    async fn stop_container(&self, req: Request<pb::StopContainerRequest>) -> Result<Response<pb::StopContainerResponse>, Status> {
        let r = req.into_inner();
        run(&self.0, move |ctx| containers::stop(ctx, &r.container_id, r.timeout).map(|()| pb::StopContainerResponse {})).await
    }

    async fn remove_container(&self, req: Request<pb::RemoveContainerRequest>) -> Result<Response<pb::RemoveContainerResponse>, Status> {
        let id = req.into_inner().container_id;
        run(&self.0, move |ctx| containers::remove(ctx, &id).map(|()| pb::RemoveContainerResponse {})).await
    }

    async fn list_containers(&self, req: Request<pb::ListContainersRequest>) -> Result<Response<pb::ListContainersResponse>, Status> {
        let f = req.into_inner().filter;
        run(&self.0, move |ctx| Ok(pb::ListContainersResponse { containers: containers::list(ctx, f) })).await
    }

    async fn stream_containers(&self, req: Request<pb::StreamContainersRequest>) -> Result<Response<BoxStream<pb::StreamContainersResponse>>, Status> {
        let f = req.into_inner().filter;
        run(&self.0, move |ctx| Ok(chunked(containers::list(ctx, f), |containers| pb::StreamContainersResponse { containers }))).await
    }

    async fn container_status(&self, req: Request<pb::ContainerStatusRequest>) -> Result<Response<pb::ContainerStatusResponse>, Status> {
        let r = req.into_inner();
        run(&self.0, move |ctx| containers::status_of(ctx, &r.container_id, r.verbose)).await
    }

    async fn update_container_resources(&self, req: Request<pb::UpdateContainerResourcesRequest>) -> Result<Response<pb::UpdateContainerResourcesResponse>, Status> {
        let r = req.into_inner();
        run(&self.0, move |ctx| containers::update(ctx, r).map(|()| pb::UpdateContainerResourcesResponse {})).await
    }

    async fn reopen_container_log(&self, req: Request<pb::ReopenContainerLogRequest>) -> Result<Response<pb::ReopenContainerLogResponse>, Status> {
        let id = req.into_inner().container_id;
        run(&self.0, move |ctx| containers::reopen_log(ctx, &id).map(|()| pb::ReopenContainerLogResponse {})).await
    }

    async fn exec_sync(&self, req: Request<pb::ExecSyncRequest>) -> Result<Response<pb::ExecSyncResponse>, Status> {
        let r = req.into_inner();
        // It lasts as long as the command: off the pool other calls share.
        // If tonic drops the future on client cancel/deadline, RpcCancelGuard
        // wakes wait_until_cancel so the exec is SIGKILLed and reaped.
        let (guard, cancel) = RpcCancelGuard::new(true);
        let ctx = self.0.clone();
        let res = super::containerd::long_blocking(move || containers::exec_sync(&ctx, r, Some(&cancel))).await?.map(Response::new);
        guard.finish();
        res
    }

    async fn exec(&self, req: Request<pb::ExecRequest>) -> Result<Response<pb::ExecResponse>, Status> {
        let r = req.into_inner();
        run(&self.0, move |ctx| stream::exec(ctx, r).map(|url| pb::ExecResponse { url })).await
    }

    async fn attach(&self, req: Request<pb::AttachRequest>) -> Result<Response<pb::AttachResponse>, Status> {
        let r = req.into_inner();
        run(&self.0, move |ctx| stream::attach(ctx, r).map(|url| pb::AttachResponse { url })).await
    }

    async fn port_forward(&self, req: Request<pb::PortForwardRequest>) -> Result<Response<pb::PortForwardResponse>, Status> {
        let r = req.into_inner();
        run(&self.0, move |ctx| stream::port_forward(ctx, r).map(|url| pb::PortForwardResponse { url })).await
    }

    async fn container_stats(&self, req: Request<pb::ContainerStatsRequest>) -> Result<Response<pb::ContainerStatsResponse>, Status> {
        let id = req.into_inner().container_id;
        run(&self.0, move |ctx| containers::stats(ctx, &id).map(|s| pb::ContainerStatsResponse { stats: Some(s) })).await
    }

    async fn list_container_stats(&self, req: Request<pb::ListContainerStatsRequest>) -> Result<Response<pb::ListContainerStatsResponse>, Status> {
        let f = req.into_inner().filter;
        run(&self.0, move |ctx| Ok(pb::ListContainerStatsResponse { stats: containers::list_stats(ctx, f) })).await
    }

    async fn stream_container_stats(&self, req: Request<pb::StreamContainerStatsRequest>) -> Result<Response<BoxStream<pb::StreamContainerStatsResponse>>, Status> {
        let f = req.into_inner().filter;
        run(&self.0, move |ctx| Ok(chunked(containers::list_stats(ctx, f), |container_stats| pb::StreamContainerStatsResponse { container_stats }))).await
    }

    async fn pod_sandbox_stats(&self, req: Request<pb::PodSandboxStatsRequest>) -> Result<Response<pb::PodSandboxStatsResponse>, Status> {
        let id = req.into_inner().pod_sandbox_id;
        run(&self.0, move |ctx| pods::stats(ctx, &id).map(|s| pb::PodSandboxStatsResponse { stats: Some(s) })).await
    }

    async fn list_pod_sandbox_stats(&self, req: Request<pb::ListPodSandboxStatsRequest>) -> Result<Response<pb::ListPodSandboxStatsResponse>, Status> {
        let f = req.into_inner().filter;
        run(&self.0, move |ctx| Ok(pb::ListPodSandboxStatsResponse { stats: pods::list_stats(ctx, f) })).await
    }

    async fn stream_pod_sandbox_stats(&self, req: Request<pb::StreamPodSandboxStatsRequest>) -> Result<Response<BoxStream<pb::StreamPodSandboxStatsResponse>>, Status> {
        let f = req.into_inner().filter;
        run(&self.0, move |ctx| Ok(chunked(pods::list_stats(ctx, f), |pod_sandbox_stats| pb::StreamPodSandboxStatsResponse { pod_sandbox_stats }))).await
    }

    async fn list_metric_descriptors(&self, _: Request<pb::ListMetricDescriptorsRequest>) -> Result<Response<pb::ListMetricDescriptorsResponse>, Status> {
        Ok(Response::new(pb::ListMetricDescriptorsResponse { descriptors: metrics::descriptors() }))
    }

    async fn list_pod_sandbox_metrics(&self, _: Request<pb::ListPodSandboxMetricsRequest>) -> Result<Response<pb::ListPodSandboxMetricsResponse>, Status> {
        run(&self.0, move |ctx| Ok(pb::ListPodSandboxMetricsResponse { pod_metrics: pod_metrics(ctx) })).await
    }

    async fn stream_pod_sandbox_metrics(&self, _: Request<pb::StreamPodSandboxMetricsRequest>) -> Result<Response<BoxStream<pb::StreamPodSandboxMetricsResponse>>, Status> {
        run(&self.0, move |ctx| Ok(chunked(pod_metrics(ctx), |pod_sandbox_metrics| pb::StreamPodSandboxMetricsResponse { pod_sandbox_metrics }))).await
    }

    async fn get_container_events(&self, _: Request<pb::GetEventsRequest>) -> Result<Response<BoxStream<pb::ContainerEventResponse>>, Status> {
        let (tx, rx) = tokio::sync::mpsc::channel(EVENT_QUEUE);
        {
            let mut subs = self.0.cri.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            subs.retain(|s| !s.is_closed());
            if subs.len() >= MAX_SUBSCRIBERS {
                return Err(Status::resource_exhausted(format!("{MAX_SUBSCRIBERS} container event subscribers already")));
            }
            subs.push(tx);
        }
        Ok(Response::new(Box::pin(Events(rx))))
    }

    async fn runtime_config(&self, _: Request<pb::RuntimeConfigRequest>) -> Result<Response<pb::RuntimeConfigResponse>, Status> {
        let driver = if crate::daemon::cgroups::systemd_driver_active() {
            pb::CgroupDriver::Systemd as i32
        } else {
            pb::CgroupDriver::Cgroupfs as i32
        };
        Ok(Response::new(pb::RuntimeConfigResponse { linux: Some(pb::LinuxRuntimeConfiguration { cgroup_driver: driver }) }))
    }

    /// In Kubernetes 1.36 and 1.37 (`kuberuntime_manager.go`), the kubelet
    /// calls this before setting the pod cgroup and rejects the resize on any
    /// error except Unimplemented: Kiri records it and answers OK.
    async fn update_pod_sandbox_resources(&self, req: Request<pb::UpdatePodSandboxResourcesRequest>) -> Result<Response<pb::UpdatePodSandboxResourcesResponse>, Status> {
        let r = req.into_inner();
        run(&self.0, move |ctx| pods::update_resources(ctx, &r).map(|()| pb::UpdatePodSandboxResourcesResponse {})).await
    }

    async fn update_runtime_config(&self, req: Request<UpdateRuntimeConfigRequest>) -> Result<Response<UpdateRuntimeConfigResponse>, Status> {
        let cidr = req.into_inner().runtime_config.and_then(|c| c.network_config).map(|n| n.pod_cidr).unwrap_or_default();
        if !cidr.is_empty() {
            valid_cidrs(&cidr).map_err(Status::invalid_argument)?;
            *self.0.cri.pod_cidr.lock().unwrap_or_else(|e| e.into_inner()) = cidr;
        }
        Ok(Response::new(UpdateRuntimeConfigResponse {}))
    }
}

fn ip(a: [u8; 4]) -> String {
    std::net::Ipv4Addr::from(a).to_string()
}

/// The kubelet's pod CIDRs: one or two (dual stack), comma separated.
fn valid_cidrs(s: &str) -> Result<(), String> {
    let parts: Vec<&str> = s.split(',').collect();
    if parts.len() > 2 {
        return Err(format!("pod CIDR {s:?}: at most two ranges"));
    }
    for p in parts {
        let (addr, bits) = p.trim().split_once('/').ok_or_else(|| format!("pod CIDR {p:?}: not address/prefix"))?;
        let addr: std::net::IpAddr = addr.parse().map_err(|_| format!("pod CIDR {p:?}: bad address"))?;
        let bits: u8 = bits.parse().map_err(|_| format!("pod CIDR {p:?}: bad prefix"))?;
        if bits > if addr.is_ipv4() { 32 } else { 128 } {
            return Err(format!("pod CIDR {p:?}: prefix too long"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_conditions_when_running() {
        let c = conditions(false, bridge_ready(true));
        assert_eq!(c.iter().map(|c| (c.r#type.as_str(), c.status)).collect::<Vec<_>>(), [("RuntimeReady", true), ("NetworkReady", true)]);
        assert!(c.iter().all(|c| c.reason.is_empty() && c.message.is_empty()));
    }

    #[test]
    fn rpc_cancel_guard_sets_flag_only_when_dropped_unfinished() {
        let (guard, flag) = RpcCancelGuard::new(false);
        assert!(!flag.load(Ordering::Acquire));
        drop(guard);
        assert!(flag.load(Ordering::Acquire), "dropping an unfinished RPC guard must signal cancellation");

        let (guard, flag) = RpcCancelGuard::new(false);
        guard.finish();
        assert!(!flag.load(Ordering::Acquire), "finished RPC guard must not signal cancellation");
    }

    #[test]
    fn stopped_says_why() {
        let c = conditions(true, bridge_ready(true));
        assert!(c.iter().all(|c| !c.status && c.reason == "KiriStopped"));
        let c = conditions(false, bridge_ready(false));
        assert_eq!((c[0].status, c[1].status, c[1].reason.as_str()), (true, false, "NoBridge"));
    }

    #[test]
    fn a_node_network_comes_from_cni() {
        use crate::daemon::cni;
        let dummy = cni::Cni::new(
            cni::Settings { conf_dir: "/nonexistent".into(), bin_dirs: vec![] },
            cni::config::Trust::root(),
        );
        let c = conditions(false, cni_ready(&dummy, &Err("no network config in /etc/cni/net.d".into())));
        assert_eq!((c[0].status, c[1].status, c[1].reason.as_str(), c[1].message.as_str()), (true, false, "NetworkPluginNotReady", "no network config in /etc/cni/net.d"));
        let c = conditions(true, cni_ready(&dummy, &Err("x".into())));
        assert_eq!(c[1].reason, "KiriStopped");

        // STATUS exit 50 error makes NetworkReady false even if network() is Ok.
        dummy.set_status_error(Some("CNI plugin \"cilium\" STATUS not ready (exit 50): agent warming".into()));
        let ok_net = Ok(Arc::new(cni::Network {
            conf: cni::config::NetConfList {
                file: "/etc/cni/net.d/10-test.conflist".into(),
                name: "test".into(),
                version: "1.1.0",
                disable_check: false,
                disable_gc: false,
                plugins: vec![],
                bytes: vec![],
            },
            plugins: vec![],
        }));
        let c = conditions(false, cni_ready(&dummy, &ok_net));
        assert_eq!((c[0].status, c[1].status, c[1].reason.as_str()), (true, false, "NetworkPluginNotReady"));
        assert!(c[1].message.contains("exit 50"), "{}", c[1].message);
        dummy.set_status_error(None);
        let c = conditions(false, cni_ready(&dummy, &ok_net));
        assert_eq!((c[0].status, c[1].status), (true, true));
    }

    #[test]
    fn stream_messages_hold_1_to_100_items_in_order() {
        for (n, sizes) in [(0, vec![]), (1, vec![1]), (99, vec![99]), (100, vec![100]), (101, vec![100, 1]), (250, vec![100, 100, 50]), (300, vec![100, 100, 100])] {
            let items: Vec<pb::PodSandbox> = (0..n).map(|i| pb::PodSandbox { id: format!("p{i}"), ..Default::default() }).collect();
            let c = chunks(items);
            assert_eq!(c.iter().map(Vec::len).collect::<Vec<_>>(), sizes, "{n} items");
            let ids: Vec<String> = c.into_iter().flatten().map(|p| p.id).collect();
            assert_eq!(ids, (0..n).map(|i| format!("p{i}")).collect::<Vec<_>>(), "{n} items: each once, in order");
        }
    }

    #[test]
    fn stream_messages_cut_before_4_mib() {
        use prost::Message;
        let big = "x".repeat(600 * 1024);
        let items: Vec<pb::PodSandbox> = (0..10)
            .map(|i| pb::PodSandbox { id: format!("p{i}"), annotations: [("blob".into(), big.clone())].into(), ..Default::default() })
            .collect();
        let c = chunks(items);
        assert!(c.len() >= 2, "10 x 600 KiB items (~6 MiB) must be split across multiple messages, got {}", c.len());
        for batch in &c {
            let msg = pb::StreamPodSandboxesResponse { pod_sandboxes: batch.clone() };
            assert!(msg.encoded_len() <= 4 << 20, "message size {} exceeds 4 MiB", msg.encoded_len());
        }
        let ids: Vec<String> = c.into_iter().flatten().map(|p| p.id).collect();
        assert_eq!(ids, (0..10).map(|i| format!("p{i}")).collect::<Vec<_>>());
        // A single item larger than 4 MiB still ships in its own message.
        let huge = pb::PodSandbox { id: "huge".into(), annotations: [("blob".into(), "x".repeat(STREAM_MAX_BYTES + 1024))].into(), ..Default::default() };
        let c = chunks(vec![huge]);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].len(), 1);
        assert_eq!(c[0][0].id, "huge");
    }

    #[test]
    fn pod_cidrs() {
        assert!(valid_cidrs("10.42.0.0/24").is_ok());
        assert!(valid_cidrs("10.42.0.0/24,fd00::/64").is_ok());
        for bad in ["10.42.0.0", "10.42.0.0/33", "x/8", "a/b,c/d,e/f", "fd00::/129"] {
            assert!(valid_cidrs(bad).is_err(), "{bad}");
        }
    }
}
