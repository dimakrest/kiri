//! A running Kiri guest: the VM plus the agent connection, with boot timings.

// Parts of this serve only the Mac (the window, boot timings).
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use kiri_proto::{HEADER, LayerBegin, Msg, Stream};
use kiri_vmm::{Config, Event, Vm};

pub mod disk;

/// The virtiofs tag the guest mounts the Mac's folders under: `/mnt/mac`.
pub const MAC_TAG: &str = "kiri-mac";

use std::sync::atomic::{AtomicBool, Ordering};

static BOOT_SHARES_RECORDED: AtomicBool = AtomicBool::new(false);
static BOOT_SHARED_OPT: AtomicBool = AtomicBool::new(false);
static BOOT_SHARED_USR_LOCAL: AtomicBool = AtomicBool::new(false);

/// The Mac's folders the guest is given: the ones a bind mount may name.
///
/// `/tmp` and `/var/folders` are not listed because they are links into
/// `/private`, which the daemon resolves a bind source to before the guest
/// sees it; `/opt` and `/usr/local` are included when present on the Mac
/// (`/usr/local` under the single-component name `usr-local` so `/usr` itself
/// is never shared); `/` is never listed because sharing it would put the
/// whole disk behind `/mnt/mac`, where any container that reaches the share
/// (a bind of `/mnt/mac`, or `--cap-add SYS_ADMIN` and `mount -t virtiofs
/// kiri-mac`) would have it.
pub fn mac_share_dirs() -> Vec<kiri_vmm::ShareDir> {
    let dirs = mac_share_dirs_for(|p| p.is_dir());
    BOOT_SHARED_OPT.store(dirs.iter().any(|d| d.name == "opt"), Ordering::Relaxed);
    BOOT_SHARED_USR_LOCAL.store(dirs.iter().any(|d| d.name == "usr-local"), Ordering::Relaxed);
    BOOT_SHARES_RECORDED.store(true, Ordering::Relaxed);
    dirs
}

/// Returns the optional Mac share root (`/opt` or `/usr/local`) if the VM has
/// already booted without it (for example, the folder was created after Kiri
/// started) so callers can ask the user to restart Kiri.
pub fn mac_optional_share_missing_at_boot(host_real: &str) -> Option<&'static str> {
    mac_optional_share_missing(
        host_real,
        BOOT_SHARES_RECORDED.load(Ordering::Relaxed),
        BOOT_SHARED_OPT.load(Ordering::Relaxed),
        BOOT_SHARED_USR_LOCAL.load(Ordering::Relaxed),
    )
}

fn mac_optional_share_missing(host_real: &str, recorded: bool, opt: bool, usr_local: bool) -> Option<&'static str> {
    if !recorded {
        return None;
    }
    if !opt && (host_real == "/opt" || host_real.starts_with("/opt/")) {
        return Some("/opt");
    }
    if !usr_local && (host_real == "/usr/local" || host_real.starts_with("/usr/local/")) {
        return Some("/usr/local");
    }
    None
}

fn mac_share_dirs_for(exists: impl Fn(&std::path::Path) -> bool) -> Vec<kiri_vmm::ShareDir> {
    let mut out: Vec<kiri_vmm::ShareDir> = ["Users", "Volumes", "private"]
        .iter()
        .map(|name| kiri_vmm::ShareDir { name: (*name).to_owned(), dir: PathBuf::from("/").join(name) })
        .collect();
    for (name, dir) in [("opt", "/opt"), ("usr-local", "/usr/local")] {
        let p = std::path::Path::new(dir);
        if exists(p) {
            out.push(kiri_vmm::ShareDir { name: name.to_owned(), dir: p.to_path_buf() });
        }
    }
    out
}

/// Translates a resolved Mac host path (already under `MAC_SHARES`) into the
/// path the guest sees under `/mnt/mac`.
pub fn mac_guest_path(host_real: &str) -> String {
    if let Some(rest) = host_real.strip_prefix("/usr/local")
        && (rest.is_empty() || rest.starts_with('/'))
    {
        return format!("/mnt/mac/usr-local{rest}");
    }
    format!("/mnt/mac{host_real}")
}

/// Translates a guest `/mnt/mac/...` bind source back to the Mac's host path
/// (the inverse of [`mac_guest_path`]).
pub fn mac_host_path(guest_path: &str) -> Option<String> {
    let rest = guest_path.strip_prefix("/mnt/mac").filter(|p| p.starts_with('/'))?;
    if let Some(tail) = rest.strip_prefix("/usr-local")
        && (tail.is_empty() || tail.starts_with('/'))
    {
        return Some(format!("/usr/local{tail}"));
    }
    Some(rest.to_owned())
}

/// The share the guest is given: the Mac's folders under [`MAC_TAG`].
pub fn mac_share() -> kiri_vmm::Share {
    kiri_vmm::Share { tag: MAC_TAG.to_owned(), dirs: mac_share_dirs() }
}

/// How long each boot stage took, measured from the host.
#[derive(Debug, Clone, Copy)]
pub struct BootTimings {
    /// Virtualization.framework configure + start.
    pub vm_started: Duration,
    /// Host-side time until the guest agent's Hello arrived.
    pub agent_ready: Duration,
    /// Guest-side: kernel start to PID 1.
    pub kernel: Duration,
    /// Guest-side: PID 1 start to agent ready.
    pub init: Duration,
}

#[derive(Debug, Clone, Copy)]
pub struct Latency {
    pub p50: Duration,
    pub p99: Duration,
}

#[derive(Debug, Default)]
pub struct BootOptions {
    /// Send the guest console to stdout.
    pub console: bool,
    /// Keep a bounded, redacted guest console in this file.
    pub console_log: Option<PathBuf>,
    /// Attach the persistent data disk (layers and containers). Without it
    /// the guest keeps them in memory, which is fine for a quick boot test.
    pub data_disk: bool,
    /// The VM's memory ceiling; 1 GiB if not set. The daemon sets a larger
    /// one and keeps the guest inside it with the balloon.
    pub memory_mib: Option<u64>,
    /// The VM's CPUs; 2 if not set.
    pub cpus: Option<usize>,
    /// The VM's persistent data disk size in GiB (`vm.json`'s `disk_gb`);
    /// `KIRI_DISK_GB` overrides this when set.
    pub disk_gb: Option<u64>,
    /// Whether to attach `VZNATNetworkDeviceAttachment` (`InternetSharing`) on
    /// macOS (`None` reads `KIRI_SHARED_NAT` / `vm.json`'s `shared_nat`).
    pub shared_nat: Option<bool>,
    /// Whether the macOS VM's network card goes behind Kiri's userspace NAT
    /// instead, without InternetSharing (`None` reads `KIRI_USERSPACE_NAT` /
    /// `vm.json`'s `userspace_nat`) (#1467).
    pub userspace_nat: Option<bool>,
    /// The swap file the guest keeps on the data disk, in MiB; 0 removes
    /// it, and `None` leaves it as it is.
    pub swap_mib: Option<u64>,
    /// Enable nested virtualization (`/dev/kvm` in the guest) on Apple Silicon
    /// M3+ / macOS 15+ (`None` defaults to `false`; callers resolve
    /// `KIRI_NESTED_VIRTUALIZATION` / `vm.json` before constructing `BootOptions`).
    pub nested_virtualization: Option<bool>,
    /// Optional macOS VMM backend chosen by the caller (`"hvf"` or `"vz"`).
    /// When `None` (`kiri boot`, `kiri bench`, `kiri run`), `Guest::boot` loads
    /// `"vmm"` from `vm.json`; the daemon passes its locked-in choice so a
    /// concurrent `kiri vm set --vmm` mid-boot cannot flip the backend.
    pub vmm: Option<&'static str>,
    /// Whether the hvf backend's threads ask for the performance cores
    /// (`None` reads `KIRI_FAST_CORES` / `vm.json`'s `fast_cores`).
    pub fast_cores: Option<bool>,
}

fn console_output(opts: &BootOptions) -> io::Result<Option<OwnedFd>> {
    if let Some(path) = &opts.console_log {
        // The log is for diagnosis: a log that can't be written (a full disk,
        // a file made read-only) must not stop the VM booting.
        match crate::diag::console::capture(path) {
            Ok(fd) => Ok(Some(fd)),
            Err(e) => {
                crate::diag::warn!("guest console is not being saved", file = path.display(), error = e);
                Ok(None)
            }
        }
    } else if opts.console {
        io::stdout().as_fd().try_clone_to_owned().map(Some)
    } else {
        Ok(None)
    }
}

/// One container run, as the host asks for it.
#[derive(Debug)]
pub struct RunRequest<'a> {
    pub id: &'a str,
    /// Layer digests from the top layer down to the base.
    pub layers: &'a [String],
    pub argv: &'a [String],
    pub env: &'a [String],
    pub cwd: &'a str,
    pub user: &'a str,
    pub hostname: &'a str,
    pub flags: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct RunResult {
    pub code: i32,
    /// Host-side: request sent until the exit arrived.
    pub total: Duration,
    /// Guest-side: request received until the process was cloned.
    pub guest_setup: Duration,
    /// Guest-side: clone until the exit was reaped.
    pub guest_run: Duration,
}

/// Owned snapshot of the guest agent's startup `Hello` frame.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GuestHello {
    pub protocol: u16,
    pub init_start_ns: u64,
    pub ready_ns: u64,
    pub mem_total_kib: u64,
    pub mem_available_kib: u64,
    pub store_id: String,
}

#[derive(Debug)]
pub struct Guest {
    vm: Vm,
    conn: File,
    /// Reused for every frame, so steady-state traffic does not allocate.
    frame: Vec<u8>,
    out: Vec<u8>,
    rtts: Vec<Duration>,
    seq: u64,
    pub hello: GuestHello,
    pub timings: BootTimings,
}

impl Guest {
    pub fn boot(opts: &BootOptions) -> io::Result<Guest> {
        // The Intel build opened on Apple Silicon runs under Rosetta, where
        // Virtualization.framework cannot boot its x86-64 guest.
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        if translated() {
            return Err(io::Error::other("this is Kiri for Intel Macs, and this Mac has Apple silicon: install Kiri for Apple silicon from runkiri.com"));
        }
        #[cfg(target_os = "macos")]
        if let Some(vmm) = opts.vmm {
            kiri_vmm::set_vmm_config(Some(vmm));
        } else {
            kiri_vmm::set_vmm_config(crate::daemon::engine::vm_vmm_config());
        }
        if !Vm::is_supported() {
            return Err(io::Error::other(if cfg!(target_os = "linux") {
                "on Linux, Kiri runs containers on this machine's kernel and needs root: sudo kiri daemon"
            } else {
                "this Mac does not support virtualization"
            }));
        }
        #[cfg(target_os = "linux")]
        let cfg = Config {
            cpus: 0,
            memory_mib: 0,
            kernel: PathBuf::new(),
            initrd: agent_binary(),
            initrd_fd: pinned_agent_fd().ok(),
            // On a node, kiri-init's only view of node mode (design D, N5).
            cmdline: {
                let mut parts = Vec::new();
                if let Some(p) = crate::daemon::mirror::port() {
                    parts.push(format!("kiri.mirror_port={p}"));
                }
                if crate::node::node_mode() {
                    parts.push("--node".into());
                }
                parts.join(" ")
            },
            console: console_output(opts)?,
            agent_port: kiri_proto::HOST_PORT,
            disk: if opts.data_disk { linux_agent_data()? } else { None },
            share: None,
            rosetta_tag: None,
            nat_mac: None,
            nat_userspace: false,
            host_loopback: false,
            router_port: None,
            nested_virtualization: false,
        };
        #[cfg(target_os = "macos")]
        let cfg = Self::vm_config(opts)?;
        Self::start(cfg)
    }

    /// The guest kernel's command line.
    #[cfg(target_os = "macos")]
    fn kernel_cmdline(opts: &BootOptions) -> String {
        Self::kernel_cmdline_for(opts, cfg!(target_arch = "x86_64"))
    }

    #[cfg(any(target_os = "macos", test))]
    fn kernel_cmdline_for(opts: &BootOptions, x86_64: bool) -> String {
        // swiotlb=noforce: the VM's virtio devices address all of memory, so
        // the kernel's 64 MB bounce buffer would sit there unused.
        let mut cmdline = String::from("console=hvc0 rdinit=/init panic=-1 rcupdate.rcu_expedited=1 swiotlb=noforce");
        // tsc=reliable: Linux skips its clocksource watchdog for the TSC
        // under hypervisors it knows (VMware, Hyper-V), but not under Apple's.
        // On a busy Intel Mac a stalled vCPU then looks like TSC drift, and the
        // guest switches to the emulated HPET and stays there, with a VM exit on
        // every clock read. The Mac's TSC is invariant (constant_tsc, nonstop_tsc).
        if x86_64 {
            cmdline.push_str(" tsc=reliable");
        }
        if !opts.console && opts.console_log.is_none() {
            cmdline.push_str(" quiet loglevel=0");
        } else if !opts.console {
            // Keep warnings and oopses even in release builds.
            cmdline.push_str(" quiet loglevel=4");
        }
        // How much swap the agent keeps on the data disk (#326).
        if let Some(mib) = opts.swap_mib.filter(|_| opts.data_disk) {
            cmdline.push_str(&format!(" kiri.swap={mib}"));
        }
        cmdline
    }

    /// The VM: kernel, initramfs, data disk, NAT, the Mac's files, Rosetta.
    #[cfg(target_os = "macos")]
    fn vm_config(opts: &BootOptions) -> io::Result<Config> {
        let dir = guest_dir();
        let cmdline = Self::kernel_cmdline(opts);
        let (shared_nat, userspace_nat) = crate::daemon::engine::effective_nat_modes(
            opts.shared_nat.unwrap_or_else(crate::daemon::engine::shared_nat),
            opts.userspace_nat.unwrap_or_else(crate::daemon::engine::userspace_nat),
            kiri_vmm::hvf_active(),
        );
        let nested_virtualization = opts.nested_virtualization.unwrap_or(false);
        let cfg = Config {
            cpus: opts.cpus.unwrap_or(2),
            memory_mib: opts.memory_mib.unwrap_or(1024),
            kernel: dir.join(KERNEL),
            initrd: dir.join("initramfs.cpio"),
            cmdline,
            console: console_output(opts)?,
            agent_port: kiri_proto::HOST_PORT,
            disk: if opts.data_disk { Some(data_disk(&dir, opts.disk_gb)?) } else { None },
            nat_mac: if opts.data_disk && (shared_nat || userspace_nat) { Some(mac_address()?) } else { None },
            nat_userspace: userspace_nat,
            host_loopback: crate::daemon::ports::host_loopback(),
            router_port: Some(crate::daemon::domains::routes),
            // The Mac's folders a bind mount may name: /mnt/mac in the guest.
            share: opts.data_disk.then(mac_share),
            rosetta_tag: (opts.data_disk && !kiri_vmm::hvf_active()).then(|| "rosetta".to_owned()),
            nested_virtualization,
            fast_cores: opts.fast_cores.unwrap_or_else(crate::daemon::engine::fast_cores),
        };
        if !cfg.kernel.is_file() {
            return Err(missing_kernel(&cfg.kernel, std::env::current_exe().ok().as_deref()));
        }
        Ok(cfg)
    }

    fn start(cfg: Config) -> io::Result<Guest> {
        let t0 = Instant::now();
        let vm = Vm::start(cfg)?;
        let vm_started = t0.elapsed();
        let conn = match vm.next_event(Duration::from_secs(10)) {
            Some(Event::GuestConnected(fd)) => File::from(fd),
            Some(Event::Stopped(why)) => {
                return Err(io::Error::other(format!("guest stopped before connecting: {why:?}")));
            }
            None => return Err(io::Error::new(io::ErrorKind::TimedOut, "guest did not connect within 10 s")),
        };
        let mut guest = Guest {
            vm,
            conn,
            frame: Vec::with_capacity(256),
            out: Vec::with_capacity(64),
            rtts: Vec::new(),
            seq: 0,
            hello: GuestHello::default(),
            timings: BootTimings {
                vm_started,
                agent_ready: Duration::ZERO,
                kernel: Duration::ZERO,
                init: Duration::ZERO,
            },
        };
        guest.hello = match guest.read()? {
            Msg::Hello(h) => GuestHello {
                protocol: h.protocol,
                init_start_ns: h.init_start_ns,
                ready_ns: h.ready_ns,
                mem_total_kib: h.mem_total_kib,
                mem_available_kib: h.mem_available_kib,
                store_id: h.store_id.to_owned(),
            },
            other => return Err(io::Error::other(format!("expected Hello, got {other:?}"))),
        };
        // The agent comes from the same install, so another version means the
        // files changed under a running Kiri: stop rather than misread it.
        kiri_proto::check_protocol(guest.hello.protocol).map_err(|e| io::Error::other(e.to_string()))?;
        guest.hello.store_id = validate_store_id(&guest.hello.store_id)?;
        guest.timings.agent_ready = t0.elapsed();
        // The guest has no real-time clock source of its own.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        guest.send(Msg::SetTime(now.as_nanos() as u64))?;
        guest.timings.kernel = Duration::from_nanos(guest.hello.init_start_ns);
        guest.timings.init = Duration::from_nanos(guest.hello.ready_ns - guest.hello.init_start_ns);
        Ok(guest)
    }

    /// Measures `n` sequential round trips over the agent connection.
    pub fn ping(&mut self, n: usize) -> io::Result<Latency> {
        self.rtts.clear();
        self.rtts.reserve(n);
        for _ in 0..n {
            self.seq += 1;
            let seq = self.seq;
            let s = Instant::now();
            self.send(Msg::Ping(seq))?;
            match self.read()? {
                Msg::Pong(v) if v == seq => {}
                other => return Err(io::Error::other(format!("expected Pong({seq}), got {other:?}"))),
            }
            self.rtts.push(s.elapsed());
        }
        self.rtts.sort_unstable();
        let pct = |p: usize| self.rtts.get((self.rtts.len() * p / 100).min(self.rtts.len().saturating_sub(1)));
        Ok(Latency {
            p50: pct(50).copied().unwrap_or_default(),
            p99: pct(99).copied().unwrap_or_default(),
        })
    }

    pub fn has_layer(&mut self, digest: &str, expected_diff_id: &str) -> io::Result<bool> {
        self.send(Msg::LayerQuery(digest))?;
        match self.read()? {
            Msg::LayerStatus { present, diff_id } => {
                Ok(present && !diff_id.is_empty() && (expected_diff_id.is_empty() || diff_id == expected_diff_id))
            }
            other => Err(unexpected("LayerStatus", &other)),
        }
    }

    /// Streams a compressed layer blob to the guest, which unpacks it and
    /// verifies its unpacked `diff_id`. Returns the unpacked size.
    pub fn send_layer(&mut self, digest: &str, expected_diff_id: &str, blob: &std::path::Path) -> io::Result<u64> {
        let mut file = File::open(blob)?;
        let size = file.metadata()?.len();
        self.send(Msg::LayerBegin(LayerBegin { digest, size }))?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut left = size;
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            let n = file.read(&mut buf[..want])?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "layer blob shrank while sending"));
            }
            self.conn.write_all(&buf[..n])?;
            left -= n as u64;
        }
        match self.read()? {
            Msg::LayerStored(s) => {
                if !expected_diff_id.is_empty() && s.diff_id != expected_diff_id {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("layer {digest} unpacked to {} in guest, expected {expected_diff_id}", s.diff_id),
                    ));
                }
                Ok(s.unpacked_bytes)
            }
            Msg::Error(e) => Err(io::Error::other(e.to_owned())),
            other => Err(unexpected("LayerStored", &other)),
        }
    }

    /// Runs one container to completion, passing its output to `on_output`.
    pub fn run(&mut self, req: &RunRequest<'_>, mut on_output: impl FnMut(Stream, &[u8])) -> io::Result<RunResult> {
        self.out.clear();
        let none: &[String] = &[];
        let net = kiri_proto::Net { bridge: "", ip: [0; 4], prefix: 0, gateway: [0; 4], extra_hosts: none, dns_names: none, opts: none };
        kiri_proto::encode_run(
            &mut self.out, req.id, req.layers, req.argv, req.env, req.cwd, req.user, req.hostname, req.flags, net, none, &kiri_proto::Limits::default(), 0, none, &[],
        );
        let t = Instant::now();
        self.conn.write_all(&self.out)?;
        loop {
            match self.read()? {
                Msg::Started { starting: false, .. } => {}
                // Its root is still being made (a new volume filled): ask
                // again until it is, as the daemon's link does. A start that
                // fails meanwhile answers with an error, and sends no exit.
                Msg::Started { starting: true, .. } => {
                    std::thread::sleep(Duration::from_millis(5));
                    self.send(Msg::AwaitStart { id: req.id })?;
                }
                Msg::Output { stream, data, .. } => on_output(stream, data),
                Msg::Exited(e) => {
                    return Ok(RunResult {
                        code: e.code,
                        total: t.elapsed(),
                        guest_setup: Duration::from_nanos(e.setup_ns),
                        guest_run: Duration::from_nanos(e.run_ns),
                    });
                }
                Msg::Error(e) => return Err(io::Error::other(e.to_owned())),
                other => return Err(unexpected("container output", &other)),
            }
        }
    }

    /// Asks the guest to power off and waits for the VM to stop. Returns how
    /// long that took.
    pub fn shutdown(mut self) -> io::Result<Duration> {
        let t = Instant::now();
        self.send(Msg::Shutdown)?;
        loop {
            match self.vm.next_event(Duration::from_secs(10)) {
                Some(Event::Stopped(None)) => return Ok(t.elapsed()),
                Some(Event::Stopped(Some(why))) => return Err(io::Error::other(why)),
                Some(Event::GuestConnected(_)) => continue,
                None => {
                    self.vm.force_stop();
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "guest did not power off; forced"));
                }
            }
        }
    }

    /// Hands over the VM, the agent connection, and the validated `Hello`
    /// metadata, for callers that drive the connection from several threads.
    pub fn into_parts(self) -> (Vm, File, GuestHello) {
        (self.vm, self.conn, self.hello)
    }

    fn send(&mut self, msg: Msg<'_>) -> io::Result<()> {
        self.out.clear();
        msg.encode(&mut self.out);
        self.conn.write_all(&self.out)
    }

    fn read(&mut self) -> io::Result<Msg<'_>> {
        self.frame.resize(4, 0);
        self.conn.read_exact(&mut self.frame[..4])?;
        let len = kiri_proto::frame_len(self.frame[..4].try_into().unwrap())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        self.frame.resize(len.max(HEADER), 0);
        self.conn.read_exact(&mut self.frame[4..])?;
        kiri_proto::decode(&self.frame).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))
    }
}

fn unexpected(wanted: &str, got: &Msg<'_>) -> io::Error {
    io::Error::other(format!("expected {wanted}, got {got:?}"))
}

/// Validates a 32-hex `store_id` from `Hello.store_id` and normalises it to lowercase.
pub(crate) fn validate_store_id(store_id: &str) -> io::Result<String> {
    if store_id.len() != 32 || !store_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("invalid guest store_id {store_id:?}")));
    }
    Ok(store_id.to_ascii_lowercase())
}

/// The agent's data folder on a Linux host when Settings → Storage moved it
/// off the default location: `<root>/agent`, which `kiri-init` bind-mounts
/// onto `/var/lib/kiri`. None when using the default folder or `KIRI_DATA_DIR`.
#[cfg(target_os = "linux")]
fn linux_agent_data() -> io::Result<Option<PathBuf>> {
    if std::env::var_os("KIRI_DATA_DIR").is_some() {
        return Ok(None);
    }
    let root = kiri_image::Store::default_root()?;
    let default = kiri_image::Store::os_default_root()?;
    Ok((root != default).then(|| root.join("agent")))
}

/// Resolves the Linux guest agent (`kiri-init`): `KIRI_AGENT` override first,
/// then `kiri-init` beside the canonicalized `kiri` executable (e.g. inside
/// `/nix/store/.../bin`), then beside the raw executable path, then NixOS and
/// standard FHS system locations.
#[cfg(any(target_os = "linux", test))]
fn resolve_agent_binary(
    kiri_agent: Option<&std::ffi::OsStr>,
    current_exe: Option<&std::path::Path>,
    system_candidates: &[&std::path::Path],
) -> PathBuf {
    if let Some(p) = kiri_agent.filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    let canon = current_exe.and_then(|e| e.canonicalize().ok());
    let mut exe_candidates = Vec::new();
    for exe in [canon.as_deref(), current_exe].into_iter().flatten() {
        if let Some(dir) = exe.parent() {
            exe_candidates.push(dir.join("kiri-init"));
            exe_candidates.push(dir.join("../libexec/kiri/kiri-init"));
        }
    }
    for cand in &exe_candidates {
        if cand.is_file() {
            return cand.clone();
        }
    }
    for sys in system_candidates {
        if sys.is_file() {
            return (*sys).to_path_buf();
        }
    }
    exe_candidates
        .into_iter()
        .next()
        .unwrap_or_else(|| PathBuf::from("kiri-init"))
}

/// The agent on a Linux host: `KIRI_AGENT`, else `kiri-init` beside `kiri`.
#[cfg(target_os = "linux")]
pub(crate) fn agent_binary() -> PathBuf {
    resolve_agent_binary(
        std::env::var_os("KIRI_AGENT").as_deref(),
        std::env::current_exe().ok().as_deref(),
        &[
            std::path::Path::new("/run/current-system/sw/bin/kiri-init"),
            std::path::Path::new("/usr/local/bin/kiri-init"),
            std::path::Path::new("/usr/bin/kiri-init"),
        ],
    )
}

/// Opens `path` with `O_PATH | O_CLOEXEC` and verifies via `fstat` that it is
/// a regular file owned by our effective uid (root in production) and not
/// writable by group or others (design.md K1, Piece 3k-4).
#[cfg(target_os = "linux")]
pub fn open_checked_agent_fd(path: &std::path::Path) -> io::Result<OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "agent path contains NUL"))?;
    // SAFETY: `cpath` is a valid NUL-terminated path.
    let raw = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh open descriptor owned by us.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: zeroed `stat` is valid for `fstat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fstat` works on `O_PATH` descriptors on Linux 3.6+.
    if unsafe { libc::fstat(raw, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{}: not a regular file", path.display())));
    }
    // SAFETY: geteuid has no preconditions.
    let want_uid = unsafe { libc::geteuid() };
    if st.st_uid != want_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: owned by uid {}, expected {want_uid}", path.display(), st.st_uid),
        ));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: mode {:o} is writable by group or others", path.display(), st.st_mode & 0o777),
        ));
    }
    Ok(fd)
}

#[cfg(target_os = "linux")]
static PINNED_AGENT: std::sync::OnceLock<OwnedFd> = std::sync::OnceLock::new();

/// Pins the `kiri-init` binary by `O_PATH` once at daemon start so subsequent
/// agent restarts keep launching the daemon's own inode even after an upgrade
/// replaces the binary on disk.
#[cfg(target_os = "linux")]
pub fn pin_agent_binary() -> io::Result<()> {
    if PINNED_AGENT.get().is_some() {
        return Ok(());
    }
    let fd = open_checked_agent_fd(&agent_binary())?;
    let _ = PINNED_AGENT.set(fd);
    Ok(())
}

/// Returns a cloned `O_PATH` descriptor to the pinned `kiri-init` binary.
#[cfg(target_os = "linux")]
pub fn pinned_agent_fd() -> io::Result<OwnedFd> {
    pin_agent_binary()?;
    PINNED_AGENT
        .get()
        .ok_or_else(|| io::Error::other("pinned kiri-init descriptor unavailable"))?
        .try_clone()
}

#[cfg(target_os = "macos")]
/// The guest's data disk, copied from the empty template on first use. On
/// APFS the copy is a clone: instant, and it takes no space until written.
fn data_disk(guest_dir: &std::path::Path, configured_gb: Option<u64>) -> io::Result<PathBuf> {
    let requested = disk::requested_size(configured_gb)?;
    let vm = kiri_image::Store::default_root()?.join("vm");
    std::fs::create_dir_all(&vm)?;
    let disk = vm.join("data.img");
    if !disk.exists() {
        // In a checkout the Intel guest (guest/out/x86_64) shares the one
        // template in guest/out.
        let template = Some(guest_dir.join("data.img")).filter(|t| t.is_file()).unwrap_or_else(|| guest_dir.join("../data.img"));
        let tmp = vm.join("data.img.tmp");
        if template.is_file() {
            std::fs::copy(&template, &tmp)
                .map_err(|e| io::Error::new(e.kind(), format!("copy data disk template {}: {e}", template.display())))?;
        } else {
            // The app ships the 64 GiB template as a sparse tarball (a few
            // hundred KB); tar recreates its holes, so it stays small on disk.
            let packed = guest_dir.join("data.img.tgz");
            let unpack = vm.join("unpack");
            let _ = std::fs::remove_dir_all(&unpack);
            std::fs::create_dir_all(&unpack)?;
            let ok = std::process::Command::new("/usr/bin/tar").args(["-xzf"]).arg(&packed).arg("-C").arg(&unpack).status()?.success();
            if !ok {
                return Err(io::Error::other(format!("could not unpack the data disk template {}", packed.display())));
            }
            std::fs::rename(unpack.join("data.img"), &tmp)?;
            let _ = std::fs::remove_dir_all(&unpack);
        }
        std::fs::rename(tmp, &disk)?;
    }
    disk::wait_unlocked_and_grow(&disk, requested, disk::DEFAULT_LOCK_TIMEOUT)?;
    Ok(disk)
}

#[cfg(target_os = "macos")]
/// The VM's MAC address: made once (locally administered, unicast) and kept
/// beside the data disk, so the DHCP lease stays the same across boots.
fn mac_address() -> io::Result<String> {
    let path = kiri_image::Store::default_root()?.join("vm/mac");
    if let Ok(s) = std::fs::read_to_string(&path) {
        let s = s.trim().to_owned();
        if s.len() == 17 {
            return Ok(s);
        }
    }
    let mut b = [0u8; 6];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    b[0] = (b[0] | 0x02) & !0x01;
    let mac = b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":");
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&path, &mac)?;
    Ok(mac)
}

/// The guest kernel in the app: an arm64 `Image` for Apple Silicon, an
/// x86-64 `bzImage` for Intel (each Mac's app carries only its own;
/// `cargo xtask app [--arch x86_64]`).
#[cfg(target_arch = "x86_64")]
pub const KERNEL: &str = "bzImage";
#[cfg(not(target_arch = "x86_64"))]
pub const KERNEL: &str = "Image";

/// Whether this process runs under Rosetta (`sysctl.proc_translated`).
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
fn translated() -> bool {
    let mut on: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: sysctlbyname writes an int into `on`; on a Mac without
    // Rosetta the name does not exist and `on` stays 0.
    unsafe { libc::sysctlbyname(c"sysctl.proc_translated".as_ptr(), (&mut on as *mut libc::c_int).cast(), &mut len, std::ptr::null_mut(), 0) };
    on == 1
}

/// The error for a guest kernel that isn't there. Mostly the app was
/// deleted or moved while its engine ran: say that, not a bare path.
#[cfg(target_os = "macos")]
fn missing_kernel(kernel: &std::path::Path, exe: Option<&std::path::Path>) -> io::Error {
    let msg = match exe {
        Some(exe) if !exe.exists() => format!("{} was deleted or moved while it ran: open Kiri again from where it is now", crate::flavor::APP),
        // The whole path, so it shows where Kiri looked.
        _ => format!("the guest kernel {} is missing: reinstall Kiri", std::path::absolute(kernel).unwrap_or_else(|_| kernel.to_owned()).display()),
    };
    io::Error::new(io::ErrorKind::NotFound, msg)
}

#[cfg(target_os = "macos")]
/// Where the kernel and initramfs live: `KIRI_GUEST_DIR`, else
/// `Kiri.app/Contents/Resources/guest` when running from the app, else the
/// in-repo build output (development).
pub fn guest_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("KIRI_GUEST_DIR") {
        return PathBuf::from(d);
    }
    // Through its links: `kiri` on the PATH is one (~/.kiri/bin/kiri), and
    // the guest is beside the binary it leads to, not beside the link.
    let exe = std::env::current_exe().ok().map(|e| e.canonicalize().unwrap_or(e));
    let bundled = exe.as_ref().and_then(|e| e.parent().map(|d| d.join("../Resources/guest"))).filter(|d| d.join(KERNEL).is_file());
    // From a checkout: what `cargo xtask guest`/`kernel` built, the Intel
    // guest under guest/out/x86_64. Found from the binary's place in
    // target/<profile>/, not a path compiled in, so no build machine's
    // folders end up in the binary.
    let built = if cfg!(target_arch = "x86_64") { "guest/out/x86_64" } else { "guest/out" };
    bundled.unwrap_or_else(|| {
        let repo = exe.as_ref().and_then(|e| e.ancestors().find(|d| d.join("Cargo.lock").is_file() && d.join("guest").is_dir()));
        repo.map(|r| r.join(built)).unwrap_or_else(|| PathBuf::from(built))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only an Intel guest gets tsc=reliable: an arm64 kernel does not know
    /// the word and would hand it to init.
    #[test]
    fn an_intel_guest_trusts_the_tsc() {
        let intel = Guest::kernel_cmdline_for(&BootOptions::default(), true);
        assert!(intel.split(' ').any(|word| word == "tsc=reliable"), "{intel}");
        assert!(intel.starts_with("console=hvc0 rdinit=/init "), "{intel}");

        let arm64 = Guest::kernel_cmdline_for(&BootOptions::default(), false);
        assert!(!arm64.split(' ').any(|word| word == "tsc=reliable"), "{arm64}");
        assert!(arm64.starts_with("console=hvc0 rdinit=/init "), "{arm64}");

        #[cfg(target_os = "macos")]
        {
            let host = Guest::kernel_cmdline(&BootOptions::default());
            assert_eq!(host.split(' ').any(|word| word == "tsc=reliable"), cfg!(target_arch = "x86_64"), "{host}");
        }
    }

    /// What the guest is given is the Mac's folders, never the disk they sit
    /// on: a container that reaches the share gets only these.
    #[test]
    fn the_share_is_the_macs_folders_not_the_disk() {
        let base_only = mac_share_dirs_for(|_| false);
        let base_names: Vec<&str> = base_only.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(base_names, ["Users", "Volumes", "private"]);

        let all = mac_share_dirs_for(|_| true);
        let all_names: Vec<&str> = all.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(all_names, ["Users", "Volumes", "private", "opt", "usr-local"]);
        assert_eq!(all[3].dir, PathBuf::from("/opt"));
        assert_eq!(all[4].dir, PathBuf::from("/usr/local"));

        for d in &all {
            assert_ne!(d.dir, PathBuf::from("/"), "the disk itself is never shared");
            assert_ne!(d.dir, PathBuf::from("/usr"), "/usr itself is never shared");
            assert!(!d.name.contains('/'), "a share name is one path component");
            assert!(d.name != "." && d.name != "..");
        }
        assert_eq!(MAC_TAG, "kiri-mac");
        let share = mac_share();
        assert_eq!(share.tag, MAC_TAG);
        assert_eq!(share.dirs.len(), mac_share_dirs().len());

        // Round-trip translation for standard paths, /opt, and /usr/local.
        assert_eq!(mac_guest_path("/Users/me/src"), "/mnt/mac/Users/me/src");
        assert_eq!(mac_guest_path("/opt/my-code"), "/mnt/mac/opt/my-code");
        assert_eq!(mac_guest_path("/usr/local"), "/mnt/mac/usr-local");
        assert_eq!(mac_guest_path("/usr/local/share/app"), "/mnt/mac/usr-local/share/app");
        assert_eq!(mac_host_path("/mnt/mac/Users/me/src").as_deref(), Some("/Users/me/src"));
        assert_eq!(mac_host_path("/mnt/mac/opt/my-code").as_deref(), Some("/opt/my-code"));
        assert_eq!(mac_host_path("/mnt/mac/usr-local").as_deref(), Some("/usr/local"));
        assert_eq!(mac_host_path("/mnt/mac/usr-local/share/app").as_deref(), Some("/usr/local/share/app"));
        assert_eq!(mac_host_path("/mnt/mac/usr-local2/x").as_deref(), Some("/usr-local2/x"));
        assert_eq!(mac_host_path("/var/lib/kiri/volumes/v/_data"), None);

        // Poison / prefix-confusion inputs never collapse onto /usr/local.
        assert_eq!(mac_guest_path("/usr/local_evil/x"), "/mnt/mac/usr/local_evil/x");
        assert_eq!(mac_guest_path("/usr/local2/x"), "/mnt/mac/usr/local2/x");
        assert_eq!(mac_host_path("/mnt/mac/usr-local_evil/x").as_deref(), Some("/usr-local_evil/x"));
        assert_eq!(mac_host_path("/mnt/mac"), None);
        assert_eq!(mac_host_path("/mnt/mac_other/opt"), None);
        assert_eq!(mac_host_path(""), None);

        // Post-boot optional share detection.
        assert_eq!(mac_optional_share_missing("/opt/app", false, false, false), None);
        assert_eq!(mac_optional_share_missing("/opt/app", true, false, true), Some("/opt"));
        assert_eq!(mac_optional_share_missing("/opt/app", true, true, false), None);
        assert_eq!(mac_optional_share_missing("/usr/local/share", true, true, false), Some("/usr/local"));
        assert_eq!(mac_optional_share_missing("/usr/local/share", true, false, true), None);
        assert_eq!(mac_optional_share_missing("/Users/me", true, false, false), None);
    }

    // A console log that can't be written (a full disk, a read-only file)
    // leaves the VM booting without one, not failing every request.
    #[test]
    fn an_unwritable_console_log_does_not_stop_the_boot() {
        let opts = super::BootOptions { console_log: Some("/dev/null/guest-console.log".into()), ..Default::default() };
        assert!(super::console_output(&opts).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn agent_binary_prefers_canonical_sibling_kiri_init_before_nixos_and_fhs_paths() {
        let root = std::env::temp_dir().join(format!("kiri-agent-bin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store_bin = root.join("nix/store/abc-kiri-0.3.0/bin");
        let profile_bin = root.join("profile/bin");
        let nixos_sw = root.join("run/current-system/sw/bin/kiri-init");
        let usr_bin = root.join("usr/bin/kiri-init");
        std::fs::create_dir_all(&store_bin).unwrap();
        std::fs::create_dir_all(&profile_bin).unwrap();
        std::fs::create_dir_all(nixos_sw.parent().unwrap()).unwrap();
        std::fs::create_dir_all(usr_bin.parent().unwrap()).unwrap();

        let store_kiri = store_bin.join("kiri");
        let store_init = store_bin.join("kiri-init");
        std::fs::write(&store_kiri, "#!/bin/sh\n").unwrap();
        std::fs::write(&store_init, "#!/bin/sh\n").unwrap();
        std::fs::write(&nixos_sw, "#!/bin/sh\n").unwrap();
        std::fs::write(&usr_bin, "#!/bin/sh\n").unwrap();
        let linked_kiri = profile_bin.join("kiri");
        std::os::unix::fs::symlink(&store_kiri, &linked_kiri).unwrap();

        // 1. Canonicalized sibling (`.../nix/store/.../bin/kiri-init`) wins over `/run/current-system` and `/usr/bin`.
        let got = super::resolve_agent_binary(None, Some(&linked_kiri), &[&nixos_sw, &usr_bin]);
        assert_eq!(got, store_init.canonicalize().unwrap());

        // 2. Explicit `KIRI_AGENT` wins over everything.
        assert_eq!(
            super::resolve_agent_binary(Some(std::ffi::OsStr::new("/custom/kiri-init")), Some(&linked_kiri), &[&nixos_sw, &usr_bin]),
            PathBuf::from("/custom/kiri-init"),
        );

        // 3. When no sibling exists, `/run/current-system/sw/bin/kiri-init` wins before `/usr/bin/kiri-init`.
        std::fs::remove_file(&store_init).unwrap();
        assert_eq!(super::resolve_agent_binary(None, Some(&linked_kiri), &[&nixos_sw, &usr_bin]), nixos_sw);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_checked_agent_fd_pins_inode_across_replace_and_refuses_writable() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = std::env::temp_dir().join(format!("kiri-opath-agent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let bin = root.join("kiri-init");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let orig_ino = std::fs::metadata(&bin).unwrap().ino();

        // Pin via O_PATH, then replace the on-disk path by atomic rename (`mv`).
        let fd = super::open_checked_agent_fd(&bin).unwrap();
        let next = root.join("kiri-init.new");
        std::fs::write(&next, b"#!/bin/sh\n# upgraded\n").unwrap();
        std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&next, &bin).unwrap();
        let new_ino = std::fs::metadata(&bin).unwrap().ino();
        assert_ne!(orig_ino, new_ino);

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(fd.as_raw_fd(), &mut st) }, 0);
        assert_eq!(st.st_ino, orig_ino, "pinned O_PATH fd must keep referring to the old inode");

        // Group-writable binary must be refused.
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(super::open_checked_agent_fd(&bin).unwrap_err().kind(), io::ErrorKind::PermissionDenied);

        let _ = std::fs::remove_dir_all(&root);
    }
}
