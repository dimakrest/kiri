//! Wire protocol between the Kiri host and the guest agent.
//!
//! Every frame is `len: u32 LE | kind: u16 LE | payload`, where `len` counts
//! `kind` plus `payload`. Encoding writes into a caller-owned buffer and
//! decoding borrows from one, so steady-state traffic never allocates.
//!
//! Strings are `u32 len | bytes`; string lists are `u32 count | strings`.
//! A [`Msg::LayerBegin`] frame is followed by exactly `size` raw bytes of the
//! layer blob, outside any frame, so bulk data is never copied into frames.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

/// Formats `err` together with its [`core::error::Error::source`] chain so
/// wrapper errors (such as `tar::Entry::unpack_in`'s `"failed to unpack \`...\`"`)
/// preserve the underlying OS error (`"No space left on device (os error 28)"`,
/// `"Read-only file system (os error 30)"`) without repeating text already
/// present in the outer message (#1143).
pub fn fmt_err_chain(err: &(dyn core::error::Error + 'static)) -> String {
    let mut out = alloc::format!("{err}");
    let mut cur = err.source();
    for _ in 0..16 {
        let Some(src) = cur else { break };
        let part = alloc::format!("{src}");
        let trimmed = part.trim();
        if !trimmed.is_empty() && !out.contains(trimmed) {
            out.push_str(": ");
            out.push_str(trimmed);
        }
        cur = src.source();
    }
    out
}

/// vsock port the host listens on; the guest dials it once it is ready.
pub const HOST_PORT: u32 = 1024;

/// Largest frame either side will accept. Anything bigger is a protocol error,
/// which keeps a misbehaving peer from making us allocate without bound.
pub const MAX_FRAME: usize = 1 << 20;

/// Bytes before the payload on VM / node-agent frames: length (4) + kind (2).
pub const HEADER: usize = 6;

/// Bytes before the payload on per-pod keeper frames (design.md K14, Piece
/// 3i-1): length (4) + kind (2) + call_id (8). Call id `0` marks unsolicited
/// events (`Output`, `Exited`, `InputConsumed`); non-zero ids match replies to
/// requests even when answered out of order.
pub const KEEPER_HEADER: usize = 14;

/// Largest frame body a sender may emit so the whole frame stays within
/// `MAX_FRAME`. A reply built from guest- or container-controlled content (a
/// directory listing, a `top` table) is capped to this; otherwise one huge
/// reply overflows `MAX_FRAME`, the peer rejects the frame, and the whole VM
/// is declared lost and restarted.
pub const MAX_BODY: usize = MAX_FRAME - HEADER;

/// Largest `Output` chunk; keeps frames well under `MAX_FRAME`.
pub const MAX_OUTPUT_CHUNK: usize = 64 * 1024;
/// Stdin bytes the host may have sent a process beyond what the guest has
/// reported consumed (`InputConsumed`). The guest buffers at most this much
/// for a process that is not reading; the host blocks the client instead.
pub const INPUT_WINDOW: usize = 4 << 20;

/// The wire version. The host refuses an agent with another one: 3 added
/// `InputConsumed`, which the host waits on, so an older agent would leave
/// a client's stdin blocked after `INPUT_WINDOW` bytes. 4 added
/// `UsageQuery`, which has no reply: an older agent's "unexpected" error
/// would be taken as the reply to the next request. 5 added `RunSpec::seccomp`,
/// the container's own seccomp program: an older agent would ignore it and
/// run the container under the default filter instead of its profile. 6
/// added `Started::starting` and `AwaitStart`: an older host would read a
/// start still filling a new volume as started, and let an exec in before
/// the container's root is in place. 7 added `CancelStart`, which has no
/// reply: an older agent's "unexpected" error would be taken as the reply
/// to the next request. 8 added `DnsRename`, another no-reply message, for
/// the same reason. 9 added `Limits::swap_max`: an older agent would read
/// the limits one field short. 10 added a payload on `MemoryPressure`
/// (MemAvailable and PSI full avg10): an older agent's bare `MemoryPressure`
/// has neither field, so decode rejects it as truncated. 11 added
/// `SetEgressRoutes`, another no-reply message (sent on every VM boot): an
/// older agent's "unexpected" error would be taken as the reply to the next
/// request. 12 added the build step's run flag (`run_flags::STEP`), copy ops
/// 8 to 12 (`STEP_LAYER` to `LAYER_XATTRS`) and the step mount words
/// (`layers=`, `lower`, `mkdir=`, `seed=`, `secret=`, `ssh=`, `within=`): an
/// older agent would take a `layers=` line for a plain bind of the path it
/// names and mount that path of its own root into the step. 13 added
/// `run_flags::HOLD_EXEC` and `StartExec`. 14 removed `media_type` from
/// `LayerBegin` (both host and guest sniff format from the blob's first bytes)
/// and added verified `diff_id` to `LayerStatus` and `LayerStored` so the host
/// verifies unpacked guest layers. 15 added `store_id` to `Hello`,
/// `LayerInventoryQuery` / `LayerInventory`, and `copy_op::PACK_LAYER`: an
/// older agent's `Hello` lacks `store_id`. 16 added what the containerd API
/// and the CRI rely on: `run_flags::HOLD` with `Go`, `run_flags::REPORT`,
/// `run_flags::PAUSE`, `copy_op::PEER_OPEN`, and the `ipcns`/`utsns`/`pidns`
/// joins a CRI pod's containers need: an older agent would run a held
/// container's program at once and run a pod's containers in namespaces of
/// their own. 17 added `run_flags::PROFILE_NO_SPEC_ALLOW`: an older agent
/// would install a CRI Localhost profile with `SECCOMP_FILTER_FLAG_SPEC_ALLOW`
/// it does not list, leaving the speculative store bypass unmitigated.
pub const PROTOCOL: u16 = 17;

/// Wire/record version for per-pod keepers (`/run/kiri-keeper/<pod-id>/keeper`).
pub const KEEPER_PROTOCOL: u16 = 1;

/// Directory holding per-pod keeper state on Linux hosts (outside systemd's
/// `RuntimeDirectory=kiri`, so restarts leave it alone).
pub const KEEPER_ROOT: &str = "/run/kiri-keeper";

/// Node state lock file under [`KEEPER_ROOT`] held by the active node-mode
/// daemon (or the daemon-down CLI stop path) to authorize `Attach` (R4).
pub const DAEMON_LOCK_FILE: &str = "daemon.lock";

/// Whether `id` is a valid 64-character hex pod identifier.
pub fn is_valid_pod_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Identity and layout written atomically to `/run/kiri-keeper/<pod-id>/keeper`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeeperRecord {
    pub pod_id: alloc::string::String,
    pub pid: u32,
    pub starttime: u64,
    pub cgroup_parent: alloc::string::String,
    pub protocol: u16,
    pub exe_dev: u64,
    pub exe_ino: u64,
    pub daemon_dev: u64,
    pub daemon_ino: u64,
}

impl KeeperRecord {
    /// Encodes the record as deterministic `key=value` lines.
    pub fn encode(&self) -> alloc::string::String {
        alloc::format!(
            "pod_id={}\npid={}\nstarttime={}\ncgroup_parent={}\nprotocol={}\nexe_dev={}\nexe_ino={}\ndaemon_dev={}\ndaemon_ino={}\n",
            self.pod_id,
            self.pid,
            self.starttime,
            self.cgroup_parent,
            self.protocol,
            self.exe_dev,
            self.exe_ino,
            self.daemon_dev,
            self.daemon_ino,
        )
    }

    /// Parses a `KeeperRecord`, rejecting empty/truncated records, invalid
    /// pod IDs, `pid == 0`, control characters, or missing/duplicate fields.
    pub fn parse(text: &str) -> Option<Self> {
        let mut pod_id = None;
        let mut pid = None;
        let mut starttime = None;
        let mut cgroup_parent = None;
        let mut protocol = None;
        let mut exe_dev = None;
        let mut exe_ino = None;
        let mut daemon_dev = None;
        let mut daemon_ino = None;
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let (k, v) = line.split_once('=')?;
            if v.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return None;
            }
            match k {
                "pod_id" if pod_id.is_none() => pod_id = Some(alloc::string::String::from(v)),
                "pid" if pid.is_none() => pid = Some(v.parse::<u32>().ok()?),
                "starttime" if starttime.is_none() => starttime = Some(v.parse::<u64>().ok()?),
                "cgroup_parent" if cgroup_parent.is_none() => cgroup_parent = Some(alloc::string::String::from(v)),
                "protocol" if protocol.is_none() => protocol = Some(v.parse::<u16>().ok()?),
                "exe_dev" if exe_dev.is_none() => exe_dev = Some(v.parse::<u64>().ok()?),
                "exe_ino" if exe_ino.is_none() => exe_ino = Some(v.parse::<u64>().ok()?),
                "daemon_dev" if daemon_dev.is_none() => daemon_dev = Some(v.parse::<u64>().ok()?),
                "daemon_ino" if daemon_ino.is_none() => daemon_ino = Some(v.parse::<u64>().ok()?),
                _ => return None,
            }
        }
        let pod_id = pod_id?;
        let pid = pid?;
        if !is_valid_pod_id(&pod_id) || pid == 0 {
            return None;
        }
        Some(KeeperRecord {
            pod_id,
            pid,
            starttime: starttime?,
            cgroup_parent: cgroup_parent?,
            protocol: protocol?,
            exe_dev: exe_dev?,
            exe_ino: exe_ino?,
            daemon_dev: daemon_dev?,
            daemon_ino: daemon_ino?,
        })
    }
}
/// Most names a `DnsRename` may carry: a name, its aliases and a hostname.
pub const MAX_DNS_NAMES: usize = 256;

/// The host's check of a pod keeper's protocol: exact match in v1 (design.md K11).
pub fn check_keeper_protocol(keeper: u16) -> Result<(), KeeperProtocolMismatch> {
    if keeper == KEEPER_PROTOCOL {
        Ok(())
    } else {
        Err(KeeperProtocolMismatch { keeper })
    }
}

/// A keeper of another protocol version (see [`check_keeper_protocol`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeeperProtocolMismatch {
    pub keeper: u16,
}

impl core::fmt::Display for KeeperProtocolMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "this node's keepers speak protocol {} and this Kiri needs {KEEPER_PROTOCOL}: drain the node (`kubectl drain <node> --ignore-daemonsets`), then run `kiri keeper restart`",
            self.keeper
        )
    }
}

/// One process or kept-exit entry reported inside a frozen `Msg::Inventory`
/// `StrList` frame (design.md K5, Pieces 3c-1 & 3m).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeeperInventoryEntry {
    pub id: alloc::string::String,
    /// `"holder"` or `"container"`.
    pub kind: alloc::string::String,
    pub pid: u32,
    pub starttime: u64,
    pub cgroup: alloc::string::String,
    pub netns_inode: u64,
    /// `"running"`, `"held"`, `"frozen"`, or `"exited"`.
    pub state: alloc::string::String,
    pub exit_code: i32,
    pub oom_killed: bool,
    pub exited_at_ns: i64,
    pub layers: alloc::vec::Vec<alloc::string::String>,
    pub log_bytes_written: u64,
    pub log_bytes_dropped: u64,
    pub backpressure_ms: u64,
    pub detached_ms: u64,
}

impl KeeperInventoryEntry {
    /// Encodes this entry as one tab-separated line for `Msg::Inventory(StrList)`.
    pub fn encode_line(&self) -> alloc::string::String {
        let layers = self.layers.join(",");
        alloc::format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.id,
            self.kind,
            self.pid,
            self.starttime,
            self.cgroup,
            self.netns_inode,
            self.state,
            self.exit_code,
            u8::from(self.oom_killed),
            self.exited_at_ns,
            layers,
            self.log_bytes_written,
            self.log_bytes_dropped,
            self.backpressure_ms,
            self.detached_ms,
        )
    }

    /// Parses one line from `Msg::Inventory(StrList)` (supporting both the full
    /// 15-field format and the minimal 4-field `id\tpid\tstarttime\tcgroup` format).
    pub fn parse_line(line: &str) -> Option<Self> {
        let parts: alloc::vec::Vec<&str> = line.split('\t').collect();
        if parts.len() == 4 {
            return Some(Self {
                id: alloc::string::String::from(parts[0]),
                kind: alloc::string::String::from("container"),
                pid: parts[1].parse().ok()?,
                starttime: parts[2].parse().ok()?,
                cgroup: alloc::string::String::from(parts[3]),
                netns_inode: 0,
                state: alloc::string::String::from("running"),
                exit_code: 0,
                oom_killed: false,
                exited_at_ns: 0,
                layers: alloc::vec::Vec::new(),
                log_bytes_written: 0,
                log_bytes_dropped: 0,
                backpressure_ms: 0,
                detached_ms: 0,
            });
        }
        if parts.len() < 15 {
            return None;
        }
        let layers = if parts[10].is_empty() {
            alloc::vec::Vec::new()
        } else {
            parts[10].split(',').map(alloc::string::String::from).collect()
        };
        Some(Self {
            id: alloc::string::String::from(parts[0]),
            kind: alloc::string::String::from(parts[1]),
            pid: parts[2].parse().ok()?,
            starttime: parts[3].parse().ok()?,
            cgroup: alloc::string::String::from(parts[4]),
            netns_inode: parts[5].parse().ok()?,
            state: alloc::string::String::from(parts[6]),
            exit_code: parts[7].parse().ok()?,
            oom_killed: parts[8] == "1",
            exited_at_ns: parts[9].parse().ok()?,
            layers,
            log_bytes_written: parts[11].parse().ok()?,
            log_bytes_dropped: parts[12].parse().ok()?,
            backpressure_ms: parts[13].parse().ok()?,
            detached_ms: parts[14].parse().ok()?,
        })
    }
}

/// The host's check of the agent's `Hello`: the same version or nothing.
/// Every older version misreads something a newer host sends (see
/// [`PROTOCOL`]), and a newer agent's host would misread its replies, so
/// the connection ends here with a message rather than running containers
/// on a misunderstanding.
pub fn check_protocol(agent: u16) -> Result<(), ProtocolMismatch> {
    if agent == PROTOCOL { Ok(()) } else { Err(ProtocolMismatch { agent }) }
}

/// An agent of another protocol version (see [`check_protocol`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolMismatch {
    pub agent: u16,
}

impl core::fmt::Display for ProtocolMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the VM agent speaks protocol {}, this Kiri speaks {PROTOCOL}: quit Kiri and open it again", self.agent)
    }
}

/// How a layer blob is packed, decided strictly from its own magic bytes and
/// never from a manifest's declared media type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LayerFormat {
    Gzip,
    Zstd,
    Tar,
}

impl LayerFormat {
    /// Sniffs the format from `head` (the blob's first 4 bytes, or fewer if shorter).
    pub fn sniff(head: &[u8]) -> LayerFormat {
        match head {
            [0x1f, 0x8b, ..] => LayerFormat::Gzip,
            // Standard zstd data frame or skippable frame (`0x184D2A50..=0x184D2A5F`).
            [0x28, 0xb5, 0x2f, 0xfd, ..] | [0x50..=0x5f, 0x2a, 0x4d, 0x18, ..] => LayerFormat::Zstd,
            _ => LayerFormat::Tar,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            LayerFormat::Gzip => "gzip",
            LayerFormat::Zstd => "zstd",
            LayerFormat::Tar => "tar",
        }
    }

    pub fn from_name(name: &str) -> Option<LayerFormat> {
        [LayerFormat::Gzip, LayerFormat::Zstd, LayerFormat::Tar].into_iter().find(|f| f.name() == name)
    }
}

/// Maximum unpacked size of any single layer (64 GiB).
pub const LAYER_UNPACK_MAX: u64 = 64 << 30;

/// Maximum total unpacked size across all layers of an image (64 GiB).
pub const MAX_IMAGE_UNPACK_BYTES: u64 = 64 << 30;

/// Maximum bytes a layer of `format` may unpack to given `compressed` bytes read so far:
/// - `Gzip`: `2048 * read` clamped to `[1 GiB, 64 GiB]`
/// - `Zstd`: `32768 * read` clamped to `[1 GiB, 64 GiB]`
/// - `Tar`: `read` (capped at `64 GiB`)
pub const fn layer_unpack_cap(format: LayerFormat, compressed: u64) -> u64 {
    match format {
        LayerFormat::Gzip => {
            let scaled = compressed.saturating_mul(2048);
            if scaled < (1 << 30) {
                1 << 30
            } else if scaled > LAYER_UNPACK_MAX {
                LAYER_UNPACK_MAX
            } else {
                scaled
            }
        }
        LayerFormat::Zstd => {
            let scaled = compressed.saturating_mul(32768);
            if scaled < (1 << 30) {
                1 << 30
            } else if scaled > LAYER_UNPACK_MAX {
                LAYER_UNPACK_MAX
            } else {
                scaled
            }
        }
        LayerFormat::Tar => {
            if compressed > LAYER_UNPACK_MAX {
                LAYER_UNPACK_MAX
            } else {
                compressed
            }
        }
    }
}

/// Tracks compressed bytes read vs decompressed tar bytes produced against [`layer_unpack_cap`].
#[derive(Debug)]
pub struct UnpackMeter {
    read: core::cell::Cell<u64>,
    out: core::cell::Cell<u64>,
    over: core::cell::Cell<bool>,
    cap: Cap,
}

#[derive(Debug)]
enum Cap {
    Format(LayerFormat),
    Other(fn(u64) -> u64),
}

impl UnpackMeter {
    pub fn new(format: LayerFormat) -> UnpackMeter {
        UnpackMeter { read: 0.into(), out: 0.into(), over: false.into(), cap: Cap::Format(format) }
    }

    pub fn with_cap(cap: fn(u64) -> u64) -> UnpackMeter {
        UnpackMeter { read: 0.into(), out: 0.into(), over: false.into(), cap: Cap::Other(cap) }
    }

    pub fn packed(&self, n: usize) {
        self.read.set(self.read.get().saturating_add(n as u64));
    }

    #[must_use]
    pub fn unpacked(&self, n: usize) -> bool {
        self.out.set(self.out.get().saturating_add(n as u64));
        if self.out.get() > self.cap() {
            self.over.set(true);
        }
        !self.over.get()
    }

    pub fn over_cap(&self) -> bool {
        self.over.get()
    }

    pub fn cap(&self) -> u64 {
        match self.cap {
            Cap::Format(f) => layer_unpack_cap(f, self.read.get()),
            Cap::Other(cap) => cap(self.read.get()),
        }
    }
}

// `Run` is the one big message and is built and read once per container.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Msg<'a> {
    /// Guest → host, sent once on connect.
    Hello(Hello<'a>),
    /// Either direction; the peer answers with `Pong` carrying the same value.
    Ping(u64),
    Pong(u64),
    /// Host → guest: flush and power off.
    Shutdown,
    /// Guest → host: a human-readable failure.
    Error(&'a str),
    /// Host → guest: report current resource use.
    StatsRequest,
    /// Guest → host: answer to `StatsRequest`.
    Stats(Stats),
    /// Host → guest: is this layer already unpacked? Answered by `LayerStatus`.
    LayerQuery(&'a str),
    /// Guest → host: whether the layer is unpacked whole and the `diff_id`
    /// recorded in its `.done` marker (empty if missing or legacy).
    LayerStatus { present: bool, diff_id: &'a str },
    /// Host → guest: the next `size` raw bytes on the stream are this layer's
    /// blob. Answered by `LayerStored` or `Error`.
    LayerBegin(LayerBegin<'a>),
    LayerStored(LayerStored<'a>),
    /// Host → guest: start a container. Answered by `Started` (or `Error`),
    /// then any number of `Output`, then `Exited`.
    Run(RunSpec<'a>),
    /// `starting`: the container's process is running but its root is not
    /// in place yet (a new volume is still being filled); ask `AwaitStart`
    /// until it is. Always false for an exec, and from older agents.
    Started { id: &'a str, pid: u32, starting: bool },
    /// Host → guest: is the root of a container that started `starting` in
    /// place now? Answered by `Started` for that container (`starting`
    /// false once it is), or `Error` when it is not running.
    AwaitStart { id: &'a str },
    /// Host → guest: the container is being stopped or removed while its
    /// start has not finished. A child still making its root (one that has
    /// not begun filling a volume) is killed at once, and its start fails;
    /// one filling a volume is killed as soon as the fill is done. No reply;
    /// nothing happens to a container whose root is in place.
    CancelStart { id: &'a str },
    Output { id: &'a str, stream: Stream, data: &'a [u8] },
    Exited(Exited<'a>),
    /// Host → guest: send `signal` to the container's process. No reply;
    /// the effect shows up as `Exited`.
    Kill { id: &'a str, signal: u32 },
    /// Host → guest: delete a stopped container's writable layer. No reply.
    Remove { id: &'a str },
    /// Host → guest: set the wall clock (Unix nanoseconds). No reply. Sent
    /// on connect; the guest has no other source of real time.
    SetTime(u64),
    /// Host → guest: bytes for a process's stdin (container or exec). No reply.
    Input { id: &'a str, data: &'a [u8] },
    /// Host → guest: end of stdin. No reply.
    CloseStdin { id: &'a str },
    /// Host → guest: terminal size for a TTY process. No reply.
    Resize { id: &'a str, rows: u16, cols: u16 },
    /// Guest → host: the process took `bytes` more of its stdin, so the
    /// host may send that much more (see `INPUT_WINDOW`). Unsolicited.
    InputConsumed { id: &'a str, bytes: u32 },
    /// Host → guest: forward a published port in the kernel (nftables
    /// DNAT) instead of relaying it. Answered by `Ack` or `Error`. In the VM
    /// TCP only, and only from the uplink's gateway (see `UplinkQuery`).
    Publish(Publish<'a>),
    /// Host → guest: drop every `Publish` for this id. No reply.
    Unpublish { id: &'a str },
    /// Host → guest: run another process inside a running container.
    /// Answered like `Run`: `Started`, `Output`…, `Exited`, all with `exec_id`.
    Exec(ExecSpec<'a>),
    /// Host → guest: delete every stopped container's files except these.
    /// Sent once after connecting. No reply.
    Retain(StrList<'a>),
    /// Host → guest: delete every unpacked layer except these (by blob
    /// digest), and any left half-written. Sent on connect and after images
    /// or containers stop referencing layers. No reply.
    RetainLayers(StrList<'a>),
    /// Asks how much disk the guest's layers, containers and volumes use.
    UsageQuery,
    /// The reply: one `KIND NAME BYTES` line per entry, KIND `l` (an
    /// unpacked layer, by blob hex), `c` (a container's writable layer, by
    /// id) or `v` (a volume, by name). BYTES is what it takes on disk.
    Usage(StrList<'a>),
    /// Host → guest: metadata of a path inside a running container's root
    /// (symlinks are not followed). Answered by `FsStat` or `Error`.
    FsStatRequest { id: &'a str, path: &'a str },
    FsStat(FsEntry<'a>),
    /// Host → guest: a directory's entries. Answered by `FsList` or `Error`.
    FsListRequest { id: &'a str, path: &'a str },
    /// Entries, each encoded as an `FsEntry`; iterate with [`fs_entries`].
    FsList { count: u32, raw: &'a [u8] },
    /// Host → guest: up to `len` bytes from `offset`. Answered by `FsData` or `Error`.
    FsRead { id: &'a str, path: &'a str, offset: u64, len: u32 },
    FsData(&'a [u8]),
    /// Host → guest: where a link inside a running container's root points,
    /// as the link says it. Answered by `FsData` or `Error`.
    FsReadLink { id: &'a str, path: &'a str },
    /// Guest → host: memory is tight right now (a PSI trigger fired); grow
    /// the VM's memory, and carry the readings that go with a memory kill.
    /// No reply.
    MemoryPressure(MemoryPressure),
    /// Host → guest: delete a named volume's data. No reply.
    RemoveVolume { name: &'a str },
    /// Host → guest, first frame on a connection to [`COPY_PORT`]: copy
    /// files into or out of a container (`docker cp`). `layers` lets the
    /// guest mount a container that is not running. For `copy_op::IN` raw
    /// tar bytes follow until the host shuts its side, then the guest answers
    /// `CopyDone` or `Error`. For `OUT` and `STAT` the guest answers
    /// `CopyStat` or `Error`; for `OUT` raw tar bytes follow until it closes.
    Copy(CopySpec<'a>),
    /// Guest → host: the copied path's metadata, and its target if a link.
    CopyStat { entry: FsEntry<'a>, link: &'a str },
    CopyDone,
    /// Host → guest: change a running container's limits. Answered by `Ack` or `Error`.
    Update { id: &'a str, limits: Limits },
    /// Host → guest: freeze (pause) or thaw a container. Answered by `Ack` or `Error`.
    Freeze { id: &'a str, frozen: bool },
    /// Host → guest: a container's resource use. Answered by `ContainerStats` or `Error`.
    StatsQuery { id: &'a str },
    ContainerStats(ContainerStats),
    /// Host → guest: the container's processes. Answered by `Top` or `Error`.
    TopQuery { id: &'a str },
    /// Tab-separated `user pid ppid c stime tty time comm stat rss vsz %cpu
    /// %mem etime-secs time-secs uid f priority nice sz cmd`, one process
    /// each (cmd last; an older agent sent fewer fields before cmd).
    Top(StrList<'a>),
    /// Host → guest: plug a running container into another bridge network
    /// as `ifname`. Answered by `Ack` or `Error`.
    NetAttach { id: &'a str, ifname: &'a str, net: NetSpec<'a> },
    /// Host → guest: unplug it again. Answered by `Ack` or `Error`.
    NetDetach { id: &'a str, ifname: &'a str, bridge: &'a str, ip: [u8; 4] },
    /// Host → guest: the TCP sockets a running container listens on.
    /// Answered by `Listening` or `Error`; an older agent answers `Error`.
    ListenQuery { id: &'a str },
    /// The container's `/proc/net/tcp` and `tcp6` lines in state LISTEN, as
    /// the kernel writes them.
    Listening(StrList<'a>),
    /// Host → guest: where the USB devices passed through to the VM show
    /// up. Answered by `UsbNodes` or `Error`; an older agent answers `Error`.
    UsbNodesQuery,
    /// One `PORT\tPATH\tWHAT` line per device node: PORT is the vhci port
    /// the device was attached on (the agent's answer to it), PATH the node
    /// (`/dev/ttyUSB0`, or a network interface's name), WHAT what it is
    /// (`serial port`, `raw USB`, …).
    UsbNodes(StrList<'a>),
    /// Host → guest: route `dst/prefix` through `via` in the VM (or remove
    /// that route), so the host's relay can reach addresses that live behind
    /// a container, such as a Kubernetes node's pods and services. Answered
    /// by `Ack` or `Error`; an older agent answers `Error`.
    Route { dst: [u8; 4], prefix: u8, via: [u8; 4], add: bool },
    /// Host → guest, in the VM: the uplink's address and the gateway it
    /// leased from (the Mac's side of the NAT network). Answered by `Uplink`,
    /// or `Error` with no lease yet; an older agent answers `Error`.
    UplinkQuery,
    Uplink { ip: [u8; 4], gateway: [u8; 4] },
    /// Host → guest, in the VM: configure the uplink (`eth0`) directly when
    /// DHCP did not answer. Ignored (still answered `Ack`) if the guest
    /// already obtained a DHCP lease. `dns` of `[0; 4]` leaves DNS unset.
    /// Answered by `Ack` or `Error`; an older agent answers `Error`.
    SetUplink { ip: [u8; 4], prefix: u8, gateway: [u8; 4], dns: [u8; 4] },
    /// Host → guest: container `id` on `bridge` was renamed. Its old DNS
    /// names are dropped and `names` registered to the same address (A
    /// records only when `v4`: a network without IPv4 addresses keeps the
    /// address only as the container's key). `ip6` is either empty or 16
    /// bytes, and `names` has at most `MAX_DNS_NAMES`. No reply, hence the
    /// protocol bump to 8: an older agent answers an unknown frame with an
    /// error, which would be read as the next request's reply.
    DnsRename { id: &'a str, bridge: &'a str, ip: [u8; 4], ip6: &'a [u8], v4: bool, names: StrList<'a> },
    /// Host → guest: a network was removed; delete its bridge, and with it
    /// the bridge's addresses and routes, its DNS server and, with the last
    /// IPv6 network, the IPv6 NAT table. No reply; an older agent ignores it.
    RemoveBridge { bridge: &'a str },
    /// Host → guest, in the VM: files the Mac changed under bind mounts, one
    /// `OP\tPATH` line each: OP is `C` (created), `M` (modified), `A`
    /// (attributes changed) or `D` (deleted), PATH the file's path in the VM
    /// (under /mnt/mac). The agent raises the inotify events Linux would for
    /// a change made in the VM. No reply. An older agent answers an unknown
    /// kind with an `Error`, which would be taken as the reply to the next
    /// request; the VM runs inside the daemon process today, so the two
    /// versions cannot differ.
    FsEvents(StrList<'a>),
    /// Host → guest: IPv4 CIDR prefixes (`a.b.c.d/prefix`) whose outbound
    /// container TCP connections are redirected to the agent and relayed over
    /// [`EGRESS_TCP_PORT`] for the host to dial (split-tunnel VPN routes,
    /// security network extensions, or `0.0.0.0/0` under host egress). Empty
    /// clears the redirect rules. No reply.
    SetEgressRoutes(StrList<'a>),
    /// Host → guest: query the guest data disk's (`DATA`) filesystem usage via
    /// `statvfs`. Answered by `DiskUsage` or `Error`; an older agent answers `Error`.
    DiskUsageQuery,
    /// Guest → host: data disk bytes currently in use (`(blocks - bavail) * frsize`)
    /// and total capacity (`blocks * frsize`).
    DiskUsage { in_use: u64, capacity: u64 },
    /// Host → guest: run `FITRIM` immediately on the guest data disk (`DATA`).
    /// Answered by `DiskTrimmed` or `Error`; an older agent answers `Error`.
    TrimDisk,
    /// Guest → host: bytes discarded by `FITRIM`, plus updated `statvfs` usage.
    DiskTrimmed { trimmed: u64, in_use: u64, capacity: u64 },
    /// Host → guest: release a container started with [`run_flags::HOLD_EXEC`]
    /// to exec its program once secondary networks are attached. Answered by
    /// `Ack` or `Error`.
    StartExec { id: &'a str },
    /// Host → guest: list all verified `.done` unpacked layers in the guest
    /// layer store. Answered by `LayerInventory` or `Error`.
    LayerInventoryQuery,
    /// Guest → host: one `<hex>\t<diff_id>\t<unpacked_bytes>` line per `.done`
    /// layer in `<paths.layers>` (omitting `.staging` leftovers).
    LayerInventory(StrList<'a>),
    /// Host → guest: let a container started with `run_flags::HOLD` exec
    /// its program. No reply; an unknown or already running id is ignored.
    Go { id: &'a str },
    /// Host → node agent: double-fork and exec a per-pod keeper
    /// (`kiri-init --keeper <pod_id>`). Answered by `KeeperStarted` or `Error`.
    SpawnKeeper { pod_id: &'a str, cgroup_parent: &'a str },
    /// Node agent → host: the keeper for `pod_id` is listening on `ctl.sock`.
    KeeperStarted { pod_id: &'a str, pid: u32, starttime: u64 },
    /// Daemon → keeper: claim the controller slot (requires holding `daemon.lock`).
    /// Answered by `KeeperHello` on success or `Error` if refused (leaving the
    /// peer as a reader).
    Attach,
    /// Keeper ↔ client: keeper greeting/identity (and reader hello).
    KeeperHello { protocol: u16, pod_id: &'a str, pid: u32, starttime: u64 },
    /// Client → keeper: request the pod's live container/holder inventory.
    InventoryQuery,
    /// Keeper → client: one tab-separated record per tracked process in the pod.
    Inventory(StrList<'a>),
    /// Daemon → keeper: create and pin a pod network namespace at
    /// `/run/netns/kiri-<pod_id>` (Piece 4c). Answered by `NetnsPinned` or `Error`.
    NetnsPin { pod_id: &'a str },
    /// Keeper → daemon: pinned netns path and its `nsfs` inode.
    NetnsPinned { path: &'a str, inode: u64 },
    /// Daemon → keeper: unmount and unlink `/run/netns/kiri-<pod_id>` (Piece 4c).
    /// Answered by `Ack` or `Error`.
    NetnsUnpin { pod_id: &'a str },
    /// Daemon → keeper: reopen a running container's CRI log file beneath its
    /// recorded log root after kubelet log rotation (Piece 3l-1). Answered by
    /// `Ack` or `Error`.
    ReopenLog { id: &'a str },
    /// Daemon → keeper: flush exits kept while detached and resume live exit
    /// reporting after `Attach` + `Inventory` adoption checks complete (Piece 3c-1).
    /// Answered by `Ack`.
    Resume,
    /// Success, for requests with nothing else to say.
    Ack,
}

/// vsock port of the guest's copy service: one connection per copy.
pub const COPY_PORT: u32 = 1028;

/// vsock port of the host's DNS relay (VM only). The agent sends a lookup
/// the VM's gateway resolver didn't answer as `u16 len | query`, as DNS over
/// TCP frames it, and gets `u16 len | reply` back: one lookup per connection.
pub const DNS_RELAY_PORT: u32 = 1037;

/// vsock port of the host's outbound TCP relay. The agent sends `ip[4] port[2]`
/// for a connection redirected from a container, and the host dials it and
/// relays bytes both ways.
pub const EGRESS_TCP_PORT: u32 = 1038;

/// vsock port of the host's outbound ICMP echo relay (VM only). Framed stream:
/// each frame is `u16 BE len | ip_a[4] | ip_b[4] | ttl u8 | flags u8 | icmp[..]`.
/// Guest -> host carries an Echo Request (`ip_a` = guest/container src,
/// `ip_b` = target dst); host -> guest carries Echo Reply / Unreachable / Time
/// Exceeded (`ip_a` = responder src, `ip_b` = guest/container dst).
pub const EGRESS_ICMP_PORT: u32 = 1039;

/// Maximum ICMP relay frame body size (`10`-byte header + ICMP payload).
pub const EGRESS_ICMP_MAX_FRAME: usize = 1600;
/// Minimum ICMP relay frame body size (`10`-byte header + `8`-byte ICMP header).
pub const EGRESS_ICMP_MIN_FRAME: usize = 18;

/// vsock port of the guest's USB passthrough: one connection per device,
/// `speed u32 | devid u32` then USB/IP (crates/kiri-init/src/linux/usb.rs).
pub const USB_PORT: u32 = 1040;

/// vsock port of the host's relay for a build step's ssh agent socket
/// (`RUN --mount=type=ssh`): one connection per connection the step makes,
/// `<step token, 32 hex digits>\n`, then the agent protocol both ways.
pub const BUILD_SSH_PORT: u32 = 1041;

/// vsock port of the host's relay for UDP sent to `host.docker.internal`.
/// The agent opens one connection per client address, sends `ip[4] port[2]`
/// (127.0.0.1 and a port of the Mac's loopback), then datagrams both ways
/// framed `u16 len | bytes`, as for a published UDP port's sessions.
pub const HOST_UDP_PORT: u32 = 1042;

/// vsock port of the host's Apple Silicon GPU socket relay (`--gpus` on macOS,
/// #356). Each connection to [`GPU_BRIDGE_GUEST_SOCK`] inside the VM is
/// relayed to `~/.kiri/run/gpu.sock` on the Mac.
pub const GPU_BRIDGE_PORT: u32 = 1043;

/// Path where the guest agent listens for GPU bridge connections (inside a
/// root-only `0700` directory in the VM). Bind-mounted ONLY into containers
/// created with `--gpus`, never visible to other containers.
pub const GPU_BRIDGE_GUEST_SOCK: &str = "/run/kiri-gpu/gpu.sock";

/// Path inside a `--gpus` container on macOS where [`GPU_BRIDGE_GUEST_SOCK`]
/// is bind-mounted (and advertised via `KIRI_GPU_BRIDGE`).
pub const GPU_BRIDGE_CONTAINER_SOCK: &str = "/run/kiri/gpu.sock";

pub mod crilog;
pub mod layertar;

pub mod copy_op {
    pub const IN: u8 = 1;
    pub const OUT: u8 = 2;
    pub const STAT: u8 = 3;
    /// The next three answer `CopyDone` (or `Error`), then send raw data
    /// until the connection closes.
    /// `docker diff`: lines of `A path`, `C path`, `D path`.
    pub const DIFF: u8 = 4;
    /// `docker export`: the whole filesystem, without mounts, as a tar.
    pub const EXPORT: u8 = 5;
    /// `docker commit`: the writable layer as an OCI layer tar (whiteouts as
    /// `.wh.` files).
    pub const COMMIT: u8 = 6;
    /// `kiri import`: a writable layer brought from another engine, as an
    /// OCI layer tar (whiteouts as `.wh.` files) sent like `IN`'s archive,
    /// becomes the writable layer of a container that is not running and
    /// has none yet. Answers `CopyDone` (or `Error`) once it is in place.
    pub const UPPER: u8 = 7;
    /// A build step's layer: the stopped step container's writable layer
    /// on `layers` (top first), as the tar BuildKit writes for the same
    /// change; `path` lists the step's mount targets, one per line, whose
    /// empty stubs stay out of the layer. Answers `CopyDone` (or `Error`), then the tar as chunks of
    /// `len: u32 LE | bytes`, the empty chunk, then in chunks the same way
    /// the folders the tar leaves out whose mtime the step changed (records
    /// of `len: u32 LE | path | sec: i64 LE | nsec: u32 LE`), the empty
    /// chunk, and `CopyDone` once the whole layer was written or `Error` if
    /// it could not be: a tar cut short is never taken for a layer. An
    /// `Error` text that starts `refused: ` is content the step must not
    /// put in a layer.
    pub const STEP_LAYER: u8 = 8;
    /// A build step's writable folder, its layer sent already with
    /// `STEP_LAYER`, kept as the unpacked layer whose digest is `path`: the
    /// next step on it needs no copy of it from the host. Answers
    /// `CopyDone` or `Error`.
    pub const STEP_ADOPT: u8 = 9;
    /// A layer made in the guest from one it has: `path` is
    /// `<base digest>\n<new digest>`, `layers` the paths of `base` that
    /// `new` does not have, and the delta tar (every folder entry, every new
    /// or changed entry, in tar order) follows as `copy_flags::CHUNKED`
    /// chunks. The guest hard-links every other file of `base` and unpacks
    /// the delta over it, then answers `CopyDone` or `Error`.
    pub const LAYER_DELTA: u8 = 10;
    /// A layer unpacked while it is pulled: `path` is `<blob digest>\n<media
    /// type>`, the blob follows as `copy_flags::CHUNKED` chunks. The guest
    /// checks the blob's digest and unpacks it in the same pass, then
    /// answers `CopyDone` and one line: the tar's digest (diff_id), or
    /// `present` when it had the layer already. The host then sends one
    /// byte, `y` to keep the layer (its diff_id is the config's) or `n` to
    /// drop it, and the guest answers `CopyDone` or `Error`. A layer is
    /// never there unless both digests were right.
    pub const LAYER_UNPACK: u8 = 11;
    /// Extended attributes the layer tar does not carry (BuildKit's keeps
    /// only `security.capability`), set on the guest's unpacked copy of
    /// the layer `path`, as BuildKit's snapshot keeps them: `layers` holds
    /// `<path in the layer>\t<name>\t<value, hex>` lines. Answers
    /// `CopyDone` or `Error`.
    pub const LAYER_XATTRS: u8 = 12;
    /// Commits staged build layers (`+digest`) with a single `syncfs` barrier
    /// and deletes ephemeral builder layers (`-digest`) when a build finishes.
    /// Answers `CopyDone` or `Error`.
    pub const SYNC_LAYERS: u8 = 13;
    /// Adopts an unexported `--no-cache` builder step's `upper` folder directly
    /// into `layers/<digest>` (`id` = step container id, `path` = `<digest>\n<mount_targets>`,
    /// `layers` = lower layers top-first): validates `.wh.` / overlay xattrs,
    /// cleans mount stubs, records `folder_times`, and renames `upper` in place
    /// without reading file bodies or generating a tar stream.
    /// Answers `CopyDone`, `folder_times` chunks, empty chunk, `CopyDone`.
    pub const STEP_ADOPT_EPHEMERAL: u8 = 14;
    /// Packs an already-unpacked verified guest layer (`layers/<hex>`) back
    /// into an OCI layer tar stream over `COPY_PORT` (`id` = layer digest or
    /// 64-hex): validates `<hex>.done` exists, chroots into `layers/<hex>`,
    /// answers `CopyDone`, streams deterministic OCI tar chunks + `0u32`, then
    /// `CopyDone` (or `Error`).
    pub const PACK_LAYER: u8 = 15;
    /// containerd task IO for a client inside a container: open `path` in
    /// the root of container `id` as its process `layers[0]` (a pid) sees
    /// it, with `peer_open` flags; `CopyDone` (or `Error`), then the bytes
    /// both ways until either side closes.
    pub const PEER_OPEN: u8 = 16;
}

pub mod peer_open {
    /// A FIFO the client writes (stdin): its bytes come to the host.
    pub const READ: u32 = 1;
    /// A FIFO the client reads (stdout, stderr): the host's bytes go there.
    pub const WRITE: u32 = 2;
    /// A log file (`file://`), created if missing, appended to.
    pub const LOG: u32 = 4;
}

pub mod copy_flags {
    /// `docker cp -a` (`copyUIDGID`): chown unpacked entries to the
    /// container's `Config.User` when one is set (Moby's
    /// `applyTarCopyUserOptions`), sent as `"<path>\0<user>"` in
    /// `CopySpec::path`. Without `-a`, or when `Config.User` is empty, the
    /// archive's header UID/GID are kept.
    pub const KEEP_OWNERS: u32 = 1;
    /// Refuse to replace a directory with a file or the reverse.
    pub const NO_OVERWRITE_DIR_NON_DIR: u32 = 2;
    /// `IN`: the archive comes as chunks, each `len: u32 LE | bytes`, and an
    /// empty one ends it. The guest then knows where it ends without the
    /// host half-closing the connection: Virtualization.framework on an
    /// Intel Mac with macOS 14 passes a half-close on as a full one, and the
    /// guest's answer fails with EPIPE.
    pub const CHUNKED: u32 = 4;
    /// `IN`: the container has `--read-only` (`HostConfig.ReadonlyRootfs`), so
    /// writes outside writable mounts are refused.
    pub const READONLY_ROOTFS: u32 = 8;
    /// `OUT` / `EXPORT`: the guest sends the archive in `<= 64 KiB` chunks
    /// (`len: u32 LE | bytes`, ending with an empty chunk), waiting for a
    /// 1-byte credit ack from the host before sending each chunk, so
    /// `COPY_PORT` is never left unread while the host writes to
    /// `ENGINE_API_PORT` (#874).
    pub const PACED: u32 = 16;
    /// Defer `syncfs` / `fsync` on intermediate build layer installs (`STEP_ADOPT`,
    /// `LAYER_DELTA`, `LAYER_UNPACK`), writing `<hex>.staging` until `SYNC_LAYERS`
    /// flushes the filesystem once and promotes markers to `<hex>.done` before
    /// `images.json` is updated.
    pub const NO_SYNC: u32 = 32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopySpec<'a> {
    pub op: u8,
    pub id: &'a str,
    pub path: &'a str,
    pub flags: u32,
    pub layers: StrList<'a>,
    /// The container's mounts (`source\ttarget\tflags[\t…]`, as in
    /// [`RunSpec::mounts`]). Empty from an older daemon, and empty for
    /// `EXPORT`, `DIFF`, `COMMIT` and `UPPER`.
    pub mounts: StrList<'a>,
}

/// Encodes a `Copy` frame from the sender's side.
pub fn encode_copy<S: AsRef<str>>(out: &mut Vec<u8>, op: u8, id: &str, path: &str, flags: u32, layers: &[S], mounts: &[S]) {
    frame(out, kind::COPY, |o| {
        o.push(op);
        put_str(o, id);
        put_str(o, path);
        put_u32(o, flags);
        StrList::put(o, layers);
        StrList::put(o, mounts);
    });
}

/// One file's metadata, as the file browser needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsEntry<'a> {
    pub name: &'a str,
    /// `st_mode`: type and permission bits.
    pub mode: u32,
    pub size: u64,
    /// Seconds since the Unix epoch.
    pub mtime: i64,
    /// Nanoseconds past `mtime`: same-second rewrites still look changed.
    pub mtime_nsec: u32,
    /// Inode number, unique within the container's filesystems.
    pub ino: u64,
}

fn put_entry(out: &mut Vec<u8>, e: &FsEntry<'_>) {
    put_str(out, e.name);
    put_u32(out, e.mode);
    put_u64(out, e.size);
    put_u64(out, e.mtime as u64);
    put_u32(out, e.mtime_nsec);
    put_u64(out, e.ino);
}

/// Encodes an `FsList` reply from entries.
pub fn encode_fs_list(out: &mut Vec<u8>, entries: &[FsEntry<'_>]) {
    frame(out, kind::FS_LIST, |o| {
        // Cap the reply at MAX_BODY, dropping trailing entries: a directory
        // with thousands of long names would otherwise overflow MAX_FRAME and
        // make the peer lose the whole VM.
        let start = o.len();
        put_u32(o, 0);
        let mut n: u32 = 0;
        for e in entries {
            // Encoded entry: 4+name | mode u32 | size u64 | mtime u64 | nsec u32 | ino u64.
            let entry_len = 4 + e.name.len() + 4 + 8 + 8 + 4 + 8;
            if o.len() - start + entry_len > MAX_BODY {
                break;
            }
            put_entry(o, e);
            n += 1;
        }
        o[start..start + 4].copy_from_slice(&n.to_le_bytes());
    });
}

/// The entries of an `FsList`, without allocating.
pub fn fs_entries<'a>(count: u32, raw: &'a [u8]) -> impl Iterator<Item = FsEntry<'a>> + 'a {
    let mut r = Reader { buf: raw, pos: 0 };
    (0..count).map_while(move |_| read_entry(&mut r).ok())
}

fn read_entry<'a>(r: &mut Reader<'a>) -> Result<FsEntry<'a>, DecodeError> {
    Ok(FsEntry { name: r.str()?, mode: r.u32()?, size: r.u64()?, mtime: r.u64()? as i64, mtime_nsec: r.u32()?, ino: r.u64()? })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecSpec<'a> {
    pub container_id: &'a str,
    pub exec_id: &'a str,
    pub argv: StrList<'a>,
    pub env: StrList<'a>,
    pub cwd: &'a str,
    pub user: &'a str,
    /// `run_flags::TTY` and `run_flags::STDIN` apply.
    pub flags: u32,
    /// As for the container: 0 means Docker's default set.
    pub caps: u64,
    /// The container's `HostOpts` lines; an exec uses `rlimit` and `group`.
    pub opts: StrList<'a>,
}

/// Live guest resource use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// CLOCK_BOOTTIME when sampled, in nanoseconds.
    pub uptime_ns: u64,
    pub mem_total_kib: u64,
    pub mem_available_kib: u64,
    /// Resident memory of the guest agent (PID 1) itself.
    pub agent_rss_kib: u64,
    /// What the guest holds and cannot give back: anonymous, shared and
    /// kernel memory, from cgroup v2 accounting, which leaves out the page
    /// cache and the balloon's own pages. 0 from an agent that cannot tell.
    pub mem_used_kib: u64,
    /// Share of the last 10 s in which every task waited on memory (PSI
    /// "full avg10"), in hundredths of a percent: high means the guest is
    /// thrashing, out of memory in all but name. 0 from an older agent.
    pub mem_stall: u64,
    /// Processes the kernel has killed for memory since boot (/proc/vmstat oom_kill).
    pub oom_kills: u64,
    /// Pages held by the memory balloon, in KiB. None from an agent or
    /// kernel that does not report it.
    pub mem_balloon_kib: Option<u64>,
    /// Committed address space (`Committed_AS` from `/proc/meminfo`: writable
    /// `VM_ACCOUNT` mappings, excluding `MAP_NORESERVE` virtual arenas), in
    /// KiB. None from an older agent or kernel that does not report it.
    pub mem_committed_kib: Option<u64>,
}

/// What the guest knows about its own boot, in nanoseconds of CLOCK_BOOTTIME.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello<'a> {
    pub protocol: u16,
    /// When PID 1 started running.
    pub init_start_ns: u64,
    /// When the agent was ready to serve requests.
    pub ready_ns: u64,
    /// MemTotal and MemAvailable from /proc/meminfo, in KiB.
    pub mem_total_kib: u64,
    pub mem_available_kib: u64,
    /// Persistent 32-hex store identifier from `<DATA>/.store-id`.
    pub store_id: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerBegin<'a> {
    pub digest: &'a str,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerStored<'a> {
    pub unpacked_bytes: u64,
    pub elapsed_ns: u64,
    pub diff_id: &'a str,
}

pub mod run_flags {
    /// Remove the container's writable layer and cgroup once it exits.
    pub const REMOVE: u32 = 1;
    /// Give the container its own network namespace with only loopback.
    pub const NET_NONE: u32 = 2;
    /// Run on a pseudo-terminal created inside the container; output arrives
    /// as `Stdout` only, and `Resize` applies.
    pub const TTY: u32 = 4;
    /// Keep stdin open for `Input` (otherwise it is /dev/null).
    pub const STDIN: u32 = 8;
    /// Point /etc/resolv.conf at the bridge gateway (the agent's DNS for
    /// user-defined networks) instead of the VM's upstream resolver.
    pub const DNS_GATEWAY: u32 = 16;
    /// Share the VM's network namespace (`--network host`).
    pub const NET_HOST: u32 = 32;
    /// `--privileged`: every capability, the VM's devices, writable /sys and cgroups.
    pub const PRIVILEGED: u32 = 64;
    /// `--security-opt seccomp=unconfined`: no default syscall filter, only
    /// the host boundary (no vsock sockets, no io_uring), as with `PRIVILEGED`.
    pub const NO_SECCOMP: u32 = 128;
    /// `--security-opt no-new-privileges`.
    pub const NO_NEW_PRIVS: u32 = 256;
    /// `--read-only`: the root filesystem is mounted read-only.
    pub const READONLY_ROOTFS: u32 = 512;
    /// `--init`: PID 1 is a small init (the agent's own code) that runs the
    /// program as its child, forwards signals to it, reaps orphans and exits
    /// with the program's status, as tini does for Docker.
    pub const INIT: u32 = 1 << 16;
    /// `--pid host`: no PID namespace of its own; the container sees the
    /// VM's processes (on a Linux host, the host's).
    pub const PID_HOST: u32 = 1 << 17;
    /// A build step, run as BuildKit runs a RUN rather than as `docker run`:
    /// no `HOSTNAME` variable, /etc/hosts and /etc/resolv.conf read-only,
    /// /etc/hosts as BuildKit writes it (`localhost <hostname>`, the
    /// IPv6 line, no address of its own), and a program that cannot start
    /// ends with exit code 1 (golden run vectors). A step that cannot be
    /// started at all (an unknown USER) says why on a stderr line starting
    /// `kiri: cannot start step: ` and ends with 127.
    pub const STEP: u32 = 1 << 18;
    /// Hold the container's process right before exec until [`super::Msg::StartExec`]
    /// releases it, so `spec.extra_networks` are attached before PID 1 runs.
    pub const HOLD_EXEC: u32 = 1 << 19;
    /// containerd's create-then-start: do everything up to exec, reply
    /// `Started` with the pid, and exec only on `Go`. A `Kill` or the
    /// connection's end before that ends the waiting child.
    pub const HOLD: u32 = 1 << 20;
    /// A failure to start the program (it is missing, the user or working
    /// directory is wrong, ...) is the reply, `Error` with the reason,
    /// instead of output and an exit with 127. With `HOLD`, `Started` comes
    /// once the child is ready to exec. The containerd API sets it.
    pub const REPORT: u32 = 1 << 21;
    /// A CRI pod's namespace holder: no program runs. The child sets up
    /// its namespaces, network, user, capabilities and seccomp as for any
    /// container, then sleeps as the agent's own small `pause` (reaping
    /// what is re-parented to it) until it is signalled. `argv` is only a
    /// name; an empty layer list gives it an empty root.
    pub const PAUSE: u32 = 1 << 22;
    /// Install the container's own seccomp program without
    /// `SECCOMP_FILTER_FLAG_SPEC_ALLOW`, as runc installs a profile whose
    /// `flags` do not list it: a CRI Localhost profile. The default filter,
    /// the host boundary and a Docker profile keep the flag. On a `Run` and
    /// on each `Exec` of that container.
    pub const PROFILE_NO_SPEC_ALLOW: u32 = 1 << 23;

    /// Bitmask of every `run_flags` bit known to this protocol version (Piece 3v-1).
    /// A keeper refuses any `Run` carrying unknown bits rather than silently dropping them.
    pub const ALL_KNOWN: u32 = REMOVE
        | NET_NONE
        | TTY
        | STDIN
        | DNS_GATEWAY
        | NET_HOST
        | PRIVILEGED
        | NO_SECCOMP
        | NO_NEW_PRIVS
        | READONLY_ROOTFS
        | INIT
        | PID_HOST
        | STEP
        | HOLD_EXEC
        | HOLD
        | REPORT
        | PAUSE
        | PROFILE_NO_SPEC_ALLOW;
}

/// A container's network, as `Run` carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetSpec<'a> {
    /// Bridge to join; empty for `none` or `host` (see the flags).
    pub bridge: &'a str,
    pub ip: [u8; 4],
    pub prefix: u8,
    pub gateway: [u8; 4],
    /// Extra /etc/hosts lines (`host.docker.internal`, `--add-host`, links).
    pub extra_hosts: StrList<'a>,
    /// Names other containers on this network can resolve it by (its name,
    /// aliases, short id). Empty on the default bridge, as with Docker.
    pub dns_names: StrList<'a>,
    /// More settings, each `key=value` (see [`net_opts`]). Sent last in the
    /// frame, so an agent that predates them reads an empty list.
    pub opts: StrList<'a>,
}

/// Keys of [`NetSpec::opts`].
pub mod net_opts {
    /// `netns=<container id>`: join that running container's network
    /// namespace instead of getting one (`--network container:<id>`).
    pub const NETNS: &str = "netns";
    /// `pidns=<container id>`: join that running container's PID namespace
    /// instead of getting one (`--pid container:<id>`).
    pub const PIDNS: &str = "pidns";
    /// `mac=02:42:ac:11:00:02`: the container side's MAC address.
    pub const MAC: &str = "mac";
    /// `nameserver=1.1.1.1` (`--dns`): with `DNS_GATEWAY` the gateway's DNS
    /// forwards this container's queries there; otherwise it goes into
    /// resolv.conf.
    pub const NAMESERVER: &str = "nameserver";
    /// `search=example.com` (`--dns-search`), one per domain.
    pub const SEARCH: &str = "search";
    /// `option=ndots:2` (`--dns-option`), one per option.
    pub const OPTION: &str = "option";
    /// `domainname=example.com` (`--domainname`).
    pub const DOMAINNAME: &str = "domainname";
    /// `ip6=fd00:1::2/64`: the container's IPv6 address and prefix on an
    /// IPv6 network (`--ipv6`), given with [`GW6`].
    pub const IP6: &str = "ip6";
    /// `gw6=fd00:1::1`: that network's IPv6 gateway, the bridge's address.
    pub const GW6: &str = "gw6";
    /// `internal=1`: the network is `--internal`: no default route, so
    /// nothing beyond it is reached (and fails at once).
    pub const INTERNAL: &str = "internal";
    /// `noipv4=1`: an IPv6-only network. The container's IPv4 address is
    /// only the name the guest keeps it by: neither it nor the bridge gets
    /// one, and DNS has no A record for it.
    pub const NO_IPV4: &str = "noipv4";
    /// `ipcns=<container id>`, `utsns=<container id>`: join that running
    /// container's IPC or UTS namespace instead of getting one (the
    /// containers of a CRI pod join its holder's, and its PID namespace
    /// with [`PIDNS`]). Joining the UTS namespace keeps its hostname.
    pub const IPCNS: &str = "ipcns";
    pub const UTSNS: &str = "utsns";
    /// `nogw4=1`: the bridge has no IPv4 address (`gateway_mode_ipv4=isolated`
    /// on an internal network), so the host isn't on the network. The
    /// container keeps its own address; it has no default route anyway, and
    /// asks Kiri's resolver at 127.0.0.11, as nothing listens on the gateway.
    pub const NO_GATEWAY4: &str = "nogw4";
    /// `noicc=1`: the network has `com.docker.network.bridge.enable_icc=false`:
    /// the container's bridge port is isolated, so it reaches no other
    /// container on that network (#213).
    pub const NO_ICC: &str = "noicc";
    /// `dnsbridge=kiri3`, one per network: a user network the container
    /// joins once it runs (`NetAttach`). Its embedded DNS answers that
    /// network's names from the start, as Docker's does with every network
    /// joined before the program runs.
    pub const DNS_BRIDGE: &str = "dnsbridge";
    /// `network=frontend`: the Docker network's name. The guest only knows
    /// bridges (`kiri3`); a container's embedded DNS searches its networks
    /// in this name's order, as Docker does, not in the order it joined.
    pub const NETWORK: &str = "network";
    /// `pod_id=<64-hex>`: CRI pod sandbox ID for keeper-scoped `Run` requests
    /// (Piece 3o-1). A pod keeper refuses any `Run` whose `pod_id` is absent
    /// or does not match its own pod ID.
    pub const POD_ID: &str = "pod_id";
    /// `netns_path=/run/netns/kiri-<pod_id>`: join a pinned pod network
    /// namespace directly via `O_NOFOLLOW` + `fstatfs(NSFS_MAGIC)` (Piece 4c).
    pub const NETNS_PATH: &str = "netns_path";

    /// Whether `key` is a known `net_opts` key in this protocol version (Piece 3v-1).
    pub fn is_known_key(key: &str) -> bool {
        matches!(
            key,
            NETNS
                | PIDNS
                | MAC
                | NAMESERVER
                | SEARCH
                | OPTION
                | DOMAINNAME
                | IP6
                | GW6
                | INTERNAL
                | NO_IPV4
                | IPCNS
                | UTSNS
                | NO_GATEWAY4
                | NO_ICC
                | DNS_BRIDGE
                | NETWORK
                | POD_ID
                | NETNS_PATH
        )
    }

    /// The values given for `key`, in order.
    pub fn values<'a>(opts: super::StrList<'a>, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        let mut r = super::Reader { buf: opts.raw, pos: 0 };
        (0..opts.count).map_while(move |_| r.str().ok()).filter_map(move |o| o.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunSpec<'a> {
    pub id: &'a str,
    /// Layer digests from the top layer down to the base.
    pub layers: StrList<'a>,
    pub argv: StrList<'a>,
    pub env: StrList<'a>,
    pub cwd: &'a str,
    /// `user`, `uid`, `user:group` or `uid:gid`; empty means root.
    pub user: &'a str,
    pub hostname: &'a str,
    pub flags: u32,
    pub net: NetSpec<'a>,
    /// Bind mounts, each `source\ttarget\tflags`: `source` is a path in the
    /// guest; `flags` is a comma list (`ro`).
    pub mounts: StrList<'a>,
    pub limits: Limits,
    /// Capabilities to keep, one bit each; 0 means Docker's default set.
    pub caps: u64,
    /// HostConfig settings applied at start, one per line, tab-separated:
    /// `rlimit res soft hard`, `sysctl ns path value`, `device host
    /// container perms`, `devrule type major minor perms`, `group name`,
    /// `masked path…`, `readonly path…`, `cgroupns host`.
    /// Empty from an older daemon.
    pub opts: StrList<'a>,
    /// The container's own seccomp profile, compiled by the daemon to a
    /// classic-BPF program for the guest's architecture: instructions of
    /// eight bytes each (code u16, jt u8, jf u8, k u32; little-endian). Empty
    /// for the guest's built-in default. Execs run under the same program;
    /// the guest keeps it with the container.
    pub seccomp: &'a [u8],
}

/// cgroup limits (`--memory`, `--memory-swap`, `--cpus`, `--cpu-shares`,
/// `--pids-limit`). Zero means no limit, except `swap_max` where `0` means no
/// swap and [`NO_LIMIT`] means no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub memory_max: u64,
    /// CPU time allowed per `cpu_period` microseconds (`--cpus 1.5` is 150000/100000).
    pub cpu_quota: u64,
    pub cpu_period: u32,
    /// cgroup v2 `cpu.weight`, 1–10000 (Docker's shares, converted).
    pub cpu_weight: u32,
    pub pids_max: u32,
    /// `--shm-size` in bytes; 0 means 64 MiB.
    pub shm_size: u64,
    /// cgroup v2 `memory.swap.max` in bytes, [`NO_LIMIT`] for `max`.
    pub swap_max: u64,
}

/// A limit of `max`.
pub const NO_LIMIT: u64 = u64::MAX;

impl Default for Limits {
    fn default() -> Self {
        Self { memory_max: 0, cpu_quota: 0, cpu_period: 0, cpu_weight: 0, pids_max: 0, shm_size: 0, swap_max: NO_LIMIT }
    }
}

fn put_limits(out: &mut Vec<u8>, l: &Limits) {
    put_u64(out, l.memory_max);
    put_u64(out, l.cpu_quota);
    put_u32(out, l.cpu_period);
    put_u32(out, l.cpu_weight);
    put_u32(out, l.pids_max);
    put_u64(out, l.shm_size);
    put_u64(out, l.swap_max);
}

fn read_limits(r: &mut Reader<'_>) -> Result<Limits, DecodeError> {
    Ok(Limits {
        memory_max: r.u64()?,
        cpu_quota: r.u64()?,
        cpu_period: r.u32()?,
        cpu_weight: r.u32()?,
        pids_max: r.u32()?,
        shm_size: r.u64()?,
        swap_max: r.u64()?,
    })
}

/// One container's resource use, read from its cgroup and network namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ContainerStats {
    /// CLOCK_BOOTTIME when sampled, in nanoseconds.
    pub read_ns: u64,
    pub mem_current: u64,
    /// 0 when unlimited.
    pub mem_max: u64,
    /// `inactive_file` from memory.stat: page cache Docker leaves out of usage.
    pub mem_inactive_file: u64,
    pub cpu_usage_usec: u64,
    pub cpu_user_usec: u64,
    pub cpu_system_usec: u64,
    /// Whole-VM CPU time from /proc/stat, in clock ticks (USER_HZ).
    pub system_ticks: u64,
    pub online_cpus: u32,
    pub pids: u32,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub cpu_periods: u64,
    pub cpu_throttled_periods: u64,
    pub cpu_throttled_usec: u64,
}

fn put_container_stats(o: &mut Vec<u8>, s: &ContainerStats) {
    for v in [s.read_ns, s.mem_current, s.mem_max, s.mem_inactive_file, s.cpu_usage_usec, s.cpu_user_usec, s.cpu_system_usec, s.system_ticks] {
        put_u64(o, v);
    }
    put_u32(o, s.online_cpus);
    put_u32(o, s.pids);
    for v in [s.rx_bytes, s.rx_packets, s.tx_bytes, s.tx_packets, s.io_read_bytes, s.io_write_bytes] {
        put_u64(o, v);
    }
    for v in [s.cpu_periods, s.cpu_throttled_periods, s.cpu_throttled_usec] {
        put_u64(o, v);
    }
}

fn read_container_stats(r: &mut Reader<'_>) -> Result<ContainerStats, DecodeError> {
    let mut stats = ContainerStats {
        read_ns: r.u64()?,
        mem_current: r.u64()?,
        mem_max: r.u64()?,
        mem_inactive_file: r.u64()?,
        cpu_usage_usec: r.u64()?,
        cpu_user_usec: r.u64()?,
        cpu_system_usec: r.u64()?,
        system_ticks: r.u64()?,
        online_cpus: r.u32()?,
        pids: r.u32()?,
        rx_bytes: r.u64()?,
        rx_packets: r.u64()?,
        tx_bytes: r.u64()?,
        tx_packets: r.u64()?,
        io_read_bytes: r.u64()?,
        io_write_bytes: r.u64()?,
        ..Default::default()
    };
    // Older agents end the message after the block I/O counters.
    if r.remaining() != 0 {
        stats.cpu_periods = r.u64()?;
        stats.cpu_throttled_periods = r.u64()?;
        stats.cpu_throttled_usec = r.u64()?;
    }
    Ok(stats)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout = 1,
    Stderr = 2,
}

/// One published port to forward in the kernel: `host_ip:host_port` (host
/// ip 0.0.0.0 = every local address) to `to_ip:to_port` in a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Publish<'a> {
    pub id: &'a str,
    pub udp: bool,
    pub host_ip: [u8; 4],
    pub host_port: u16,
    pub to_ip: [u8; 4],
    pub to_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exited<'a> {
    pub id: &'a str,
    /// Exit status, or 128 + signal number if it was killed.
    pub code: i32,
    /// Guest-side time from receiving `Run` until the process was cloned.
    pub setup_ns: u64,
    /// Guest-side time from clone until the exit was reaped.
    pub run_ns: u64,
    /// The kernel killed a process in the container's cgroup for memory.
    pub oom_killed: bool,
}

/// What the guest sends with [`Msg::MemoryPressure`]: the readings behind a
/// memory kill, so the host can log the numbers in the same event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryPressure {
    /// MemAvailable from /proc/meminfo, in KiB.
    pub mem_available_kib: u64,
    /// PSI "full avg10" in hundredths of a percent (see `Stats::mem_stall`).
    pub mem_stall: u64,
}

/// A list of strings borrowed from a frame. Iterate it; it never allocates.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct StrList<'a> {
    count: u32,
    /// The encoded strings, each `u32 len | bytes`.
    raw: &'a [u8],
}

impl core::fmt::Debug for StrList<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> StrList<'a> {
    pub fn len(&self) -> usize {
        self.count as usize
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = &'a str> + 'a {
        let mut r = Reader { buf: self.raw, pos: 0 };
        (0..self.count).map_while(move |_| r.str().ok())
    }

    /// Encodes `items` as a list. Used by senders, which hold plain slices.
    pub fn put<S: AsRef<str>>(out: &mut Vec<u8>, items: &[S]) {
        out.extend_from_slice(&(items.len() as u32).to_le_bytes());
        for s in items {
            put_str(out, s.as_ref());
        }
    }

    /// Like `put`, but keeps the encoded list within `budget` bytes, dropping
    /// trailing items (and truncating a single over-long item on a char
    /// boundary) so the frame cannot exceed `MAX_FRAME`. The count written is
    /// the number actually encoded. Use for replies whose size the sender does
    /// not control, such as `top` or a directory listing.
    pub fn put_capped<S: AsRef<str>>(out: &mut Vec<u8>, items: &[S], budget: usize) {
        let start = out.len();
        out.extend_from_slice(&0u32.to_le_bytes());
        let mut n: u32 = 0;
        for s in items {
            // Leave headroom so at least a truncated first item fits: the
            // 4-byte count already written plus a 4-byte length prefix.
            let s = s.as_ref();
            let s = &s[..s.floor_char_boundary(budget.saturating_sub(8))];
            if out.len() - start + 4 + s.len() > budget {
                break;
            }
            put_str(out, s);
            n += 1;
        }
        out[start..start + 4].copy_from_slice(&n.to_le_bytes());
    }
}

pub mod kind {
    pub const HELLO: u16 = 1;
    pub const PING: u16 = 2;
    pub const PONG: u16 = 3;
    pub const SHUTDOWN: u16 = 4;
    pub const ERROR: u16 = 5;
    pub const STATS_REQUEST: u16 = 6;
    pub const STATS: u16 = 7;
    pub const LAYER_QUERY: u16 = 8;
    pub const LAYER_STATUS: u16 = 9;
    pub const LAYER_BEGIN: u16 = 10;
    pub const LAYER_STORED: u16 = 11;
    pub const RUN: u16 = 12;
    pub const STARTED: u16 = 13;
    pub const OUTPUT: u16 = 14;
    pub const EXITED: u16 = 15;
    pub const KILL: u16 = 16;
    pub const REMOVE: u16 = 17;
    pub const SET_TIME: u16 = 18;
    pub const INPUT: u16 = 19;
    pub const CLOSE_STDIN: u16 = 20;
    pub const RESIZE: u16 = 21;
    pub const EXEC: u16 = 22;
    pub const RETAIN: u16 = 23;
    pub const FS_STAT_REQUEST: u16 = 24;
    pub const FS_STAT: u16 = 25;
    pub const FS_LIST_REQUEST: u16 = 26;
    pub const FS_LIST: u16 = 27;
    pub const FS_READ: u16 = 28;
    pub const FS_DATA: u16 = 29;
    pub const MEMORY_PRESSURE: u16 = 30;
    pub const REMOVE_VOLUME: u16 = 31;
    pub const COPY: u16 = 32;
    pub const COPY_STAT: u16 = 33;
    pub const COPY_DONE: u16 = 34;
    pub const UPDATE: u16 = 35;
    pub const FREEZE: u16 = 36;
    pub const STATS_QUERY: u16 = 37;
    pub const CONTAINER_STATS: u16 = 38;
    pub const TOP_QUERY: u16 = 39;
    pub const TOP: u16 = 40;
    pub const NET_ATTACH: u16 = 41;
    pub const NET_DETACH: u16 = 42;
    pub const ACK: u16 = 43;
    pub const INPUT_CONSUMED: u16 = 44;
    pub const PUBLISH: u16 = 45;
    pub const UNPUBLISH: u16 = 46;
    pub const LISTEN_QUERY: u16 = 47;
    pub const LISTENING: u16 = 48;
    pub const ROUTE: u16 = 49;
    pub const UPLINK_QUERY: u16 = 70;
    pub const UPLINK: u16 = 71;
    pub const REMOVE_BRIDGE: u16 = 72;
    pub const RETAIN_LAYERS: u16 = 73;
    pub const USAGE_QUERY: u16 = 74;
    pub const USAGE: u16 = 75;
    pub const USB_NODES_QUERY: u16 = 76;
    pub const USB_NODES: u16 = 77;
    pub const FS_EVENTS: u16 = 78;
    pub const AWAIT_START: u16 = 79;
    pub const CANCEL_START: u16 = 80;
    pub const DNS_RENAME: u16 = 81;
    pub const FS_READ_LINK: u16 = 82;
    pub const SET_UPLINK: u16 = 83;
    pub const SET_EGRESS_ROUTES: u16 = 84;
    pub const DISK_USAGE_QUERY: u16 = 85;
    pub const DISK_USAGE: u16 = 86;
    pub const TRIM_DISK: u16 = 87;
    pub const DISK_TRIMMED: u16 = 88;
    pub const START_EXEC: u16 = 89;
    pub const LAYER_INVENTORY_QUERY: u16 = 90;
    pub const LAYER_INVENTORY: u16 = 91;
    pub const GO: u16 = 92;
    pub const SPAWN_KEEPER: u16 = 93;
    pub const KEEPER_STARTED: u16 = 94;
    pub const ATTACH: u16 = 95;
    pub const KEEPER_HELLO: u16 = 96;
    pub const INVENTORY_QUERY: u16 = 97;
    pub const INVENTORY: u16 = 98;
    pub const NETNS_PIN: u16 = 99;
    pub const NETNS_PINNED: u16 = 100;
    pub const NETNS_UNPIN: u16 = 101;
    pub const REOPEN_LOG: u16 = 102;
    pub const RESUME: u16 = 103;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    TooLarge(usize),
    UnknownKind(u16),
    Truncated,
    BadUtf8,
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bytes(out, s.as_bytes());
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

/// Encodes an `Inventory` frame straight from the sender's slices.
pub fn encode_inventory<S: AsRef<str>>(out: &mut Vec<u8>, entries: &[S]) {
    frame(out, kind::INVENTORY, |o| StrList::put(o, entries));
}

/// Total wire byte length of a keeper frame (`len | kind | call_id | payload`)
/// from its 4-byte length prefix.
pub fn keeper_frame_len(len_prefix: &[u8; 4]) -> Result<usize, DecodeError> {
    let body = u32::from_le_bytes(*len_prefix) as usize;
    let total = body.checked_add(4).ok_or(DecodeError::TooLarge(usize::MAX))?;
    if total < KEEPER_HEADER {
        return Err(DecodeError::Truncated);
    }
    if total > MAX_FRAME {
        return Err(DecodeError::TooLarge(total));
    }
    Ok(total)
}

/// Wraps an already-encoded plain protocol frame (`len | kind | payload`) into
/// a keeper frame (`len+8 | kind | call_id: u64 LE | payload`).
pub fn wrap_keeper_frame(call_id: u64, plain_frame: &[u8], out: &mut Vec<u8>) {
    debug_assert!(plain_frame.len() >= HEADER);
    let body_len = (plain_frame.len() - 4 + 8) as u32;
    out.clear();
    out.reserve(plain_frame.len() + 8);
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&plain_frame[4..6]);
    out.extend_from_slice(&call_id.to_le_bytes());
    out.extend_from_slice(&plain_frame[6..]);
}

/// Encodes `msg` directly as a keeper frame with `call_id`.
pub fn encode_keeper_msg(call_id: u64, msg: Msg<'_>, out: &mut Vec<u8>) {
    let mut plain = Vec::new();
    msg.encode(&mut plain);
    wrap_keeper_frame(call_id, &plain, out);
}

/// Unwraps a keeper frame (`len | kind | call_id | payload`) into
/// `(call_id, plain_frame)` stored in `scratch` (which can then be decoded via
/// [`decode`]).
pub fn unwrap_keeper_frame<'a>(frame: &[u8], scratch: &'a mut Vec<u8>) -> Result<(u64, &'a [u8]), DecodeError> {
    if frame.len() < KEEPER_HEADER {
        return Err(DecodeError::Truncated);
    }
    if frame.len() > MAX_FRAME {
        return Err(DecodeError::TooLarge(frame.len()));
    }
    let body = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if body.checked_add(4) != Some(frame.len()) {
        return Err(DecodeError::Truncated);
    }
    let call_id = u64::from_le_bytes([
        frame[6], frame[7], frame[8], frame[9], frame[10], frame[11], frame[12], frame[13],
    ]);
    let plain_body = (frame.len() - 12) as u32;
    scratch.clear();
    scratch.reserve(frame.len() - 8);
    scratch.extend_from_slice(&plain_body.to_le_bytes());
    scratch.extend_from_slice(&frame[4..6]);
    scratch.extend_from_slice(&frame[14..]);
    Ok((call_id, scratch.as_slice()))
}

/// Decodes a keeper frame into `(call_id, Msg)` using `scratch` for the
/// stripped plain frame backing buffer.
pub fn decode_keeper_frame<'a>(frame: &[u8], scratch: &'a mut Vec<u8>) -> Result<(u64, Msg<'a>), DecodeError> {
    let (call_id, plain) = unwrap_keeper_frame(frame, scratch)?;
    let msg = decode(plain)?;
    Ok((call_id, msg))
}

/// Encodes an `Exec` frame straight from the sender's slices.
#[allow(clippy::too_many_arguments)]
pub fn encode_exec<S: AsRef<str>>(
    out: &mut Vec<u8>,
    container_id: &str,
    exec_id: &str,
    argv: &[S],
    env: &[S],
    cwd: &str,
    user: &str,
    flags: u32,
    caps: u64,
    opts: &[S],
) {
    frame(out, kind::EXEC, |out| {
        put_str(out, container_id);
        put_str(out, exec_id);
        StrList::put(out, argv);
        StrList::put(out, env);
        put_str(out, cwd);
        put_str(out, user);
        put_u32(out, flags);
        put_u64(out, caps);
        StrList::put(out, opts);
    });
}

/// Encodes a `NetAttach` frame from the sender's side.
#[allow(clippy::too_many_arguments)]
pub fn encode_net_attach<S: AsRef<str>>(out: &mut Vec<u8>, id: &str, ifname: &str, bridge: &str, ip: [u8; 4], prefix: u8, gateway: [u8; 4], dns_names: &[S], opts: &[S]) {
    frame(out, kind::NET_ATTACH, |o| {
        put_str(o, id);
        put_str(o, ifname);
        put_str(o, bridge);
        put_net_tail(o, ip, prefix, gateway);
        StrList::put::<&str>(o, &[]);
        StrList::put(o, dns_names);
        StrList::put(o, opts);
    });
}

/// Whether `frame` is of a kind the host sends without waiting for a reply:
/// one that doesn't decode is then dropped, not answered with an `Error` the
/// host would read as the next request's reply.
///
/// Every kind the host writes with `send` (and never reads an answer for)
/// belongs here, not only the ones added after a protocol bump: a frame
/// truncated in flight of any of them would otherwise answer the *next*
/// request.
pub fn takes_no_reply(frame: &[u8]) -> bool {
    frame.len() >= HEADER
        && matches!(
            u16::from_le_bytes([frame[4], frame[5]]),
            kind::SHUTDOWN
                | kind::KILL
                | kind::REMOVE
                | kind::SET_TIME
                | kind::INPUT
                | kind::CLOSE_STDIN
                | kind::RESIZE
                | kind::RETAIN
                | kind::REMOVE_VOLUME
                | kind::UNPUBLISH
                | kind::REMOVE_BRIDGE
                | kind::RETAIN_LAYERS
                | kind::USAGE_QUERY
                | kind::FS_EVENTS
                | kind::CANCEL_START
                | kind::DNS_RENAME
                | kind::SET_EGRESS_ROUTES
        )
}

/// Encodes a `SetEgressRoutes` frame from the sender's CIDR strings.
pub fn encode_set_egress_routes<S: AsRef<str>>(out: &mut Vec<u8>, routes: &[S]) {
    frame(out, kind::SET_EGRESS_ROUTES, |out| StrList::put_capped(out, routes, MAX_BODY));
}

/// Encodes a `DnsRename` frame from the sender's slices.
pub fn encode_dns_rename<S: AsRef<str>>(out: &mut Vec<u8>, id: &str, bridge: &str, ip: [u8; 4], ip6: Option<[u8; 16]>, v4: bool, names: &[S]) {
    frame(out, kind::DNS_RENAME, |o| {
        put_str(o, id);
        put_str(o, bridge);
        o.extend_from_slice(&ip);
        put_bytes(o, ip6.as_ref().map_or(&[][..], |a| &a[..]));
        o.push(v4 as u8);
        StrList::put(o, names);
    });
}

/// Encodes a `Usage` reply from the sender's lines.
pub fn encode_usage<S: AsRef<str>>(out: &mut Vec<u8>, lines: &[S]) {
    frame(out, kind::USAGE, |out| StrList::put_capped(out, lines, MAX_BODY));
}

/// Encodes a `LayerInventory` reply from the sender's `<hex>\t<diff_id>\t<unpacked_bytes>` lines.
pub fn encode_layer_inventory<S: AsRef<str>>(out: &mut Vec<u8>, lines: &[S]) {
    frame(out, kind::LAYER_INVENTORY, |out| StrList::put_capped(out, lines, MAX_BODY));
}

/// Encodes a `Top` reply from the sender's lines.
pub fn encode_top<S: AsRef<str>>(out: &mut Vec<u8>, lines: &[S]) {
    frame(out, kind::TOP, |out| StrList::put_capped(out, lines, MAX_BODY));
}

/// Encodes a `UsbNodes` reply from the sender's lines.
pub fn encode_usb_nodes<S: AsRef<str>>(out: &mut Vec<u8>, lines: &[S]) {
    frame(out, kind::USB_NODES, |out| StrList::put_capped(out, lines, MAX_BODY));
}

/// Encodes an `FsEvents` frame from the sender's `OP\tPATH` lines.
pub fn encode_fs_events<S: AsRef<str>>(out: &mut Vec<u8>, lines: &[S]) {
    frame(out, kind::FS_EVENTS, |out| StrList::put_capped(out, lines, MAX_BODY));
}

/// Encodes a `Listening` reply from the sender's lines.
pub fn encode_listening<S: AsRef<str>>(out: &mut Vec<u8>, lines: &[S]) {
    frame(out, kind::LISTENING, |out| StrList::put_capped(out, lines, MAX_BODY));
}

/// Encodes a `Retain` frame from the sender's ids.
pub fn encode_retain<S: AsRef<str>>(out: &mut Vec<u8>, ids: &[S]) {
    frame(out, kind::RETAIN, |out| StrList::put(out, ids));
}

/// Encodes a `RetainLayers` frame from the sender's layer digests.
pub fn encode_retain_layers<S: AsRef<str>>(out: &mut Vec<u8>, digests: &[S]) {
    frame(out, kind::RETAIN_LAYERS, |out| StrList::put(out, digests));
}

/// A container's network, from the sender's side.
#[derive(Debug, Clone, Copy)]
pub struct Net<'a, S> {
    pub bridge: &'a str,
    pub ip: [u8; 4],
    pub prefix: u8,
    pub gateway: [u8; 4],
    pub extra_hosts: &'a [S],
    pub dns_names: &'a [S],
    /// `key=value` settings; see [`net_opts`].
    pub opts: &'a [S],
}

fn put_net_tail(out: &mut Vec<u8>, ip: [u8; 4], prefix: u8, gateway: [u8; 4]) {
    out.extend_from_slice(&ip);
    out.push(prefix);
    out.extend_from_slice(&gateway);
}

/// Encodes a `Run` frame straight from the sender's slices, without first
/// building a `RunSpec` (whose lists borrow from an encoded frame).
#[allow(clippy::too_many_arguments)]
pub fn encode_run<S: AsRef<str>>(
    out: &mut Vec<u8>,
    id: &str,
    layers: &[S],
    argv: &[S],
    env: &[S],
    cwd: &str,
    user: &str,
    hostname: &str,
    flags: u32,
    net: Net<'_, S>,
    mounts: &[S],
    limits: &Limits,
    caps: u64,
    opts: &[S],
    seccomp: &[u8],
) {
    frame(out, kind::RUN, |out| {
        put_str(out, id);
        StrList::put(out, layers);
        StrList::put(out, argv);
        StrList::put(out, env);
        put_str(out, cwd);
        put_str(out, user);
        put_str(out, hostname);
        put_u32(out, flags);
        put_str(out, net.bridge);
        put_net_tail(out, net.ip, net.prefix, net.gateway);
        StrList::put(out, net.extra_hosts);
        StrList::put(out, net.dns_names);
        StrList::put(out, mounts);
        put_limits(out, limits);
        put_u64(out, caps);
        StrList::put(out, net.opts);
        StrList::put(out, opts);
        put_bytes(out, seccomp);
    });
}

fn frame(out: &mut Vec<u8>, kind: u16, body: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len();
    out.extend_from_slice(&[0; HEADER]);
    body(out);
    let len = (out.len() - start - 4) as u32;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
    out[start + 4..start + HEADER].copy_from_slice(&kind.to_le_bytes());
}

impl Msg<'_> {
    /// Appends one encoded frame to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match *self {
            Msg::Hello(h) => frame(out, kind::HELLO, |o| {
                o.extend_from_slice(&h.protocol.to_le_bytes());
                for v in [h.init_start_ns, h.ready_ns, h.mem_total_kib, h.mem_available_kib] {
                    put_u64(o, v);
                }
                put_str(o, h.store_id);
            }),
            Msg::Ping(v) => frame(out, kind::PING, |o| put_u64(o, v)),
            Msg::Pong(v) => frame(out, kind::PONG, |o| put_u64(o, v)),
            Msg::Shutdown => frame(out, kind::SHUTDOWN, |_| {}),
            Msg::Error(s) => frame(out, kind::ERROR, |o| {
                let s = &s[..s.floor_char_boundary(MAX_BODY)];
                o.extend_from_slice(s.as_bytes());
            }),
            Msg::StatsRequest => frame(out, kind::STATS_REQUEST, |_| {}),
            Msg::Stats(st) => frame(out, kind::STATS, |o| {
                for v in [st.uptime_ns, st.mem_total_kib, st.mem_available_kib, st.agent_rss_kib, st.mem_used_kib, st.mem_stall, st.oom_kills] {
                    put_u64(o, v);
                }
                // Always emit the 8th and 9th words (u64::MAX for None) so any
                // future trailing fields stay at fixed offsets.
                put_u64(o, st.mem_balloon_kib.unwrap_or(u64::MAX));
                put_u64(o, st.mem_committed_kib.unwrap_or(u64::MAX));
            }),
            Msg::LayerQuery(d) => frame(out, kind::LAYER_QUERY, |o| put_str(o, d)),
            Msg::LayerStatus { present, diff_id } => frame(out, kind::LAYER_STATUS, |o| {
                o.push(u8::from(present));
                put_str(o, diff_id);
            }),
            Msg::LayerBegin(l) => frame(out, kind::LAYER_BEGIN, |o| {
                put_str(o, l.digest);
                put_u64(o, l.size);
            }),
            Msg::LayerStored(l) => frame(out, kind::LAYER_STORED, |o| {
                put_u64(o, l.unpacked_bytes);
                put_u64(o, l.elapsed_ns);
                put_str(o, l.diff_id);
            }),
            Msg::Run(r) => frame(out, kind::RUN, |o| {
                put_str(o, r.id);
                for list in [r.layers, r.argv, r.env] {
                    put_u32(o, list.count);
                    o.extend_from_slice(list.raw);
                }
                put_str(o, r.cwd);
                put_str(o, r.user);
                put_str(o, r.hostname);
                put_u32(o, r.flags);
                put_str(o, r.net.bridge);
                put_net_tail(o, r.net.ip, r.net.prefix, r.net.gateway);
                for list in [r.net.extra_hosts, r.net.dns_names, r.mounts] {
                    put_u32(o, list.count);
                    o.extend_from_slice(list.raw);
                }
                put_limits(o, &r.limits);
                put_u64(o, r.caps);
                put_u32(o, r.net.opts.count);
                o.extend_from_slice(r.net.opts.raw);
                put_u32(o, r.opts.count);
                o.extend_from_slice(r.opts.raw);
                put_bytes(o, r.seccomp);
            }),
            Msg::Started { id, pid, starting } => frame(out, kind::STARTED, |o| {
                put_str(o, id);
                put_u32(o, pid);
                // Only when set: a normal start's frame stays as it was.
                if starting {
                    o.push(1);
                }
            }),
            Msg::AwaitStart { id } => frame(out, kind::AWAIT_START, |o| put_str(o, id)),
            Msg::CancelStart { id } => frame(out, kind::CANCEL_START, |o| put_str(o, id)),
            Msg::Output { id, stream, data } => frame(out, kind::OUTPUT, |o| {
                put_str(o, id);
                o.push(stream as u8);
                put_bytes(o, data);
            }),
            Msg::Kill { id, signal } => frame(out, kind::KILL, |o| {
                put_str(o, id);
                put_u32(o, signal);
            }),
            Msg::Remove { id } => frame(out, kind::REMOVE, |o| put_str(o, id)),
            Msg::Go { id } => frame(out, kind::GO, |o| put_str(o, id)),
            Msg::SpawnKeeper { pod_id, cgroup_parent } => frame(out, kind::SPAWN_KEEPER, |o| {
                put_str(o, pod_id);
                put_str(o, cgroup_parent);
            }),
            Msg::KeeperStarted { pod_id, pid, starttime } => frame(out, kind::KEEPER_STARTED, |o| {
                put_str(o, pod_id);
                put_u32(o, pid);
                put_u64(o, starttime);
            }),
            Msg::Attach => frame(out, kind::ATTACH, |_| {}),
            Msg::KeeperHello { protocol, pod_id, pid, starttime } => frame(out, kind::KEEPER_HELLO, |o| {
                o.extend_from_slice(&protocol.to_le_bytes());
                put_str(o, pod_id);
                put_u32(o, pid);
                put_u64(o, starttime);
            }),
            Msg::InventoryQuery => frame(out, kind::INVENTORY_QUERY, |_| {}),
            Msg::Inventory(list) => frame(out, kind::INVENTORY, |o| {
                put_u32(o, list.count);
                o.extend_from_slice(list.raw);
            }),
            Msg::NetnsPin { pod_id } => frame(out, kind::NETNS_PIN, |o| put_str(o, pod_id)),
            Msg::NetnsPinned { path, inode } => frame(out, kind::NETNS_PINNED, |o| {
                put_str(o, path);
                put_u64(o, inode);
            }),
            Msg::NetnsUnpin { pod_id } => frame(out, kind::NETNS_UNPIN, |o| put_str(o, pod_id)),
            Msg::ReopenLog { id } => frame(out, kind::REOPEN_LOG, |o| put_str(o, id)),
            Msg::Resume => frame(out, kind::RESUME, |_| {}),
            Msg::SetTime(ns) => frame(out, kind::SET_TIME, |o| put_u64(o, ns)),
            Msg::Input { id, data } => frame(out, kind::INPUT, |o| {
                put_str(o, id);
                put_bytes(o, data);
            }),
            Msg::CloseStdin { id } => frame(out, kind::CLOSE_STDIN, |o| put_str(o, id)),
            Msg::Resize { id, rows, cols } => frame(out, kind::RESIZE, |o| {
                put_str(o, id);
                o.extend_from_slice(&rows.to_le_bytes());
                o.extend_from_slice(&cols.to_le_bytes());
            }),
            Msg::Exec(e) => frame(out, kind::EXEC, |o| {
                put_str(o, e.container_id);
                put_str(o, e.exec_id);
                for list in [e.argv, e.env] {
                    put_u32(o, list.count);
                    o.extend_from_slice(list.raw);
                }
                put_str(o, e.cwd);
                put_str(o, e.user);
                put_u32(o, e.flags);
                put_u64(o, e.caps);
                put_u32(o, e.opts.count);
                o.extend_from_slice(e.opts.raw);
            }),
            Msg::Retain(ids) => frame(out, kind::RETAIN, |o| {
                put_u32(o, ids.count);
                o.extend_from_slice(ids.raw);
            }),
            Msg::UsageQuery => frame(out, kind::USAGE_QUERY, |_| {}),
            Msg::Usage(lines) => frame(out, kind::USAGE, |o| {
                put_u32(o, lines.count);
                o.extend_from_slice(lines.raw);
            }),
            Msg::RetainLayers(ids) => frame(out, kind::RETAIN_LAYERS, |o| {
                put_u32(o, ids.count);
                o.extend_from_slice(ids.raw);
            }),
            Msg::FsStatRequest { id, path } => frame(out, kind::FS_STAT_REQUEST, |o| {
                put_str(o, id);
                put_str(o, path);
            }),
            Msg::FsStat(e) => frame(out, kind::FS_STAT, |o| put_entry(o, &e)),
            Msg::FsListRequest { id, path } => frame(out, kind::FS_LIST_REQUEST, |o| {
                put_str(o, id);
                put_str(o, path);
            }),
            Msg::FsList { count, raw } => frame(out, kind::FS_LIST, |o| {
                put_u32(o, count);
                o.extend_from_slice(raw);
            }),
            Msg::FsRead { id, path, offset, len } => frame(out, kind::FS_READ, |o| {
                put_str(o, id);
                put_str(o, path);
                put_u64(o, offset);
                put_u32(o, len);
            }),
            Msg::FsData(d) => frame(out, kind::FS_DATA, |o| put_bytes(o, d)),
            Msg::FsReadLink { id, path } => frame(out, kind::FS_READ_LINK, |o| {
                put_str(o, id);
                put_str(o, path);
            }),
            Msg::MemoryPressure(p) => frame(out, kind::MEMORY_PRESSURE, |o| {
                put_u64(o, p.mem_available_kib);
                put_u64(o, p.mem_stall);
            }),
            Msg::RemoveVolume { name } => frame(out, kind::REMOVE_VOLUME, |o| put_str(o, name)),
            Msg::RemoveBridge { bridge } => frame(out, kind::REMOVE_BRIDGE, |o| put_str(o, bridge)),
            Msg::DnsRename { id, bridge, ip, ip6, v4, names } => frame(out, kind::DNS_RENAME, |o| {
                put_str(o, id);
                put_str(o, bridge);
                o.extend_from_slice(&ip);
                put_bytes(o, ip6);
                o.push(v4 as u8);
                put_u32(o, names.count);
                o.extend_from_slice(names.raw);
            }),
            Msg::Copy(c) => frame(out, kind::COPY, |o| {
                o.push(c.op);
                put_str(o, c.id);
                put_str(o, c.path);
                put_u32(o, c.flags);
                put_u32(o, c.layers.count);
                o.extend_from_slice(c.layers.raw);
                put_u32(o, c.mounts.count);
                o.extend_from_slice(c.mounts.raw);
            }),
            Msg::CopyStat { entry, link } => frame(out, kind::COPY_STAT, |o| {
                put_entry(o, &entry);
                put_str(o, link);
            }),
            Msg::CopyDone => frame(out, kind::COPY_DONE, |_| {}),
            Msg::Update { id, limits } => frame(out, kind::UPDATE, |o| {
                put_str(o, id);
                put_limits(o, &limits);
            }),
            Msg::Freeze { id, frozen } => frame(out, kind::FREEZE, |o| {
                put_str(o, id);
                o.push(u8::from(frozen));
            }),
            Msg::StatsQuery { id } => frame(out, kind::STATS_QUERY, |o| put_str(o, id)),
            Msg::ContainerStats(st) => frame(out, kind::CONTAINER_STATS, |o| put_container_stats(o, &st)),
            Msg::TopQuery { id } => frame(out, kind::TOP_QUERY, |o| put_str(o, id)),
            Msg::Top(lines) => frame(out, kind::TOP, |o| {
                put_u32(o, lines.count);
                o.extend_from_slice(lines.raw);
            }),
            Msg::ListenQuery { id } => frame(out, kind::LISTEN_QUERY, |o| put_str(o, id)),
            Msg::UsbNodesQuery => frame(out, kind::USB_NODES_QUERY, |_| {}),
            Msg::UsbNodes(lines) => frame(out, kind::USB_NODES, |o| {
                put_u32(o, lines.count);
                o.extend_from_slice(lines.raw);
            }),
            Msg::FsEvents(lines) => frame(out, kind::FS_EVENTS, |o| {
                put_u32(o, lines.count);
                o.extend_from_slice(lines.raw);
            }),
            Msg::SetEgressRoutes(routes) => frame(out, kind::SET_EGRESS_ROUTES, |o| {
                put_u32(o, routes.count);
                o.extend_from_slice(routes.raw);
            }),
            Msg::DiskUsageQuery => frame(out, kind::DISK_USAGE_QUERY, |_| {}),
            Msg::DiskUsage { in_use, capacity } => frame(out, kind::DISK_USAGE, |o| {
                put_u64(o, in_use);
                put_u64(o, capacity);
            }),
            Msg::TrimDisk => frame(out, kind::TRIM_DISK, |_| {}),
            Msg::DiskTrimmed { trimmed, in_use, capacity } => frame(out, kind::DISK_TRIMMED, |o| {
                put_u64(o, trimmed);
                put_u64(o, in_use);
                put_u64(o, capacity);
            }),
            Msg::StartExec { id } => frame(out, kind::START_EXEC, |o| put_str(o, id)),
            Msg::LayerInventoryQuery => frame(out, kind::LAYER_INVENTORY_QUERY, |_| {}),
            Msg::LayerInventory(lines) => frame(out, kind::LAYER_INVENTORY, |o| {
                put_u32(o, lines.count);
                o.extend_from_slice(lines.raw);
            }),
            Msg::Listening(lines) => frame(out, kind::LISTENING, |o| {
                put_u32(o, lines.count);
                o.extend_from_slice(lines.raw);
            }),
            Msg::NetAttach { id, ifname, net } => frame(out, kind::NET_ATTACH, |o| {
                put_str(o, id);
                put_str(o, ifname);
                put_str(o, net.bridge);
                put_net_tail(o, net.ip, net.prefix, net.gateway);
                for list in [net.extra_hosts, net.dns_names, net.opts] {
                    put_u32(o, list.count);
                    o.extend_from_slice(list.raw);
                }
            }),
            Msg::NetDetach { id, ifname, bridge, ip } => frame(out, kind::NET_DETACH, |o| {
                put_str(o, id);
                put_str(o, ifname);
                put_str(o, bridge);
                o.extend_from_slice(&ip);
            }),
            Msg::Route { dst, prefix, via, add } => frame(out, kind::ROUTE, |o| {
                o.extend_from_slice(&dst);
                o.push(prefix);
                o.extend_from_slice(&via);
                o.push(add as u8);
            }),
            Msg::UplinkQuery => frame(out, kind::UPLINK_QUERY, |_| {}),
            Msg::Uplink { ip, gateway } => frame(out, kind::UPLINK, |o| {
                o.extend_from_slice(&ip);
                o.extend_from_slice(&gateway);
            }),
            Msg::SetUplink { ip, prefix, gateway, dns } => frame(out, kind::SET_UPLINK, |o| {
                o.extend_from_slice(&ip);
                o.push(prefix);
                o.extend_from_slice(&gateway);
                o.extend_from_slice(&dns);
            }),
            Msg::Ack => frame(out, kind::ACK, |_| {}),
            Msg::InputConsumed { id, bytes } => frame(out, kind::INPUT_CONSUMED, |o| {
                put_str(o, id);
                put_u32(o, bytes);
            }),
            Msg::Publish(p) => frame(out, kind::PUBLISH, |o| {
                put_str(o, p.id);
                put_u32(o, u32::from(p.udp));
                put_u32(o, u32::from_be_bytes(p.host_ip));
                put_u32(o, u32::from(p.host_port));
                put_u32(o, u32::from_be_bytes(p.to_ip));
                put_u32(o, u32::from(p.to_port));
            }),
            Msg::Unpublish { id } => frame(out, kind::UNPUBLISH, |o| put_str(o, id)),
            Msg::Exited(e) => frame(out, kind::EXITED, |o| {
                put_str(o, e.id);
                put_u32(o, e.code as u32);
                put_u64(o, e.setup_ns);
                put_u64(o, e.run_ns);
                o.push(e.oom_killed as u8);
            }),
        }
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(DecodeError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().map_err(|_| DecodeError::Truncated)?))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?))
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(|_| DecodeError::Truncated)?))
    }

    fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    fn str(&mut self) -> Result<&'a str, DecodeError> {
        core::str::from_utf8(self.bytes()?).map_err(|_| DecodeError::BadUtf8)
    }

    /// Validates a list and returns it as a borrowed view.
    fn list(&mut self) -> Result<StrList<'a>, DecodeError> {
        let count = self.u32()?;
        let start = self.pos;
        for _ in 0..count {
            self.str()?;
        }
        Ok(StrList { count, raw: &self.buf[start..self.pos] })
    }

    fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

/// Returns the total size of the frame at the start of `buf` once its header
/// is available, so readers can size exactly one read for the body.
pub fn frame_len(header: &[u8; 4]) -> Result<usize, DecodeError> {
    let len = u32::from_le_bytes(*header) as usize;
    if len < 2 || len + 4 > MAX_FRAME {
        return Err(DecodeError::TooLarge(len));
    }
    Ok(len + 4)
}

/// Decodes one complete frame (header included).
pub fn decode(frame: &[u8]) -> Result<Msg<'_>, DecodeError> {
    if frame.len() < HEADER {
        return Err(DecodeError::Truncated);
    }
    let kind = u16::from_le_bytes([frame[4], frame[5]]);
    let mut r = Reader { buf: &frame[HEADER..], pos: 0 };
    Ok(match kind {
        kind::HELLO => {
            let protocol = r.u16()?;
            let init_start_ns = r.u64()?;
            let ready_ns = r.u64()?;
            let mem_total_kib = r.u64()?;
            let mem_available_kib = r.u64()?;
            let store_id = if protocol >= 15 || r.remaining() > 0 { r.str()? } else { "" };
            Msg::Hello(Hello { protocol, init_start_ns, ready_ns, mem_total_kib, mem_available_kib, store_id })
        }
        kind::PING => Msg::Ping(r.u64()?),
        kind::PONG => Msg::Pong(r.u64()?),
        kind::SHUTDOWN => Msg::Shutdown,
        kind::ERROR => Msg::Error(core::str::from_utf8(r.rest()).map_err(|_| DecodeError::BadUtf8)?),
        kind::STATS_REQUEST => Msg::StatsRequest,
        kind::STATS => Msg::Stats(Stats {
            uptime_ns: r.u64()?,
            mem_total_kib: r.u64()?,
            mem_available_kib: r.u64()?,
            agent_rss_kib: r.u64()?,
            // An agent from before the field sends four words.
            mem_used_kib: if r.remaining() >= 8 { r.u64()? } else { 0 },
            mem_stall: if r.remaining() >= 8 { r.u64()? } else { 0 },
            oom_kills: if r.remaining() >= 8 { r.u64()? } else { 0 },
            mem_balloon_kib: if r.remaining() >= 8 {
                let v = r.u64()?;
                (v != u64::MAX).then_some(v)
            } else {
                None
            },
            mem_committed_kib: if r.remaining() >= 8 {
                let v = r.u64()?;
                (v != u64::MAX).then_some(v)
            } else {
                None
            },
        }),
        kind::LAYER_QUERY => Msg::LayerQuery(r.str()?),
        kind::LAYER_STATUS => Msg::LayerStatus { present: r.u8()? != 0, diff_id: r.str()? },
        kind::LAYER_BEGIN => Msg::LayerBegin(LayerBegin { digest: r.str()?, size: r.u64()? }),
        kind::LAYER_STORED => Msg::LayerStored(LayerStored { unpacked_bytes: r.u64()?, elapsed_ns: r.u64()?, diff_id: r.str()? }),
        kind::RUN => Msg::Run({
            let mut run = RunSpec {
                id: r.str()?,
                layers: r.list()?,
                argv: r.list()?,
                env: r.list()?,
                cwd: r.str()?,
                user: r.str()?,
                hostname: r.str()?,
                flags: r.u32()?,
                net: NetSpec {
                    bridge: r.str()?,
                    ip: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
                    prefix: r.u8()?,
                    gateway: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
                    extra_hosts: r.list()?,
                    dns_names: r.list()?,
                    opts: StrList::default(),
                },
                mounts: r.list()?,
                limits: read_limits(&mut r)?,
                caps: r.u64()?,
                opts: StrList::default(),
                seccomp: &[],
            };
            // Last, and absent from an older daemon.
            if r.remaining() >= 4 {
                run.net.opts = r.list()?;
            }
            if r.remaining() >= 4 {
                run.opts = r.list()?;
            }
            if r.remaining() >= 4 {
                run.seccomp = r.bytes()?;
            }
            run
        }),
        kind::STARTED => Msg::Started {
            id: r.str()?,
            pid: r.u32()?,
            // An older agent doesn't say: its root was in place.
            starting: r.remaining() >= 1 && r.u8()? != 0,
        },
        kind::AWAIT_START => Msg::AwaitStart { id: r.str()? },
        kind::CANCEL_START => Msg::CancelStart { id: r.str()? },
        kind::OUTPUT => {
            let id = r.str()?;
            let stream = match r.u8()? {
                1 => Stream::Stdout,
                _ => Stream::Stderr,
            };
            Msg::Output { id, stream, data: r.bytes()? }
        }
        kind::EXITED => Msg::Exited(Exited {
            id: r.str()?,
            code: r.u32()? as i32,
            setup_ns: r.u64()?,
            run_ns: r.u64()?,
            // An older agent doesn't say.
            oom_killed: r.remaining() >= 1 && r.u8()? != 0,
        }),
        kind::KILL => Msg::Kill { id: r.str()?, signal: r.u32()? },
        kind::REMOVE => Msg::Remove { id: r.str()? },
        kind::GO => Msg::Go { id: r.str()? },
        kind::SPAWN_KEEPER => Msg::SpawnKeeper { pod_id: r.str()?, cgroup_parent: r.str()? },
        kind::KEEPER_STARTED => Msg::KeeperStarted { pod_id: r.str()?, pid: r.u32()?, starttime: r.u64()? },
        kind::ATTACH => Msg::Attach,
        kind::KEEPER_HELLO => Msg::KeeperHello { protocol: r.u16()?, pod_id: r.str()?, pid: r.u32()?, starttime: r.u64()? },
        kind::INVENTORY_QUERY => Msg::InventoryQuery,
        kind::INVENTORY => Msg::Inventory(r.list()?),
        kind::NETNS_PIN => Msg::NetnsPin { pod_id: r.str()? },
        kind::NETNS_PINNED => Msg::NetnsPinned { path: r.str()?, inode: r.u64()? },
        kind::NETNS_UNPIN => Msg::NetnsUnpin { pod_id: r.str()? },
        kind::REOPEN_LOG => Msg::ReopenLog { id: r.str()? },
        kind::RESUME => Msg::Resume,
        kind::SET_TIME => Msg::SetTime(r.u64()?),
        kind::INPUT => Msg::Input { id: r.str()?, data: r.bytes()? },
        kind::CLOSE_STDIN => Msg::CloseStdin { id: r.str()? },
        kind::RESIZE => Msg::Resize { id: r.str()?, rows: r.u16()?, cols: r.u16()? },
        kind::EXEC => Msg::Exec(ExecSpec {
            container_id: r.str()?,
            exec_id: r.str()?,
            argv: r.list()?,
            env: r.list()?,
            cwd: r.str()?,
            user: r.str()?,
            flags: r.u32()?,
            caps: r.u64()?,
            opts: if r.remaining() >= 4 { r.list()? } else { StrList { count: 0, raw: &[] } },
        }),
        kind::RETAIN => Msg::Retain(r.list()?),
        kind::RETAIN_LAYERS => Msg::RetainLayers(r.list()?),
        kind::USAGE_QUERY => Msg::UsageQuery,
        kind::USAGE => Msg::Usage(r.list()?),
        kind::FS_STAT_REQUEST => Msg::FsStatRequest { id: r.str()?, path: r.str()? },
        kind::FS_STAT => Msg::FsStat(read_entry(&mut r)?),
        kind::FS_LIST_REQUEST => Msg::FsListRequest { id: r.str()?, path: r.str()? },
        kind::FS_READ_LINK => Msg::FsReadLink { id: r.str()?, path: r.str()? },
        kind::FS_LIST => {
            let count = r.u32()?;
            let start = r.pos;
            for _ in 0..count {
                read_entry(&mut r)?;
            }
            Msg::FsList { count, raw: &r.buf[start..r.pos] }
        }
        kind::FS_READ => Msg::FsRead { id: r.str()?, path: r.str()?, offset: r.u64()?, len: r.u32()? },
        kind::FS_DATA => Msg::FsData(r.bytes()?),
        kind::MEMORY_PRESSURE => Msg::MemoryPressure(MemoryPressure {
            mem_available_kib: r.u64()?,
            mem_stall: r.u64()?,
        }),
        kind::REMOVE_VOLUME => Msg::RemoveVolume { name: r.str()? },
        kind::REMOVE_BRIDGE => Msg::RemoveBridge { bridge: r.str()? },
        kind::DNS_RENAME => {
            let id = r.str()?;
            let bridge = r.str()?;
            let ip = r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?;
            let ip6 = r.bytes()?;
            let v4 = r.u8()? != 0;
            let names = r.list()?;
            // The address is empty or a whole IPv6 address, and the list is
            // bounded, so the guest never reads a half address or a frame of
            // endless names.
            if !(ip6.is_empty() || ip6.len() == 16) || names.len() > MAX_DNS_NAMES {
                return Err(DecodeError::Truncated);
            }
            Msg::DnsRename { id, bridge, ip, ip6, v4, names }
        }
        kind::COPY => Msg::Copy(CopySpec {
            op: r.u8()?,
            id: r.str()?,
            path: r.str()?,
            flags: r.u32()?,
            layers: r.list()?,
            // Trailing list; absent from an older daemon.
            mounts: if r.remaining() >= 4 { r.list()? } else { StrList::default() },
        }),
        kind::COPY_STAT => Msg::CopyStat { entry: read_entry(&mut r)?, link: r.str()? },
        kind::COPY_DONE => Msg::CopyDone,
        kind::UPDATE => Msg::Update { id: r.str()?, limits: read_limits(&mut r)? },
        kind::FREEZE => Msg::Freeze { id: r.str()?, frozen: r.u8()? != 0 },
        kind::STATS_QUERY => Msg::StatsQuery { id: r.str()? },
        kind::CONTAINER_STATS => Msg::ContainerStats(read_container_stats(&mut r)?),
        kind::TOP_QUERY => Msg::TopQuery { id: r.str()? },
        kind::TOP => Msg::Top(r.list()?),
        kind::LISTEN_QUERY => Msg::ListenQuery { id: r.str()? },
        kind::LISTENING => Msg::Listening(r.list()?),
        kind::USB_NODES_QUERY => Msg::UsbNodesQuery,
        kind::USB_NODES => Msg::UsbNodes(r.list()?),
        kind::FS_EVENTS => Msg::FsEvents(r.list()?),
        kind::SET_EGRESS_ROUTES => Msg::SetEgressRoutes(r.list()?),
        kind::DISK_USAGE_QUERY => Msg::DiskUsageQuery,
        kind::DISK_USAGE => Msg::DiskUsage { in_use: r.u64()?, capacity: r.u64()? },
        kind::TRIM_DISK => Msg::TrimDisk,
        kind::DISK_TRIMMED => Msg::DiskTrimmed { trimmed: r.u64()?, in_use: r.u64()?, capacity: r.u64()? },
        kind::START_EXEC => Msg::StartExec { id: r.str()? },
        kind::LAYER_INVENTORY_QUERY => Msg::LayerInventoryQuery,
        kind::LAYER_INVENTORY => Msg::LayerInventory(r.list()?),
        kind::NET_ATTACH => Msg::NetAttach {
            id: r.str()?,
            ifname: r.str()?,
            net: NetSpec {
                bridge: r.str()?,
                ip: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
                prefix: r.u8()?,
                gateway: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
                extra_hosts: r.list()?,
                dns_names: r.list()?,
                opts: if r.remaining() >= 4 { r.list()? } else { StrList::default() },
            },
        },
        kind::ROUTE => Msg::Route {
            dst: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
            prefix: r.u8()?,
            via: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
            add: r.u8()? != 0,
        },
        kind::NET_DETACH => Msg::NetDetach { id: r.str()?, ifname: r.str()?, bridge: r.str()?, ip: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)? },
        kind::UPLINK_QUERY => Msg::UplinkQuery,
        kind::UPLINK => Msg::Uplink { ip: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?, gateway: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)? },
        kind::SET_UPLINK => Msg::SetUplink {
            ip: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
            prefix: r.u8()?,
            gateway: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
            dns: r.take(4)?.try_into().map_err(|_| DecodeError::Truncated)?,
        },
        kind::ACK => Msg::Ack,
        kind::INPUT_CONSUMED => Msg::InputConsumed { id: r.str()?, bytes: r.u32()? },
        kind::PUBLISH => Msg::Publish(Publish {
            id: r.str()?,
            udp: r.u32()? != 0,
            host_ip: r.u32()?.to_be_bytes(),
            host_port: r.u32()? as u16,
            to_ip: r.u32()?.to_be_bytes(),
            to_port: r.u32()? as u16,
        }),
        kind::UNPUBLISH => Msg::Unpublish { id: r.str()? },
        other => return Err(DecodeError::UnknownKind(other)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(m: Msg<'_>) {
        let mut buf = Vec::new();
        m.encode(&mut buf);
        assert_eq!(frame_len(buf[..4].try_into().unwrap()).unwrap(), buf.len());
        assert_eq!(decode(&buf).unwrap(), m);
    }

    #[test]
    fn cpu_throttling_stats() {
        let stats = ContainerStats {
            cpu_periods: 8,
            cpu_throttled_periods: 3,
            cpu_throttled_usec: 1200,
            ..Default::default()
        };
        round(Msg::ContainerStats(stats));
        // An older agent omits the three trailing throttling words.
        let mut frame = Vec::new();
        Msg::ContainerStats(stats).encode(&mut frame);
        let mut old = frame[..frame.len() - 24].to_vec();
        let len = (old.len() - 4) as u32;
        old[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode(&old).unwrap(), Msg::ContainerStats(ContainerStats::default()));
        // A truncated trailing section is rejected rather than partially decoded.
        let mut partial = frame[..frame.len() - 8].to_vec();
        let len = (partial.len() - 4) as u32;
        partial[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode(&partial), Err(DecodeError::Truncated));
    }

    #[test]
    fn round_trip() {
        round(Msg::Hello(Hello { protocol: PROTOCOL, init_start_ns: 1, ready_ns: 2, mem_total_kib: 3, mem_available_kib: 4, store_id: "0123456789abcdef0123456789abcdef" }));
        round(Msg::Ping(7));
        round(Msg::Pong(7));
        round(Msg::Shutdown);
        round(Msg::Error("boom"));
        round(Msg::StatsRequest);
        let full = Stats { uptime_ns: 5, mem_total_kib: 6, mem_available_kib: 7, agent_rss_kib: 8, mem_used_kib: 9, mem_stall: 9173, oom_kills: 2, mem_balloon_kib: Some(4096), mem_committed_kib: Some(2_097_152) };
        round(Msg::Stats(full));
        round(Msg::Stats(Stats { mem_balloon_kib: Some(0), mem_committed_kib: Some(0), ..full }));
        round(Msg::Stats(Stats { mem_balloon_kib: None, ..full }));
        round(Msg::Stats(Stats { mem_committed_kib: None, ..full }));
        round(Msg::Stats(Stats { mem_balloon_kib: None, mem_committed_kib: None, ..full }));
        round(Msg::DiskUsageQuery);
        round(Msg::DiskUsage { in_use: 17_300_000_000, capacity: 68_719_476_736 });
        round(Msg::TrimDisk);
        round(Msg::DiskTrimmed { trimmed: 12_100_000_000, in_use: 17_300_000_000, capacity: 68_719_476_736 });
        // Older agents' Stats, without the later words, still decode.
        let mut buf = Vec::new();
        Msg::Stats(full).encode(&mut buf);
        let no_committed = Stats { mem_committed_kib: None, ..full };
        assert_eq!(decode(&buf[..buf.len() - 8]).unwrap(), Msg::Stats(no_committed));
        let no_balloon = Stats { mem_balloon_kib: None, ..no_committed };
        assert_eq!(decode(&buf[..buf.len() - 16]).unwrap(), Msg::Stats(no_balloon));
        let no_memory_words = Stats { mem_stall: 0, oom_kills: 0, ..no_balloon };
        assert_eq!(decode(&buf[..buf.len() - 32]).unwrap(), Msg::Stats(no_memory_words));
        assert_eq!(decode(&buf[..buf.len() - 40]).unwrap(), Msg::Stats(Stats { mem_used_kib: 0, ..no_memory_words }));
        round(Msg::LayerQuery("sha256:ab"));
        round(Msg::StartExec { id: "ctr-123" });
        round(Msg::LayerStatus { present: false, diff_id: "" });
        round(Msg::LayerStatus { present: true, diff_id: "sha256:cd" });
        round(Msg::LayerBegin(LayerBegin { digest: "sha256:ab", size: 9 }));
        round(Msg::LayerStored(LayerStored { unpacked_bytes: 1, elapsed_ns: 2, diff_id: "sha256:cd" }));
        round(Msg::Started { id: "c1", pid: 42, starting: false });
        round(Msg::Started { id: "c1", pid: 42, starting: true });
        // A normal start's frame is the one older agents send; and an older
        // agent's Started, without the flag, reads as root in place.
        let mut buf = Vec::new();
        Msg::Started { id: "c1", pid: 42, starting: true }.encode(&mut buf);
        let mut old = buf[..buf.len() - 1].to_vec();
        let len = (old.len() - 4) as u32;
        old[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode(&old).unwrap(), Msg::Started { id: "c1", pid: 42, starting: false });
        let mut normal = Vec::new();
        Msg::Started { id: "c1", pid: 42, starting: false }.encode(&mut normal);
        assert_eq!(normal, old, "a normal start's frame is unchanged");
        round(Msg::AwaitStart { id: "c1" });
        round(Msg::CancelStart { id: "c1" });
        round(Msg::Go { id: "c1" });
        let pod = "a".repeat(64);
        round(Msg::SpawnKeeper { pod_id: &pod, cgroup_parent: "/kubepods/burstable/pod1" });
        round(Msg::NetnsPin { pod_id: &pod });
        round(Msg::NetnsPinned { path: "/run/netns/kiri-aaaa", inode: 4026532999 });
        round(Msg::NetnsUnpin { pod_id: &pod });
        round(Msg::ReopenLog { id: "c1" });
        round(Msg::KeeperStarted { pod_id: &pod, pid: 4321, starttime: 987_654 });
        round(Msg::Attach);
        round(Msg::KeeperHello { protocol: KEEPER_PROTOCOL, pod_id: &pod, pid: 4321, starttime: 987_654 });
        round(Msg::InventoryQuery);
        let mut inv_raw = Vec::new();
        StrList::put(&mut inv_raw, &["holder\t100\t12345", "c1\t101\t12346"]);
        round(Msg::Inventory(StrList { count: 2, raw: &inv_raw[4..] }));
        round(Msg::Output { id: "c1", stream: Stream::Stderr, data: b"hi\n" });
        round(Msg::Exited(Exited { id: "c1", code: -1, setup_ns: 3, run_ns: 4, oom_killed: false }));
        round(Msg::Exited(Exited { id: "c1", code: 137, setup_ns: 3, run_ns: 4, oom_killed: true }));
        // An older agent's Exited, without the flag, reads as not killed for memory.
        let mut buf = Vec::new();
        Msg::Exited(Exited { id: "c1", code: 137, setup_ns: 3, run_ns: 4, oom_killed: true }).encode(&mut buf);
        assert_eq!(decode(&buf[..buf.len() - 1]).unwrap(), Msg::Exited(Exited { id: "c1", code: 137, setup_ns: 3, run_ns: 4, oom_killed: false }));
        round(Msg::Kill { id: "c1", signal: 15 });
        round(Msg::Remove { id: "c1" });
        round(Msg::SetTime(1_792_800_000_000_000_000));
        round(Msg::Input { id: "c1", data: b"ls\n" });
        round(Msg::CloseStdin { id: "c1" });
        round(Msg::Resize { id: "c1", rows: 40, cols: 120 });
        round(Msg::InputConsumed { id: "c1", bytes: 65_536 });
        round(Msg::Publish(Publish { id: "c1", udp: true, host_ip: [0, 0, 0, 0], host_port: 8080, to_ip: [172, 17, 0, 2], to_port: 80 }));
        round(Msg::Unpublish { id: "c1" });
    }

    #[test]
    fn stats_none_balloon_keeps_wire_offset() {
        let base = Stats { uptime_ns: 5, mem_total_kib: 6, mem_available_kib: 7, agent_rss_kib: 8, mem_used_kib: 9, mem_stall: 10, oom_kills: 1, mem_balloon_kib: Some(4096), mem_committed_kib: Some(8192) };
        let no_balloon_with_commit = Stats { mem_balloon_kib: None, ..base };
        round(Msg::Stats(no_balloon_with_commit));
        let absent = Stats { mem_balloon_kib: None, mem_committed_kib: None, ..base };
        let mut with_optional = Vec::new();
        let mut without_optional = Vec::new();
        Msg::Stats(base).encode(&mut with_optional);
        Msg::Stats(absent).encode(&mut without_optional);
        assert_eq!(without_optional.len(), with_optional.len());
        // Appending a future 10th word must not be decoded into mem_balloon_kib or mem_committed_kib.
        let mut extended = without_optional.clone();
        extended.extend_from_slice(&42u64.to_le_bytes());
        let len = (extended.len() - 4) as u32;
        extended[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode(&extended).unwrap(), Msg::Stats(absent));
        // An older 8-word agent omitting mem_committed_kib decodes it as None while preserving mem_balloon_kib.
        let mut eight_word = with_optional[..with_optional.len() - 8].to_vec();
        let len = (eight_word.len() - 4) as u32;
        eight_word[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode(&eight_word).unwrap(), Msg::Stats(Stats { mem_committed_kib: None, ..base }));
        // An older 7-word agent omitting both optional words still decodes both as None.
        let mut old = without_optional[..without_optional.len() - 16].to_vec();
        let len = (old.len() - 4) as u32;
        old[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode(&old).unwrap(), Msg::Stats(absent));
    }

    #[test]
    fn run_spec_lists_survive_encoding() {
        let mut buf = Vec::new();
        let net = Net { bridge: "kiri0", ip: [172, 17, 0, 2], prefix: 16, gateway: [172, 17, 0, 1], extra_hosts: &["1.2.3.4 x"], dns_names: &["web"], opts: &["netns=c0", "nameserver=8.8.8.8"] };
        let limits = Limits { memory_max: 256 << 20, cpu_quota: 150_000, cpu_period: 100_000, cpu_weight: 100, pids_max: 64, shm_size: 1 << 20, swap_max: 512 << 20 };
        encode_run(&mut buf, "c1", &["sha256:top", "sha256:base"], &["echo", "hi"], &["A=1"], "/", "", "c1", 3, net, &["/a\t/b\tro"], &limits, 0b101, &["rlimit\t7\t1024\t2048"], &[]);
        let Msg::Run(r) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(r.id, "c1");
        assert_eq!(r.limits, limits);
        assert_eq!(r.layers.iter().collect::<Vec<_>>(), ["sha256:top", "sha256:base"]);
        assert_eq!(r.argv.iter().collect::<Vec<_>>(), ["echo", "hi"]);
        assert_eq!(r.env.len(), 1);
        assert_eq!((r.cwd, r.user, r.hostname, r.flags), ("/", "", "c1", 3));
        assert_eq!((r.net.bridge, r.net.ip, r.net.prefix, r.net.gateway), ("kiri0", [172, 17, 0, 2], 16, [172, 17, 0, 1]));
        assert_eq!(r.net.extra_hosts.iter().collect::<Vec<_>>(), ["1.2.3.4 x"]);
        assert_eq!(r.mounts.iter().collect::<Vec<_>>(), ["/a\t/b\tro"]);
        assert_eq!(r.net.opts.iter().collect::<Vec<_>>(), ["netns=c0", "nameserver=8.8.8.8"]);
        assert_eq!(net_opts::values(r.net.opts, net_opts::NAMESERVER).collect::<Vec<_>>(), ["8.8.8.8"]);
        assert_eq!(r.opts.iter().collect::<Vec<_>>(), ["rlimit\t7\t1024\t2048"]);
        assert!(r.seccomp.is_empty());
        // Re-encoding the borrowed view gives identical bytes.
        let mut again = Vec::new();
        Msg::Run(r).encode(&mut again);
        assert_eq!(buf, again);
    }

    /// An agent from before the build steps (7, as on main before them)
    /// is refused at its Hello, before any step is sent, with a message;
    /// one that speaks this version is taken. 8 is above every version
    /// main has used.
    #[test]
    fn an_agent_of_another_protocol_is_refused_at_its_hello() {
        const { assert!(PROTOCOL >= 8) };
        for old in [0, 6, 7, PROTOCOL + 1] {
            let mut buf = Vec::new();
            Msg::Hello(Hello { protocol: old, init_start_ns: 1, ready_ns: 2, mem_total_kib: 3, mem_available_kib: 4, store_id: "0123456789abcdef0123456789abcdef" }).encode(&mut buf);
            let Msg::Hello(h) = decode(&buf).unwrap() else { panic!() };
            let e = check_protocol(h.protocol).unwrap_err().to_string();
            assert!(e.contains(&format!("protocol {old}")) && e.contains(&format!("speaks {PROTOCOL}")), "{e}");
        }
        assert_eq!(check_protocol(PROTOCOL), Ok(()));
    }

    #[test]
    fn the_protocol_version_covers_cancel_start() {
        // An agent from before `CancelStart` answers it with an error that
        // the host would take as the reply to its next request.
        const { assert!(PROTOCOL >= 7) };
    }

    #[test]
    fn the_protocol_version_covers_starting() {
        // A host from before `Started::starting` would take a start still
        // filling a new volume for started and never ask `AwaitStart`; it
        // speaks 5, and refuses this agent (and this host refuses an agent
        // that speaks 5, which never answers `starting`).
        const { assert!(PROTOCOL >= 6) };
        let mut buf = Vec::new();
        Msg::Hello(Hello { protocol: PROTOCOL, init_start_ns: 1, ready_ns: 2, mem_total_kib: 3, mem_available_kib: 4, store_id: "" }).encode(&mut buf);
        let Msg::Hello(h) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(h.protocol, PROTOCOL);
    }

    #[test]
    fn the_protocol_version_covers_the_seccomp_field() {
        // An agent from before `RunSpec::seccomp` says 4, and the host refuses
        // it (guest.rs compares the Hello's version with this one).
        const { assert!(PROTOCOL >= 5) };
        let mut buf = Vec::new();
        Msg::Hello(Hello { protocol: PROTOCOL, init_start_ns: 1, ready_ns: 2, mem_total_kib: 3, mem_available_kib: 4, store_id: "" }).encode(&mut buf);
        let Msg::Hello(h) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(h.protocol, PROTOCOL);
    }

    #[test]
    fn hello_store_id_layer_inventory_and_pack_layer_protocol_15() {
        const { assert!(PROTOCOL >= 15) };
        assert_eq!(copy_op::PACK_LAYER, 15);

        let store_id = "deadbeef0123456789abcdef00112233";
        round(Msg::Hello(Hello { protocol: PROTOCOL, init_start_ns: 10, ready_ns: 20, mem_total_kib: 30, mem_available_kib: 40, store_id }));

        // A protocol-14 Hello without trailing store_id decodes cleanly so
        // check_protocol rejects it with ProtocolMismatch instead of Truncated.
        let mut legacy = Vec::new();
        frame(&mut legacy, kind::HELLO, |o| {
            o.extend_from_slice(&14u16.to_le_bytes());
            for v in [10u64, 20, 30, 40] {
                put_u64(o, v);
            }
        });
        let Msg::Hello(h14) = decode(&legacy).unwrap() else { panic!() };
        assert_eq!((h14.protocol, h14.store_id), (14, ""));
        assert!(check_protocol(h14.protocol).is_err());

        // A protocol-15 Hello truncated before store_id fails decoding.
        let mut trunc = Vec::new();
        frame(&mut trunc, kind::HELLO, |o| {
            o.extend_from_slice(&PROTOCOL.to_le_bytes());
            for v in [10u64, 20, 30, 40] {
                put_u64(o, v);
            }
        });
        assert_eq!(decode(&trunc), Err(DecodeError::Truncated));

        // LayerInventoryQuery and LayerInventory round-trip.
        round(Msg::LayerInventoryQuery);
        let mut inv = Vec::new();
        let entries = [
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\tsha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\t4096",
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\t\t8192",
        ];
        encode_layer_inventory(&mut inv, &entries);
        let Msg::LayerInventory(list) = decode(&inv).unwrap() else { panic!() };
        assert_eq!(list.iter().collect::<Vec<_>>(), entries);
        let mut again = Vec::new();
        Msg::LayerInventory(list).encode(&mut again);
        assert_eq!(inv, again);

        // copy_op::PACK_LAYER Copy frame round-trip.
        let mut copy_buf = Vec::new();
        encode_copy::<&str>(&mut copy_buf, copy_op::PACK_LAYER, "sha256:0123", "", 0, &[], &[]);
        let Msg::Copy(spec) = decode(&copy_buf).unwrap() else { panic!() };
        assert_eq!((spec.op, spec.id, spec.path, spec.flags), (copy_op::PACK_LAYER, "sha256:0123", "", 0));
    }

    #[test]
    fn run_spec_carries_a_seccomp_program() {
        let net = Net { bridge: "", ip: [0; 4], prefix: 0, gateway: [0; 4], extra_hosts: &[] as &[&str], dns_names: &[], opts: &[] };
        // Two instructions of eight bytes: a binary blob, not text.
        let program: Vec<u8> = vec![0x20, 0, 0, 0, 4, 0, 0, 0, 0x06, 0, 0, 0, 0, 0, 0xff, 0x7f];
        let mut buf = Vec::new();
        encode_run(&mut buf, "c1", &[], &["sh"], &[], "/", "", "c1", 0, net, &[], &Limits::default(), 0, &["group\tvideo"], &program);
        let Msg::Run(r) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(r.seccomp, &program[..]);
        assert_eq!(r.opts.iter().collect::<Vec<_>>(), ["group\tvideo"]);
        let mut again = Vec::new();
        Msg::Run(r).encode(&mut again);
        assert_eq!(buf, again);
        // A daemon from before the field sends none: the default applies.
        let Msg::Run(old) = decode(&buf[..buf.len() - 4 - program.len()]).unwrap() else { panic!() };
        assert!(old.seccomp.is_empty());
        assert_eq!(old.opts.len(), 1);
    }

    #[test]
    fn exec_and_retain_survive_encoding() {
        let mut buf = Vec::new();
        encode_exec(&mut buf, "c1", "e1", &["sh", "-c", "id"], &["A=1"], "/", "root", run_flags::TTY, 0, &["group\tvideo"]);
        let Msg::Exec(e) = decode(&buf).unwrap() else { panic!() };
        assert_eq!((e.container_id, e.exec_id, e.cwd, e.user, e.flags), ("c1", "e1", "/", "root", run_flags::TTY));
        assert_eq!(e.argv.iter().collect::<Vec<_>>(), ["sh", "-c", "id"]);
        assert_eq!(e.opts.iter().collect::<Vec<_>>(), ["group\tvideo"]);
        // An older daemon's Exec, without the list, decodes with none.
        let Msg::Exec(old) = decode(&buf[..buf.len() - 4 - 4 - "group\tvideo".len()]).unwrap() else { panic!() };
        assert!(old.opts.is_empty());
        let mut again = Vec::new();
        Msg::Exec(e).encode(&mut again);
        assert_eq!(buf, again);

        buf.clear();
        encode_retain(&mut buf, &["a", "b"]);
        let Msg::Retain(ids) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(ids.iter().collect::<Vec<_>>(), ["a", "b"]);

        buf.clear();
        encode_retain_layers(&mut buf, &["sha256:aa"]);
        let Msg::RetainLayers(ids) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(ids.iter().collect::<Vec<_>>(), ["sha256:aa"]);
        let mut again = Vec::new();
        Msg::RetainLayers(ids).encode(&mut again);
        assert_eq!(buf, again);
    }

    #[test]
    fn dns_rename_survives_encoding() {
        let mut buf = Vec::new();
        encode_dns_rename(&mut buf, "c1", "br0", [10, 5, 0, 2], Some([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), false, &["web", "alias"]);
        let Msg::DnsRename { id, bridge, ip, ip6, v4, names } = decode(&buf).unwrap() else { panic!("not a dns rename") };
        assert_eq!((id, bridge, ip, v4), ("c1", "br0", [10, 5, 0, 2], false));
        assert_eq!(ip6.len(), 16);
        assert_eq!(names.iter().collect::<Vec<_>>(), ["web", "alias"]);
        let mut again = Vec::new();
        Msg::DnsRename { id, bridge, ip, ip6, v4, names }.encode(&mut again);
        assert_eq!(buf, again);
    }

    #[test]
    fn dns_rename_with_a_bad_address_or_too_many_names_is_refused() {
        let mut buf = Vec::new();
        frame(&mut buf, kind::DNS_RENAME, |o| {
            put_str(o, "c1");
            put_str(o, "kiri1");
            o.extend_from_slice(&[10, 5, 0, 2]);
            put_bytes(o, &[1, 2, 3]); // neither none nor a whole address
            o.push(1);
            StrList::put(o, &["web"]);
        });
        assert!(decode(&buf).is_err());
        let names: Vec<String> = (0..=MAX_DNS_NAMES).map(|i| format!("n{i}")).collect();
        let mut buf = Vec::new();
        encode_dns_rename(&mut buf, "c1", "kiri1", [10, 5, 0, 2], None, true, &names);
        assert!(decode(&buf).is_err());
        let mut buf = Vec::new();
        encode_dns_rename(&mut buf, "c1", "kiri1", [10, 5, 0, 2], None, true, &names[..MAX_DNS_NAMES]);
        assert!(decode(&buf).is_ok());
    }

    /// A `DnsRename` the guest can't decode is still one it answers with
    /// nothing; frames that get replies are answered as before.
    #[test]
    fn a_bad_dns_rename_is_known_to_take_no_reply() {
        let names: Vec<String> = (0..=MAX_DNS_NAMES).map(|i| format!("n{i}")).collect();
        let mut buf = Vec::new();
        encode_dns_rename(&mut buf, "c1", "kiri1", [10, 5, 0, 2], None, true, &names);
        assert!(decode(&buf).is_err());
        assert!(takes_no_reply(&buf));
        let mut ping = Vec::new();
        Msg::Ping(1).encode(&mut ping);
        assert!(!takes_no_reply(&ping));
        assert!(!takes_no_reply(&buf[..3]));
    }

    #[test]
    fn the_protocol_version_covers_dns_rename() {
        // An agent from before `DnsRename` answers it with an error that the
        // host would take as the reply to its next request.
        const { assert!(PROTOCOL >= 8) };
    }

    #[test]
    fn the_protocol_version_covers_set_egress_routes() {
        // An agent from before `SetEgressRoutes` answers it with an error
        // that the host would take as the reply to its next request.
        const { assert!(PROTOCOL >= 11) };
        let mut buf = Vec::new();
        encode_set_egress_routes(&mut buf, &["10.0.5.0/24"]);
        assert!(takes_no_reply(&buf));
    }

    /// Every kind the host writes without waiting for a reply is dropped when
    /// it doesn't decode, not answered: an answer would be read as the next
    /// request's reply. A kind that does get a reply still does.
    #[test]
    fn every_fire_and_forget_frame_is_known_to_take_no_reply() {
        let one_way = [
            kind::SHUTDOWN,
            kind::KILL,
            kind::REMOVE,
            kind::SET_TIME,
            kind::INPUT,
            kind::CLOSE_STDIN,
            kind::RESIZE,
            kind::RETAIN,
            kind::REMOVE_VOLUME,
            kind::UNPUBLISH,
            kind::REMOVE_BRIDGE,
            kind::RETAIN_LAYERS,
            kind::USAGE_QUERY,
            kind::FS_EVENTS,
            kind::CANCEL_START,
            kind::DNS_RENAME,
            kind::SET_EGRESS_ROUTES,
        ];
        let request_reply = [
            kind::PING,
            kind::STATS_REQUEST,
            kind::LAYER_QUERY,
            kind::LAYER_BEGIN,
            kind::RUN,
            kind::EXEC,
            kind::FS_STAT_REQUEST,
            kind::FS_LIST_REQUEST,
            kind::FS_READ,
            kind::COPY,
            kind::UPDATE,
            kind::FREEZE,
            kind::STATS_QUERY,
            kind::TOP_QUERY,
            kind::NET_ATTACH,
            kind::NET_DETACH,
            kind::PUBLISH,
            kind::LISTEN_QUERY,
            kind::ROUTE,
            kind::UPLINK_QUERY,
            kind::USB_NODES_QUERY,
            kind::AWAIT_START,
            kind::FS_READ_LINK,
            kind::SET_UPLINK,
            kind::DISK_USAGE_QUERY,
            kind::TRIM_DISK,
            kind::START_EXEC,
            kind::LAYER_INVENTORY_QUERY,
        ];
        let guest_to_host = [
            kind::HELLO,
            kind::PONG,
            kind::ERROR,
            kind::STATS,
            kind::LAYER_STATUS,
            kind::LAYER_STORED,
            kind::STARTED,
            kind::OUTPUT,
            kind::EXITED,
            kind::FS_STAT,
            kind::FS_LIST,
            kind::FS_DATA,
            kind::MEMORY_PRESSURE,
            kind::COPY_STAT,
            kind::COPY_DONE,
            kind::CONTAINER_STATS,
            kind::TOP,
            kind::ACK,
            kind::INPUT_CONSUMED,
            kind::LISTENING,
            kind::UPLINK,
            kind::USAGE,
            kind::USB_NODES,
            kind::DISK_USAGE,
            kind::DISK_TRIMMED,
            kind::LAYER_INVENTORY,
        ];
        let mut seen = std::collections::HashSet::new();
        for k in one_way {
            assert!(seen.insert(k), "duplicate kind {k}");
            let mut cut = vec![0u8; HEADER];
            cut[0..4].copy_from_slice(&((HEADER - 4) as u32).to_le_bytes());
            cut[4..6].copy_from_slice(&k.to_le_bytes());
            assert!(takes_no_reply(&cut), "kind {k} must take no reply");
        }
        for k in request_reply.into_iter().chain(guest_to_host) {
            assert!(seen.insert(k), "duplicate kind {k}");
            let mut cut = vec![0u8; HEADER];
            cut[0..4].copy_from_slice(&((HEADER - 4) as u32).to_le_bytes());
            cut[4..6].copy_from_slice(&k.to_le_bytes());
            assert!(!takes_no_reply(&cut), "kind {k} gets a reply");
        }
        assert_eq!(seen.len(), 71, "every defined protocol kind must be classified");
        assert!(!takes_no_reply(&[]), "a frame shorter than its header has no kind");
        assert!(!takes_no_reply(&[0u8; HEADER - 1]), "a partial header has no kind");
    }

    #[test]
    fn layer_format_and_unpack_caps() {
        use LayerFormat::{Gzip, Tar, Zstd};
        const { assert!(PROTOCOL >= 12) };
        assert_eq!(LayerFormat::sniff(&[0x1f, 0x8b, 8, 0]), Gzip);
        assert_eq!(LayerFormat::sniff(&[0x28, 0xb5, 0x2f, 0xfd]), Zstd);
        assert_eq!(LayerFormat::sniff(&[0x50, 0x2a, 0x4d, 0x18]), Zstd);
        assert_eq!(LayerFormat::sniff(&[0x5f, 0x2a, 0x4d, 0x18]), Zstd);
        assert_eq!(LayerFormat::sniff(&[0x60, 0x2a, 0x4d, 0x18]), Tar);
        assert_eq!(LayerFormat::sniff(b"etc/"), Tar);

        assert_eq!(layer_unpack_cap(Gzip, 0), 1 << 30);
        assert_eq!(layer_unpack_cap(Gzip, 1 << 20), 2 << 30);
        assert_eq!(layer_unpack_cap(Zstd, 0), 1 << 30);
        assert_eq!(layer_unpack_cap(Zstd, 64 << 10), 2 << 30);
        assert_eq!(layer_unpack_cap(Tar, 0), 0);
        assert_eq!(layer_unpack_cap(Tar, 5 << 30), 5 << 30);
        for f in [Gzip, Zstd, Tar] {
            assert_eq!(layer_unpack_cap(f, u64::MAX), LAYER_UNPACK_MAX);
        }

        fn double(read: u64) -> u64 {
            read * 2
        }
        let meter = UnpackMeter::with_cap(double);
        meter.packed(8);
        assert_eq!(meter.cap(), 16);
        assert!(meter.unpacked(16) && !meter.over_cap());
        assert!(!meter.unpacked(1) && meter.over_cap());
    }

    #[test]
    fn the_protocol_version_covers_swap_max() {
        // An agent from before `Limits::swap_max` reads the limits one field short.
        const { assert!(PROTOCOL >= 9) };
        assert_eq!(Limits::default().swap_max, NO_LIMIT);
    }

    #[test]
    fn memory_pressure_payload_survives_encoding_and_covers_protocol() {
        // An agent from before `MemoryPressure`'s payload sends a bare frame
        // with neither field; the host rejects it on `Hello`.
        const { assert!(PROTOCOL >= 10) };
        round(Msg::MemoryPressure(MemoryPressure { mem_available_kib: 0, mem_stall: 0 }));
        round(Msg::MemoryPressure(MemoryPressure { mem_available_kib: 524_288, mem_stall: 1234 }));
        let mut bare = Vec::new();
        frame(&mut bare, kind::MEMORY_PRESSURE, |_| {});
        assert_eq!(decode(&bare), Err(DecodeError::Truncated));
        let mut half = Vec::new();
        frame(&mut half, kind::MEMORY_PRESSURE, |o| put_u64(o, 4096));
        assert_eq!(decode(&half), Err(DecodeError::Truncated));
    }

    #[test]
    fn fs_messages_survive_encoding() {
        round(Msg::FsStatRequest { id: "c1", path: "/etc" });
        round(Msg::FsStat(FsEntry { name: "etc", mode: 0o40755, size: 4096, mtime: 1_700_000_000, mtime_nsec: 5, ino: 77 }));
        round(Msg::FsRead { id: "c1", path: "/etc/os-release", offset: 10, len: 4096 });
        round(Msg::FsData(b"NAME=Alpine"));
        round(Msg::FsReadLink { id: "c1", path: "/usr/bin/X11" });
        round(Msg::MemoryPressure(MemoryPressure { mem_available_kib: 1, mem_stall: 2 }));
        round(Msg::RemoveVolume { name: "pgdata" });
        round(Msg::RemoveBridge { bridge: "kiri3" });
        round(Msg::CopyStat { entry: FsEntry { name: "hosts", mode: 0o100644, size: 9, mtime: 3, mtime_nsec: 4, ino: 5 }, link: "" });
        round(Msg::CopyDone);
        round(Msg::Update { id: "c1", limits: Limits { memory_max: 1, cpu_quota: 2, cpu_period: 3, cpu_weight: 4, pids_max: 5, shm_size: 6, swap_max: NO_LIMIT } });
        round(Msg::Freeze { id: "c1", frozen: true });
        round(Msg::StatsQuery { id: "c1" });
        round(Msg::ContainerStats(ContainerStats { read_ns: 1, mem_current: 2, online_cpus: 4, rx_bytes: 9, io_write_bytes: 11, ..Default::default() }));
        round(Msg::TopQuery { id: "c1" });
        round(Msg::UsageQuery);
        let mut buf = Vec::new();
        encode_usage(&mut buf, &["l 0a1b 4096", "c c1 0", "v data 12288"]);
        let Msg::Usage(lines) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(lines.iter().collect::<Vec<_>>(), ["l 0a1b 4096", "c c1 0", "v data 12288"]);
        round(Msg::ListenQuery { id: "c1" });
        round(Msg::UsbNodesQuery);
        let mut buf = Vec::new();
        encode_usb_nodes(&mut buf, &["0\t/dev/ttyUSB0\tserial port", "0\t/dev/bus/usb/003/002\traw USB"]);
        let Msg::UsbNodes(lines) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(lines.iter().collect::<Vec<_>>(), ["0\t/dev/ttyUSB0\tserial port", "0\t/dev/bus/usb/003/002\traw USB"]);
        let mut buf = Vec::new();
        encode_fs_events(&mut buf, &["M\t/mnt/mac/Users/a/app/main.js", "D\t/mnt/mac/Users/a/app/old.js"]);
        let Msg::FsEvents(lines) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(lines.iter().collect::<Vec<_>>(), ["M\t/mnt/mac/Users/a/app/main.js", "D\t/mnt/mac/Users/a/app/old.js"]);
        let mut buf = Vec::new();
        encode_set_egress_routes(&mut buf, &["10.0.5.0/24", "198.18.0.0/15"]);
        let Msg::SetEgressRoutes(routes) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(routes.iter().collect::<Vec<_>>(), ["10.0.5.0/24", "198.18.0.0/15"]);
        assert!(takes_no_reply(&buf));
        let mut buf = Vec::new();
        encode_listening(&mut buf, &["   0: 00000000:11D7 00000000:0000 0A"]);
        let Msg::Listening(lines) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(lines.iter().collect::<Vec<_>>(), ["   0: 00000000:11D7 00000000:0000 0A"]);
        round(Msg::NetDetach { id: "c1", ifname: "eth1", bridge: "kiri2", ip: [172, 18, 0, 2] });
        let mut buf = Vec::new();
        encode_net_attach(&mut buf, "c1", "eth1", "kiri2", [10, 5, 0, 9], 24, [10, 5, 0, 1], &["web"], &["mac=02:42:0a:05:00:09"]);
        let Msg::NetAttach { net, .. } = decode(&buf).unwrap() else { panic!() };
        assert_eq!(net.opts.iter().collect::<Vec<_>>(), ["mac=02:42:0a:05:00:09"]);
        let mut again = Vec::new();
        decode(&buf).unwrap().encode(&mut again);
        assert_eq!(buf, again);
        // A frame without the list, as an older sender writes it.
        let mut old = Vec::new();
        encode_net_attach::<&str>(&mut old, "c1", "eth1", "kiri2", [10, 5, 0, 9], 24, [10, 5, 0, 1], &[], &[]);
        old.truncate(old.len() - 4);
        let len = (old.len() - 4) as u32;
        old[..4].copy_from_slice(&len.to_le_bytes());
        let Msg::NetAttach { net, .. } = decode(&old).unwrap() else { panic!() };
        assert!(net.opts.is_empty());
        round(Msg::Route { dst: [10, 43, 0, 0], prefix: 16, via: [172, 17, 0, 4], add: true });
        round(Msg::UplinkQuery);
        round(Msg::Uplink { ip: [192, 168, 64, 18], gateway: [192, 168, 64, 1] });
        round(Msg::SetUplink { ip: [192, 168, 64, 2], prefix: 24, gateway: [192, 168, 64, 1], dns: [192, 168, 64, 1] });
        round(Msg::SetUplink { ip: [10, 0, 0, 5], prefix: 16, gateway: [10, 0, 0, 1], dns: [0, 0, 0, 0] });
        round(Msg::Ack);
        let mut buf = Vec::new();
        let mounts = ["/var/lib/kiri/volumes/pg/_data\t/var/lib/postgresql/data\tcreate,copyup", "/host/cfg\t/etc/app\tro"];
        encode_copy(&mut buf, copy_op::IN, "c1", "/etc", copy_flags::KEEP_OWNERS | copy_flags::READONLY_ROOTFS, &["sha256:a", "sha256:b"], &mounts);
        let Msg::Copy(c) = decode(&buf).unwrap() else { panic!() };
        assert_eq!((c.op, c.id, c.path, c.flags), (copy_op::IN, "c1", "/etc", copy_flags::KEEP_OWNERS | copy_flags::READONLY_ROOTFS));
        assert_eq!(c.layers.iter().collect::<Vec<_>>(), ["sha256:a", "sha256:b"]);
        assert_eq!(c.mounts.iter().collect::<Vec<_>>(), mounts);
        let mut again = Vec::new();
        Msg::Copy(c).encode(&mut again);
        assert_eq!(buf, again);
        // An older daemon's Copy frame without the mount list still decodes.
        let mut old = Vec::new();
        encode_copy(&mut old, copy_op::OUT, "c1", "/etc", 0, &["sha256:a"], &[]);
        old.truncate(old.len() - 4);
        let len = (old.len() - 4) as u32;
        old[..4].copy_from_slice(&len.to_le_bytes());
        let Msg::Copy(old_c) = decode(&old).unwrap() else { panic!() };
        assert_eq!(old_c.layers.iter().collect::<Vec<_>>(), ["sha256:a"]);
        assert!(old_c.mounts.is_empty());
        let mut buf = Vec::new();
        let entries = [
            FsEntry { name: "a", mode: 0o100644, size: 1, mtime: 2, mtime_nsec: 9, ino: 1 },
            FsEntry { name: "b", mode: 0o40755, size: 3, mtime: 4, mtime_nsec: 0, ino: 2 },
        ];
        encode_fs_list(&mut buf, &entries);
        let Msg::FsList { count, raw } = decode(&buf).unwrap() else { panic!() };
        assert_eq!(fs_entries(count, raw).collect::<Vec<_>>(), entries);
    }

    #[test]
    fn rejects_oversized_unknown_and_truncated() {
        assert!(frame_len(&(MAX_FRAME as u32).to_le_bytes()).is_err());
        let mut buf = Vec::new();
        Msg::Shutdown.encode(&mut buf);
        buf[4] = 0xff;
        assert_eq!(decode(&buf), Err(DecodeError::UnknownKind(0x00ff)));
        buf.clear();
        Msg::LayerQuery("sha256:ab").encode(&mut buf);
        buf.truncate(buf.len() - 1);
        assert_eq!(decode(&buf), Err(DecodeError::Truncated));
    }

    #[test]
    fn oversized_replies_stay_within_max_frame() {
        // A single `top` line far larger than MAX_FRAME (a container process
        // with a huge cmdline): the frame must stay decodable, not overflow.
        let huge = "x".repeat(MAX_FRAME * 2);
        let mut buf = Vec::new();
        encode_top(&mut buf, core::slice::from_ref(&huge));
        assert!(buf.len() <= MAX_FRAME, "top frame {} > MAX_FRAME", buf.len());
        assert!(frame_len(&buf[..4].try_into().unwrap()).is_ok());
        let Msg::Top(lines) = decode(&buf).unwrap() else { panic!() };
        let got: Vec<_> = lines.iter().collect();
        assert_eq!(got.len(), 1);
        assert!(got[0].len() < huge.len()); // truncated to fit

        // Many long lines: trailing ones are dropped, the frame still fits.
        let many: Vec<String> = (0..5000).map(|_| "y".repeat(500)).collect();
        buf.clear();
        encode_top(&mut buf, &many);
        assert!(buf.len() <= MAX_FRAME);
        let Msg::Top(lines) = decode(&buf).unwrap() else { panic!() };
        let kept = lines.iter().count();
        assert!(kept > 0 && kept < many.len());

        // Same for a directory listing with thousands of max-length names.
        let names: Vec<String> = (0..5000).map(|_| "n".repeat(255)).collect();
        let entries: Vec<FsEntry<'_>> = names
            .iter()
            .map(|n| FsEntry { name: n, mode: 0o100644, size: 0, mtime: 0, mtime_nsec: 0, ino: 1 })
            .collect();
        buf.clear();
        encode_fs_list(&mut buf, &entries);
        assert!(buf.len() <= MAX_FRAME, "fs_list frame {} > MAX_FRAME", buf.len());
        let Msg::FsList { count, raw } = decode(&buf).unwrap() else { panic!() };
        let kept = fs_entries(count, raw).count();
        assert!(kept > 0 && kept < entries.len());
    }

    #[test]
    fn capped_str_list_replies_fit_at_exact_boundary_and_utf8() {
        type ListEnc = fn(&mut Vec<u8>, &[String]);
        let encoders: &[(&str, ListEnc)] = &[
            ("top", encode_top::<String>),
            ("usage", encode_usage::<String>),
            ("layer_inventory", encode_layer_inventory::<String>),
            ("usb_nodes", encode_usb_nodes::<String>),
            ("fs_events", encode_fs_events::<String>),
            ("set_egress_routes", encode_set_egress_routes::<String>),
            ("listening", encode_listening::<String>),
        ];
        // Exact single-item fit (MAX_BODY - 8 bytes) and 1 byte over.
        let exact = "a".repeat(MAX_BODY - 8);
        let over = "a".repeat(MAX_BODY - 7);
        for &(name, enc) in encoders {
            let mut buf = Vec::new();
            enc(&mut buf, core::slice::from_ref(&exact));
            assert_eq!(buf.len(), MAX_FRAME, "{name}: exact fit should hit MAX_FRAME");
            assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()), "{name}: exact frame_len");
            assert!(decode(&buf).is_ok(), "{name}: exact decode");

            buf.clear();
            enc(&mut buf, core::slice::from_ref(&over));
            assert_eq!(buf.len(), MAX_FRAME, "{name}: 1-byte-over should cap to MAX_FRAME");
            assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()), "{name}: over frame_len");
            assert!(decode(&buf).is_ok(), "{name}: over decode");

            // 1.5 MiB of 2-byte (`é`) and 4-byte (`🦀`) UTF-8 at every alignment 0..4.
            for ch in ["é", "🦀"] {
                for pad in 0..4 {
                    let mut huge = "p".repeat(pad);
                    let reps = (MAX_FRAME + MAX_FRAME / 2) / ch.len();
                    for _ in 0..reps {
                        huge.push_str(ch);
                    }
                    buf.clear();
                    enc(&mut buf, &[huge]);
                    assert!(buf.len() <= MAX_FRAME, "{name} {ch} pad={pad}: {} > MAX_FRAME", buf.len());
                    assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()));
                    assert!(decode(&buf).is_ok(), "{name} {ch} pad={pad}: decode failed");
                }
            }

            // 20,000 entries crossing MAX_FRAME, also when appending after existing bytes in buf.
            let many: Vec<String> = (0..20_000).map(|i| format!("line-{i:05}-{}", "z".repeat(80))).collect();
            buf.clear();
            buf.extend_from_slice(b"prefix");
            enc(&mut buf, &many);
            let frame = &buf[6..];
            assert!(frame.len() <= MAX_FRAME, "{name}: many frame {} > MAX_FRAME", frame.len());
            assert_eq!(frame_len(&frame[..4].try_into().unwrap()), Ok(frame.len()));
            assert!(decode(frame).is_ok(), "{name}: many decode failed");
        }

        // Short first item followed by an oversized second item: keeps the first
        // and drops the second cleanly without exceeding MAX_FRAME.
        let mut buf = Vec::new();
        encode_top(&mut buf, &["first".to_owned(), "x".repeat(MAX_FRAME * 2), "third".to_owned()]);
        assert!(buf.len() <= MAX_FRAME);
        assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()));
        let Msg::Top(lines) = decode(&buf).unwrap() else { panic!() };
        assert_eq!(lines.iter().collect::<Vec<_>>(), ["first"]);
    }

    #[test]
    fn fs_list_stays_within_max_frame_at_boundary_and_utf8() {
        // Each encoded entry takes 36 + name.len() bytes; body starts with 4-byte count.
        // Pick an entry name length that lands right on MAX_BODY:
        // MAX_BODY = 1_048_570; 4 + 10_485 * 100 (64-byte names) = 1_048_504,
        // leaving 66 bytes -> a 30-byte name fills 36 + 30 = 66 bytes to hit
        // MAX_BODY (and MAX_FRAME) to the exact byte.
        let mut names: Vec<String> = (0..10_485).map(|i| format!("{i:064}")).collect();
        names.push("b".repeat(30));
        names.push("overflow".to_owned());
        let entries: Vec<FsEntry<'_>> = names
            .iter()
            .enumerate()
            .map(|(i, n)| FsEntry { name: n, mode: 0o100644, size: i as u64, mtime: 1, mtime_nsec: 2, ino: i as u64 })
            .collect();
        let mut buf = Vec::new();
        encode_fs_list(&mut buf, &entries);
        assert_eq!(buf.len(), MAX_FRAME, "exact boundary entries should hit MAX_FRAME");
        assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(MAX_FRAME));
        let Msg::FsList { count, raw } = decode(&buf).unwrap() else { panic!() };
        assert_eq!(count as usize, 10_486);
        let decoded: Vec<_> = fs_entries(count, raw).collect();
        assert_eq!(decoded, entries[..10_486]);

        // 20,000 entries with max-length multi-byte UTF-8 names.
        let utf8_name = "🦀".repeat(63); // 252 bytes (<= NAME_MAX 255)
        let utf8_entries: Vec<FsEntry<'_>> = (0..20_000)
            .map(|i| FsEntry { name: &utf8_name, mode: 0o100644, size: i as u64, mtime: 0, mtime_nsec: 0, ino: i as u64 })
            .collect();
        buf.clear();
        encode_fs_list(&mut buf, &utf8_entries);
        assert!(buf.len() <= MAX_FRAME, "utf8 fs_list {} > MAX_FRAME", buf.len());
        assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()));
        let Msg::FsList { count, raw } = decode(&buf).unwrap() else { panic!() };
        let kept = fs_entries(count, raw).count();
        assert!(kept > 0 && kept < utf8_entries.len());

        // Single impossibly huge entry (> MAX_BODY): encodes 0 entries, still decodable.
        let giant = "g".repeat(MAX_FRAME);
        buf.clear();
        encode_fs_list(&mut buf, &[FsEntry { name: &giant, mode: 0o100644, size: 0, mtime: 0, mtime_nsec: 0, ino: 1 }]);
        assert!(buf.len() <= MAX_FRAME);
        assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()));
        let Msg::FsList { count, raw } = decode(&buf).unwrap() else { panic!() };
        assert_eq!(count, 0);
        assert_eq!(fs_entries(count, raw).count(), 0);
    }

    #[test]
    fn oversized_error_stays_within_max_frame_and_valid_utf8() {
        let mut buf = Vec::new();
        let exact = "e".repeat(MAX_BODY);
        Msg::Error(&exact).encode(&mut buf);
        assert_eq!(buf.len(), MAX_FRAME);
        assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(MAX_FRAME));
        assert_eq!(decode(&buf).unwrap(), Msg::Error(&exact));

        let over = "e".repeat(MAX_BODY + 1);
        buf.clear();
        Msg::Error(&over).encode(&mut buf);
        assert_eq!(buf.len(), MAX_FRAME);
        assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(MAX_FRAME));
        assert_eq!(decode(&buf).unwrap(), Msg::Error(&exact));

        for ch in ["é", "🦀"] {
            for pad in 0..4 {
                let mut huge = "p".repeat(pad);
                let reps = (MAX_FRAME + MAX_FRAME / 2) / ch.len();
                for _ in 0..reps {
                    huge.push_str(ch);
                }
                buf.clear();
                Msg::Error(&huge).encode(&mut buf);
                assert!(buf.len() <= MAX_FRAME, "error {ch} pad={pad}: {} > MAX_FRAME", buf.len());
                assert_eq!(frame_len(&buf[..4].try_into().unwrap()), Ok(buf.len()));
                let Msg::Error(got) = decode(&buf).unwrap() else { panic!() };
                assert!(huge.starts_with(got));
                assert!(got.len() <= MAX_BODY && got.len() >= MAX_BODY - 3);
            }
        }
    }

    #[test]
    fn fmt_err_chain_preserves_nested_os_errors_without_duplicates() {
        #[derive(Debug)]
        struct Wrapped {
            outer: &'static str,
            inner: std::io::Error,
        }
        impl core::fmt::Display for Wrapped {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(self.outer)
            }
        }
        impl core::error::Error for Wrapped {
            fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
                Some(&self.inner)
            }
        }

        // Plain OS error has no `.source()` and stays verbatim.
        let plain = std::io::Error::from_raw_os_error(28);
        let plain_str = plain.to_string();
        assert_eq!(fmt_err_chain(&plain), plain_str);

        // `tar::Entry::unpack_in` pattern: `io::Error::new(kind, Wrapped { outer, inner: os_err })`.
        for errno in [28, 30, 13] {
            let os_err = std::io::Error::from_raw_os_error(errno);
            let want_os = os_err.to_string();
            let tar_like = std::io::Error::new(
                os_err.kind(),
                Wrapped {
                    outer: "failed to unpack `/var/lib/kiri/layers/.tmp-abc/usr/local/lib/foo.js`",
                    inner: os_err,
                },
            );
            let got = fmt_err_chain(&tar_like);
            assert_eq!(
                got,
                format!("failed to unpack `/var/lib/kiri/layers/.tmp-abc/usr/local/lib/foo.js`: {want_os}"),
                "errno {errno}"
            );
        }

        // Outer message that already includes the inner text does not repeat it, while still walking deeper sources.
        let root_os = std::io::Error::from_raw_os_error(28);
        let want_root = root_os.to_string();
        let mid = std::io::Error::new(
            root_os.kind(),
            Wrapped { outer: "failed to unpack `/tmp/layer/a`", inner: root_os },
        );
        let dup_outer = Wrapped {
            outer: "context: failed to unpack `/tmp/layer/a`",
            inner: mid,
        };
        assert_eq!(
            fmt_err_chain(&dup_outer),
            format!("context: failed to unpack `/tmp/layer/a`: {want_root}")
        );
    }

    #[test]
    fn keeper_record_round_trips_and_rejects_malformed() {
        let pod_id = "a".repeat(64);
        let rec = KeeperRecord {
            pod_id: pod_id.clone(),
            pid: 4242,
            starttime: 987654321,
            cgroup_parent: "/kubepods/burstable/pod1".into(),
            protocol: KEEPER_PROTOCOL,
            exe_dev: 2049,
            exe_ino: 123456,
            daemon_dev: 2049,
            daemon_ino: 654321,
        };
        let encoded = rec.encode();
        assert_eq!(KeeperRecord::parse(&encoded), Some(rec.clone()));
        assert_eq!(KeeperRecord::parse(""), None);
        assert_eq!(KeeperRecord::parse(&encoded[..encoded.len() / 2]), None, "truncated record must fail");
        assert_eq!(KeeperRecord::parse(&format!("{encoded}pid=1\n")), None, "duplicate field must fail");
        assert_eq!(KeeperRecord::parse(&encoded.replace("pid=4242", "pid=0")), None, "pid 0 must fail");
        assert_eq!(KeeperRecord::parse(&encoded.replace(&pod_id, "short")), None, "non-64-hex pod_id must fail");
        assert_eq!(KeeperRecord::parse(&encoded.replace("/kubepods/burstable/pod1", "/kubepods\x00bad")), None, "control char must fail");
        assert!(!is_valid_pod_id("not-hex"));
        assert!(!is_valid_pod_id(&"a".repeat(63)));
        assert!(is_valid_pod_id(&pod_id));
    }

    #[test]
    fn keeper_frames_round_trip_with_call_ids_and_frozen_fixtures_while_agent_frames_stay_unchanged() {
        // Frozen node-agent Shutdown frame: 4-byte len (2) | 2-byte kind (SHUTDOWN = 16).
        let mut agent_shutdown = Vec::new();
        Msg::Shutdown.encode(&mut agent_shutdown);
        assert_eq!(agent_shutdown, [2, 0, 0, 0, (kind::SHUTDOWN & 0xff) as u8, (kind::SHUTDOWN >> 8) as u8]);

        // Frozen keeper Shutdown frame with call_id = 7:
        // len = 10 (2 kind + 8 call_id) | kind | call_id LE.
        let mut keeper_shutdown = Vec::new();
        encode_keeper_msg(7, Msg::Shutdown, &mut keeper_shutdown);
        assert_eq!(
            keeper_shutdown,
            [
                10, 0, 0, 0,
                (kind::SHUTDOWN & 0xff) as u8, (kind::SHUTDOWN >> 8) as u8,
                7, 0, 0, 0, 0, 0, 0, 0,
            ]
        );
        let hdr: [u8; 4] = keeper_shutdown[..4].try_into().unwrap();
        assert_eq!(keeper_frame_len(&hdr).unwrap(), keeper_shutdown.len());
        let mut scratch = Vec::new();
        assert_eq!(decode_keeper_frame(&keeper_shutdown, &mut scratch).unwrap(), (7, Msg::Shutdown));

        // Frozen KeeperHello with call_id = 42.
        let pod = "b".repeat(64);
        let mut wire = Vec::new();
        encode_keeper_msg(
            42,
            Msg::KeeperHello { protocol: KEEPER_PROTOCOL, pod_id: &pod, pid: 100, starttime: 200 },
            &mut wire,
        );
        let (cid, msg) = decode_keeper_frame(&wire, &mut scratch).unwrap();
        assert_eq!(cid, 42);
        assert_eq!(msg, Msg::KeeperHello { protocol: KEEPER_PROTOCOL, pod_id: &pod, pid: 100, starttime: 200 });

        // Inventory with call_id = 99 via wrap_keeper_frame.
        let mut plain_inv = Vec::new();
        encode_inventory(&mut plain_inv, &["h\t1\t2\t/kiri-pods/h"]);
        wrap_keeper_frame(99, &plain_inv, &mut wire);
        let (cid, msg) = decode_keeper_frame(&wire, &mut scratch).unwrap();
        assert_eq!(cid, 99);
        match msg {
            Msg::Inventory(list) => assert_eq!(list.iter().collect::<Vec<_>>(), ["h\t1\t2\t/kiri-pods/h"]),
            other => panic!("expected Inventory, got {other:?}"),
        }

        // Truncated keeper frame (< KEEPER_HEADER) is rejected.
        assert_eq!(keeper_frame_len(&[2, 0, 0, 0]), Err(DecodeError::Truncated));

        // Resume round-trips with call_id.
        encode_keeper_msg(101, Msg::Resume, &mut wire);
        assert_eq!(decode_keeper_frame(&wire, &mut scratch).unwrap(), (101, Msg::Resume));
    }

    #[test]
    fn keeper_inventory_entry_and_protocol_validation_helpers() {
        let entry = KeeperInventoryEntry {
            id: "a".repeat(64),
            kind: "container".into(),
            pid: 1234,
            starttime: 56789,
            cgroup: "/kubepods/burstable/pod1/ctr1".into(),
            netns_inode: 4026532200,
            state: "running".into(),
            exit_code: 0,
            oom_killed: false,
            exited_at_ns: 0,
            layers: vec!["sha256:aaa".into(), "sha256:bbb".into()],
            log_bytes_written: 4096,
            log_bytes_dropped: 12,
            backpressure_ms: 5,
            detached_ms: 250,
        };
        let line = entry.encode_line();
        assert_eq!(KeeperInventoryEntry::parse_line(&line), Some(entry));
        // Backwards-compatible 4-field line still parses.
        let legacy = KeeperInventoryEntry::parse_line("h1\t42\t99\t/kiri-pods/h1").unwrap();
        assert_eq!((legacy.id.as_str(), legacy.pid, legacy.starttime), ("h1", 42, 99));

        assert!(check_keeper_protocol(KEEPER_PROTOCOL).is_ok());
        let mismatch = check_keeper_protocol(KEEPER_PROTOCOL + 1).unwrap_err();
        let msg = mismatch.to_string();
        assert!(msg.contains("drain the node") && msg.contains("kiri keeper restart"), "{msg}");

        // Unknown run_flags bit is outside ALL_KNOWN; unknown net_opts key is rejected.
        assert_eq!(run_flags::ALL_KNOWN & (1 << 31), 0);
        assert!(net_opts::is_known_key(net_opts::POD_ID));
        assert!(net_opts::is_known_key(net_opts::NETNS_PATH));
        assert!(!net_opts::is_known_key("future_unknown_opt"));
    }
}
