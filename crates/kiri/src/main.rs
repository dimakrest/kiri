//! The `kiri` command.

// Share's roots, aliased at the crate root so its crate::roots::trusted()
// resolves; kiri-win mounts the same file by #[path] instead.
#[cfg(any(unix, windows))]
use kiri_image::roots;
use std::process::ExitCode;

#[cfg(target_os = "macos")]
mod bench;
#[cfg(target_os = "macos")]
mod boot;
// builds, cli_pins, scan and tools on Linux too: the daemon reads an
// image's layers and scans it for kiri-win, whose window can't reach the
// store inside WSL (daemon/api.rs).
#[cfg(any(unix, windows))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod builds;
// The engine stops when its app is deleted under it (kiri-win includes it
// for Windows).
#[cfg(unix)]
mod appwatch;
// Which builder plain `docker build` uses: Docker's or Kiri's.
#[cfg(any(unix, windows))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod buildwith;
#[cfg(any(unix, windows))]
mod kiribuild;
// `kiri build --ssh`: the client's agents, handed to the engine one
// connection at a time.
#[cfg(unix)]
mod sshfwd;
// `kiri builder`: which builder `kiri build` uses (Kiri's own or BuildKit).
#[cfg(any(unix, windows))]
mod builderswitch;
// Linux only, but its tests run anywhere with unix sockets.
#[cfg(any(target_os = "linux", all(test, unix)))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod bridge;
// Linux user fontconfig cache stall recovery and doctor check (#1078).
#[cfg(any(target_os = "linux", all(test, unix)))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod fontconfig;
// Linux only (WSL's end of kiri-win's proxy relay); its tests run anywhere.
#[cfg(unix)]
mod hostrelay;
#[cfg(unix)]
mod cli_pins;
#[cfg(any(unix, windows))]
mod client;
#[cfg(any(target_os = "macos", windows, test))]
mod credhelper;
#[cfg(unix)]
mod daemon;
#[cfg(windows)]
#[path = "daemon/time.rs"]
#[allow(dead_code)]
mod daemon_time;
#[cfg(windows)]
mod daemon {
    pub(crate) use super::daemon_time as time;
}
#[cfg(unix)]
mod diag;
#[cfg(any(unix, windows))]
mod docker;
#[cfg(any(target_os = "macos", all(target_os = "linux", feature = "window"), windows, test))]
#[cfg_attr(not(any(target_os = "macos", all(target_os = "linux", feature = "window"))), allow(dead_code))]
mod dockerctx;
// `kiri doctor`: whether this installation works (Windows: docker here, the engine in WSL).
#[cfg(any(unix, windows))]
mod doctor;
// `kiri engine`: start, stop, restart and inspect Kiri's engine (#983).
#[cfg(any(unix, windows))]
mod engine_cli;
// `kiri domains`: the container-domain routers' ports (Windows: in WSL).
#[cfg(unix)]
mod domains_cli;
mod flavor;
#[cfg(unix)]
mod fdclean;
#[cfg(unix)]
mod forge_mgr;
#[cfg(unix)]
mod forge_rpc;
#[cfg(unix)]
mod images;
#[cfg(unix)]
mod guest;
#[cfg(target_os = "linux")]
mod hostaccess;
#[cfg(any(target_os = "macos", windows))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod import;
#[cfg(unix)]
mod k8s;
// kubectl's own file, which `kiri k8s` puts its context in.
#[cfg(unix)]
mod kubeconfig;
#[cfg(unix)]
mod machine;
// `kiri node enable | disable`: a Linux host as a Kubernetes node.
#[cfg(any(unix, windows))]
mod node;
// `kiri keeper list | check | stop | restart`: per-pod keeper management (Pieces 3s-2, 3v-2).
#[cfg(any(unix, windows))]
mod keeper_cli;
#[cfg(unix)]
mod addresses_cli;
#[cfg(unix)]
mod proxy_cli;
#[cfg(unix)]
mod registry_cli;
#[cfg(unix)]
mod run;
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod scan;
mod plugins;
// `kiri scan`: vulnerability scanning from the terminal (Windows: in WSL).
#[cfg(unix)]
mod scan_cli;
#[cfg(target_os = "macos")]
mod setup;
#[cfg(any(windows, test))]
mod setup_win;
#[cfg(unix)]
mod usb;
#[cfg(unix)]
mod gpu_cli;
#[cfg(unix)]
mod dra_plugin;
#[cfg(unix)]
mod stale;
#[cfg(unix)]
mod storage_cli;
#[cfg(target_os = "macos")]
mod vm_cli;
#[cfg(any(windows, test))]
mod wsl;
#[cfg(any(unix, windows))]
mod share;
#[cfg(any(target_os = "macos", all(target_os = "linux", feature = "window")))]
mod ui;
// The window's ask for a GitHub star (ui/ on the Mac and Linux, kiri-win on
// Windows), and `kiri star-prompt` on every system.
#[cfg(any(target_os = "macos", all(target_os = "linux", feature = "window"), windows))]
#[cfg_attr(windows, allow(dead_code))]
mod star;
#[allow(dead_code)]
mod weburl;
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod tools;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
mod update;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
mod update_err;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
mod version;

const USAGE_LINES: &[&str] = &[
    "usage: kiri COMMAND          docker's commands, on Kiri: kiri run, ps, exec,",
    "                             logs, stop, rm, images, pull, build, compose…",
    "       kiri start                 start Kiri after a Stop (the window's Start)",
    "       kiri engine start | stop | restart | status [--json]   start, stop, restart or inspect Kiri's engine",
    #[cfg(unix)]
    "       kiri daemon",
    #[cfg(target_os = "linux")]
    "       kiri bridge [--socket PATH]   (WSL2: the end of kiri-win.exe)",
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    "       kiri ui [--start] [--view containers|images|volumes|networks|builds]",
    #[cfg(target_os = "macos")]
    "       kiri setup [--use] [--no-agent] [--no-profiles] | kiri setup --uninstall",
    #[cfg(windows)]
    "       kiri setup [--use]         ensure Kiri's docker context and CLI plugins in ~/.docker",
    #[cfg(any(unix, windows))]
    "       kiri star-prompt off|on    whether the window asks, once, for a star on GitHub",
    #[cfg(any(unix, windows))]
    "       kiri build-with [docker|kiri|status]   which builder docker build uses",
    #[cfg(any(unix, windows))]
    "       kiri builder [use forge|buildkit | check | update]   which builder kiri build uses, and Forge updates",
    #[cfg(any(unix, windows))]
    "       kiri forge [check | update | ARGS...]   Forge (kiri-forge) updates and standalone CLI",
    "       kiri domains [set [--http N] [--https N] | reset]   the *.kiri.local routers' ports",
    "       kiri storage [status | reclaim]   storage location, disk usage, and reclaiming VM disk space",
    "       kiri proxy [status | set ... | system | off | import PATH | example]   proxy settings (proxy.json)",
    "       kiri addresses [status | set CIDR | reset]   container network address pool (addresses.json)",
    "       kiri registry [insecure|mirror] [list | add X... | remove X...]   daemon.json's insecure registries and Docker Hub mirrors",
    "       kiri scan [--json] [--history] <image>   known vulnerabilities in an image, found by Grype",
    "       kiri plugin ls | install PATH | rm | on | off | show | set | activity | check | new | NAME CMD",
    #[cfg(target_os = "macos")]
    "       kiri update [--check] [--forge] [-y|--yes]   update Kiri or Forge (with a container: docker's update)",
    #[cfg(any(target_os = "linux", windows))]
    "       kiri update --check | --forge [-y|--yes]   check for a newer Kiri or update Forge (with a container: docker's update)",
    #[cfg(any(target_os = "macos", windows))]
    "       kiri update --when-away [on|off]   after 14 days unopened, Kiri downloads the newest version as it opens (asks before restarting)",
    "       kiri doctor [--json]       whether Kiri works here, and what to run when a part doesn't",
    "       kiri diag logs [-f] [--ui|--engine|--cli] [--errors] [-n N]",
    "       kiri diag report [--out PATH] [--send]   (a file to send us, tokens taken out)",
    "       kiri PORT [NAME]           share a local port on the internet (same as kiri share PORT)",
    "       kiri share PORT|CONTAINER [--name N] [--auth USER:PASS|PASSCODE] | share login | logout | status",
    "       kiri k8s start [--use] | stop | status | delete | set [--lan on|off] [--tls-san NAME,…] [--port N] [--version TAG|default] [--k3s-arg ARG]… [--clear-k3s-args]",
    "       kiri usb [list] | attach DEVICE | detach DEVICE   USB devices for containers, beta (Mac: pass through to the VM)",
    "       kiri gpu [status | enable | disable | setup | inference | test]   GPU passthrough, Metal bridge, and Linux CDI setup",
    "       kiri machine create NAME [--distro D] | list | shell NAME | stop | delete NAME",
    #[cfg(target_os = "linux")]
    "       kiri node enable [--yes] | disable [--yes]   Kiri as a Kubernetes node's runtime (systemd hosts)",
    #[cfg(target_os = "macos")]
    "       kiri vm [status | set [--vmm auto|hvf|vz] [--shared-nat on|off] [--userspace-nat on|off] [--nested-virtualization on|off] [--fast-cores on|off]]   macOS VM settings",
    #[cfg(target_os = "macos")]
    "       kiri import [orbstack | desktop-linux] [--images] [--volumes] [--containers] [--list | [--force] [image|volume|container NAME]]",
    #[cfg(windows)]
    "       kiri import [desktop-linux] [--images] [--volumes] [--containers] [--list | [--force] [image|volume|container NAME]]",
    #[cfg(target_os = "macos")]
    "       kiri bench [--runs N] [--image IMAGE] [--network none|bridge]",
    #[cfg(target_os = "macos")]
    "       kiri boot [--console] [--pings N]",
    #[cfg(unix)]
    "       kiri raw run [--rm] [-e KEY=VALUE]... IMAGE [COMMAND...]   (its own guest, no daemon)",
    #[cfg(unix)]
    "       kiri raw pull <image> | raw images | raw rmi <image>...",
];

fn usage() -> String {
    USAGE_LINES.join("\n")
}

#[cfg(any(windows, test))]
const WINDOWS_DAEMON_ERROR: &str = "on Windows, Kiri's engine runs in WSL without `kiri daemon`: run `kiri start` or open Kiri";

const START_USAGE: &str = "usage: kiri start                 start Kiri after a Stop (the window's Start)";
#[cfg(unix)]
const DAEMON_USAGE: &str = "usage: kiri daemon";
#[cfg(unix)]
const RAW_USAGE: &str = "usage: kiri raw run [--rm] [-e KEY=VALUE]... [-u USER] [-w DIR] [--timings] IMAGE [COMMAND...]\n       kiri raw pull <image> | raw images | raw rmi <image>...";
#[cfg(any(target_os = "macos", target_os = "linux", test))]
const UI_USAGE: &str = "usage: kiri ui [--start] [--view containers|images|volumes|networks|builds]";
const STAR_PROMPT_USAGE: &str = "usage: kiri star-prompt off|on";

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn parse_ui_args(rest: &[String]) -> std::io::Result<Option<(bool, Option<String>)>> {
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
        || matches!(rest.first().map(String::as_str), Some("help"))
    {
        return Ok(None);
    }
    let mut start = false;
    let mut view = None;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--start" => start = true,
            "--view" => {
                let v = it
                    .next()
                    .filter(|s| !s.is_empty() && !s.starts_with('-'))
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, UI_USAGE))?;
                view = Some(v.clone());
            }
            _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, UI_USAGE)),
        }
    }
    Ok(Some((start, view)))
}

#[derive(Debug, PartialEq, Eq)]
enum Command<'a> {
    Help,
    Version,
    Daemon(&'a [String]),
    #[cfg(target_os = "linux")]
    Bridge(&'a [String]),
    #[cfg(target_os = "linux")]
    HostRelay(&'a [String]),
    #[cfg(target_os = "linux")]
    HostAccess(&'a [String]),
    #[cfg(target_os = "linux")]
    InstallCli(&'a [String]),
    #[cfg(unix)]
    RawHelp,
    #[cfg(unix)]
    RawInvalid,
    #[cfg(unix)]
    RawRun(&'a [String]),
    #[cfg(unix)]
    RawPull(&'a [String]),
    #[cfg(unix)]
    RawImages(&'a [String]),
    #[cfg(unix)]
    RawRmi(&'a [String]),
    #[cfg(target_os = "macos")]
    Bench(&'a [String]),
    #[cfg(target_os = "macos")]
    Boot(&'a [String]),
    #[cfg(any(target_os = "macos", windows))]
    Setup(&'a [String]),
    #[cfg(any(unix, windows))]
    Share(&'a [String]),
    Start(&'a [String]),
    #[cfg(any(unix, windows))]
    Engine(&'a [String]),
    #[cfg(any(unix, windows))]
    BuildWith(&'a [String]),
    #[cfg(unix)]
    Domains(&'a [String]),
    #[cfg(any(unix, windows))]
    Doctor(&'a [String]),
    #[cfg(unix)]
    Storage(&'a [String]),
    #[cfg(unix)]
    Proxy(&'a [String]),
    #[cfg(unix)]
    Addresses(&'a [String]),
    #[cfg(unix)]
    Registry(&'a [String]),
    #[cfg(unix)]
    Scan(&'a [String]),
    Plugin(&'a [String]),
    #[cfg(unix)]
    K8s(&'a [String]),
    #[cfg(unix)]
    Machine(&'a [String]),
    #[cfg(any(unix, windows))]
    Node(&'a [String]),
    #[cfg(any(unix, windows))]
    Keeper(&'a [String]),
    #[cfg(unix)]
    Usb(&'a [String]),
    #[cfg(unix)]
    Gpu(&'a [String]),
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    Import(&'a [String]),
    #[cfg(target_os = "macos")]
    Vm(&'a [String]),
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    Update(&'a [String]),
    #[cfg(unix)]
    Diag(&'a [String]),
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    Ui(&'a [String]),
    #[cfg(any(unix, windows))]
    Build(&'a [String]),
    #[cfg(any(unix, windows))]
    Builder(&'a [String]),
    #[cfg(any(unix, windows))]
    Forge(&'a [String]),
    #[cfg(any(unix, windows))]
    Docker(&'a [String]),
    #[cfg(windows)]
    Wsl(&'a [String]),
    /// `kiri star-prompt off|on`: whether the window may ask for a star.
    StarPrompt(bool),
    StarPromptInvalid,
}

impl<'a> Command<'a> {
    fn parse(args: &'a [String]) -> Option<Command<'a>> {
        match args.first().map(String::as_str) {
            Some("-h" | "--help" | "help") => Some(Command::Help),
            Some("--version" | "-V" | "-v") if args.len() == 1 => Some(Command::Version),
            Some("daemon") => Some(Command::Daemon(&args[1..])),
            #[cfg(target_os = "linux")]
            Some("bridge") => Some(Command::Bridge(&args[1..])),
            #[cfg(target_os = "linux")]
            Some("hostrelay") => Some(Command::HostRelay(&args[1..])),
            #[cfg(target_os = "linux")]
            Some("host-access") => Some(Command::HostAccess(&args[1..])),
            #[cfg(target_os = "linux")]
            Some("install-cli") => Some(Command::InstallCli(&args[1..])),
            #[cfg(unix)]
            Some("raw") => match args.get(1).map(String::as_str) {
                Some("run") => Some(Command::RawRun(&args[2..])),
                Some("pull") => Some(Command::RawPull(&args[2..])),
                Some("images") => Some(Command::RawImages(&args[2..])),
                Some("rmi") => Some(Command::RawRmi(&args[2..])),
                Some("-h" | "--help" | "help") => Some(Command::RawHelp),
                _ => Some(Command::RawInvalid),
            },
            #[cfg(target_os = "macos")]
            Some("bench") => Some(Command::Bench(&args[1..])),
            #[cfg(target_os = "macos")]
            Some("boot") => Some(Command::Boot(&args[1..])),
            #[cfg(any(target_os = "macos", windows))]
            Some("setup") => Some(Command::Setup(&args[1..])),
            #[cfg(any(unix, windows))]
            Some("share") => Some(Command::Share(&args[1..])),
            // `kiri 3000`: share a port straight away.
            #[cfg(any(unix, windows))]
            Some(a) if share::is_shorthand(a) => Some(Command::Share(args)),
            // Bare (or `-h`/`--help`): the window's Start (`kiri start NAME` is docker's start).
            #[cfg(unix)]
            Some("start") if args[1..].iter().all(|a| matches!(a.as_str(), "-h" | "--help")) => Some(Command::Start(&args[1..])),
            // On Windows, by the `kiri` in WSL, once kiri-start has the daemon up.
            #[cfg(windows)]
            Some("start") if args[1..].iter().all(|a| matches!(a.as_str(), "-h" | "--help")) => Some(Command::Start(args)),
            #[cfg(any(unix, windows))]
            Some("engine") => Some(Command::Engine(&args[1..])),
            #[cfg(any(unix, windows))]
            Some("build-with") => Some(Command::BuildWith(&args[1..])),
            #[cfg(unix)]
            Some("domains") => Some(Command::Domains(&args[1..])),
            #[cfg(any(unix, windows))]
            Some("doctor") => Some(Command::Doctor(&args[1..])),
            #[cfg(unix)]
            Some("storage") => Some(Command::Storage(&args[1..])),
            #[cfg(unix)]
            Some("proxy") => Some(Command::Proxy(&args[1..])),
            #[cfg(unix)]
            Some("addresses") => Some(Command::Addresses(&args[1..])),
            #[cfg(unix)]
            Some("registry") => Some(Command::Registry(&args[1..])),
            #[cfg(unix)]
            Some("scan") => Some(Command::Scan(&args[1..])),
            Some("plugin") => Some(Command::Plugin(&args[1..])),
            #[cfg(unix)]
            Some("k8s") => Some(Command::K8s(&args[1..])),
            #[cfg(unix)]
            Some("machine") => Some(Command::Machine(&args[1..])),
            #[cfg(any(unix, windows))]
            Some("node") => Some(Command::Node(&args[1..])),
            #[cfg(any(unix, windows))]
            Some("keeper") => Some(Command::Keeper(&args[1..])),
            #[cfg(unix)]
            Some("usb") => Some(Command::Usb(&args[1..])),
            #[cfg(unix)]
            Some("gpu") => Some(Command::Gpu(&args[1..])),
            #[cfg(any(target_os = "macos", target_os = "linux", windows))]
            Some("import") => Some(Command::Import(&args[1..])),
            #[cfg(target_os = "macos")]
            Some("vm") => Some(Command::Vm(&args[1..])),
            #[cfg(any(target_os = "macos", target_os = "linux", windows))]
            Some("update") if !docker::is_container_update(&args[1..]) => Some(Command::Update(&args[1..])),
            #[cfg(unix)]
            Some("diag") => Some(Command::Diag(&args[1..])),
            Some("star-prompt") => match (args.get(1).map(String::as_str), args.len()) {
                (Some("off"), 2) => Some(Command::StarPrompt(false)),
                (Some("on"), 2) => Some(Command::StarPrompt(true)),
                _ => Some(Command::StarPromptInvalid),
            },
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            Some("ui") => Some(Command::Ui(args)),
            // The native builder first, BuildKit for what it does not cover.
            #[cfg(any(unix, windows))]
            Some("build") => Some(Command::Build(args)),
            // `kiri builder`, `kiri builder use forge|buildkit`, `kiri builder check|update`;
            // any other `kiri builder ...` is docker's, below.
            #[cfg(any(unix, windows))]
            Some("builder") if builderswitch::parse(&args[1..]).is_some() => Some(Command::Builder(&args[1..])),
            #[cfg(any(unix, windows))]
            Some("forge") => Some(Command::Forge(&args[1..])),
            #[cfg(any(unix, windows))]
            Some(c) if docker::handles(c) => Some(Command::Docker(args)),
            // Windows: the engine's commands, by the `kiri` in WSL.
            #[cfg(windows)]
            Some(c) if wsl::COMMANDS.contains(&c) => Some(Command::Wsl(args)),
            _ => None,
        }
    }
}

fn forge_multicall_name(argv0: Option<&str>) -> Option<&'static str> {
    let raw = argv0.filter(|s| !s.is_empty())?;
    let file = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let stem = file.strip_suffix(".exe").or_else(|| file.strip_suffix(".EXE")).unwrap_or(file);
    if stem.eq_ignore_ascii_case("kfg") {
        Some("kfg")
    } else if stem.eq_ignore_ascii_case("kiri-forge") {
        Some("kiri-forge")
    } else {
        None
    }
}

fn exit_cli(result: std::io::Result<()>, cmd_label: Option<&str>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            #[cfg(unix)]
            if !e.to_string().starts_with("usage:") {
                let sanitized = cmd_label.map_or("open", |a| {
                    if a.len() <= 20 && a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                        a
                    } else {
                        ""
                    }
                });
                diag::warn!("command failed", command = sanitized, error = e);
            }
            #[cfg(not(unix))]
            let _ = cmd_label;
            eprintln!("kiri: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().collect();
    flavor::init();
    #[cfg(any(target_os = "macos", windows))]
    if credhelper::active_multicall_name(raw_args.first().map(String::as_str)).is_some() {
        let helper_args = raw_args.get(1..).unwrap_or(&[]);
        return credhelper::run_cli(helper_args);
    }
    if let Some(prog) = forge_multicall_name(raw_args.first().map(String::as_str)) {
        let forge_args = raw_args.get(1..).unwrap_or(&[]);
        #[cfg(unix)]
        {
            let quiet_meta = forge_args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
                || matches!(
                    forge_args.first().map(String::as_str),
                    Some("help" | "version" | "-V" | "--version" | "__kiri-sandbox" | "__run-step" | "__kiri_plan_dockerfile")
                );
            if !quiet_meta {
                diag::init(diag::Part::Cli);
            }
            return exit_cli(builderswitch::run_forge_as(forge_args, Some(prog)), Some("forge"));
        }
        #[cfg(windows)]
        return exit_cli(builderswitch::run_forge_windows_as(forge_args, Some(prog)), Some("forge"));
    }
    let args = raw_args.get(1..).unwrap_or(&[]);
    let parsed = Command::parse(args);
    match parsed {
        Some(Command::Help) => {
            println!("{}", usage());
            return ExitCode::SUCCESS;
        }
        Some(Command::Version) => {
            println!("kiri {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    // Which process this is, for its log and crash reports.
    #[cfg(unix)]
    {
        let asking_help = args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
            || matches!(args.get(1).map(String::as_str), Some("help"));
        #[cfg(all(target_os = "linux", feature = "window"))]
        if !asking_help && matches!(args.first().map(String::as_str), Some("ui")) {
            fontconfig::reexec_if_bypassed(&raw_args);
        }
        diag::init(match args.first().map(String::as_str) {
            Some("daemon") if !asking_help && args.len() == 1 => diag::Part::Daemon,
            // Only a build with the window: elsewhere `kiri ui` is a plain
            // command whose message must reach the terminal, not the log's pipe.
            #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "window")))]
            Some("ui") if !asking_help => diag::Part::Ui,
            #[cfg(target_os = "macos")]
            None if setup::launched_from_app() => diag::Part::Ui,
            _ => diag::Part::Cli,
        });
    }
    let result: std::io::Result<()> = match parsed {
        Some(Command::Help | Command::Version) => unreachable!(),
        #[cfg(unix)]
        Some(Command::Daemon(rest)) => {
            if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
                || matches!(rest.first().map(String::as_str), Some("help"))
            {
                println!("{DAEMON_USAGE}");
                Ok(())
            } else if !rest.is_empty() {
                Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, DAEMON_USAGE))
            } else {
                daemon::run(rest)
            }
        }
        #[cfg(windows)]
        Some(Command::Daemon(rest)) => {
            if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
                || matches!(rest.first().map(String::as_str), Some("help"))
            {
                println!("{START_USAGE}");
                Ok(())
            } else {
                Err(std::io::Error::other(WINDOWS_DAEMON_ERROR))
            }
        }
        #[cfg(target_os = "linux")]
        Some(Command::Bridge(rest)) => bridge::run(rest),
        #[cfg(target_os = "linux")]
        Some(Command::HostRelay(rest)) => {
            const HOSTRELAY_USAGE: &str = "usage: kiri hostrelay";
            if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
                || matches!(rest.first().map(String::as_str), Some("help"))
            {
                println!("{HOSTRELAY_USAGE}");
                Ok(())
            } else if !rest.is_empty() {
                Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, HOSTRELAY_USAGE))
            } else {
                hostrelay::run()
            }
        }
        // Linux hosts: what the window's onboarding needs root for (through pkexec).
        #[cfg(target_os = "linux")]
        Some(Command::HostAccess(rest)) => match hostaccess::run(rest) {
            Ok(code) => return ExitCode::from(code),
            Err(e) => Err(e),
        },
        #[cfg(target_os = "linux")]
        Some(Command::InstallCli(rest)) => tools::run_install_cli(rest),
        #[cfg(unix)]
        Some(Command::RawHelp) => {
            println!("{RAW_USAGE}");
            Ok(())
        }
        #[cfg(unix)]
        Some(Command::RawInvalid) => Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, RAW_USAGE)),
        #[cfg(unix)]
        Some(Command::RawRun(rest)) => run::run(rest),
        #[cfg(unix)]
        Some(Command::RawPull(rest)) => images::pull(rest),
        #[cfg(unix)]
        Some(Command::RawImages(rest)) => images::list(rest),
        #[cfg(unix)]
        Some(Command::RawRmi(rest)) => images::remove(rest),
        #[cfg(target_os = "macos")]
        Some(Command::Bench(rest)) => bench::run(rest),
        #[cfg(target_os = "macos")]
        Some(Command::Boot(rest)) => boot::run(rest),
        #[cfg(target_os = "macos")]
        Some(Command::Setup(rest)) => setup::run(rest),
        #[cfg(windows)]
        Some(Command::Setup(rest)) => setup_win::run(rest),
        #[cfg(any(unix, windows))]
        // A plugin's way to share (`kiri share web --FLAG`), or Kiri Share.
        Some(Command::Share(rest)) => {
            #[cfg(unix)]
            daemon::raise_open_files();
            plugins::share_cli::run_if_plugin(rest).unwrap_or_else(|| share::run(rest).map(|()| plugins::share_cli::help(rest)))
        }
        #[cfg(unix)]
        Some(Command::Start(rest)) => {
            if !rest.is_empty() {
                println!("{START_USAGE}");
                Ok(())
            } else {
                engine_cli::start_legacy()
            }
        }
        #[cfg(windows)]
        Some(Command::Start(all)) => wsl::run(all),
        #[cfg(any(unix, windows))]
        Some(Command::Engine(rest)) => engine_cli::run(rest),
        #[cfg(any(unix, windows))]
        Some(Command::BuildWith(rest)) => buildwith::cli(rest),
        #[cfg(unix)]
        Some(Command::Domains(rest)) => domains_cli::run(rest),
        #[cfg(any(unix, windows))]
        Some(Command::Doctor(rest)) => doctor::run(rest),
        #[cfg(unix)]
        Some(Command::Storage(rest)) => storage_cli::run(rest),
        #[cfg(unix)]
        Some(Command::Proxy(rest)) => proxy_cli::run(rest),
        #[cfg(unix)]
        Some(Command::Addresses(rest)) => addresses_cli::run(rest),
        #[cfg(unix)]
        Some(Command::Registry(rest)) => registry_cli::run(rest),
        #[cfg(unix)]
        Some(Command::Scan(rest)) => scan_cli::run(rest),
        Some(Command::Plugin(rest)) => std::process::exit(plugins::cli::run(rest)),
        #[cfg(unix)]
        Some(Command::K8s(rest)) => k8s::run(rest),
        #[cfg(unix)]
        Some(Command::Machine(rest)) => machine::run(rest),
        #[cfg(any(unix, windows))]
        Some(Command::Node(rest)) => node::run(rest),
        #[cfg(any(unix, windows))]
        Some(Command::Keeper(rest)) => keeper_cli::run(rest),
        #[cfg(unix)]
        Some(Command::Usb(rest)) => usb::run(rest),
        #[cfg(unix)]
        Some(Command::Gpu(rest)) => gpu_cli::run(rest),
        #[cfg(any(target_os = "macos", windows))]
        Some(Command::Import(rest)) => import::run(rest),
        #[cfg(target_os = "linux")]
        Some(Command::Import(rest)) => linux_import(rest),
        #[cfg(target_os = "macos")]
        Some(Command::Vm(rest)) => vm_cli::run(rest),
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        Some(Command::Update(rest)) => update::run(rest),
        #[cfg(unix)]
        Some(Command::Diag(rest)) => diag::run(rest),
        #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "window")))]
        Some(Command::Ui(all)) => match parse_ui_args(&all[1..]) {
            Ok(None) => {
                println!("{UI_USAGE}");
                Ok(())
            }
            Ok(Some((start, view))) => {
                #[cfg(unix)]
                daemon::raise_open_files();
                ui::run(start, view)
            }
            Err(e) => Err(e),
        },
        Some(Command::StarPromptInvalid) if args.iter().skip(1).any(|a| matches!(a.as_str(), "-h" | "--help" | "help")) => {
            println!("{STAR_PROMPT_USAGE}");
            Ok(())
        }
        Some(Command::StarPromptInvalid) => Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, STAR_PROMPT_USAGE)),
        #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "window"), windows))]
        Some(Command::StarPrompt(on)) => star_prompt(on),
        // The static engine has no window, so no ask: the package's window says so, or that there is none.
        #[cfg(all(target_os = "linux", not(feature = "window")))]
        Some(Command::StarPrompt(_)) => window(args),
        // The static engine has no window: the package's own build of it.
        #[cfg(all(target_os = "linux", not(feature = "window")))]
        Some(Command::Ui(all)) => match parse_ui_args(&all[1..]) {
            Ok(None) => {
                println!("{UI_USAGE}");
                Ok(())
            }
            Ok(Some(_)) => window(all),
            Err(e) => Err(e),
        },
        // The native builder first, BuildKit for what it does not cover.
        #[cfg(unix)]
        Some(Command::Build(all)) => {
            engine_version_check();
            kiribuild::run(all)
        }
        // `kiri builder`, `kiri builder use forge|buildkit`, `kiri builder check|update`;
        // any other `kiri builder ...` is docker's, below.
        #[cfg(unix)]
        Some(Command::Builder(rest)) => builderswitch::run(rest),
        #[cfg(unix)]
        Some(Command::Forge(rest)) => builderswitch::run_forge(rest),
        #[cfg(windows)]
        Some(Command::Build(all)) => builderswitch::build_windows(all),
        #[cfg(windows)]
        Some(Command::Builder(rest)) => builderswitch::run_windows(rest),
        #[cfg(windows)]
        Some(Command::Forge(rest)) => builderswitch::run_forge_windows(rest),
        #[cfg(any(unix, windows))]
        Some(Command::Docker(all)) => {
            engine_version_check();
            docker::run(all)
        }
        #[cfg(windows)]
        Some(Command::Wsl(all)) => wsl::run(all),
        // Opening Kiri.app: set up on first launch, then the window.
        #[cfg(target_os = "macos")]
        None if args.is_empty() && setup::launched_from_app() => {
            daemon::raise_open_files();
            setup::first_launch();
            ui::run(true, None)
        }
        None => {
            eprintln!("{}", usage());
            return ExitCode::FAILURE;
        }
    };
    exit_cli(result, args.first().map(String::as_str))
}

#[cfg(any(target_os = "linux", test))]
const LINUX_IMPORT_ERROR: &str = "`kiri import` is currently available on macOS and Windows. On Linux, transfer images with `docker --context <source> save IMAGE | kiri load` (volumes and containers must be migrated separately; for rootfs tarballs, use `kiri image import`).";

#[cfg(any(target_os = "linux", test))]
fn linux_import(args: &[String]) -> std::io::Result<()> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help" | "help")) {
        println!("{LINUX_IMPORT_ERROR}");
        return Ok(());
    }
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, LINUX_IMPORT_ERROR))
}

/// Where the `kiri` package puts the window: the same command built with
/// GTK and WebKitGTK (packaging/linux/build.sh).
#[cfg(any(all(target_os = "linux", not(feature = "window")), test))]
const WINDOW: &str = "/usr/lib/kiri/kiri-window";

#[cfg(any(all(target_os = "linux", not(feature = "window")), test))]
fn window_binary(appdir: Option<&std::path::Path>) -> std::path::PathBuf {
    if let Some(dir) = appdir {
        let bundled = dir.join("usr/bin/kiri-window");
        if bundled.exists() {
            return bundled;
        }
    }
    std::path::PathBuf::from(WINDOW)
}

/// Parses `LD_TRACE_LOADED_OBJECTS=1` stdout for dynamic libraries reported as
/// `=> not found`, trimming whitespace and deduplicating in first-seen order.
#[cfg(any(all(target_os = "linux", not(feature = "window")), test))]
fn missing_shared_libs(trace: &str) -> Vec<String> {
    let mut missing = Vec::new();
    for line in trace.lines() {
        let Some((name, rhs)) = line.trim().split_once("=>") else {
            continue;
        };
        if rhs.trim() == "not found" {
            let name = name.trim();
            if !name.is_empty() && !missing.iter().any(|m| m == name) {
                missing.push(name.to_owned());
            }
        }
    }
    missing
}

#[cfg(any(all(target_os = "linux", not(feature = "window")), test))]
fn missing_window_binary_message() -> &'static str {
    "Kiri's desktop window is not installed. Install the optional kiri-ui package \
     (sudo apt install kiri-ui or sudo dnf install kiri-ui, or re-run install.sh \
     with KIRI_UI=1; currently available for x86-64, or build packaging/arch/PKGBUILD on Arch), \
     or use Kiri from the terminal"
}

#[cfg(any(all(target_os = "linux", not(feature = "window")), test))]
fn missing_window_libs_message(missing: &[String]) -> String {
    format!(
        "Kiri's window needs GTK 3 and WebKitGTK 4.1 (missing: {}). \
         Install libgtk-3-0 and libwebkit2gtk-4.1-0 (Debian/Ubuntu) or \
         gtk3 and webkit2gtk4.1 (Fedora, or EPEL on RHEL/Rocky), or use Kiri from the terminal",
        missing.join(", ")
    )
}

/// `kiri star-prompt off|on`: kept in the window's settings (ui.json),
/// as its Dismiss keeps it. Off never asks; on asks again once Kiri has been
/// used enough (star.rs).
#[cfg(any(target_os = "macos", all(target_os = "linux", feature = "window"), windows))]
fn star_prompt(on: bool) -> std::io::Result<()> {
    #[cfg(windows)]
    let path = std::env::var_os("LOCALAPPDATA").map(|d| std::path::PathBuf::from(d).join("Kiri").join("ui.json"));
    #[cfg(not(windows))]
    let path = ui::prefs_file();
    let path = path.ok_or_else(|| std::io::Error::other("no folder for Kiri's settings"))?;
    star::set_asked(&path, !on).map_err(|e| std::io::Error::other(format!("could not save {}: {e}", path.display())))?;
    println!("{}", if on { "Kiri may ask for a star on GitHub once, after some use." } else { "Kiri won't ask for a star on GitHub." });
    Ok(())
}

/// `kiri ui` on Linux: runs the package's window, or says why there is none.
#[cfg(all(target_os = "linux", not(feature = "window")))]
fn window(args: &[String]) -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;
    let bin = window_binary(hostaccess::appdir().as_deref());
    if !bin.exists() {
        return Err(std::io::Error::other(missing_window_binary_message()));
    }
    if let Ok(out) = std::process::Command::new(&bin)
        .env("LD_TRACE_LOADED_OBJECTS", "1")
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .output()
    {
        let missing = missing_shared_libs(&String::from_utf8_lossy(&out.stdout));
        if !missing.is_empty() {
            return Err(std::io::Error::other(missing_window_libs_message(&missing)));
        }
    }
    let mut cmd = std::process::Command::new(&bin);
    cmd.args(args);
    fontconfig::apply_if_bypassed(&mut cmd);
    // exec returns only when it failed.
    Err(cmd.exec())
}

#[cfg(not(unix))]
fn engine_version_check() {}

/// Before a docker command: when the engine runs another version than this
/// `kiri`, say so (on stderr, so output stays clean). Either an update whose
/// engine restart was put off, or another `kiri` earlier on PATH.
#[cfg(unix)]
fn engine_version_check() {
    let me = env!("CARGO_PKG_VERSION");
    if me == "0.0.0" || !client::alive() {
        return;
    }
    let Some(engine) = client::request("GET", "/version", None).ok().filter(|r| r.ok()).and_then(|r| client::kiri_version(&r.json()).map(str::to_owned)) else { return };
    if engine != me && engine != "0.0.0" {
        let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "kiri".into());
        eprintln!("kiri: this kiri ({exe}) is {me}, but the engine runs {engine}. Restart the engine to use one version (Kiri → Restart engine), or remove the older kiri.");
    }
}

#[cfg(test)]
mod tests {
    use super::{Command, usage};

    fn parse(words: &[&str]) -> Option<Vec<String>> {
        let args: Vec<String> = words.iter().map(|s| (*s).to_owned()).collect();
        Command::parse(&args)?;
        Some(args)
    }

    fn advertised_subcommands(help: &str) -> Vec<&str> {
        help.lines()
            .filter_map(|line| line.strip_prefix("usage: ").unwrap_or(line).trim_start().strip_prefix("kiri "))
            .filter_map(|rest| rest.split_whitespace().next())
            .collect()
    }

    #[test]
    fn usage_lists_scan_command() {
        let help = usage();
        assert!(help.contains("kiri scan [--json] [--history] <image>"));
        assert!(!help.ends_with('\n'));
    }

    #[test]
    fn usage_lists_only_commands_for_this_os() {
        let help = usage();
        let cmds = advertised_subcommands(&help);
        for common in ["COMMAND", "start", "engine", "doctor", "domains", "storage", "proxy", "addresses", "registry", "scan", "diag", "PORT", "share", "k8s", "usb", "machine"] {
            assert!(cmds.contains(&common), "help missing `{common}`:\n{help}");
        }
        assert!(help.contains("kiri storage [status | reclaim]"), "help missing `kiri storage`:\n{help}");
        #[cfg(unix)]
        {
            for unix_cmd in ["daemon", "ui", "build-with", "update", "raw"] {
                assert!(cmds.contains(&unix_cmd), "unix help missing `{unix_cmd}`:\n{help}");
            }
            assert!(
                help.contains("kiri ui [--start] [--view containers|images|volumes|networks|builds]"),
                "unix help missing `kiri ui` views (including builds):\n{help}"
            );
        }
        #[cfg(target_os = "macos")]
        {
            for mac_cmd in ["setup", "update", "vm", "import", "bench", "boot"] {
                assert!(cmds.contains(&mac_cmd), "macOS help missing `{mac_cmd}`:\n{help}");
            }
            assert!(
                help.contains("kiri setup [--use] [--no-agent] [--no-profiles] | kiri setup --uninstall"),
                "macOS help missing `kiri setup` flags:\n{help}"
            );
            assert!(help.contains("kiri update [--check]"), "macOS help missing `kiri update [--check]`:\n{help}");
            assert!(help.contains("kiri update --when-away [on|off]"), "macOS help missing `kiri update --when-away`:\n{help}");
            assert!(!cmds.contains(&"bridge"), "macOS help must not list Linux-only `bridge`:\n{help}");
        }
        #[cfg(target_os = "linux")]
        {
            assert!(cmds.contains(&"bridge"), "Linux help missing `bridge`:\n{help}");
            assert!(cmds.contains(&"update"), "Linux help missing `update`:\n{help}");
            assert!(help.contains("kiri update --check"), "Linux help missing `kiri update --check`:\n{help}");
            assert!(!help.contains("kiri update [--check]"), "Linux help must not list macOS `kiri update [--check]`:\n{help}");
            assert!(!help.contains("--when-away"), "Linux's package manager updates Kiri: no `--when-away`:\n{help}");
            for mac_cmd in ["setup", "vm", "import", "bench", "boot"] {
                assert!(!cmds.contains(&mac_cmd), "Linux help must not list macOS-only `{mac_cmd}`:\n{help}");
            }
        }
        #[cfg(windows)]
        {
            for win_cmd in ["setup", "build-with", "forge", "import", "update"] {
                assert!(cmds.contains(&win_cmd), "Windows help missing `{win_cmd}`:\n{help}");
            }
            assert!(help.contains("kiri update --check"), "Windows help missing `kiri update --check`:\n{help}");
            assert!(!help.contains("kiri update [--check]"), "Windows help must not list macOS `kiri update [--check]`:\n{help}");
            assert!(help.contains("kiri update --when-away [on|off]"), "Windows help missing `kiri update --when-away`:\n{help}");
            assert!(
                help.contains("kiri import [desktop-linux] [--images] [--volumes] [--containers]"),
                "Windows help missing `kiri import [desktop-linux] [--images] [--volumes] [--containers]`:\n{help}"
            );
            for unix_or_mac in ["daemon", "bridge", "ui", "vm", "bench", "boot", "raw"] {
                assert!(!cmds.contains(&unix_or_mac), "Windows help must not list `{unix_or_mac}`:\n{help}");
            }
        }
    }

    #[test]
    fn every_advertised_command_dispatches_in_main() {
        let help = usage();
        let mut count = 0;
        for line in help.lines() {
            let Some(rest) = line.strip_prefix("usage: ").unwrap_or(line).trim_start().strip_prefix("kiri ") else {
                continue;
            };
            let mut words = rest.split_whitespace();
            let subcmd = words.next().expect("subcommand after `kiri `");
            count += 1;
            match subcmd {
                "COMMAND" => {
                    let args = ["run".to_owned()];
                    assert!(matches!(Command::parse(&args), Some(Command::Docker(_))));
                }
                "PORT" => {
                    let args = ["3000".to_owned()];
                    assert!(matches!(Command::parse(&args), Some(Command::Share(_))));
                }
                "raw" => {
                    for part in rest.split('|') {
                        let mut p = part.split_whitespace();
                        if p.next() == Some("raw") {
                            let verb = p.next().expect("verb after `raw`");
                            let args = ["raw".to_owned(), verb.to_owned()];
                            let parsed = Command::parse(&args);
                            assert!(
                                parsed.is_some() && !matches!(parsed, Some(Command::Docker(_))),
                                "`kiri raw {verb}` advertised in usage has no dispatch arm in main"
                            );
                        }
                    }
                }
                other => {
                    let args = [other.to_owned()];
                    let parsed = Command::parse(&args);
                    assert!(
                        parsed.is_some() && !matches!(parsed, Some(Command::Docker(_))),
                        "`kiri {other}` advertised in usage has no dispatch arm in main"
                    );
                }
            }
        }
        assert!(count > 0);
        for h in ["--help", "-h", "help"] {
            assert_eq!(Command::parse(&[h.to_owned()]), Some(Command::Help), "{h}");
        }
        for v in ["--version", "-V", "-v"] {
            assert_eq!(Command::parse(&[v.to_owned()]), Some(Command::Version), "{v}");
        }
        // `kiri version` (without leading dash) remains Docker's `version` passthrough.
        assert!(matches!(Command::parse(&["version".to_owned()]), Some(Command::Docker(_))));
        // `kiri start --help` / `-h` dispatches to Kiri's Start, while `kiri start web --help` stays Docker's.
        assert!(matches!(Command::parse(&["start".to_owned(), "--help".to_owned()]), Some(Command::Start(_))));
        assert!(matches!(Command::parse(&["start".to_owned(), "-h".to_owned()]), Some(Command::Start(_))));
        assert!(matches!(Command::parse(&["engine".to_owned(), "status".to_owned()]), Some(Command::Engine(_))));
        assert!(matches!(Command::parse(&["engine".to_owned(), "--help".to_owned()]), Some(Command::Engine(_))));
        assert!(matches!(Command::parse(&["start".to_owned(), "web".to_owned(), "--help".to_owned()]), Some(Command::Docker(_))));
        assert!(matches!(Command::parse(&["run".to_owned(), "alpine".to_owned(), "--help".to_owned()]), Some(Command::Docker(_))));
        assert!(matches!(Command::parse(&["ps".to_owned(), "--help".to_owned()]), Some(Command::Docker(_))));

        #[cfg(unix)]
        {
            assert_eq!(Command::parse(&["raw".to_owned(), "--help".to_owned()]), Some(Command::RawHelp));
            assert_eq!(Command::parse(&["raw".to_owned(), "-h".to_owned()]), Some(Command::RawHelp));
            assert_eq!(Command::parse(&["raw".to_owned()]), Some(Command::RawInvalid));
        }

        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        for args in [
            vec!["update".to_owned()],
            vec!["update".to_owned(), "--check".to_owned()],
            vec!["update".to_owned(), "--help".to_owned()],
            vec!["update".to_owned(), "-h".to_owned()],
            vec!["update".to_owned(), "--when-away".to_owned()],
            vec!["update".to_owned(), "--when-away".to_owned(), "off".to_owned()],
        ] {
            assert!(matches!(Command::parse(&args), Some(Command::Update(_))), "expected Command::Update for {args:?}");
        }
        let container_update = ["update".to_owned(), "--memory".to_owned(), "256m".to_owned(), "web".to_owned()];
        assert!(matches!(Command::parse(&container_update), Some(Command::Docker(_))));
        #[cfg(target_os = "macos")]
        assert!(parse(&["bridge"]).is_none());
        #[cfg(target_os = "linux")]
        {
            for mac_cmd in ["setup", "vm", "bench", "boot"] {
                assert!(parse(&[mac_cmd]).is_none(), "`kiri {mac_cmd}` should not dispatch on Linux");
            }
            let import_args = ["import".to_owned(), "desktop-linux".to_owned(), "--list".to_owned()];
            assert!(matches!(Command::parse(&import_args), Some(Command::Import(_))));
        }
        assert!(matches!(Command::parse(&["image".to_owned(), "import".to_owned()]), Some(Command::Docker(_))));
        assert!(super::linux_import(&["--help".to_owned()]).is_ok());
        let err = super::linux_import(&["desktop-linux".to_owned(), "--list".to_owned()]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("save IMAGE | kiri load"), "{err}");
        assert!(err.to_string().contains("kiri image import"), "{err}");
        #[cfg(windows)]
        {
            for unix_cmd in ["bridge", "ui", "vm", "bench", "boot", "raw"] {
                assert!(parse(&[unix_cmd]).is_none(), "`kiri {unix_cmd}` should not dispatch on Windows");
            }
            for win_cmd in ["setup", "build-with", "forge", "import", "update"] {
                assert!(parse(&[win_cmd]).is_some(), "`kiri {win_cmd}` must dispatch on Windows");
            }
            let daemon_args = ["daemon".to_owned()];
            assert_eq!(Command::parse(&daemon_args), Some(Command::Daemon(&[])));
        }
        assert_eq!(
            super::WINDOWS_DAEMON_ERROR,
            "on Windows, Kiri's engine runs in WSL without `kiri daemon`: run `kiri start` or open Kiri"
        );
    }

    #[test]
    fn parse_ui_args_handles_help_views_and_invalid_flags() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
        assert_eq!(super::parse_ui_args(&s(&["--help"])).unwrap(), None);
        assert_eq!(super::parse_ui_args(&s(&["-h"])).unwrap(), None);
        assert_eq!(super::parse_ui_args(&s(&["--start", "--help"])).unwrap(), None);
        assert_eq!(super::parse_ui_args(&s(&[])).unwrap(), Some((false, None)));
        assert_eq!(
            super::parse_ui_args(&s(&["--start", "--view", "containers"])).unwrap(),
            Some((true, Some("containers".into())))
        );
        assert!(super::parse_ui_args(&s(&["--view"])).is_err());
        assert!(super::parse_ui_args(&s(&["--bogus"])).is_err());
    }

    /// `kiri star-prompt off|on`, on every system (Windows too, where the
    /// window is kiri-win and `kiri ui` is not a command).
    #[test]
    fn star_prompt_switch_parses_on_every_system() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
        assert_eq!(super::Command::parse(&s(&["star-prompt", "off"])), Some(super::Command::StarPrompt(false)));
        assert_eq!(super::Command::parse(&s(&["star-prompt", "on"])), Some(super::Command::StarPrompt(true)));
        for bad in [&["star-prompt"][..], &["star-prompt", "maybe"], &["star-prompt", "off", "--start"], &["star-prompt", "--help"]] {
            assert_eq!(super::Command::parse(&s(bad)), Some(super::Command::StarPromptInvalid), "{bad:?}");
        }
        // Listed on every system: Windows' help names no `ui`, and this isn't one.
        assert!(super::usage().contains("kiri star-prompt off|on"));
        assert!(!super::usage().contains("--star-prompt"));
    }

    #[test]
    fn cli_help_and_version_exit_zero_on_stdout_without_side_effects() {
        let Some(bin) = option_env!("CARGO_BIN_EXE_kiri").map(std::path::PathBuf::from).or_else(|| {
            // In `cargo test --bin kiri`, the `kiri` binary sits in the parent of `deps/`.
            let test_exe = std::env::current_exe().ok()?;
            let dir = test_exe.parent()?.parent()?;
            let name = if cfg!(windows) { "kiri.exe" } else { "kiri" };
            Some(dir.join(name)).filter(|p| p.is_file())
        }) else {
            return;
        };
        let run_kiri = |args: &[&str]| {
            std::process::Command::new(&bin)
                .args(args)
                .env("KIRI_SOCKET", "/nonexistent/kiri-test.sock")
                .output()
                .expect("spawn kiri")
        };

        // Bare `kiri` prints usage to stderr and exits 1.
        let bare = run_kiri(&[]);
        assert!(!bare.status.success());
        assert!(bare.stdout.is_empty());
        assert!(String::from_utf8_lossy(&bare.stderr).starts_with("usage: kiri COMMAND"));

        // Top-level help flags print usage to stdout and exit 0.
        for flag in ["--help", "-h", "help"] {
            let out = run_kiri(&[flag]);
            assert!(out.status.success(), "`kiri {flag}` failed: {:?}", String::from_utf8_lossy(&out.stderr));
            assert!(out.stderr.is_empty(), "`kiri {flag}` wrote stderr: {:?}", String::from_utf8_lossy(&out.stderr));
            assert_eq!(String::from_utf8_lossy(&out.stdout).trim_end(), usage());
        }

        // Top-level version flags print `kiri <version>` to stdout and exit 0.
        for flag in ["--version", "-V", "-v"] {
            let out = run_kiri(&[flag]);
            assert!(out.status.success(), "`kiri {flag}` failed");
            assert!(out.stderr.is_empty());
            assert_eq!(String::from_utf8_lossy(&out.stdout), format!("kiri {}\n", env!("CARGO_PKG_VERSION")));
        }

        // Every Kiri subcommand prints usage to stdout and exits 0 on `--help` and `-h` with zero side effects.
        let mut subcommands: Vec<&[&str]> = vec![
            &["daemon"],
            &["start"],
            &["share"],
            &["3000"],
            &["build-with"],
            &["domains"],
            &["doctor"],
            &["storage"],
            &["storage", "reclaim"],
            &["proxy"],
            &["proxy", "set"],
            &["addresses"],
            &["addresses", "set"],
            &["registry"],
            &["registry", "insecure"],
            &["scan"],
            &["k8s"],
            &["k8s", "set"],
            &["machine"],
            &["machine", "create"],
            &["machine", "shell"],
            &["usb"],
            &["usb", "attach"],
            &["gpu"],
            &["diag"],
            &["diag", "logs"],
            &["diag", "report"],
        ];
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        subcommands.push(&["update"]);
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            subcommands.push(&["ui"]);
        }
        #[cfg(any(unix, windows))]
        {
            subcommands.extend([&["builder"][..], &["forge"]]);
        }
        #[cfg(unix)]
        {
            subcommands.extend([
                &["raw"][..],
                &["raw", "run"],
                &["raw", "pull"],
                &["raw", "images"],
                &["raw", "rmi"],
            ]);
        }
        #[cfg(any(target_os = "macos", windows))]
        {
            subcommands.extend([&["setup"][..], &["import"]]);
        }
        #[cfg(target_os = "macos")]
        {
            subcommands.extend([&["vm"][..], &["vm", "set"], &["bench"], &["boot"]]);
        }
        #[cfg(target_os = "linux")]
        {
            subcommands.extend([&["bridge"][..], &["hostrelay"], &["host-access"]]);
        }
        for sub in subcommands {
            for flag in ["--help", "-h"] {
                let mut argv: Vec<&str> = sub.to_vec();
                argv.push(flag);
                let out = run_kiri(&argv);
                assert!(
                    out.status.success(),
                    "`kiri {}` exited {:?}, stderr: {}",
                    argv.join(" "),
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr)
                );
                assert!(
                    out.stderr.is_empty(),
                    "`kiri {}` wrote unexpected stderr: {}",
                    argv.join(" "),
                    String::from_utf8_lossy(&out.stderr)
                );
                let stdout = String::from_utf8_lossy(&out.stdout);
                assert!(
                    stdout.starts_with("usage: kiri "),
                    "`kiri {}` stdout did not start with usage: {stdout:?}",
                    argv.join(" ")
                );
            }
        }
    }

    #[test]
    fn invoked_as_forge_matches_all_os_argv0_spellings() {
        for (yes, want) in [
            ("kiri-forge", "kiri-forge"),
            ("/usr/bin/kiri-forge", "kiri-forge"),
            ("/Users/alice/.kiri/bin/kiri-forge", "kiri-forge"),
            ("kiri-forge.exe", "kiri-forge"),
            (r"C:\Users\alice\AppData\Local\Kiri\bin\kiri-forge.exe", "kiri-forge"),
            (r"C:\Kiri\BIN\KIRI-FORGE.EXE", "kiri-forge"),
            ("kfg", "kfg"),
            ("/usr/bin/kfg", "kfg"),
            ("/Users/alice/.kiri/bin/kfg", "kfg"),
            ("kfg.exe", "kfg"),
            (r"C:\Users\alice\AppData\Local\Kiri\bin\kfg.exe", "kfg"),
            (r"C:\Kiri\BIN\KFG.EXE", "kfg"),
        ] {
            assert_eq!(super::forge_multicall_name(Some(yes)), Some(want), "{yes}");
        }
        for no in [
            "kiri",
            "/Applications/Kiri.app/Contents/MacOS/kiri",
            "kiri.exe",
            "kiri-forge-worker",
            "",
        ] {
            assert_eq!(super::forge_multicall_name(Some(no)), None, "{no}");
        }
        assert_eq!(super::forge_multicall_name(None), None);
    }

    #[test]
    fn missing_window_libs_parses_ld_trace_and_formats_guidance() {
        let resolved = "\
\tlinux-vdso.so.1 (0x00007ffc35bf2000)\n\
\tlibgtk-3.so.0 => /lib/x86_64-linux-gnu/libgtk-3.so.0 (0x00007f0b12000000)\n\
\tlibwebkit2gtk-4.1.so.0 => /lib/x86_64-linux-gnu/libwebkit2gtk-4.1.so.0 (0x00007f0b0e000000)\n\
\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f0b0dc00000)\n\
\t/lib64/ld-linux-x86-64.so.2 (0x00007f0b12800000)\n";
        assert!(super::missing_shared_libs(resolved).is_empty());

        let single = "\
\tlinux-vdso.so.1 (0x00007ffc35bf2000)\n\
\tlibgtk-3.so.0 => /lib64/libgtk-3.so.0 (0x00007f0b12000000)\n\
\tlibwebkit2gtk-4.1.so.0 => not found\n\
\tlibc.so.6 => /lib64/libc.so.6 (0x00007f0b0dc00000)\n";
        assert_eq!(
            super::missing_shared_libs(single),
            vec!["libwebkit2gtk-4.1.so.0".to_owned()]
        );
        assert_eq!(
            super::missing_window_libs_message(&["libwebkit2gtk-4.1.so.0".to_owned()]),
            "Kiri's window needs GTK 3 and WebKitGTK 4.1 (missing: libwebkit2gtk-4.1.so.0). \
             Install libgtk-3-0 and libwebkit2gtk-4.1-0 (Debian/Ubuntu) or \
             gtk3 and webkit2gtk4.1 (Fedora, or EPEL on RHEL/Rocky), or use Kiri from the terminal"
        );

        let multiple_and_dupes = "\
\tlinux-vdso.so.1 (0x00007ffc35bf2000)\r\n\
  libgtk-3.so.0 => not found  \r\n\
\tlibwebkit2gtk-4.1.so.0 => not found\n\
\tlibgtk-3.so.0 => not found\n\
\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f0b0dc00000)\n";
        let missing = super::missing_shared_libs(multiple_and_dupes);
        assert_eq!(
            missing,
            vec!["libgtk-3.so.0".to_owned(), "libwebkit2gtk-4.1.so.0".to_owned()]
        );
        assert_eq!(
            super::missing_window_libs_message(&missing),
            "Kiri's window needs GTK 3 and WebKitGTK 4.1 (missing: libgtk-3.so.0, libwebkit2gtk-4.1.so.0). \
             Install libgtk-3-0 and libwebkit2gtk-4.1-0 (Debian/Ubuntu) or \
             gtk3 and webkit2gtk4.1 (Fedora, or EPEL on RHEL/Rocky), or use Kiri from the terminal"
        );

        for junk in [
            "",
            "   \n\t\n",
            "statically linked\n",
            "\tlinux-vdso.so.1 (0x00007ffc35bf2000)\n\t/lib64/ld-linux-x86-64.so.2 (0x00007f0b12800000)\n",
            "\t => not found\n\tlibfoo.so.1 => /opt/not found/libfoo.so.1 (0x1234)\n",
        ] {
            assert!(super::missing_shared_libs(junk).is_empty(), "unexpected match for {junk:?}");
        }
    }

    #[test]
    fn missing_window_binary_guides_kiri_ui_install() {
        let msg = super::missing_window_binary_message();
        assert!(msg.contains("kiri-ui"), "{msg}");
        assert!(msg.contains("apt install kiri-ui"), "{msg}");
        assert!(msg.contains("dnf install kiri-ui"), "{msg}");
        assert!(msg.contains("KIRI_UI=1"), "{msg}");
    }

    #[test]
    fn window_binary_prefers_appdir_window_when_present() {
        let dir = std::env::temp_dir().join(format!("kiri-window-bin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(super::window_binary(None), std::path::PathBuf::from(super::WINDOW));
        assert_eq!(super::window_binary(Some(&dir)), std::path::PathBuf::from(super::WINDOW));

        let bundled = dir.join("usr/bin/kiri-window");
        std::fs::create_dir_all(bundled.parent().unwrap()).unwrap();
        std::fs::write(&bundled, b"window").unwrap();
        assert_eq!(super::window_binary(Some(&dir)), bundled);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
