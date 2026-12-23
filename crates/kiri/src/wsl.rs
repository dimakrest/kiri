//! `kiri k8s`, `kiri machine`, `kiri diag`, `kiri usb`, `kiri domains`,
//! `kiri registry`, `kiri scan` and `kiri storage` on Windows (and the
//! engine's half of `kiri doctor`, doctor.rs): the engine's own
//! commands, run by the Linux `kiri` in the WSL distro Kiri's engine lives
//! in, as the engine runs (root, with its HOME), so it finds the daemon's
//! socket and store. `kiri diag report [--out PATH]` writes the report file
//! directly to the Windows filesystem (rather than inside the WSL Linux
//! rootfs), and `kiri machine shell` runs on Windows where it has the console
//! terminal and `docker.exe`.

#![cfg_attr(not(windows), allow(dead_code))]

use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// The commands passed to the engine in WSL.
pub const COMMANDS: &[&str] = &["k8s", "machine", "diag", "usb", "gpu", "domains", "proxy", "addresses", "registry", "scan", "storage"];

/// In Kiri Linux, kiri-start wakes the engine if it isn't up (`domains` skips
/// waking so `kiri domains` reports when stopped and `set`/`reset` edit
/// saved ports offline, #744); in a distro of the user's own, systemd or
/// wsl.conf runs it.
const SCRIPT: &str = r#"export HOME=/var/lib/kiri-daemon; [ "$1" != domains ] && [ -x /usr/local/bin/kiri-start ] && /usr/local/bin/kiri-start >/dev/null 2>&1; exec /usr/local/bin/kiri "$@""#;

/// Generates the engine's diagnostics report inside WSL into a temporary file
/// and streams the report text back to `kiri.exe` on Windows so `kiri.exe` can
/// write the output file directly on the Windows filesystem.
const REPORT_SCRIPT: &str = r#"export HOME=/var/lib/kiri-daemon; [ -x /usr/local/bin/kiri-start ] && /usr/local/bin/kiri-start >/dev/null 2>&1; tmp="$(mktemp /tmp/kiri-report.XXXXXX 2>/dev/null || mktemp /run/kiri-report.XXXXXX)" || exit $?; trap 'rm -f "$tmp"' EXIT; if [ "$1" = "--send" ]; then /usr/local/bin/kiri diag report --out "$tmp" --send | grep -v '^saved the report to ' >&2 || exit $?; else /usr/local/bin/kiri diag report --out "$tmp" >/dev/null || exit $?; fi; cat "$tmp""#;

/// Parses `kiri diag report` arguments (`[--out PATH | -o PATH | --out=PATH] [--send]`).
/// Returns `None` if unrecognized flags are present so WSL's `kiri diag report`
/// prints usage and exits with its error code.
pub fn parse_diag_report_args(args: &[String]) -> Option<(Option<PathBuf>, bool)> {
    let mut out = None;
    let mut send_it = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--out" | "-o" => {
                let p = it.next()?.trim();
                if p.is_empty() {
                    return None;
                }
                out = Some(PathBuf::from(p));
            }
            s if s.starts_with("--out=") => {
                let p = s["--out=".len()..].trim();
                if p.is_empty() {
                    return None;
                }
                out = Some(PathBuf::from(p));
            }
            "--send" => send_it = true,
            _ => return None,
        }
    }
    Some((out, send_it))
}

#[cfg(windows)]
fn shell_desktop_folder() -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const FOLDERID_DESKTOP: Guid = Guid {
        data1: 0xb4bf_cc3a,
        data2: 0xdb2c,
        data3: 0x424c,
        data4: [0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87, 0xc6, 0x41],
    };

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHGetKnownFolderPath(rfid: *const Guid, dwFlags: u32, hToken: isize, ppszPath: *mut *mut u16) -> i32;
    }
    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoTaskMemFree(pv: *const std::ffi::c_void);
    }

    let mut ptr: *mut u16 = std::ptr::null_mut();
    // SAFETY: `FOLDERID_DESKTOP` is a static shell known-folder GUID; on `S_OK`
    // (`0`), `ptr` points to a NUL-terminated UTF-16 string freed via `CoTaskMemFree`.
    unsafe {
        let hr = SHGetKnownFolderPath(&FOLDERID_DESKTOP, 0, 0, &mut ptr);
        if hr != 0 || ptr.is_null() {
            if !ptr.is_null() {
                CoTaskMemFree(ptr.cast());
            }
            return None;
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let path = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(ptr, len)));
        CoTaskMemFree(ptr.cast());
        (!path.as_os_str().is_empty()).then_some(path)
    }
}

#[cfg(not(windows))]
fn shell_desktop_folder() -> Option<PathBuf> {
    None
}

fn default_windows_report_out_with(
    shell_desktop: Option<PathBuf>,
    home: Option<PathBuf>,
    secs: u64,
) -> io::Result<PathBuf> {
    let dir = match shell_desktop.filter(|d| d.is_dir()) {
        Some(desktop) => desktop,
        None => {
            let home = home.ok_or_else(|| io::Error::other("USERPROFILE is not set"))?;
            let desktop = home.join("Desktop");
            if desktop.is_dir() { desktop } else { home }
        }
    };
    Ok(dir.join(format!("kiri-report-{secs}.txt")))
}

fn default_windows_report_out() -> io::Result<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    default_windows_report_out_with(shell_desktop_folder(), home, secs)
}

fn redact_windows_home(text: &str) -> String {
    let Some(home) = std::env::var("USERPROFILE").ok().filter(|h| !h.is_empty()) else {
        return text.to_owned();
    };
    let slash = home.replace('\\', "/");
    text.replace(&home, "~").replace(&slash, "~")
}

fn windows_ui_log_section() -> String {
    const TAIL_MAX: u64 = 120 << 10;
    let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") else {
        return String::new();
    };
    let path = PathBuf::from(local_app_data).join("Kiri").join("kiri-win.log");
    let Ok(mut f) = std::fs::File::open(&path) else {
        return String::new();
    };
    let len = f.metadata().map_or(0, |m| m.len());
    let from = len.saturating_sub(TAIL_MAX);
    if f.seek(SeekFrom::Start(from)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    let _ = f.take(TAIL_MAX).read_to_end(&mut buf);
    let raw = String::from_utf8_lossy(&buf);
    let body = match (from > 0, raw.find('\n')) {
        (true, Some(i)) => &raw[i + 1..],
        (true, None) => "",
        (false, _) => &raw,
    };
    if body.trim().is_empty() {
        return String::new();
    }
    let redacted = redact_windows_home(body.trim_end());
    format!("\n==== Windows UI log (%LOCALAPPDATA%\\Kiri\\kiri-win.log) ====\n{redacted}\n")
}

fn diag_report(rest: &[String]) -> io::Result<bool> {
    let Some((chosen_out, send_it)) = parse_diag_report_args(rest) else {
        return Ok(false);
    };
    let out_path = match chosen_out {
        Some(p) => p,
        None => default_windows_report_out()?,
    };
    let distro = distro().ok_or_else(|| io::Error::other("Kiri isn't set up yet. Open Kiri from the Start menu first"))?;
    let system = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let mut cmd = Command::new(system.join("System32").join("wsl.exe"));
    cmd.args(["-d", &distro, "-u", "root", "-e", "sh", "-c", REPORT_SCRIPT, "kiri"]);
    if send_it {
        cmd.arg("--send");
    }
    let output = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| io::Error::other(format!("could not run wsl.exe ({e})")))?;
    if !output.status.success() {
        std::process::exit(output.status.code().unwrap_or(1));
    }
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    if text.trim().is_empty() {
        text = format!("Kiri diagnostics report\nVersion: {}\n", env!("CARGO_PKG_VERSION"));
    }
    text.push_str(&windows_ui_log_section());
    let text = redact_windows_home(&text);
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&out_path, text.as_bytes())?;
    println!("saved the report to {}", redact_windows_home(&out_path.display().to_string()));
    Ok(true)
}

/// Normalizes `kiri k8s set` arguments before passing them through `wsl.exe`,
/// combining `["--flag", ""]` into `["--flag="]` so `wsl.exe` on Windows never
/// receives a bare empty string token that its command-line splitter could drop.
pub(crate) fn forward_args(args: &[String]) -> Vec<String> {
    if args.first().map(String::as_str) != Some("k8s") || args.get(1).map(String::as_str) != Some("set") {
        return args.to_vec();
    }
    let mut out = vec![args[0].clone(), args[1].clone()];
    let mut it = args[2..].iter();
    while let Some(a) = it.next() {
        if matches!(a.as_str(), "--version" | "--k3s-arg" | "--tls-san" | "--port" | "--lan") {
            if let Some(val) = it.next() {
                if val.is_empty() {
                    out.push(format!("{a}="));
                } else {
                    out.push(a.clone());
                    out.push(val.clone());
                }
            } else {
                out.push(a.clone());
            }
        } else {
            out.push(a.clone());
        }
    }
    out
}

/// Builds the full `wsl.exe` argument vector for forwarding `kiri <args>` into WSL.
pub(crate) fn wsl_command_args(distro: &str, args: &[String]) -> Vec<String> {
    let mut out: Vec<String> = ["-d", distro, "-u", "root", "-e", "sh", "-c", SCRIPT, "kiri"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    out.extend(forward_args(args));
    out
}

/// Default Windows named pipe served by `kiri-win.exe`.
const PIPE: &str = r"\\.\pipe\kiri";

/// Path to the Windows-side stopped marker (`%LOCALAPPDATA%\Kiri\stopped`),
/// shared with `kiri-win.exe`.
pub(crate) fn stopped_marker_in(local_app_data: &Path) -> PathBuf {
    local_app_data.join("Kiri").join("stopped")
}

/// Removes `%LOCALAPPDATA%\Kiri\stopped` if present.
pub(crate) fn clear_stopped_marker_at(path: &Path) {
    let _ = std::fs::remove_file(path);
}

pub(crate) fn write_stopped_marker_at(path: &Path) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, b"");
}

pub(crate) fn clear_stopped_marker() {
    if let Some(dir) = std::env::var_os("LOCALAPPDATA") {
        clear_stopped_marker_at(&stopped_marker_in(&PathBuf::from(dir)));
    }
}

pub(crate) fn write_stopped_marker() {
    if let Some(dir) = std::env::var_os("LOCALAPPDATA") {
        write_stopped_marker_at(&stopped_marker_in(&PathBuf::from(dir)));
    }
}

/// Sends a control `POST` (`POST /kiri/wake` or `POST /kiri/stop`) over an open
/// pipe/stream so a running `kiri-win.exe` updates its stopped gate, marker,
/// WSL distro, and window/tray immediately.
pub(crate) fn post_over_stream(mut stream: impl Read + Write, endpoint: &str) -> io::Result<()> {
    // The Windows pipe puts each write in its own message.
    let request = format!(
        "POST {endpoint} HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    let mut r = BufReader::new(stream);
    let mut status_line = String::new();
    if r.read_line(&mut status_line)? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Kiri closed the connection without answering"));
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Kiri is not answering"))?;
    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                chunked = v.trim().eq_ignore_ascii_case("chunked");
            }
        }
    }
    if (200..300).contains(&status) || status == 404 {
        return Ok(());
    }
    let mut body = Vec::new();
    if let Some(n) = content_len {
        body.resize(n.min(64 * 1024), 0);
        let _ = r.read_exact(&mut body);
    } else if chunked {
        line.clear();
        if r.read_line(&mut line).is_ok()
            && let Ok(n) = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
            && n > 0
        {
            body.resize(n.min(64 * 1024), 0);
            let _ = r.read_exact(&mut body);
        }
    } else {
        let _ = r.take(64 * 1024).read_to_end(&mut body);
    }
    let msg = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["message"].as_str().map(str::to_owned))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let text = String::from_utf8_lossy(&body).trim().to_owned();
            if text.is_empty() { format!("HTTP {status}") } else { text }
        });
    Err(io::Error::other(msg))
}

pub(crate) fn wake_over_stream(stream: impl Read + Write) -> io::Result<()> {
    post_over_stream(stream, "/kiri/wake")
}

pub(crate) fn stop_over_stream(stream: impl Read + Write) -> io::Result<()> {
    post_over_stream(stream, "/kiri/stop")
}

pub(crate) fn get_json_over_stream(mut stream: impl Read + Write, endpoint: &str) -> io::Result<serde_json::Value> {
    // The Windows pipe puts each write in its own message.
    let request = format!(
        "GET {endpoint} HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    let mut r = BufReader::new(stream);
    let mut status_line = String::new();
    if r.read_line(&mut status_line)? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Kiri closed the connection without answering"));
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Kiri is not answering"))?;
    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                chunked = v.trim().eq_ignore_ascii_case("chunked");
            }
        }
    }
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!("HTTP {status}")));
    }
    let mut body = Vec::new();
    if let Some(n) = content_len {
        body.resize(n.min(256 * 1024), 0);
        r.read_exact(&mut body)?;
    } else if chunked {
        loop {
            line.clear();
            if r.read_line(&mut line)? == 0 {
                break;
            }
            let n = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if n == 0 {
                break;
            }
            if body.len().saturating_add(n) > 256 * 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "response too large"));
            }
            let start = body.len();
            body.resize(start + n, 0);
            r.read_exact(&mut body[start..])?;
            let mut crlf = [0u8; 2];
            let _ = r.read_exact(&mut crlf);
        }
    } else {
        r.take(256 * 1024).read_to_end(&mut body)?;
    }
    serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(windows)]
pub(crate) fn get_json_via_pipe(endpoint: &str) -> Option<serde_json::Value> {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_PIPE_BUSY: i32 = 231;
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    for _ in 0..20 {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(PIPE)
        {
            Ok(file) => return get_json_over_stream(file, endpoint).ok(),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(_) => return None,
        }
    }
    None
}

#[cfg(windows)]
fn post_via_pipe(pipe_name: &str, endpoint: &str) -> Option<io::Result<()>> {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_PIPE_BUSY: i32 = 231;
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    for _ in 0..20 {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(pipe_name)
        {
            Ok(file) => return Some(post_over_stream(file, endpoint)),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(_) => return None,
        }
    }
    None
}

#[cfg(windows)]
pub(crate) fn wake_via_pipe(pipe_name: &str) -> Option<io::Result<()>> {
    post_via_pipe(pipe_name, "/kiri/wake")
}

#[cfg(windows)]
pub(crate) fn stop_via_pipe(pipe_name: &str) -> Option<io::Result<()>> {
    post_via_pipe(pipe_name, "/kiri/stop")
}

#[cfg(not(windows))]
pub(crate) fn wake_via_pipe(_pipe_name: &str) -> Option<io::Result<()>> {
    None
}

#[cfg(not(windows))]
pub(crate) fn stop_via_pipe(_pipe_name: &str) -> Option<io::Result<()>> {
    None
}

/// Candidate `kiri-win.exe` paths on Windows (`kiri-win.exe` beside `kiri.exe`,
/// `..\kiri-win.exe` above `bin\kiri.exe`, `%LOCALAPPDATA%\Kiri\kiri-win.exe`,
/// `%LOCALAPPDATA%\Programs\Kiri\kiri-win.exe`, and `%ProgramFiles%\Kiri\kiri-win.exe`),
/// returning the first existing file (#1182).
pub(crate) fn find_windows_kiri_win_exe(
    current_exe: Option<&Path>,
    local_app_data: Option<&Path>,
    program_files: Option<&Path>,
) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(exe_dir) = current_exe.and_then(Path::parent) {
        candidates.push(exe_dir.join("kiri-win.exe"));
        if let Some(parent) = exe_dir.parent() {
            candidates.push(parent.join("kiri-win.exe"));
        }
    }
    if let Some(local) = local_app_data {
        candidates.push(local.join("Kiri").join("kiri-win.exe"));
        candidates.push(local.join("Programs").join("Kiri").join("kiri-win.exe"));
    }
    if let Some(pf) = program_files {
        candidates.push(pf.join("Kiri").join("kiri-win.exe"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Command-line arguments passed when launching `kiri-win.exe` headlessly from
/// `kiri engine start` or `kiri start` (#1182).
pub(crate) fn kiri_win_background_args(pipe_name: &str) -> Vec<String> {
    let mut args = vec!["--background".to_owned()];
    if !pipe_name.is_empty() && !pipe_name.eq_ignore_ascii_case(PIPE) {
        args.push("--pipe".to_owned());
        args.push(pipe_name.to_owned());
    }
    args
}

/// Whether an error from `POST /kiri/wake` during startup is transient while
/// `kiri-win.exe` and WSL 2 finish bringing the bridge and daemon up (#1182).
pub(crate) fn is_transient_wake_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    ) {
        return true;
    }
    let msg = err.to_string();
    if msg.contains("setup isn't finished") || msg.contains("moving its data") {
        return false;
    }
    msg.contains("starting") || msg.contains("not answering") || msg.contains("closed the connection")
}

#[cfg(any(windows, test))]
fn encode_os_units(s: &std::ffi::OsStr) -> Vec<u16> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().collect()
    }
    #[cfg(not(windows))]
    {
        s.to_string_lossy().encode_utf16().collect()
    }
}

#[cfg(any(windows, test))]
fn append_quoted_wide_arg(out: &mut Vec<u16>, units: &[u16], is_argv0: bool) -> io::Result<()> {
    if units.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "nul byte found in provided data",
        ));
    }
    if is_argv0 {
        if units.contains(&(b'"' as u16)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "quote found in executable path",
            ));
        }
        out.push(b'"' as u16);
        out.extend_from_slice(units);
        out.push(b'"' as u16);
        return Ok(());
    }
    let needs_quotes =
        units.is_empty() || units.iter().any(|&u| u == b' ' as u16 || u == b'\t' as u16 || u == b'"' as u16);
    if !needs_quotes {
        out.extend_from_slice(units);
        return Ok(());
    }
    out.push(b'"' as u16);
    let mut slashes = 0usize;
    for &u in units {
        if u == b'\\' as u16 {
            slashes += 1;
            continue;
        }
        if u == b'"' as u16 {
            out.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2 + 1));
            slashes = 0;
            out.push(u);
        } else {
            out.extend(std::iter::repeat_n(b'\\' as u16, slashes));
            slashes = 0;
            out.push(u);
        }
    }
    out.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
    out.push(b'"' as u16);
    Ok(())
}

#[cfg(any(windows, test))]
fn build_windows_command_line(exe: &Path, args: &[String]) -> io::Result<Vec<u16>> {
    let mut cmdline = Vec::new();
    append_quoted_wide_arg(&mut cmdline, &encode_os_units(exe.as_os_str()), true)?;
    for arg in args {
        cmdline.push(b' ' as u16);
        let units: Vec<u16> = arg.encode_utf16().collect();
        append_quoted_wide_arg(&mut cmdline, &units, false)?;
    }
    cmdline.push(0);
    Ok(cmdline)
}

#[cfg(windows)]
mod win_proc {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::process::ExitStatusExt;
    use std::path::Path;
    use std::process::ExitStatus;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: *mut c_void,
        h_std_output: *mut c_void,
        h_std_error: *mut c_void,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: *mut c_void,
        h_thread: *mut c_void,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(std::mem::size_of::<StartupInfoW>() == 104);
        assert!(std::mem::size_of::<ProcessInformation>() == 24);
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateProcessW(
            lpApplicationName: *const u16,
            lpCommandLine: *mut u16,
            lpProcessAttributes: *const c_void,
            lpThreadAttributes: *const c_void,
            bInheritHandles: i32,
            dwCreationFlags: u32,
            lpEnvironment: *const c_void,
            lpCurrentDirectory: *const u16,
            lpStartupInfo: *const StartupInfoW,
            lpProcessInformation: *mut ProcessInformation,
        ) -> i32;
        fn WaitForSingleObject(hHandle: *mut c_void, dwMilliseconds: u32) -> u32;
        fn GetExitCodeProcess(hProcess: *mut c_void, lpExitCode: *mut u32) -> i32;
        fn CloseHandle(hObject: *mut c_void) -> i32;
    }

    #[derive(Debug)]
    pub(crate) struct DetachedChild {
        process: *mut c_void,
        #[cfg(test)]
        pid: u32,
    }

    impl DetachedChild {
        #[cfg(test)]
        pub(crate) fn pid(&self) -> u32 {
            self.pid
        }

        pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            // SAFETY: `self.process` is a valid process handle owned until `Drop`.
            let wait = unsafe { WaitForSingleObject(self.process, 0) };
            if wait == WAIT_TIMEOUT {
                return Ok(None);
            }
            if wait != WAIT_OBJECT_0 {
                return Err(io::Error::last_os_error());
            }
            let mut code = 0u32;
            // SAFETY: `self.process` has signalled exit and `code` is writable.
            if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(ExitStatus::from_raw(code)))
        }
    }

    impl Drop for DetachedChild {
        fn drop(&mut self) {
            if !self.process.is_null() {
                // SAFETY: `self.process` is owned exclusively by this struct.
                unsafe {
                    CloseHandle(self.process);
                }
            }
        }
    }

    /// Spawns `exe` detached with `bInheritHandles = FALSE` and no standard
    /// handles so piped or redirected callers of `kiri.exe` never hang waiting
    /// on EOF from a long-lived background `kiri-win.exe` process.
    pub(crate) fn spawn_detached_null(exe: &Path, args: &[String]) -> io::Result<DetachedChild> {
        let mut app = super::encode_os_units(exe.as_os_str());
        if app.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "nul byte found in executable path",
            ));
        }
        app.push(0);
        let mut cmdline = super::build_windows_command_line(exe, args)?;

        // SAFETY: `StartupInfoW` and `ProcessInformation` match Win32 layout;
        // `app` and mutable `cmdline` are valid NUL-terminated UTF-16 buffers,
        // and `bInheritHandles = 0` prevents inheriting caller pipe handles.
        unsafe {
            let mut si: StartupInfoW = std::mem::zeroed();
            si.cb = std::mem::size_of::<StartupInfoW>() as u32;
            let mut pi: ProcessInformation = std::mem::zeroed();
            let ok = CreateProcessW(
                app.as_ptr(),
                cmdline.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            );
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if !pi.h_thread.is_null() {
                CloseHandle(pi.h_thread);
            }
            Ok(DetachedChild {
                process: pi.h_process,
                #[cfg(test)]
                pid: pi.dw_process_id,
            })
        }
    }
}

/// Starts Kiri's engine on Windows so `\\.\pipe\kiri` is actively served by
/// `kiri-win.exe` and the WSL daemon answers `POST /kiri/wake` before returning
/// `Ok(())` (#1182). When `kiri-win.exe` is not running yet, launches it with
/// `--background` (tray-only, without opening Kiri's window) and waits for the
/// named pipe and engine to come up.
#[cfg(windows)]
pub(crate) fn start_windows_engine(pipe_name: &str) -> io::Result<()> {
    use std::time::{Duration, Instant};

    if let Some(res) = wake_via_pipe(pipe_name) {
        match res {
            Ok(()) => {
                clear_stopped_marker();
                return Ok(());
            }
            Err(e) if !is_transient_wake_error(&e) => return Err(e),
            Err(_) => {}
        }
    }

    let _distro = distro()
        .ok_or_else(|| io::Error::other("Kiri isn't set up yet. Open Kiri from the Start menu first"))?;
    clear_stopped_marker();

    let exe = std::env::current_exe().ok();
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
    let kiri_win = find_windows_kiri_win_exe(exe.as_deref(), local.as_deref(), pf.as_deref()).ok_or_else(|| {
        io::Error::other(
            "Kiri's pipe service (kiri-win.exe) isn't running and could not be found. Open Kiri from the Start menu first",
        )
    })?;

    let args = kiri_win_background_args(pipe_name);
    let mut child = win_proc::spawn_detached_null(&kiri_win, &args)
        .map_err(|e| io::Error::other(format!("could not start {} ({e})", kiri_win.display())))?;

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut last_err: Option<io::Error> = None;
    while Instant::now() < deadline {
        if let Some(res) = wake_via_pipe(pipe_name) {
            match res {
                Ok(()) => {
                    clear_stopped_marker();
                    return Ok(());
                }
                Err(e) if !is_transient_wake_error(&e) => return Err(e),
                Err(e) => last_err = Some(e),
            }
        }
        if let Ok(Some(status)) = child.try_wait()
            && !status.success()
        {
            if let Some(Ok(())) = wake_via_pipe(pipe_name) {
                clear_stopped_marker();
                return Ok(());
            }
            return Err(io::Error::other(format!(
                "kiri-win.exe exited ({status}) before {pipe_name} became ready; open Kiri for details"
            )));
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out waiting for Kiri's pipe ({pipe_name}); open Kiri from the Start menu for details"),
        )
    }))
}

/// Usage text for WSL-forwarded commands when `-h` / `--help` is passed on
/// Windows, so asking for help never wakes WSL or executes side effects (#982).
/// For `kiri machine shell NAME -- <cmd> --help`, stops scanning at `--` so
/// `--help` meant for the container command passes through untouched.
pub(crate) fn help_for(args: &[String]) -> Option<&'static str> {
    let cmd = args.first()?.as_str();
    let sub = &args[1..];
    let scan_end = if cmd == "machine" && sub.first().map(String::as_str) == Some("shell") {
        sub.iter().position(|a| a == "--").unwrap_or(sub.len())
    } else {
        sub.len()
    };
    let has_flag = sub[..scan_end].iter().any(|a| matches!(a.as_str(), "-h" | "--help"));
    let help_word = sub.first().map(String::as_str) == Some("help")
        && matches!(cmd, "k8s" | "machine" | "diag" | "usb" | "gpu" | "domains" | "proxy" | "addresses" | "registry" | "storage");
    if !has_flag && !help_word {
        return None;
    }
    match cmd {
        "start" => Some("usage: kiri start                 start Kiri after a Stop (the window's Start)"),
        "k8s" if sub.first().map(String::as_str) == Some("set") => Some(
            "usage: kiri k8s set [--lan on|off] [--tls-san NAME,…] [--port N] [--version TAG|default] [--k3s-arg ARG]… [--clear-k3s-args]",
        ),
        "k8s" => Some(
            "usage: kiri k8s start [--use] | stop | status [--json] | delete | set [--lan on|off] [--tls-san NAME,…] [--port N] [--version TAG|default] [--k3s-arg ARG]… [--clear-k3s-args]",
        ),
        "machine" => Some(
            "usage: kiri machine create NAME [--distro ubuntu|debian|alpine|fedora|arch|rocky|opensuse | --image IMAGE] [--systemd]\n       kiri machine list [--json] | shell NAME [-- CMD...] | start | stop | restart | delete NAME",
        ),
        "diag" => Some(
            "usage: kiri diag logs [-f] [--ui|--engine|--cli] [--errors] [--op ID] [-n N]\n       kiri diag report [--out PATH] [--send]",
        ),
        "usb" => Some(
            "usage: kiri usb [list [--json]] | attach DEVICE | detach DEVICE\n    DEVICE is a location (0x02114000), vendor:product (1532:00d7) or part of the name",
        ),
        "gpu" if sub.first().map(String::as_str) == Some("dra-plugin") => Some(
            "usage: kiri gpu dra-plugin [--driver NAME] [--node-name NAME]\n                           [--kubeconfig PATH] [--cdi-dir PATH]\n                           [--registrar-socket PATH] [--plugin-socket PATH]\n                           [--state-dir PATH]",
        ),
        "gpu" => Some(
            "usage: kiri gpu [status] [--json]                         show detected GPUs and bridge/CDI readiness\n       kiri gpu enable | disable [--json]                 enable or disable GPU passthrough (gpu.json)\n       kiri gpu setup [--output PATH] [--dry-run] [--force]   generate hook-free Linux CDI spec (/etc/cdi/kiri-*.yaml)\n       kiri gpu inference --url http://127.0.0.1:8080     proxy a local llama.cpp / OpenAI server over gpu.sock (Apple Silicon)\n       kiri gpu inference --detect                        auto-detect local loopback inference servers (Ollama, llama.cpp, LM Studio)\n       kiri gpu inference --off                           disable host inference proxying\n       kiri gpu dra-plugin [OPTIONS]                      run Kiri's Kubernetes 1.37 DRA kubelet plugin (NodePrepareResources)\n       kiri gpu dra-manifest [--node NAME] [--driver D]   print Kubernetes 1.37 DRA DeviceClass and ResourceSlice YAML\n       kiri gpu test [--json]                             run a live GPU self-test (Metal compute on Apple Silicon)",
        ),
        "domains" => Some(
            "usage: kiri domains                          the routers' ports, and whether each runs\n       kiri domains set [--http N] [--https N]   move them (no restart)\n       kiri domains reset                    back to the ports a start gives (a test copy's: off)\n       --json, with any of them, prints the engine's answer as one line of JSON",
        ),
        "proxy" => Some(
            "usage: kiri proxy [status] [--json]                   show proxy settings, active proxy, and config path\n       kiri proxy set [--mode system|custom|none] [--http URL] [--https URL]\n                      [--no-proxy LIST] [--containers on|off] [--json]\n       kiri proxy system [--containers on|off] [--json]\n       kiri proxy off [--json]\n       kiri proxy import PATH [--json]\n       kiri proxy example    print a valid proxy.json example",
        ),
        "addresses" => Some(
            "usage: kiri addresses [status] [--json]   show the container address pool and default bridge\n       kiri addresses set CIDR [--json]   set the pool for new container networks (e.g. 10.200.0.0/16)\n       kiri addresses reset [--json]      reset to the default range (172.16.0.0/12)",
        ),
        "registry" => Some(
            "usage: kiri registry                                  both lists and the file they are in\n       kiri registry insecure [list] | add HOST... | remove HOST...\n       kiri registry mirror [list] | add URL... | remove URL...\n       --json, with any of them: one line of JSON",
        ),
        "scan" => Some(
            "usage: kiri scan [--json] [--history] <image>\n       --json     the full report, as JSON\n       --history  the image's kept scans, newest first, without scanning again",
        ),
        "storage" => Some(
            "usage: kiri storage [status]   show storage location, disk usage, and reclaimable space\n       kiri storage reclaim    reclaim unused VM disk space back to the host",
        ),
        "builder" => Some(crate::builderswitch::HELP),
        "forge" => Some(crate::builderswitch::FORGE_HELP),
        _ => None,
    }
}

/// Windows build / forge argument translation into WSL paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TranslatedBuildArgs {
    /// Translated arguments for `/usr/local/bin/kiri`. Also carries an optional
    /// `(win_context_exists, wsl_context_path)` pair so WSL can fall back to
    /// Windows `docker.exe` if a mapped network drive exists on Windows but is
    /// not mounted under `/mnt/` in WSL.
    Wsl {
        args: Vec<String>,
        ctx_probe: Option<(bool, String)>,
    },
    /// Cannot translate cleanly (e.g., UNC share or remote/stdin context):
    /// fall back to Windows `docker.exe` with original args.
    Fallback(String),
}

fn looks_windows_drive(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b.len() == 2 || b[2] == b'\\' || b[2] == b'/')
}

fn clean_unix_lexical(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    format!("/{}", out.join("/"))
}

fn is_plain_http_context(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("http://").or_else(|| s.strip_prefix("https://")) else {
        return false;
    };
    let path_part = rest.split(['?', '#']).next().unwrap_or(rest);
    !path_part.ends_with(".git")
}

fn is_remote_or_stdin_context(s: &str) -> bool {
    if s == "-" {
        return true;
    }
    if looks_windows_drive(s) || s.starts_with(r"\\") || s.starts_with("//") || s.starts_with('.') {
        return false;
    }
    s.contains("://")
        || s.starts_with("git@")
        || s.starts_with("github.com/")
        || s.ends_with(".git")
}

/// Converts a Windows path (relative to `cwd` or absolute) into a path
/// accessible inside WSL `engine_distro` (`/mnt/<drive>/...`, or `/...` for
/// `\\wsl.localhost\<engine_distro>\...`). Returns `None` for UNC network
/// shares or paths inside other WSL distros.
pub(crate) fn win_to_wsl_path(raw: &str, cwd: &str, engine_distro: Option<&str>) -> Option<String> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    // Already a WSL `/mnt/<drive>/...` path.
    if raw.starts_with("/mnt/") && !raw.contains('\\') {
        return Some(clean_unix_lexical(raw));
    }

    let stripped_raw = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|r| format!(r"\\{r}"))
        .or_else(|| raw.strip_prefix(r"\\?\").map(str::to_owned))
        .or_else(|| raw.strip_prefix("//?/UNC/").map(|r| format!("//{r}")))
        .or_else(|| raw.strip_prefix("//?/").map(str::to_owned))
        .unwrap_or_else(|| raw.to_owned());

    let norm = stripped_raw.replace('\\', "/");

    // UNC path (`//server/share/...` or `//wsl.localhost/<distro>/...`).
    if let Some(rest) = norm.strip_prefix("//") {
        if rest.starts_with('/') {
            return None;
        }
        let (host, tail) = rest.split_once('/').unwrap_or((rest, ""));
        if host.eq_ignore_ascii_case("wsl$") || host.eq_ignore_ascii_case("wsl.localhost") {
            let (distro, inner) = tail.split_once('/').unwrap_or((tail, ""));
            if distro.is_empty() {
                return None;
            }
            if engine_distro.is_some_and(|d| !d.eq_ignore_ascii_case(distro)) {
                return None;
            }
            return Some(clean_unix_lexical(&format!("/{inner}")));
        }
        // Git Bash `//c/proj` drive spelling.
        if host.len() == 1 && host.as_bytes()[0].is_ascii_alphabetic() {
            let drive = host.as_bytes()[0].to_ascii_lowercase() as char;
            let rel = clean_unix_lexical(&format!("/{tail}"));
            return Some(if rel == "/" {
                format!("/mnt/{drive}")
            } else {
                format!("/mnt/{drive}{rel}")
            });
        }
        return None;
    }

    // Absolute Windows drive path (`C:/...` or `C:`).
    if looks_windows_drive(&norm) {
        let drive = norm.as_bytes()[0].to_ascii_lowercase() as char;
        let tail = &norm[2..];
        let rel = clean_unix_lexical(tail);
        return Some(if rel == "/" {
            format!("/mnt/{drive}")
        } else {
            format!("/mnt/{drive}{rel}")
        });
    }

    // Relative or root-relative path: join against `cwd`.
    let cwd_wsl = if cwd.starts_with('/') && !cwd.contains('\\') {
        clean_unix_lexical(cwd)
    } else {
        win_to_wsl_path(cwd, "/", engine_distro)?
    };
    if norm.starts_with('/') {
        // Rooted on current drive (e.g. `\proj` on `C:\...` -> `/mnt/c/proj`).
        if let Some(rest) = cwd_wsl.strip_prefix("/mnt/")
            && let Some(drive) = rest.bytes().next().filter(u8::is_ascii_alphabetic)
        {
            let d = drive.to_ascii_lowercase() as char;
            let rel = clean_unix_lexical(&norm);
            return Some(if rel == "/" {
                format!("/mnt/{d}")
            } else {
                format!("/mnt/{d}{rel}")
            });
        }
        return Some(clean_unix_lexical(&norm));
    }

    let joined = format!("{}/{}", cwd_wsl.trim_end_matches('/'), norm);
    // Clamp `..` at `/mnt/<drive>` if cwd was under `/mnt/<drive>`.
    if let Some(rest) = cwd_wsl.strip_prefix("/mnt/")
        && let Some(drive) = rest.bytes().next().filter(u8::is_ascii_alphabetic)
        && (rest.len() == 1 || rest.as_bytes().get(1) == Some(&b'/'))
    {
        let prefix = format!("/mnt/{}/", drive.to_ascii_lowercase() as char);
        let rel = joined.strip_prefix(&prefix).unwrap_or(&norm);
        let clean = clean_unix_lexical(&format!("/{rel}"));
        return Some(if clean == "/" {
            prefix.trim_end_matches('/').to_owned()
        } else {
            format!("{}{}", prefix.trim_end_matches('/'), clean)
        });
    }
    Some(clean_unix_lexical(&joined))
}

fn build_flag_takes_value(name: &str, allow_standalone: bool) -> bool {
    crate::kiribuild::takes_value(name)
        || matches!(name, "--builder" | "--add-host" | "--cache-from" | "--cache-to")
        || (allow_standalone && matches!(name, "--oci-dir" | "--insecure-registry"))
}

fn translate_secret_spec(spec: &str, cwd: &str, distro: Option<&str>) -> Result<String, String> {
    let mut parts = Vec::new();
    for part in spec.split(',') {
        if let Some((k, v)) = part.split_once('=')
            && matches!(k.trim().to_ascii_lowercase().as_str(), "src" | "source")
        {
            let wsl = win_to_wsl_path(v, cwd, distro)
                .ok_or_else(|| format!("secret path {v:?} is outside WSL"))?;
            parts.push(format!("{k}={wsl}"));
        } else {
            parts.push(part.to_owned());
        }
    }
    Ok(parts.join(","))
}

fn translate_named_context_spec(spec: &str, cwd: &str, distro: Option<&str>) -> Result<String, String> {
    let Some((name, v)) = spec.split_once('=') else {
        return Ok(spec.to_owned());
    };
    if v.starts_with("docker-image://")
        || is_plain_http_context(v)
        || v.starts_with("target:")
        || v.starts_with("oci-layout://")
        || is_remote_or_stdin_context(v)
    {
        return Ok(spec.to_owned());
    }
    let wsl = win_to_wsl_path(v, cwd, distro)
        .ok_or_else(|| format!("--build-context {name} path {v:?} is outside WSL"))?;
    Ok(format!("{name}={wsl}"))
}

fn translate_output_spec(spec: &str, cwd: &str, distro: Option<&str>) -> Result<String, String> {
    if !spec.contains('=') {
        let wsl = win_to_wsl_path(spec, cwd, distro)
            .ok_or_else(|| format!("output path {spec:?} is outside WSL"))?;
        return Ok(wsl);
    }
    let mut parts = Vec::new();
    for part in spec.split(',') {
        if let Some((k, v)) = part.split_once('=')
            && k.trim() == "dest"
            && v.trim() != "-"
            && !v.trim().is_empty()
        {
            let trimmed = v.trim().trim_matches('"');
            let wsl = win_to_wsl_path(trimmed, cwd, distro)
                .ok_or_else(|| format!("output dest {trimmed:?} is outside WSL"))?;
            parts.push(format!("{k}={wsl}"));
        } else {
            parts.push(part.to_owned());
        }
    }
    Ok(parts.join(","))
}

fn translate_cache_spec(spec: &str, cwd: &str, distro: Option<&str>) -> Result<String, String> {
    let mut is_local = false;
    for part in spec.split(',') {
        if let Some((k, v)) = part.split_once('=')
            && k.trim() == "type"
            && v.trim() == "local"
        {
            is_local = true;
        }
    }
    if !is_local {
        return Ok(spec.to_owned());
    }
    let mut parts = Vec::new();
    for part in spec.split(',') {
        if let Some((k, v)) = part.split_once('=')
            && matches!(k.trim(), "src" | "dest")
        {
            let wsl = win_to_wsl_path(v.trim(), cwd, distro)
                .ok_or_else(|| format!("cache path {v:?} is outside WSL"))?;
            parts.push(format!("{k}={wsl}"));
        } else {
            parts.push(part.to_owned());
        }
    }
    Ok(parts.join(","))
}

/// Translates `kiri build` / `kiri forge` arguments containing Windows paths
/// (`context`, `-f`/`--file`, `--iidfile`, `--secret src=...`, `--build-context`,
/// and optionally standalone `-o`/`--oci-dir`/`--cache-*`) to WSL paths.
pub(crate) fn translate_build_args(
    args: &[String],
    cwd: &str,
    engine_distro: Option<&str>,
    allow_standalone_paths: bool,
    path_exists: impl Fn(&Path) -> bool,
) -> TranslatedBuildArgs {
    let mut positional: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if !a.starts_with('-') || a == "-" {
            positional = Some(a.clone());
            continue;
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") || n == "-f" || n == "-o" || n == "-t" => (n, Some(v)),
            _ => (a.as_str(), None),
        };
        if inline.is_none() && build_flag_takes_value(name, allow_standalone_paths) && i < args.len() {
            i += 1;
        }
    }
    let url_context = positional
        .as_deref()
        .is_some_and(|p| p.starts_with("http://") || p.starts_with("https://"));

    let mut out = Vec::with_capacity(args.len());
    let mut ctx_probe = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if !a.starts_with('-') || a == "-" {
            if a == "-" {
                return TranslatedBuildArgs::Fallback("a context from stdin".to_owned());
            }
            if is_remote_or_stdin_context(a) {
                if is_plain_http_context(a) {
                    out.push(a.clone());
                    continue;
                }
                return TranslatedBuildArgs::Fallback("a remote context".to_owned());
            }
            let Some(wsl) = win_to_wsl_path(a, cwd, engine_distro) else {
                return TranslatedBuildArgs::Fallback(format!("context path {a} is outside WSL"));
            };
            let local_path = if Path::new(a).is_absolute() {
                PathBuf::from(a)
            } else {
                Path::new(cwd).join(a)
            };
            ctx_probe = Some((path_exists(&local_path), wsl.clone()));
            out.push(wsl);
            continue;
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") || n == "-f" || n == "-o" || n == "-t" => {
                (n.to_owned(), Some(v.to_owned()))
            }
            _ => (a.clone(), None),
        };
        if !build_flag_takes_value(&name, allow_standalone_paths) {
            out.push(a.clone());
            continue;
        }
        let val = if let Some(v) = inline {
            v
        } else if let Some(v) = args.get(i) {
            i += 1;
            v.clone()
        } else {
            out.push(a.clone());
            continue;
        };
        let translated = match name.as_str() {
            "-f" | "--file" => {
                if val == "-" || url_context {
                    val
                } else {
                    match win_to_wsl_path(&val, cwd, engine_distro) {
                        Some(w) => w,
                        None => return TranslatedBuildArgs::Fallback(format!("-f {val} is outside WSL")),
                    }
                }
            }
            "--iidfile" => match win_to_wsl_path(&val, cwd, engine_distro) {
                Some(w) => w,
                None => return TranslatedBuildArgs::Fallback(format!("--iidfile {val} is outside WSL")),
            },
            "--secret" => match translate_secret_spec(&val, cwd, engine_distro) {
                Ok(s) => s,
                Err(r) => return TranslatedBuildArgs::Fallback(r),
            },
            "--build-context" => match translate_named_context_spec(&val, cwd, engine_distro) {
                Ok(s) => s,
                Err(r) => return TranslatedBuildArgs::Fallback(r),
            },
            "--oci-dir" if allow_standalone_paths => match win_to_wsl_path(&val, cwd, engine_distro) {
                Some(w) => w,
                None => return TranslatedBuildArgs::Fallback(format!("--oci-dir {val} is outside WSL")),
            },
            "-o" | "--output" if allow_standalone_paths => match translate_output_spec(&val, cwd, engine_distro) {
                Ok(s) => s,
                Err(r) => return TranslatedBuildArgs::Fallback(r),
            },
            "--cache-from" | "--cache-to" if allow_standalone_paths => match translate_cache_spec(&val, cwd, engine_distro) {
                Ok(s) => s,
                Err(r) => return TranslatedBuildArgs::Fallback(r),
            },
            _ => val,
        };
        out.push(name);
        out.push(translated);
    }
    TranslatedBuildArgs::Wsl { args: out, ctx_probe }
}

/// Merges `vars` into an existing `WSLENV` string without duplicating entries.
pub(crate) fn merge_wslenv(existing: Option<&str>, vars: &[&str]) -> String {
    let mut parts: Vec<String> = existing
        .unwrap_or("")
        .split(':')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    for &v in vars {
        let name = v.split('/').next().unwrap_or(v);
        if !parts.iter().any(|p| p.split('/').next().unwrap_or(p) == name) {
            parts.push(v.to_owned());
        }
    }
    parts.join(":")
}

pub(crate) fn clean_cd_dir(cwd: &Path) -> Option<String> {
    let s = cwd.to_string_lossy();
    let clean = s.strip_prefix(r"\\?\").unwrap_or(&s);
    if looks_windows_drive(clean) {
        return Some(clean.to_owned());
    }
    let norm = clean.replace('\\', "/");
    if let Some(rest) = norm.strip_prefix("//") {
        let host = rest.split('/').next().unwrap_or("");
        if host.eq_ignore_ascii_case("wsl$") || host.eq_ignore_ascii_case("wsl.localhost") {
            return Some(clean.to_owned());
        }
    }
    None
}

/// Runs `kiri <args>` inside Kiri's WSL distro with optional Windows `--cd`,
/// forwarded `WSLENV` variables, extra env pairs, and optional stdin bytes,
/// returning WSL's exit code instead of exiting immediately.
pub(crate) fn run_status(
    args: &[String],
    cwd: Option<&Path>,
    extra_env: &[(&str, &str)],
    wslenv_vars: &[&str],
    ctx_probe: Option<(bool, &str)>,
    stdin_bytes: Option<&[u8]>,
) -> io::Result<i32> {
    if let Some(help) = help_for(args) {
        println!("{help}");
        return Ok(0);
    }
    let distro = distro().ok_or_else(|| io::Error::other("Kiri isn't set up yet. Open Kiri from the Start menu first"))?;
    let system = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let mut cmd = Command::new(system.join("System32").join("wsl.exe"));
    if let Some(dir) = cwd.and_then(clean_cd_dir) {
        cmd.arg("--cd").arg(dir);
    }
    if let Some((true, wsl_ctx)) = ctx_probe {
        // If a Windows drive/path exists on Windows (e.g. mapped SMB share)
        // but isn't mounted in WSL, exit with KIRI_FALLBACK_EXIT so Windows
        // `docker.exe` handles the build cleanly.
        let mut full = Vec::new();
        full.extend(["-d", &distro, "-u", "root", "-e", "sh", "-c"].map(str::to_owned));
        let check_script = format!(
            "if [ ! -e \"$1\" ] && [ -n \"$KIRI_FALLBACK_EXIT\" ]; then exit \"$KIRI_FALLBACK_EXIT\"; fi; shift; {SCRIPT}"
        );
        full.push(check_script);
        full.push("kiri".to_owned());
        full.push(wsl_ctx.to_owned());
        full.extend(forward_args(args));
        cmd.args(&full);
    } else {
        cmd.args(wsl_command_args(&distro, args));
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    let merged = merge_wslenv(std::env::var("WSLENV").ok().as_deref(), wslenv_vars);
    if !merged.is_empty() {
        cmd.env("WSLENV", merged);
    }
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| io::Error::other(format!("could not run wsl.exe ({e})")))?;
    if let (Some(bytes), Some(mut child_in)) = (stdin_bytes, child.stdin.take()) {
        let _ = child_in.write_all(bytes);
    }
    let status = child
        .wait()
        .map_err(|e| io::Error::other(format!("could not wait for wsl.exe ({e})")))?;
    Ok(status.code().unwrap_or(1))
}

/// Runs `kiri <args>` inside WSL forwarding `wslenv_vars` and exits with its code.
pub fn run_with_env(args: &[String], wslenv_vars: &[&str]) -> io::Result<()> {
    let code = run_status(args, None, &[], wslenv_vars, None, None)?;
    std::process::exit(code)
}

/// Runs `kiri <args>` in WSL and exits with its exit code.
/// Translates Windows file paths in `kiri proxy import <PATH>` to WSL paths so
/// `kiri proxy import C:\Users\me\.kiri\proxy.json` works cleanly from Windows.
pub(crate) fn translate_proxy_args(args: &[String], cwd: &str, engine_distro: Option<&str>) -> Vec<String> {
    let mut out = args.to_vec();
    if out.first().map(String::as_str) != Some("proxy") {
        return out;
    }
    let mut i = 1;
    let mut saw_import = false;
    while i < out.len() {
        if out[i] == "--json" {
            i += 1;
            continue;
        }
        if !saw_import {
            if out[i] == "import" {
                saw_import = true;
                i += 1;
                continue;
            }
            break;
        }
        if out[i] != "-"
            && let Some(wsl_path) = win_to_wsl_path(&out[i], cwd, engine_distro)
        {
            out[i] = wsl_path;
        }
        break;
    }
    out
}

pub fn run(args: &[String]) -> io::Result<()> {
    if let Some(help) = help_for(args) {
        println!("{help}");
        return Ok(());
    }
    if args.len() == 2 && args[0] == "proxy" && args[1] == "example" {
        print!("{{\n  \"mode\": \"custom\",\n  \"http\": \"http://192.168.0.1:1080\",\n  \"https\": \"http://192.168.0.1:1080\",\n  \"no_proxy\": \".localhost,.internal,.local,.lan\",\n  \"containers\": true\n}}\n");
        return Ok(());
    }
    if let [m, verb, name, rest @ ..] = args
        && m == "machine"
        && verb == "shell"
    {
        return machine_shell(name, rest);
    }
    if let [d, verb, rest @ ..] = args
        && d == "diag"
        && verb == "report"
        && diag_report(rest)?
    {
        return Ok(());
    }
    if args.len() == 1 && args[0] == "start" {
        #[cfg(windows)]
        {
            start_windows_engine(&crate::client::pipe())?;
            println!("Kiri is started");
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            clear_stopped_marker();
        }
    }
    let distro = distro().ok_or_else(|| io::Error::other("Kiri isn't set up yet. Open Kiri from the Start menu first"))?;
    let cwd = std::env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let forwarded = translate_proxy_args(args, &cwd, Some(&distro));
    // wsl.exe from System32, never one found in the current folder.
    let system = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let status = Command::new(system.join("System32").join("wsl.exe"))
        .args(wsl_command_args(&distro, &forwarded))
        .status()
        .map_err(|e| io::Error::other(format!("could not run wsl.exe ({e})")))?;
    std::process::exit(status.code().unwrap_or(1))
}

/// Strips embedded UTF-16 NULs (`\0`), byte-order marks (`\u{feff}`), and
/// surrounding whitespace from a persisted WSL distro name (matching
/// `crates/kiri-win/src/setup.rs::clean_distro_name`).
pub(crate) fn clean_distro_name(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|&c| c != '\0' && c != '\u{feff}').collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

pub(crate) fn distro_from_setup_json(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let json = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    v["distro"].as_str().and_then(clean_distro_name)
}

/// The distro setup put the engine in (crates/kiri-win/src/setup.rs).
pub(crate) fn distro() -> Option<String> {
    let dir = PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("Kiri");
    distro_from_setup_json(&dir.join("setup.json"))
}

/// `kiri machine shell NAME [-- CMD...]` on Windows: Kiri's docker.exe runs
/// the exec, with the console as its terminal, as `kiri exec` does
/// (crates/kiri/src/docker.rs). Kiri's WSL distro has no docker CLI, so the
/// Linux `kiri` could not open it there. The machine was made by root in
/// WSL, so the shell is root's, in /root.
fn machine_shell(name: &str, rest: &[String]) -> io::Result<()> {
    use std::io::IsTerminal;
    let tty = if std::io::stdin().is_terminal() { "-it" } else { "-i" };
    let mut args: Vec<String> = ["exec", tty, "-u", "root", "-w", "/root", "-e", "HOME=/root"].map(str::to_owned).to_vec();
    args.push(format!("machine-{name}"));
    match rest {
        [dd, cmd @ ..] if dd == "--" && !cmd.is_empty() => args.extend(cmd.iter().cloned()),
        // bash when the distro has it, else its sh.
        _ => args.extend(["sh", "-c", "exec $(command -v bash || command -v sh) -l"].map(str::to_owned)),
    }
    crate::docker::run(&args)
}

#[cfg(test)]
mod tests {
    use super::{COMMANDS, SCRIPT, clear_stopped_marker_at, forward_args, parse_diag_report_args, stopped_marker_in, wake_over_stream, wsl_command_args};
    use std::io::{self, Cursor, Read, Write};
    use std::path::PathBuf;

    struct MockPipe {
        sent: Vec<u8>,
        writes: usize,
        reply: Cursor<Vec<u8>>,
    }

    impl MockPipe {
        fn new(reply: &[u8]) -> Self {
            Self { sent: Vec::new(), writes: 0, reply: Cursor::new(reply.to_vec()) }
        }
    }

    impl Read for MockPipe {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reply.read(buf)
        }
    }

    impl Write for MockPipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            self.sent.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn windows_control_post_fits_in_one_pipe_message() {
        for endpoint in ["/kiri/wake", "/kiri/stop"] {
            let mut pipe = MockPipe::new(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
            super::post_over_stream(&mut pipe, endpoint).unwrap();
            assert_eq!(
                pipe.writes, 1,
                "{endpoint} request was split across pipe messages"
            );
            assert_eq!(
                pipe.sent,
                format!(
                    "POST {endpoint} HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                )
                .into_bytes()
            );
        }
    }

    #[test]
    fn windows_control_get_fits_in_one_pipe_message() {
        let body = r#"{"running":true}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut pipe = MockPipe::new(reply.as_bytes());
        let json = super::get_json_over_stream(&mut pipe, "/kiri/status").unwrap();
        assert_eq!(json["running"], true);
        assert_eq!(pipe.writes, 1, "GET request was split across pipe messages");
        assert_eq!(
            pipe.sent,
            b"GET /kiri/status HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn windows_start_clears_stopped_marker_and_wakes_over_pipe() {
        let dir = std::env::temp_dir().join(format!("kiri-wsl-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let marker = stopped_marker_in(&dir);
        assert_eq!(marker, dir.join("Kiri").join("stopped"));
        std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
        std::fs::write(&marker, b"").unwrap();
        assert!(marker.is_file());
        clear_stopped_marker_at(&marker);
        assert!(!marker.exists());
        // Clearing when already absent is a no-op.
        clear_stopped_marker_at(&marker);

        // 204 No Content succeeds and sends POST /kiri/wake.
        let mut pipe = MockPipe::new(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
        wake_over_stream(&mut pipe).unwrap();
        let wire = String::from_utf8(pipe.sent).unwrap();
        assert!(wire.starts_with("POST /kiri/wake HTTP/1.1\r\n"), "{wire}");
        assert!(wire.contains("\r\nConnection: close\r\n"), "{wire}");

        // 404 (older engine without wake) is also accepted cleanly.
        let mut old = MockPipe::new(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        wake_over_stream(&mut old).unwrap();

        // 503 surfaces the daemon/pipe JSON message.
        let body = r#"{"message":"Kiri's setup isn't finished: open Kiri to finish it"}"#;
        let reply = format!("HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let mut refused = MockPipe::new(reply.as_bytes());
        let err = wake_over_stream(&mut refused).unwrap_err();
        assert_eq!(err.to_string(), "Kiri's setup isn't finished: open Kiri to finish it");

        // Closed pipe without response returns UnexpectedEof so caller can fall back.
        let mut eof = MockPipe::new(b"");
        let err = wake_over_stream(&mut eof).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // Stop marker write + POST /kiri/stop over pipe.
        super::write_stopped_marker_at(&marker);
        assert!(marker.is_file());
        let mut stop_pipe = MockPipe::new(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
        super::stop_over_stream(&mut stop_pipe).unwrap();
        let stop_wire = String::from_utf8(stop_pipe.sent).unwrap();
        assert!(stop_wire.starts_with("POST /kiri/stop HTTP/1.1\r\n"), "{stop_wire}");

        // GET JSON over stream (Content-Length and chunked).
        let json_body = r#"{"forge":{"installed":true,"version":"0.1.2","worker_running":true}}"#;
        let json_reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{json_body}",
            json_body.len()
        );
        let mut get_pipe = MockPipe::new(json_reply.as_bytes());
        let got = super::get_json_over_stream(&mut get_pipe, "/kiri/builder").unwrap();
        assert_eq!(got["forge"]["version"].as_str(), Some("0.1.2"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forwards_scan_to_wsl() {
        assert!(COMMANDS.contains(&"scan"));
        assert!(COMMANDS.contains(&"addresses"));
    }

    #[test]
    fn forwards_k8s_set_version_and_k3s_args_to_wsl() {
        assert!(COMMANDS.contains(&"k8s"));
        let s = |list: &[&str]| list.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
        let args = s(&[
            "k8s",
            "set",
            "--version",
            "v1.31.4-k3s1",
            "--k3s-arg",
            "--flannel-backend=none",
            "--k3s-arg",
            "--disable=traefik",
            "--clear-k3s-args",
        ]);
        assert_eq!(
            wsl_command_args("Kiri", &args),
            s(&[
                "-d",
                "Kiri",
                "-u",
                "root",
                "-e",
                "sh",
                "-c",
                SCRIPT,
                "kiri",
                "k8s",
                "set",
                "--version",
                "v1.31.4-k3s1",
                "--k3s-arg",
                "--flannel-backend=none",
                "--k3s-arg",
                "--disable=traefik",
                "--clear-k3s-args",
            ])
        );
        // Empty string values (`--version ""`, `--tls-san ""`, `--k3s-arg ""`) are combined into
        // `--flag=` so wsl.exe on Windows cannot drop a bare empty token.
        assert_eq!(
            forward_args(&s(&["k8s", "set", "--version", "", "--tls-san", ""])),
            s(&["k8s", "set", "--version=", "--tls-san="])
        );
        assert_eq!(
            forward_args(&s(&["k8s", "set", "--version", "default"])),
            s(&["k8s", "set", "--version", "default"])
        );
    }

    #[test]
    fn parses_windows_diag_report_out_and_send_flags() {
        let s = |list: &[&str]| list.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
        assert_eq!(parse_diag_report_args(&s(&[])), Some((None, false)));
        assert_eq!(
            parse_diag_report_args(&s(&["--out", r"C:\Temp\kiri-test-report.txt"])),
            Some((Some(PathBuf::from(r"C:\Temp\kiri-test-report.txt")), false))
        );
        assert_eq!(
            parse_diag_report_args(&s(&["-o", r"C:\Temp\report.txt", "--send"])),
            Some((Some(PathBuf::from(r"C:\Temp\report.txt")), true))
        );
        assert_eq!(
            parse_diag_report_args(&s(&[r"--out=C:\Temp\eq-report.txt"])),
            Some((Some(PathBuf::from(r"C:\Temp\eq-report.txt")), false))
        );
        assert_eq!(parse_diag_report_args(&s(&["--out"])), None);
        assert_eq!(parse_diag_report_args(&s(&["--unknown"])), None);
    }

    #[test]
    fn help_for_intercepts_wsl_commands_without_intercepting_container_help() {
        use super::help_for;
        let s = |list: &[&str]| list.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
        assert_eq!(help_for(&s(&["gpu", "dra-plugin", "--help"])), Some(
            "usage: kiri gpu dra-plugin [--driver NAME] [--node-name NAME]\n                           [--kubeconfig PATH] [--cdi-dir PATH]\n                           [--registrar-socket PATH] [--plugin-socket PATH]\n                           [--state-dir PATH]",
        ));
        #[cfg(unix)]
        assert_eq!(
            help_for(&s(&["gpu", "dra-plugin", "--help"])),
            Some(crate::dra_plugin::USAGE)
        );
        for cmd in [
            &["start", "--help"][..],
            &["start", "-h"],
            &["k8s", "--help"],
            &["k8s", "-h"],
            &["k8s", "help"],
            &["k8s", "set", "--help"],
            &["machine", "--help"],
            &["machine", "create", "-h"],
            &["machine", "shell", "--help"],
            &["machine", "shell", "dev", "--help"],
            &["diag", "--help"],
            &["diag", "report", "--help"],
            &["diag", "logs", "-h"],
            &["usb", "--help"],
            &["usb", "attach", "-h"],
            &["gpu", "--help"],
            &["gpu", "dra-plugin", "--help"],
            &["domains", "--help"],
            &["proxy", "--help"],
            &["proxy", "set", "-h"],
            &["proxy", "help"],
            &["addresses", "--help"],
            &["addresses", "set", "-h"],
            &["addresses", "help"],
            &["registry", "--help"],
            &["scan", "--help"],
            &["storage", "--help"],
            &["storage", "reclaim", "-h"],
        ] {
            let text = help_for(&s(cmd)).unwrap_or_else(|| panic!("expected help for {cmd:?}"));
            assert!(text.starts_with("usage: kiri "), "{cmd:?}: {text}");
        }
        assert!(help_for(&s(&["k8s", "set", "--help"])).unwrap().contains("kiri k8s set"));

        // Must NOT intercept container commands after `--` or non-help invocations.
        for pass_through in [
            &["start"][..],
            &["k8s", "status"],
            &["machine", "list"],
            &["machine", "shell", "dev", "--", "uname", "--help"],
            &["machine", "shell", "dev", "--", "-h"],
            &["scan", "alpine"],
            &["scan", "help"],
            &["diag", "report"],
        ] {
            assert_eq!(help_for(&s(pass_through)), None, "must not intercept {pass_through:?}");
        }
    }

    #[test]
    fn translates_windows_paths_and_build_args_for_wsl() {
        use super::{TranslatedBuildArgs, merge_wslenv, translate_build_args, win_to_wsl_path};
        assert_eq!(
            win_to_wsl_path(r"C:\small-demo", r"C:\Users\me", Some("kiri")).as_deref(),
            Some("/mnt/c/small-demo")
        );
        assert_eq!(
            win_to_wsl_path(".", r"C:\small-demo", Some("kiri")).as_deref(),
            Some("/mnt/c/small-demo")
        );
        assert_eq!(
            super::translate_proxy_args(
                &["proxy", "import", r"C:\Users\me\.kiri\proxy.json", "--json"].map(str::to_owned),
                r"C:\Users\me",
                Some("kiri"),
            ),
            vec!["proxy", "import", "/mnt/c/Users/me/.kiri/proxy.json", "--json"]
        );
        assert_eq!(
            super::translate_proxy_args(
                &["proxy", "import", "-"].map(str::to_owned),
                r"C:\Users\me",
                Some("kiri"),
            ),
            vec!["proxy", "import", "-"]
        );
        assert_eq!(
            win_to_wsl_path(r".\docker\Dockerfile.dev", r"C:\small-demo", Some("kiri")).as_deref(),
            Some("/mnt/c/small-demo/docker/Dockerfile.dev")
        );
        assert_eq!(
            win_to_wsl_path(r"\\wsl.localhost\kiri\root\proj", r"C:\small-demo", Some("kiri")).as_deref(),
            Some("/root/proj")
        );
        assert_eq!(
            win_to_wsl_path(r"\\wsl.localhost\Ubuntu\home\u", r"C:\small-demo", Some("kiri")),
            None
        );
        assert_eq!(
            win_to_wsl_path(r"\\server\share\proj", r"C:\small-demo", Some("kiri")),
            None
        );

        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
        let TranslatedBuildArgs::Wsl { args, ctx_probe } = translate_build_args(
            &s(&[
                "-t",
                "small-win:v1",
                "-f",
                r"sub\Dockerfile",
                "--iidfile",
                r"C:\out\id.txt",
                "--secret",
                r"id=s,src=C:\sec\tok.txt",
                "--build-context",
                r"extra=..\shared",
                ".",
            ]),
            r"C:\small-demo",
            Some("kiri"),
            false,
            |_| true,
        ) else {
            panic!("expected Wsl translation");
        };
        assert_eq!(
            args,
            s(&[
                "-t",
                "small-win:v1",
                "-f",
                "/mnt/c/small-demo/sub/Dockerfile",
                "--iidfile",
                "/mnt/c/out/id.txt",
                "--secret",
                "id=s,src=/mnt/c/sec/tok.txt",
                "--build-context",
                "extra=/mnt/c/shared",
                "/mnt/c/small-demo",
            ])
        );
        assert_eq!(ctx_probe, Some((true, "/mnt/c/small-demo".to_owned())));

        // UNC share context falls back to Windows docker.exe.
        assert!(matches!(
            translate_build_args(&s(&[r"\\files\proj"]), r"C:\small-demo", Some("kiri"), false, |_| true),
            TranslatedBuildArgs::Fallback(_)
        ));

        // Standalone output tar path translates when allow_standalone_paths = true.
        let TranslatedBuildArgs::Wsl { args, .. } = translate_build_args(
            &s(&["-o", r"type=oci,dest=C:\out\img.tar", "."]),
            r"C:\small-demo",
            Some("kiri"),
            true,
            |_| true,
        ) else {
            panic!("expected standalone translation");
        };
        assert_eq!(args, s(&["-o", "type=oci,dest=/mnt/c/out/img.tar", "/mnt/c/small-demo"]));

        // WSLENV merge preserves existing vars without duplicates.
        assert_eq!(
            merge_wslenv(Some("FOO:KIRI_NATIVE_BUILD"), &["KIRI_NATIVE_BUILD", "KIRI_FALLBACK_EXIT"]),
            "FOO:KIRI_NATIVE_BUILD:KIRI_FALLBACK_EXIT"
        );
    }

    #[test]
    fn windows_cli_report_prefers_shell_desktop_over_profile_guess() {
        let root = std::env::temp_dir().join(format!(
            "kiri-wsl-report-desktop-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let profile = root.join("Users").join("alice");
        let stale_desktop = profile.join("Desktop");
        let redirected = root.join("OneDrive - 桌面").join("Desktop");
        std::fs::create_dir_all(&stale_desktop).unwrap();
        std::fs::create_dir_all(&redirected).unwrap();

        assert_eq!(
            super::default_windows_report_out_with(Some(redirected.clone()), Some(profile.clone()), 1_700_000_000).unwrap(),
            redirected.join("kiri-report-1700000000.txt")
        );
        assert_eq!(
            super::default_windows_report_out_with(Some(redirected.clone()), None, 1_700_000_000).unwrap(),
            redirected.join("kiri-report-1700000000.txt")
        );
        assert_eq!(
            super::default_windows_report_out_with(None, Some(profile.clone()), 1_700_000_000).unwrap(),
            stale_desktop.join("kiri-report-1700000000.txt")
        );
        std::fs::remove_dir_all(&stale_desktop).unwrap();
        assert_eq!(
            super::default_windows_report_out_with(None, Some(profile.clone()), 1_700_000_000).unwrap(),
            profile.join("kiri-report-1700000000.txt")
        );
        assert!(super::default_windows_report_out_with(None, None, 1_700_000_000).is_err());

        let _ = std::fs::remove_dir_all(&root);

        #[cfg(windows)]
        {
            let shell = super::shell_desktop_folder().expect("FOLDERID_Desktop on Windows");
            assert!(shell.is_absolute(), "{}", shell.display());
        }
    }

    #[test]
    fn windows_engine_start_locates_kiri_win_and_classifies_wake_errors() {
        let base = std::env::temp_dir().join(format!("kiri-win-exe-find-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let bundle = base.join("bundle");
        let bin = bundle.join("bin");
        let local = base.join("LocalAppData");
        let pf = base.join("ProgramFiles");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(local.join("Kiri")).unwrap();
        std::fs::create_dir_all(pf.join("Kiri")).unwrap();

        let cur_exe = bin.join("kiri.exe");
        std::fs::write(&cur_exe, b"cli").unwrap();
        assert_eq!(
            super::find_windows_kiri_win_exe(Some(&cur_exe), Some(&local), Some(&pf)),
            None
        );

        let pf_win = pf.join("Kiri").join("kiri-win.exe");
        std::fs::write(&pf_win, b"pf").unwrap();
        assert_eq!(
            super::find_windows_kiri_win_exe(Some(&cur_exe), Some(&local), Some(&pf)).as_deref(),
            Some(pf_win.as_path())
        );

        let local_win = local.join("Kiri").join("kiri-win.exe");
        std::fs::write(&local_win, b"local").unwrap();
        assert_eq!(
            super::find_windows_kiri_win_exe(Some(&cur_exe), Some(&local), Some(&pf)).as_deref(),
            Some(local_win.as_path())
        );

        let parent_win = bundle.join("kiri-win.exe");
        std::fs::write(&parent_win, b"parent").unwrap();
        assert_eq!(
            super::find_windows_kiri_win_exe(Some(&cur_exe), Some(&local), Some(&pf)).as_deref(),
            Some(parent_win.as_path())
        );

        let sibling_win = bin.join("kiri-win.exe");
        std::fs::write(&sibling_win, b"sibling").unwrap();
        assert_eq!(
            super::find_windows_kiri_win_exe(Some(&cur_exe), Some(&local), Some(&pf)).as_deref(),
            Some(sibling_win.as_path())
        );

        assert_eq!(super::kiri_win_background_args(r"\\.\pipe\kiri"), vec!["--background"]);
        assert_eq!(super::kiri_win_background_args(r"\\.\pipe\KIRI"), vec!["--background"]);
        assert_eq!(
            super::kiri_win_background_args(r"\\.\pipe\kiri-custom"),
            vec!["--background", "--pipe", r"\\.\pipe\kiri-custom"]
        );

        assert!(super::is_transient_wake_error(&io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "eof"
        )));
        assert!(super::is_transient_wake_error(&io::Error::other(
            "Kiri's engine is starting"
        )));
        assert!(!super::is_transient_wake_error(&io::Error::other(
            "Kiri's setup isn't finished: open Kiri to finish it"
        )));
        assert!(!super::is_transient_wake_error(&io::Error::other(
            "Kiri is moving its data to D:\\Kiri"
        )));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn build_windows_command_line_quotes_spaces_empty_and_rejects_nul() {
        let exe = PathBuf::from(r"C:\Program Files\Kiri\kiri-win.exe");
        let args = vec![
            "--background".to_owned(),
            "--pipe".to_owned(),
            r"\\.\pipe\kiri custom".to_owned(),
            String::new(),
            r#"a\"b"#.to_owned(),
            r"C:\trailing\".to_owned(),
            r"C:\with space\".to_owned(),
        ];
        let wide = super::build_windows_command_line(&exe, &args).unwrap();
        assert_eq!(wide.last(), Some(&0));
        let rendered = String::from_utf16(&wide[..wide.len() - 1]).unwrap();
        assert_eq!(
            rendered,
            r#""C:\Program Files\Kiri\kiri-win.exe" --background --pipe "\\.\pipe\kiri custom" "" "a\\\"b" C:\trailing\ "C:\with space\\""#
        );

        assert!(super::build_windows_command_line(&exe, &["bad\0arg".to_owned()]).is_err());
        assert!(super::build_windows_command_line(std::path::Path::new("bad\0exe"), &[]).is_err());
    }

    #[test]
    fn distro_from_setup_json_strips_utf16_nuls_and_bom() {
        let dir = std::env::temp_dir().join(format!(
            "kiri-wsl-distro-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let path = dir.join("setup.json");
        let raw_nul = br#"{"done":true,"linux":"kiri","distro":"k\u0000i\u0000r\u0000i\u0000\r\u0000\n\u0000"}"#;
        std::fs::write(&path, raw_nul).unwrap();
        assert_eq!(super::distro_from_setup_json(&path).as_deref(), Some("kiri"));
        assert_eq!(std::fs::read(&path).unwrap(), raw_nul);

        std::fs::write(&path, "{\"done\":true,\"distro\":\"\u{feff}U\\u0000b\\u0000u\\u0000n\\u0000t\\u0000u\\u0000-24.04  \"}").unwrap();
        assert_eq!(super::distro_from_setup_json(&path).as_deref(), Some("Ubuntu-24.04"));

        let mut bom_prefix = vec![0xEF, 0xBB, 0xBF];
        bom_prefix.extend_from_slice(br#"{"done":true,"distro":"kiri"}"#);
        std::fs::write(&path, &bom_prefix).unwrap();
        assert_eq!(super::distro_from_setup_json(&path).as_deref(), Some("kiri"));

        std::fs::write(&path, br#"{"done":true,"distro":"\u0000 \u0000"}"#).unwrap();
        assert_eq!(super::distro_from_setup_json(&path), None);

        std::fs::write(&path, b"{not valid json").unwrap();
        assert_eq!(super::distro_from_setup_json(&path), None);
        assert_eq!(super::distro_from_setup_json(&dir.join("missing.json")), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_detached_spawn_child_noop() {
        let Ok(sleep_ms) = std::env::var("KIRI_TEST_CHILD_SLEEP_MS") else {
            return;
        };
        if let Some(ready) = std::env::var_os("KIRI_TEST_CHILD_READY") {
            let _ = std::fs::write(ready, b"alive");
        }
        let ms: u64 = sleep_ms.parse().unwrap_or(20_000);
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }

    #[cfg(windows)]
    #[test]
    fn windows_detached_spawn_does_not_inherit_caller_pipes() {
        use std::ffi::c_void;
        use std::process::{Command, Stdio};
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        const PROCESS_TERMINATE: u32 = 0x0001;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const WAIT_TIMEOUT: u32 = 0x0000_0102;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> *mut c_void;
            fn WaitForSingleObject(hHandle: *mut c_void, dwMilliseconds: u32) -> u32;
            fn TerminateProcess(hProcess: *mut c_void, uExitCode: u32) -> i32;
            fn CloseHandle(hObject: *mut c_void) -> i32;
        }

        if std::env::var_os("KIRI_TEST_DETACHED_PARENT").is_some() {
            let exe = std::env::current_exe().unwrap();
            let ready = PathBuf::from(std::env::var_os("KIRI_TEST_CHILD_READY").unwrap());
            let pid_file = PathBuf::from(std::env::var_os("KIRI_TEST_CHILD_PID").unwrap());
            let child_args = vec![
                "--exact".to_owned(),
                "wsl::tests::windows_detached_spawn_child_noop".to_owned(),
                "--nocapture".to_owned(),
            ];
            let mut child = super::win_proc::spawn_detached_null(&exe, &child_args).unwrap();
            let wait_until = Instant::now() + Duration::from_secs(10);
            while !ready.is_file() {
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("detached child exited before writing ready marker: {status}");
                }
                assert!(Instant::now() < wait_until, "timed out waiting for detached child");
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(child.try_wait().unwrap().is_none(), "child should still be running");
            std::fs::write(&pid_file, child.pid().to_string()).unwrap();
            println!("parent-stdout");
            eprintln!("parent-stderr");
            let _ = io::stdout().flush();
            let _ = io::stderr().flush();
            std::process::exit(0);
        }

        struct Cleanup {
            dir: PathBuf,
            pid_file: PathBuf,
        }

        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Ok(text) = std::fs::read_to_string(&self.pid_file)
                    && let Ok(pid) = text.trim().parse::<u32>()
                {
                    // SAFETY: `pid` came from the child we spawned; `OpenProcess` returns
                    // NULL if the process already exited.
                    unsafe {
                        let h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid);
                        if !h.is_null() {
                            TerminateProcess(h, 1);
                            WaitForSingleObject(h, 5000);
                            CloseHandle(h);
                        }
                    }
                }
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "kiri-wsl-pipe-inherit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ready_file = dir.join("child.ready");
        let pid_file = dir.join("child.pid");
        let _cleanup = Cleanup {
            dir: dir.clone(),
            pid_file: pid_file.clone(),
        };

        let exe = std::env::current_exe().unwrap();
        let mut parent = Command::new(&exe)
            .args([
                "--exact",
                "wsl::tests::windows_detached_spawn_does_not_inherit_caller_pipes",
                "--nocapture",
            ])
            .env("KIRI_TEST_DETACHED_PARENT", "1")
            .env("KIRI_TEST_CHILD_READY", &ready_file)
            .env("KIRI_TEST_CHILD_PID", &pid_file)
            .env("KIRI_TEST_CHILD_SLEEP_MS", "20000")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut out_pipe = parent.stdout.take().unwrap();
        let mut err_pipe = parent.stderr.take().unwrap();
        let (out_tx, out_rx) = mpsc::channel();
        let (err_tx, err_rx) = mpsc::channel();
        let out_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let res = out_pipe.read_to_end(&mut buf).map(|_| buf);
            let _ = out_tx.send(res);
        });
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let res = err_pipe.read_to_end(&mut buf).map(|_| buf);
            let _ = err_tx.send(res);
        });

        let started = Instant::now();
        let stdout = out_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("stdout pipe hung waiting for detached child to exit")
            .unwrap();
        let stderr = err_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("stderr pipe hung waiting for detached child to exit")
            .unwrap();
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(5), "pipe EOF took too long: {elapsed:?}");

        let _ = out_reader.join();
        let _ = err_reader.join();
        let status = parent.wait().unwrap();
        assert!(status.success(), "parent failed: {status}");
        assert!(String::from_utf8_lossy(&stdout).contains("parent-stdout"));
        assert!(String::from_utf8_lossy(&stderr).contains("parent-stderr"));

        // Confirm the long-lived grandchild was still alive when both pipes hit EOF.
        let child_pid: u32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
        // SAFETY: `child_pid` was written by our parent helper after spawning the child.
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, child_pid);
            assert!(!h.is_null(), "detached child exited prematurely");
            let wait = WaitForSingleObject(h, 0);
            assert_eq!(wait, WAIT_TIMEOUT, "detached child should still be running after pipe EOF");
            TerminateProcess(h, 1);
            WaitForSingleObject(h, 5000);
            CloseHandle(h);
        }
    }
}
