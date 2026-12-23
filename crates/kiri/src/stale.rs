//! An older `kiri` that terminals run instead of this one: how an update
//! or reinstall seems not to have happened. Mac and Linux.
use std::path::{Path, PathBuf};
use std::process::Command;

const STALE_MARKER: &str = "__KIRI_STALE__=";

/// The first `kiri` on the user's PATH, when it isn't this Kiri's: an older
/// copy (a manual build in ~/.local/bin, Homebrew, a file in /usr/local/bin)
/// that runs instead of this one in every terminal. Reported, never deleted.
/// The PATH is the login shell's: a window opened from Finder or the app
/// menu has only the system's, without ~/.local/bin and the like.
pub fn stale_kiri() -> Option<PathBuf> {
    let ours = std::fs::canonicalize(our_kiri()?).ok()?;
    let shell = std::env::var("SHELL").ok().filter(|s| s.starts_with('/')).unwrap_or_else(|| "/bin/sh".into());
    let out = Command::new(&shell)
        .args(["-ilc", "printf '\\n__KIRI_STALE__='; command -v kiri"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let found = parse_stale_output(out.status.success(), &String::from_utf8_lossy(&out.stdout))?;
    stale_kiri_match(&found, &ours)
}

/// Extracts the absolute path printed after `STALE_MARKER` by `command -v kiri`,
/// ignoring any login-shell banners, MOTD lines, or `.hushlogin` notices.
fn parse_stale_output(status_ok: bool, stdout: &str) -> Option<String> {
    if !status_ok {
        return None;
    }
    stdout
        .lines()
        .rev()
        .filter_map(|line| line.strip_prefix(STALE_MARKER))
        .map(str::trim)
        .find(|p| p.starts_with('/'))
        .map(str::to_owned)
}

/// Decides whether `found` is a real stale `kiri` binary shadowing `ours`.
fn stale_kiri_match(found: &str, ours: &Path) -> Option<PathBuf> {
    // The snap's own command: /snap/bin/kiri is a link to snapd's launcher,
    // which runs this snap's usr/bin/kiri.
    if found == "/snap/bin/kiri" && ours.starts_with("/snap/kiri/") {
        return None;
    }
    let real = std::fs::canonicalize(found).ok()?;
    if !real.is_file() || real == ours {
        return None;
    }
    Some(PathBuf::from(found))
}

/// This Kiri's `kiri`: the running binary on the Mac (the window is the same
/// binary), `/usr/local/bin/kiri` for a Linux AppImage, or the package's
/// `/usr/bin/kiri` beside Linux's separate window.
fn our_kiri() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    #[cfg(target_os = "linux")]
    let in_appimage = crate::hostaccess::appdir().is_some();
    #[cfg(not(target_os = "linux"))]
    let in_appimage = false;
    let snap = std::env::var_os("SNAP").map(PathBuf::from);
    our_kiri_from(&exe, in_appimage, snap.as_deref(), Path::new("/"))
}

fn our_kiri_from(exe: &Path, in_appimage: bool, snap: Option<&Path>, root: &Path) -> Option<PathBuf> {
    if exe.file_name().is_some_and(|n| n == "kiri") {
        return Some(exe.to_path_buf());
    }
    if in_appimage {
        // An AppImage installs its CLI and engine in /usr/local/bin via host-access.
        // Never fall through to /usr/bin/kiri from a separate distro package, or the
        // AppImage will flag its own /usr/local/bin/kiri as stale on PATH.
        let local = root.join("usr/local/bin/kiri");
        return local.is_file().then_some(local);
    }
    [
        snap.map(|s| s.join("usr/bin/kiri")),
        Some(root.join("run/current-system/sw/bin/kiri")),
        Some(root.join("usr/bin/kiri")),
    ]
    .into_iter()
    .flatten()
    .find(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_root(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("kiri-stale-{tag}-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn stale_kiri_ignores_login_shell_banners_and_nonexistent_paths() {
        // Ubuntu/WSL login shells can print a notice line starting with `/`
        // (such as `/home/user/.hushlogin file.`) when `command -v kiri` fails.
        let ubuntu_banner = "To run a command as administrator (user \"root\"), use \"sudo <command>\".\n\
            /home/user/.hushlogin file.\n\
            \n__KIRI_STALE__=";
        assert_eq!(parse_stale_output(false, ubuntu_banner), None);
        assert_eq!(parse_stale_output(true, ubuntu_banner), None);

        // Aliases or shell functions do not start with `/`.
        assert_eq!(parse_stale_output(true, "\n__KIRI_STALE__=alias kiri='/usr/bin/kiri'\n"), None);

        // A valid path after the sentinel is extracted even with banners before and after.
        let with_banners = "/home/user/.hushlogin file.\n__KIRI_STALE__=/usr/local/bin/kiri\n/some/other/banner\n";
        assert_eq!(parse_stale_output(true, with_banners).as_deref(), Some("/usr/local/bin/kiri"));
        assert_eq!(parse_stale_output(false, with_banners), None);

        // Non-existent paths or directories are never flagged as stale binaries.
        let root = temp_root("match");
        let ours = root.join("ours-kiri");
        let other = root.join("old-kiri");
        let dir = root.join("kiri-dir");
        std::fs::write(&ours, b"new").unwrap();
        std::fs::write(&other, b"old").unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let ours_canon = std::fs::canonicalize(&ours).unwrap();

        assert_eq!(stale_kiri_match(root.join("missing").to_str().unwrap(), &ours_canon), None);
        assert_eq!(stale_kiri_match(dir.to_str().unwrap(), &ours_canon), None);
        assert_eq!(stale_kiri_match(ours.to_str().unwrap(), &ours_canon), None);
        assert_eq!(stale_kiri_match(other.to_str().unwrap(), &ours_canon), Some(other));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn appimage_resolves_local_kiri_without_falling_back_to_distro_package() {
        let root = temp_root("appimage");
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::fs::write(root.join("usr/bin/kiri"), b"deb").unwrap();

        let window_exe = Path::new("/tmp/.mount_Kiri-abc/usr/bin/kiri-window");
        // Before AppImage host-access installs /usr/local/bin/kiri, do not fall back to /usr/bin/kiri.
        assert_eq!(our_kiri_from(window_exe, true, None, &root), None);

        // Once AppImage host-access installs /usr/local/bin/kiri, that is the AppImage's own binary.
        std::fs::create_dir_all(root.join("usr/local/bin")).unwrap();
        std::fs::write(root.join("usr/local/bin/kiri"), b"appimage").unwrap();
        assert_eq!(our_kiri_from(window_exe, true, None, &root), Some(root.join("usr/local/bin/kiri")));

        // Distro package window (not in an AppImage) still resolves to /usr/bin/kiri so a leftover
        // /usr/local/bin/kiri is caught as stale.
        assert_eq!(our_kiri_from(Path::new("/usr/lib/kiri/kiri-window"), false, None, &root), Some(root.join("usr/bin/kiri")));

        // Combined binary (macOS or direct kiri binary) resolves to itself.
        let mac_exe = Path::new("/Applications/Kiri.app/Contents/MacOS/kiri");
        assert_eq!(our_kiri_from(mac_exe, false, None, &root), Some(mac_exe.to_path_buf()));

        let _ = std::fs::remove_dir_all(&root);
    }
}
