//! Built-in host GPU bridge and cross-platform GPU configuration (`~/.kiri/gpu.json`).
//!
//! On macOS Apple Silicon (#356), serves a local Unix socket at
//! `~/.kiri/run/gpu.sock` (mode `0600` in a `0700` directory, verifying
//! `getpeereid` on every connection) that Phase 1's vsock port 1043 relays into
//! `--gpus` containers and Kubernetes DRA pods as `/run/kiri/gpu.sock`:
//! - `GET /v1/info` - live Apple Metal hardware telemetry (`MTLCreateSystemDefaultDevice`).
//! - `POST /v1/metal/compute` - native Metal compute shader execution (MSL source,
//!   input/output shared buffers, bounded memory/thread/concurrency caps).
//! - `GET /v1/models`, `POST /v1/chat/completions`, `POST /v1/completions`,
//!   `POST /v1/embeddings` - loopback-only proxy to a local `llama.cpp` /
//!   OpenAI-compatible inference server when configured in `~/.kiri/gpu.json`
//!   (or `KIRI_LLAMA_UPSTREAM`).
//!
//! Respects an externally managed `KIRI_GPU_SOCK` (such as `varco`) and never
//! overwrites it. On Linux and Windows WSL2, persists `gpu.json` and reports
//! host GPU / CDI / WSL2 status uniformly through `GET /kiri/gpu`.

use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(target_os = "linux")]
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

static CONFIG_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static CONFIG_LOCK: Mutex<()> = Mutex::new(());

/// Persisted GPU preferences in `~/.kiri/gpu.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuConfig {
    /// Whether Kiri's built-in GPU support (including the Apple Silicon Metal
    /// bridge) is enabled. Defaults to true.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional loopback URL of a local `llama.cpp` / OpenAI-compatible
    /// inference server (e.g. `http://127.0.0.1:8080`) proxied through
    /// `/run/kiri/gpu.sock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference_url: Option<String>,
}

fn default_true() -> bool {
    true
}

impl Default for GpuConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            inference_url: None,
        }
    }
}

/// Validates an inference upstream URL: strictly loopback HTTP
/// (`http://127.0.0.1:<port>`, `http://localhost:<port>`, or `http://[::1]:<port>`)
/// with no credentials, path, query, or fragment so the bridge cannot be abused
/// as an SSRF proxy to LAN or cloud metadata hosts.
pub fn validate_inference_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("inference URL cannot be empty".to_owned());
    }
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return Err(format!(
            "invalid inference URL {raw:?}: only loopback http:// URLs (e.g. http://127.0.0.1:8080) are allowed"
        ));
    };
    if rest.contains(['/', '?', '#', '@', ' ', '\t', '\r', '\n', '\0']) {
        return Err(format!(
            "invalid inference URL {raw:?}: must be http://<loopback-host>:<port> with no path or credentials"
        ));
    }
    let (host, port_str) = if let Some(after_open) = rest.strip_prefix('[') {
        let Some((h, tail)) = after_open.split_once("]:") else {
            return Err(format!("invalid IPv6 inference URL {raw:?}: expected http://[::1]:<port>"));
        };
        if h != "::1" {
            return Err(format!("inference URL host [{h}] must be loopback (::1)"));
        }
        ("[::1]", tail)
    } else {
        let Some((h, p)) = rest.rsplit_once(':') else {
            return Err(format!("invalid inference URL {raw:?}: explicit port is required"));
        };
        let lower = h.to_ascii_lowercase();
        if lower != "127.0.0.1" && lower != "localhost" {
            return Err(format!("inference URL host {h:?} must be loopback (127.0.0.1 or localhost)"));
        }
        ("127.0.0.1", p)
    };
    let port: u16 = port_str
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("invalid inference URL port {port_str:?}"))?;
    Ok(format!("http://{host}:{port}"))
}

#[cfg_attr(not(all(target_os = "macos", target_arch = "aarch64")), allow(dead_code))]
fn parse_loopback_addr(url: &str) -> Option<(SocketAddr, String)> {
    let clean = validate_inference_url(url).ok()?;
    let host_port = clean.strip_prefix("http://")?;
    let addr: SocketAddr = host_port.parse().ok()?;
    if !addr.ip().is_loopback() {
        return None;
    }
    Some((addr, host_port.to_owned()))
}

pub fn config_path() -> io::Result<PathBuf> {
    Ok(super::state_dir()?.join("gpu.json"))
}

pub fn load_config() -> GpuConfig {
    config_path()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice::<GpuConfig>(&b).ok())
        .map(|mut c| {
            c.inference_url = c.inference_url.and_then(|u| validate_inference_url(&u).ok());
            c
        })
        .unwrap_or_default()
}

pub fn save_config(cfg: &GpuConfig) -> io::Result<()> {
    if let Some(ref u) = cfg.inference_url {
        validate_inference_url(u).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    let path = config_path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let seq = CONFIG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(cfg).map_err(io::Error::other)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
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
    }
    #[cfg(not(unix))]
    std::fs::write(&tmp, &bytes)?;
    if let Err(e) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Active inference upstream URL (`KIRI_LLAMA_UPSTREAM` env override, else
/// `gpu.json`), always validated as loopback HTTP.
#[cfg_attr(not(all(target_os = "macos", target_arch = "aarch64")), allow(dead_code))]
pub fn effective_inference_url() -> Option<String> {
    if let Ok(env_url) = std::env::var("KIRI_LLAMA_UPSTREAM")
        && !env_url.trim().is_empty()
    {
        return validate_inference_url(&env_url).ok();
    }
    load_config().inference_url
}

#[cfg_attr(not(all(target_os = "macos", target_arch = "aarch64")), allow(dead_code))]
fn probe_inference_reachable(url: &str) -> bool {
    let Some((addr, _)) = parse_loopback_addr(url) else {
        return false;
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let rel = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&raw[pos..pos + rel]).ok()?;
        let hex = size_line.split(';').next()?.trim();
        let len = usize::from_str_radix(hex, 16).ok()?;
        pos += rel + 2;
        if len == 0 {
            return Some(out);
        }
        if pos.checked_add(len)?.checked_add(2)? > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + len]);
        pos += len;
        if &raw[pos..pos + 2] != b"\r\n" {
            return None;
        }
        pos += 2;
    }
    None
}

/// Probes a single loopback TCP address for an OpenAI-compatible (`/v1/models`),
/// Ollama (`/api/tags`), or `llama-server` (`/props`) HTTP inference server with
/// a single absolute deadline and a 256 KiB response cap. Strictly requires
/// `addr.ip().is_loopback()`.
pub(crate) fn probe_inference_server_at(addr: SocketAddr, label: &str) -> Option<Value> {
    use std::io::Read;
    use std::time::Instant;
    const MAX_PROBE_BYTES: usize = 256 * 1024;
    if !addr.ip().is_loopback() {
        return None;
    }
    let fetch = |path: &str| -> Option<(u16, Value)> {
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(150)).ok()?;
        let _ = s.set_write_timeout(Some(Duration::from_millis(150)));
        // Use HTTP/1.0 so Go net/http (Ollama) and uvicorn/vLLM send unchunked
        // bodies by default; chunked replies are still decoded below if sent.
        let req = format!(
            "GET {path} HTTP/1.0\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).ok()?;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while buf.len() < MAX_PROBE_BYTES {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let _ = s.set_read_timeout(Some(deadline.saturating_duration_since(now)));
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(MAX_PROBE_BYTES - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(_) => return None,
            }
        }
        let split = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = std::str::from_utf8(&buf[..split]).ok()?;
        let raw_body = &buf[split + 4..];
        let status = head
            .lines()
            .next()?
            .split_whitespace()
            .nth(1)?
            .parse::<u16>()
            .ok()?;
        let is_chunked = head.lines().skip(1).any(|line| {
            let Some((k, v)) = line.split_once(':') else {
                return false;
            };
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });
        let decoded = if is_chunked {
            decode_chunked_body(raw_body)?
        } else {
            raw_body.to_vec()
        };
        let body_str = std::str::from_utf8(&decoded).ok()?.trim();
        let parsed: Value = serde_json::from_str(body_str).ok()?;
        Some((status, parsed))
    };

    let url = format!("http://{addr}");
    if let Some((200, v)) = fetch("/v1/models")
        && let Some(arr) = v["data"].as_array()
    {
        let models: Vec<String> = arr
            .iter()
            .filter_map(|m| m["id"].as_str().map(str::to_owned))
            .take(16)
            .collect();
        return Some(json!({
            "name": label,
            "url": url,
            "models": models,
        }));
    }
    if addr.port() == 11434
        && let Some((200, v)) = fetch("/api/tags")
        && let Some(arr) = v["models"].as_array()
    {
        let models: Vec<String> = arr
            .iter()
            .filter_map(|m| m["name"].as_str().map(str::to_owned))
            .take(16)
            .collect();
        return Some(json!({
            "name": "Ollama",
            "url": url,
            "models": models,
        }));
    }
    if let Some((200, v)) = fetch("/props")
        && (v.get("default_generation_settings").is_some_and(Value::is_object)
            || v.get("total_slots").is_some_and(Value::is_u64))
    {
        return Some(json!({
            "name": label,
            "url": url,
            "models": [],
        }));
    }
    None
}

/// Scans standard loopback inference ports (`8080`, `11434`, `1234`, `8000`)
/// for running OpenAI-compatible, Ollama, or `llama.cpp` servers.
pub fn detect_local_inference_servers() -> Value {
    const CANDIDATES: [(&str, u16); 4] = [
        ("llama.cpp / MLX", 8080),
        ("Ollama", 11434),
        ("LM Studio", 1234),
        ("vLLM / OpenAI-compatible", 8000),
    ];
    let mut servers = Vec::new();
    for (label, port) in CANDIDATES {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if let Some(found) = probe_inference_server_at(addr, label) {
            servers.push(found);
        }
    }
    json!({ "servers": servers })
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn bridge_http_roundtrip(sock: &std::path::Path, req: &[u8]) -> Result<(u16, Value), String> {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::time::Instant;
    const MAX_RESP: usize = 256 * 1024;

    let mut s = UnixStream::connect(sock)
        .map_err(|e| format!("could not connect to GPU bridge {}: {e}", sock.display()))?;
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    s.write_all(req)
        .map_err(|e| format!("failed sending request to GPU bridge: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(35);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < MAX_RESP {
        let now = Instant::now();
        if now >= deadline {
            return Err("GPU bridge self-test timed out".to_owned());
        }
        let _ = s.set_read_timeout(Some(deadline.saturating_duration_since(now)));
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_RESP - buf.len());
                buf.extend_from_slice(&chunk[..take]);
            }
            Err(e) => return Err(format!("failed reading GPU bridge response: {e}")),
        }
    }
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "invalid HTTP response from GPU bridge".to_owned())?;
    let head = std::str::from_utf8(&buf[..split])
        .map_err(|_| "non-UTF8 HTTP header from GPU bridge".to_owned())?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "malformed HTTP status line from GPU bridge".to_owned())?;
    let body = serde_json::from_slice::<Value>(&buf[split + 4..]).unwrap_or(Value::Null);
    Ok((status, body))
}

/// Runs a live GPU self-test from the daemon (`POST /kiri/gpu/test`).
pub fn run_self_test() -> Result<Value, String> {
    let cfg = load_config();
    if !cfg.enabled {
        return Err("GPU support is disabled in Kiri; enable it before running a GPU test".to_owned());
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        if !super::ports::gpu_bridge_available() {
            return Err(
                "Apple Silicon GPU bridge socket is not reachable; restart Kiri or verify KIRI_GPU_SOCK".to_owned(),
            );
        }
        let external = std::env::var("KIRI_GPU_SOCK")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        if let Some(ext_sock) = external {
            let (status, info) = bridge_http_roundtrip(
                &ext_sock,
                b"GET /v1/info HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\n\r\n",
            )?;
            if status != 200 || info["ok"].as_bool() != Some(true) {
                let err = info["error"]
                    .as_str()
                    .unwrap_or("bridge did not return {\"ok\":true}");
                return Err(format!(
                    "external GPU bridge health check failed (HTTP {status}): {err}"
                ));
            }
            let dev = info["device"].as_str().unwrap_or("External GPU bridge");
            return Ok(json!({
                "ok": true,
                "mode": "external-bridge-probe",
                "backend": "apple-metal",
                "device": dev,
                "message": format!("External GPU bridge reachable ({dev})"),
            }));
        }
        let sock = super::state_dir()
            .map_err(|e| format!("cannot resolve Kiri state dir: {e}"))?
            .join("run/gpu.sock");
        let a: [f32; 4] = [1.5, 2.5, 3.5, 4.5];
        let b: [f32; 4] = [10.0, 20.0, 30.0, 40.0];
        let a_bytes: Vec<u8> = a.iter().flat_map(|f| f.to_le_bytes()).collect();
        let b_bytes: Vec<u8> = b.iter().flat_map(|f| f.to_le_bytes()).collect();
        let payload = serde_json::to_vec(&json!({
            "source": "#include <metal_stdlib>\nusing namespace metal;\nkernel void vec_add(device const float* a [[buffer(0)]], device const float* b [[buffer(1)]], device float* out [[buffer(2)]], uint id [[thread_position_in_grid]]) { out[id] = a[id] + b[id]; }\n",
            "function": "vec_add",
            "buffers": [
                {"data": b64_encode(&a_bytes), "readback": false},
                {"data": b64_encode(&b_bytes), "readback": false},
                {"length": 16, "readback": true}
            ],
            "grid": [4, 1, 1]
        }))
        .map_err(|e| e.to_string())?;
        let mut req = format!(
            "POST /v1/metal/compute HTTP/1.1\r\nHost: kiri\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        req.extend_from_slice(&payload);
        let (status, res) = bridge_http_roundtrip(&sock, &req)?;
        if status != 200 || res["ok"].as_bool() != Some(true) {
            let msg = res["error"]
                .as_str()
                .unwrap_or("Metal compute failed on GPU bridge");
            return Err(format!("GPU bridge compute failed (HTTP {status}): {msg}"));
        }
        let out_b64 = res["buffers"][2]
            .as_str()
            .ok_or_else(|| "missing Metal output buffer".to_owned())?;
        let out_bytes = b64_decode(out_b64)?;
        let got: Vec<f32> = out_bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes(*c))
            .collect();
        if got != [11.5, 22.5, 33.5, 44.5] {
            return Err(format!("unexpected Metal compute result: {got:?}"));
        }
        let dev = res["device"].as_str().unwrap_or("Apple GPU");
        let dur = res["duration_us"].as_u64().unwrap_or(0);
        Ok(json!({
            "ok": true,
            "mode": "metal-bridge-compute",
            "backend": "apple-metal",
            "device": dev,
            "duration_us": dur,
            "result": got,
            "message": format!("Metal compute via live bridge OK on {dev} ({dur} us)"),
        }))
    }
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        let rep = report();
        if rep["ready"].as_bool() != Some(true) {
            return Err(rep["hint"]
                .as_str()
                .unwrap_or("GPU is not ready")
                .to_owned());
        }
        let backend = rep["backend"].as_str().unwrap_or("gpu");
        let devs = rep["devices"].clone();
        Ok(json!({
            "ok": true,
            "mode": "readiness-check",
            "backend": backend,
            "devices": devs,
            "message": format!("GPU readiness check passed ({backend}; host CDI/device nodes verified)"),
        }))
    }
}

/// Returns the unified GPU status JSON served by `GET /kiri/gpu` for a host caller.
pub fn report() -> Value {
    report_for(&super::caller::Caller::Host)
}

/// Returns the unified GPU status JSON served by `GET /kiri/gpu`, redacting
/// host filesystem paths and skipping loopback probes for non-host callers.
pub fn report_for(caller: &super::caller::Caller) -> Value {
    let is_host = matches!(caller, super::caller::Caller::Host);
    let cfg = load_config();

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        let inference_url = effective_inference_url();
        let inference_reachable = if is_host {
            inference_url.as_deref().is_some_and(probe_inference_reachable)
        } else {
            false
        };
        let public_upstream: Value = if is_host {
            json!(inference_url)
        } else {
            Value::Null
        };
        let bridge_live = super::ports::gpu_bridge_available();
        let external = std::env::var_os("KIRI_GPU_SOCK").is_some_and(|v| !v.is_empty());
        let sock_display = if is_host {
            std::env::var("KIRI_GPU_SOCK")
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| super::state_dir().ok().map(|d| d.join("run/gpu.sock").display().to_string()))
        } else {
            None
        };
        let mut devices = Vec::new();
        if let Some(info) = metal::device_info() {
            devices.push(json!({
                "name": info.name,
                "vendor": "apple",
                "backend": "metal",
                "memory_mib": info.recommended_max_working_set_bytes / (1024 * 1024),
                "unified_memory": info.has_unified_memory,
                "cdi_name": "gpu.runkiri.com/apple=metal",
            }));
        }
        let ready = cfg.enabled && bridge_live;
        let hint = if !cfg.enabled {
            Some("GPU bridge is disabled; run `kiri gpu enable` to start it".to_owned())
        } else if !bridge_live {
            Some("Apple Silicon GPU bridge is not listening; restart Kiri or run `kiri gpu enable`".to_owned())
        } else {
            None
        };
        let inference_env: Value = if is_host && std::env::var_os("KIRI_LLAMA_UPSTREAM").is_some_and(|v| !v.is_empty()) {
            json!("KIRI_LLAMA_UPSTREAM")
        } else {
            Value::Null
        };
        json!({
            "backend": "apple-metal",
            "enabled": cfg.enabled,
            "ready": ready,
            "external_bridge": external,
            "bridge_socket": sock_display,
            "devices": devices,
            "cdi_specs": ["gpu.runkiri.com/apple"],
            "inference": {
                "configured": inference_url.is_some(),
                "upstream": public_upstream,
                "reachable": inference_reachable,
                "env": inference_env,
            },
            "hint": hint,
        })
    }

    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        let _ = is_host;
        json!({
            "backend": "unsupported",
            "enabled": cfg.enabled,
            "ready": false,
            "devices": [],
            "cdi_specs": [],
            "hint": "Intel Macs do not support GPU passthrough",
        })
    }

    #[cfg(target_os = "linux")]
    {
        if super::rofs::is_wsl() {
            let dxg = Path::new(super::gpu::WSL_DXG_DEV).exists();
            let wsl_lib = Path::new(super::gpu::WSL_LIB_DIR).is_dir();
            let ready = cfg.enabled && dxg && wsl_lib;
            let devices = if dxg && wsl_lib {
                vec![json!({
                    "name": "WSL2 DirectX / CUDA GPU (/dev/dxg)",
                    "vendor": "wsl",
                    "backend": "wsl2",
                    "cdi_name": "gpu.runkiri.com/wsl=all",
                })]
            } else {
                Vec::new()
            };
            let hint = if !cfg.enabled {
                Some(if is_host {
                    "GPU support is disabled; run `kiri gpu enable`".to_owned()
                } else {
                    "GPU support is disabled on the host".to_owned()
                })
            } else if !dxg || !wsl_lib {
                Some(if is_host {
                    "Install the Windows GPU driver with WSL2 support so /dev/dxg and /usr/lib/wsl/lib are present".to_owned()
                } else {
                    "GPU passthrough is not ready on the host".to_owned()
                })
            } else {
                None
            };
            json!({
                "backend": "wsl2",
                "enabled": cfg.enabled,
                "ready": ready,
                "devices": devices,
                "cdi_specs": ["gpu.runkiri.com/wsl"],
                "hint": hint,
            })
        } else {
            let dirs = super::cri::cdi::spec_dirs();
            let env_override = std::env::var_os("KIRI_CDI_SPEC_DIRS")
                .is_some_and(|v| std::env::split_paths(&v).any(|p| !p.as_os_str().is_empty()));
            let detected_hw = super::gpu::detect_linux_host_gpus();
            linux_cdi_report(is_host, cfg.enabled, &dirs, env_override, detected_hw)
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_cdi_report(
    is_host: bool,
    enabled: bool,
    dirs: &[PathBuf],
    env_override: bool,
    detected_hw: Vec<String>,
) -> Value {
    let reg = super::cri::cdi::Registry::load_in(dirs).ok();
    let available = reg.as_ref().map(|r| r.list_devices()).unwrap_or_default();
    let mut cdi_specs = Vec::new();
    let mut devices = Vec::new();
    let mut invalid_spec_hint: Option<String> = None;
    if let Some(ref reg) = reg {
        for (kind, names) in &available {
            if !kind.ends_with("/gpu") {
                continue;
            }
            let distinct = super::gpu::distinct_individual_devices(reg, kind, names);
            let candidates: Vec<String> = if distinct.is_empty() {
                names.clone()
            } else {
                distinct
            };
            let vendor = kind.split('/').next().unwrap_or("gpu").trim_end_matches(".com");
            let mut kind_valid = false;
            for n in &candidates {
                let q = format!("{kind}={n}");
                match reg.resolve(std::slice::from_ref(&q)) {
                    Ok(_) => {
                        kind_valid = true;
                        devices.push(json!({
                            "name": q,
                            "vendor": vendor,
                            "backend": "linux-cdi",
                            "cdi_name": q,
                        }));
                    }
                    Err(e) => {
                        if invalid_spec_hint.is_none() {
                            invalid_spec_hint = Some(format!(
                                "CDI spec {kind} is unusable ({e}); run `sudo kiri gpu setup` to generate a hook-free spec"
                            ));
                        }
                    }
                }
            }
            if kind_valid {
                cdi_specs.push(kind.clone());
            }
        }
    }
    let ready = enabled && !devices.is_empty();
    let dirs_list = if dirs.is_empty() {
        "/etc/cdi or /var/run/cdi".to_owned()
    } else {
        dirs.iter()
            .map(|d| d.display().to_string())
            .collect::<Vec<_>>()
            .join(" or ")
    };
    let hint = if !enabled {
        Some(if is_host {
            "GPU support is disabled; run `kiri gpu enable`".to_owned()
        } else {
            "GPU support is disabled on the host".to_owned()
        })
    } else if devices.is_empty() {
        if !is_host {
            Some("GPU passthrough is not ready on the host".to_owned())
        } else if let Some(h) = invalid_spec_hint {
            Some(h)
        } else if !detected_hw.is_empty() {
            Some("Host GPU detected without a CDI spec; run `sudo kiri gpu setup` to generate a hook-free CDI spec".to_owned())
        } else {
            Some(format!("No GPU CDI spec found in {dirs_list}"))
        }
    } else {
        None
    };
    let cdi_dirs: Vec<String> = if is_host {
        dirs.iter().map(|d| d.display().to_string()).collect()
    } else {
        Vec::new()
    };
    let cdi_dirs_env: Value = if is_host && env_override {
        json!("KIRI_CDI_SPEC_DIRS")
    } else {
        Value::Null
    };
    let public_hw: Vec<String> = if is_host { detected_hw } else { Vec::new() };
    json!({
        "backend": "linux-cdi",
        "enabled": enabled,
        "ready": ready,
        "devices": devices,
        "detected_hardware": public_hw,
        "cdi_specs": cdi_specs,
        "cdi_dirs": cdi_dirs,
        "cdi_dirs_env": cdi_dirs_env,
        "hint": hint,
    })
}

/// Persists updates to `gpu.json` under `CONFIG_LOCK` without starting or
/// stopping any bridge listener (safe for offline CLI commands).
pub fn save_config_update(body: &Value) -> Result<Value, String> {
    let _lock = CONFIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = load_config();
    if let Some(enabled) = body.get("enabled") {
        cfg.enabled = enabled
            .as_bool()
            .ok_or_else(|| "field `enabled` must be a boolean".to_owned())?;
    }
    if let Some(url_val) = body.get("inference_url") {
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let clearing = matches!(url_val, Value::Null)
                || url_val.as_str().is_some_and(|s| s.trim().is_empty());
            if !clearing {
                return Err(
                    "inference proxying over /run/kiri/gpu.sock is only needed on Apple Silicon; on Linux and WSL2 containers connect directly to host services via host.docker.internal:<port>"
                        .to_owned(),
                );
            }
            cfg.inference_url = None;
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        match url_val {
            Value::Null => cfg.inference_url = None,
            Value::String(s) if s.trim().is_empty() => cfg.inference_url = None,
            Value::String(s) => cfg.inference_url = Some(validate_inference_url(s)?),
            other => return Err(format!("invalid `inference_url`: {other}")),
        }
    }
    save_config(&cfg).map_err(|e| format!("failed to save gpu.json: {e}"))?;
    Ok(report())
}

/// Applies updates from `POST /kiri/gpu` (`{"enabled": bool?, "inference_url": string?}`)
/// and synchronizes the live daemon bridge listener.
pub fn update_config(body: &Value) -> Result<Value, String> {
    let _ = save_config_update(body)?;
    sync_with_config();
    Ok(report())
}

/// Starts the built-in Apple Silicon GPU bridge if enabled (no-op on Linux / Intel Mac).
pub fn init() {
    sync_with_config();
}

/// Ensures the built-in Apple Silicon GPU bridge matches `gpu.json` (`enabled`).
pub fn sync_with_config() {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        // Respect an external `KIRI_GPU_SOCK` override (e.g. `varco` or test server).
        if std::env::var_os("KIRI_GPU_SOCK").is_some_and(|v| !v.is_empty()) {
            return;
        }
        let cfg = load_config();
        if cfg.enabled {
            if let Err(e) = server::start_default() {
                crate::diag::warn!("Apple Silicon GPU bridge could not start", error = format!("{e}"));
            }
        } else {
            server::stop();
        }
    }
}

/// Stops the built-in Apple Silicon GPU bridge and removes its socket cleanly.
pub fn shutdown() {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    server::stop();
}

// ---------------------------------------------------------------------------
// Minimal RFC 4648 base64 codec (no extra crate dependency)
// ---------------------------------------------------------------------------

#[cfg_attr(not(all(target_os = "macos", target_arch = "aarch64")), allow(dead_code))]
pub(crate) fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

#[cfg_attr(not(all(target_os = "macos", target_arch = "aarch64")), allow(dead_code))]
pub(crate) fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(format!("invalid base64 byte 0x{b:02x}")),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let c0 = val(chunk[0])?;
        let c1 = val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 && !pad3) || ((pad2 || pad3) && !is_last) {
            return Err("invalid base64 padding".to_owned());
        }
        let c2 = if pad2 { 0 } else { val(chunk[2])? };
        let c3 = if pad3 { 0 } else { val(chunk[3])? };
        out.push((c0 << 2) | (c1 >> 4));
        if !pad2 {
            out.push((c1 << 4) | (c2 >> 2));
        }
        if !pad3 {
            out.push((c2 << 6) | c3);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Native macOS Apple Silicon Metal compute + HTTP-over-Unix server
// ---------------------------------------------------------------------------

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) mod metal {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use objc2::rc::{Retained, autoreleasepool};
    use objc2::runtime::AnyObject;
    use objc2::{Encode, Encoding, msg_send};
    use objc2_foundation::NSString;
    use serde::Deserialize;
    use serde_json::{Value, json};

    /// Caps per Metal compute request to prevent OOM, cross-container GPU
    /// address space sharing, or infinite shader hang DoS.
    const MAX_SOURCE_BYTES: usize = 256 * 1024;
    const MAX_BUFFERS: usize = 16;
    const MAX_TOTAL_BUFFER_BYTES: usize = 64 << 20;
    const MAX_READBACK_BYTES: usize = 16 << 20;
    const MAX_GRID_THREADS: usize = 16_777_216;
    const MAX_INFLIGHT_COMPUTE: usize = 1;
    const COMPUTE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    static INFLIGHT_COMPUTE: AtomicUsize = AtomicUsize::new(0);

    pub(super) struct ComputePermit;

    impl ComputePermit {
        pub(super) fn try_acquire() -> Option<Self> {
            let mut cur = INFLIGHT_COMPUTE.load(Ordering::Acquire);
            loop {
                if cur >= MAX_INFLIGHT_COMPUTE {
                    return None;
                }
                match INFLIGHT_COMPUTE.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return Some(Self),
                    Err(actual) => cur = actual,
                }
            }
        }

        fn release_manually(self) {
            std::mem::forget(self);
        }

        fn decrement() {
            INFLIGHT_COMPUTE.fetch_sub(1, Ordering::Release);
        }
    }

    impl Drop for ComputePermit {
        fn drop(&mut self) {
            Self::decrement();
        }
    }

    #[link(name = "Metal", kind = "framework")]
    unsafe extern "C" {
        fn MTLCreateSystemDefaultDevice() -> *mut AnyObject;
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct MtlSize {
        width: usize,
        height: usize,
        depth: usize,
    }

    // SAFETY: Matches Apple's `typedef struct { NSUInteger width, height, depth; } MTLSize;`.
    unsafe impl Encode for MtlSize {
        const ENCODING: Encoding =
            Encoding::Struct("?", &[usize::ENCODING, usize::ENCODING, usize::ENCODING]);
    }

    #[derive(Debug, Clone)]
    pub struct DeviceInfo {
        pub name: String,
        pub recommended_max_working_set_bytes: u64,
        pub has_unified_memory: bool,
        pub max_buffer_length: u64,
        pub max_threads_per_threadgroup: [usize; 3],
    }

    #[derive(Debug, Deserialize)]
    pub struct ComputeRequest {
        pub source: String,
        pub function: String,
        pub buffers: Vec<BufferSpec>,
        pub grid: [usize; 3],
        #[serde(default)]
        pub threadgroup: Option<[usize; 3]>,
    }

    #[derive(Debug, Deserialize)]
    pub struct BufferSpec {
        /// Base64-encoded initial bytes (optional if `length` is given).
        #[serde(default)]
        pub data: Option<String>,
        /// Byte length of the buffer (defaults to decoded `data.len()`).
        #[serde(default)]
        pub length: Option<usize>,
        /// Whether to read this buffer back in the JSON response.
        #[serde(default)]
        pub readback: bool,
    }

    fn system_device() -> Option<Retained<AnyObject>> {
        // SAFETY: MTLCreateSystemDefaultDevice returns a +1 retained id<MTLDevice> or null.
        let raw = unsafe { MTLCreateSystemDefaultDevice() };
        // SAFETY: from_raw adopts the +1 retain count from MTLCreateSystemDefaultDevice.
        unsafe { Retained::from_raw(raw) }
    }

    fn ns_error_text(err: *mut AnyObject) -> String {
        if err.is_null() {
            return "unknown Metal error".to_owned();
        }
        // SAFETY: NSError responds to localizedDescription -> NSString*.
        let desc: Option<Retained<NSString>> = unsafe { msg_send![err, localizedDescription] };
        desc.map(|s| s.to_string()).unwrap_or_else(|| "unknown Metal error".to_owned())
    }

    /// Queries real Apple Silicon GPU hardware properties from `Metal.framework`.
    pub fn device_info() -> Option<DeviceInfo> {
        autoreleasepool(|_| {
            let dev = system_device()?;
            // SAFETY: Standard read-only MTLDevice properties on macOS ARM64.
            unsafe {
                let name: Retained<NSString> = msg_send![&*dev, name];
                let recommended: u64 = msg_send![&*dev, recommendedMaxWorkingSetSize];
                let unified: bool = msg_send![&*dev, hasUnifiedMemory];
                let max_buf: u64 = msg_send![&*dev, maxBufferLength];
                let max_tg: MtlSize = msg_send![&*dev, maxThreadsPerThreadgroup];
                Some(DeviceInfo {
                    name: name.to_string(),
                    recommended_max_working_set_bytes: recommended,
                    has_unified_memory: unified,
                    max_buffer_length: max_buf,
                    max_threads_per_threadgroup: [max_tg.width, max_tg.height, max_tg.depth],
                })
            }
        })
    }

    /// Wrapper transferring retained Metal objects to a timeout reaper thread
    /// so `ComputePermit` and GPU buffers stay alive until terminal `status >= 4`.
    struct SendObj(*mut AnyObject);
    // SAFETY: Metal command buffers, queues, pipelines, and shared buffers are
    // safe to retain, poll `status` on, and release from another thread.
    unsafe impl Send for SendObj {}

    impl SendObj {
        fn into_ptr(self) -> *mut AnyObject {
            self.0
        }
    }

    /// Compiles and executes a native Metal compute shader on the host Apple
    /// Silicon GPU, returning readback buffers and GPU execution latency.
    /// Takes ownership of `ComputePermit` so if a runaway shader exceeds the
    /// 30 s deadline, a background reaper retains the permit and Metal buffers
    /// until the GPU actually reaches terminal status (`>= 4`).
    pub(super) fn execute_compute(req: ComputeRequest, permit: ComputePermit) -> Result<Value, (u16, String)> {
        if req.source.is_empty() || req.source.len() > MAX_SOURCE_BYTES {
            return Err((400, format!("MSL source must be 1..={MAX_SOURCE_BYTES} bytes")));
        }
        if req.function.is_empty() || req.function.len() > 256 || req.function.contains('\0') {
            return Err((400, "invalid Metal kernel function name".to_owned()));
        }
        if req.buffers.is_empty() || req.buffers.len() > MAX_BUFFERS {
            return Err((400, format!("buffers count must be 1..={MAX_BUFFERS}")));
        }
        let grid_total = req
            .grid
            .iter()
            .try_fold(1usize, |acc, &d| {
                if d == 0 {
                    return None;
                }
                acc.checked_mul(d)
            })
            .ok_or_else(|| (400, "invalid grid dimensions (all must be >= 1)".to_owned()))?;
        if grid_total > MAX_GRID_THREADS {
            return Err((400, format!("grid threads {grid_total} exceeds cap {MAX_GRID_THREADS}")));
        }

        let mut decoded_bufs: Vec<(Vec<u8>, usize, bool)> = Vec::with_capacity(req.buffers.len());
        let mut total_bytes = 0usize;
        let mut readback_bytes = 0usize;
        for (i, b) in req.buffers.iter().enumerate() {
            let init = match &b.data {
                Some(s) => super::b64_decode(s).map_err(|e| (400, format!("buffer[{i}] base64: {e}")))?,
                None => Vec::new(),
            };
            let len = b.length.unwrap_or(init.len());
            if len == 0 || len < init.len() {
                return Err((400, format!("buffer[{i}] invalid length {len} (init bytes: {})", init.len())));
            }
            total_bytes = total_bytes
                .checked_add(len)
                .ok_or_else(|| (400, "total buffer bytes overflow".to_owned()))?;
            if total_bytes > MAX_TOTAL_BUFFER_BYTES {
                return Err((400, format!("total buffer memory exceeds {} MiB", MAX_TOTAL_BUFFER_BYTES >> 20)));
            }
            if b.readback {
                readback_bytes = readback_bytes
                    .checked_add(len)
                    .ok_or_else(|| (400, "readback bytes overflow".to_owned()))?;
                if readback_bytes > MAX_READBACK_BYTES {
                    return Err((400, format!("total readback memory exceeds {} MiB", MAX_READBACK_BYTES >> 20)));
                }
            }
            decoded_bufs.push((init, len, b.readback));
        }

        let t0 = Instant::now();
        autoreleasepool(|_| {
            let dev = system_device().ok_or_else(|| (503, "no Metal GPU device available".to_owned()))?;
            let dev_name: String = unsafe {
                let n: Retained<NSString> = msg_send![&*dev, name];
                n.to_string()
            };
            let max_buf_len: u64 = unsafe { msg_send![&*dev, maxBufferLength] };
            let dev_max_tg: MtlSize = unsafe { msg_send![&*dev, maxThreadsPerThreadgroup] };
            for (i, (_, len, _)) in decoded_bufs.iter().enumerate() {
                if (*len as u64) > max_buf_len {
                    return Err((400, format!("buffer[{i}] length {len} exceeds device maxBufferLength {max_buf_len}")));
                }
            }

            let ns_source = NSString::from_str(&req.source);
            let mut err: *mut AnyObject = std::ptr::null_mut();
            // SAFETY: newLibraryWithSource:options:error: returns a +1 retained id<MTLLibrary> or null.
            let lib: Option<Retained<AnyObject>> = unsafe {
                msg_send![&*dev, newLibraryWithSource: &*ns_source, options: std::ptr::null::<AnyObject>(), error: &mut err]
            };
            let lib = lib.ok_or_else(|| (400, format!("Metal shader compile failed: {}", ns_error_text(err))))?;

            let ns_fn = NSString::from_str(&req.function);
            // SAFETY: newFunctionWithName: returns a +1 retained id<MTLFunction> or null.
            let func: Option<Retained<AnyObject>> = unsafe { msg_send![&*lib, newFunctionWithName: &*ns_fn] };
            let func = func.ok_or_else(|| (400, format!("Metal kernel function {:?} not found", req.function)))?;

            err = std::ptr::null_mut();
            // SAFETY: newComputePipelineStateWithFunction:error: returns +1 retained pipeline or null.
            let pipeline: Option<Retained<AnyObject>> = unsafe {
                msg_send![&*dev, newComputePipelineStateWithFunction: &*func, error: &mut err]
            };
            let pipeline = pipeline.ok_or_else(|| (400, format!("Metal pipeline error: {}", ns_error_text(err))))?;

            let max_tg_threads: usize = unsafe { msg_send![&*pipeline, maxTotalThreadsPerThreadgroup] };
            let tg = match req.threadgroup {
                Some([x, y, z]) => {
                    let prod = x
                        .checked_mul(y)
                        .and_then(|v| v.checked_mul(z))
                        .unwrap_or(0);
                    if x == 0
                        || y == 0
                        || z == 0
                        || prod == 0
                        || prod > max_tg_threads
                        || x > dev_max_tg.width
                        || y > dev_max_tg.height
                        || z > dev_max_tg.depth
                    {
                        return Err((
                            400,
                            format!(
                                "invalid threadgroup [{x},{y},{z}] (maxTotalThreadsPerThreadgroup={max_tg_threads}, maxPerAxis=[{},{},{}])",
                                dev_max_tg.width, dev_max_tg.height, dev_max_tg.depth
                            ),
                        ));
                    }
                    MtlSize { width: x, height: y, depth: z }
                }
                None => {
                    let w = req.grid[0].min(max_tg_threads).min(dev_max_tg.width).max(1);
                    MtlSize { width: w, height: 1, depth: 1 }
                }
            };
            let grid = MtlSize { width: req.grid[0], height: req.grid[1], depth: req.grid[2] };

            let mut mtl_bufs: Vec<(Retained<AnyObject>, usize, bool)> = Vec::with_capacity(decoded_bufs.len());
            for (init, len, readback) in &decoded_bufs {
                // MTLResourceStorageModeShared = 0
                let buf: Option<Retained<AnyObject>> =
                    unsafe { msg_send![&*dev, newBufferWithLength: *len, options: 0usize] };
                let buf = buf.ok_or_else(|| (500, "failed to allocate MTLBuffer".to_owned()))?;
                // SAFETY: contents returns a writable shared pointer of at least `*len` bytes.
                unsafe {
                    let ptr: *mut c_void = msg_send![&*buf, contents];
                    if ptr.is_null() {
                        return Err((500, "MTLBuffer contents pointer was null".to_owned()));
                    }
                    std::ptr::write_bytes(ptr.cast::<u8>(), 0, *len);
                    if !init.is_empty() {
                        std::ptr::copy_nonoverlapping(init.as_ptr(), ptr.cast::<u8>(), init.len());
                    }
                }
                mtl_bufs.push((buf, *len, *readback));
            }

            let queue: Option<Retained<AnyObject>> = unsafe { msg_send![&*dev, newCommandQueue] };
            let queue = queue.ok_or_else(|| (500, "failed to create MTLCommandQueue".to_owned()))?;
            let cmd: Option<Retained<AnyObject>> = unsafe { msg_send![&*queue, commandBuffer] };
            let cmd = cmd.ok_or_else(|| (500, "failed to create MTLCommandBuffer".to_owned()))?;
            let enc: Option<Retained<AnyObject>> = unsafe { msg_send![&*cmd, computeCommandEncoder] };
            let enc = enc.ok_or_else(|| (500, "failed to create MTLComputeCommandEncoder".to_owned()))?;

            unsafe {
                let _: () = msg_send![&*enc, setComputePipelineState: &*pipeline];
                for (idx, (buf, _, _)) in mtl_bufs.iter().enumerate() {
                    let _: () = msg_send![&*enc, setBuffer: &**buf, offset: 0usize, atIndex: idx];
                }
                let _: () = msg_send![&*enc, dispatchThreads: grid, threadsPerThreadgroup: tg];
                let _: () = msg_send![&*enc, endEncoding];
                let _: () = msg_send![&*cmd, commit];
                // Bounded poll instead of unbounded `waitUntilCompleted` so a runaway
                // shader cannot permanently block the bridge worker.
                // MTLCommandBufferStatus: 0..3 in-flight, 4 = Completed, 5 = Error.
                let deadline = Instant::now() + COMPUTE_TIMEOUT;
                let mut status: usize = msg_send![&*cmd, status];
                while status < 4 {
                    if Instant::now() >= deadline {
                        // Keep the permit and all GPU resources alive until the
                        // command buffer reaches terminal status so no second
                        // shader can overlap and buffers cannot be freed in flight.
                        let raw_cmd = SendObj(Retained::into_raw(cmd));
                        let raw_queue = SendObj(Retained::into_raw(queue));
                        let raw_pipe = SendObj(Retained::into_raw(pipeline));
                        let raw_bufs: Vec<SendObj> = mtl_bufs
                            .into_iter()
                            .map(|(b, _, _)| SendObj(Retained::into_raw(b)))
                            .collect();
                        // Hand off the permit manually: if spawning the reaper
                        // fails, the permit stays quarantined (fail-closed)
                        // rather than admitting overlapping GPU work.
                        permit.release_manually();
                        let _ = std::thread::Builder::new()
                            .name("kiri-gpu-reap".into())
                            .spawn(move || {
                                struct ReaperGuard;
                                impl Drop for ReaperGuard {
                                    fn drop(&mut self) {
                                        ComputePermit::decrement();
                                    }
                                }
                                let _guard = ReaperGuard;
                                autoreleasepool(|_| {
                                    // SAFETY: Re-adopting +1 pointers handed off above; Metal
                                    // command buffers are thread-safe to poll `status` on.
                                    let cmd = Retained::from_raw(raw_cmd.into_ptr());
                                    let _queue = Retained::from_raw(raw_queue.into_ptr());
                                    let _pipe = Retained::from_raw(raw_pipe.into_ptr());
                                    let _bufs: Vec<Option<Retained<AnyObject>>> = raw_bufs
                                        .into_iter()
                                        .map(|b| Retained::from_raw(b.into_ptr()))
                                        .collect();
                                    if let Some(cmd) = cmd {
                                        loop {
                                            let st: usize = msg_send![&*cmd, status];
                                            if st >= 4 {
                                                break;
                                            }
                                            std::thread::sleep(std::time::Duration::from_millis(50));
                                        }
                                    }
                                });
                            });
                        return Err((504, "Metal compute shader exceeded 30 s execution deadline".to_owned()));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    status = msg_send![&*cmd, status];
                }
                if status != 4 {
                    let cmd_err: *mut AnyObject = msg_send![&*cmd, error];
                    return Err((500, format!("Metal execution failed (status={status}): {}", ns_error_text(cmd_err))));
                }
            }

            let mut out_buffers = Vec::with_capacity(mtl_bufs.len());
            for (buf, len, readback) in &mtl_bufs {
                if *readback {
                    let slice = unsafe {
                        let ptr: *const c_void = msg_send![&**buf, contents];
                        if ptr.is_null() {
                            return Err((500, "MTLBuffer contents pointer was null on readback".to_owned()));
                        }
                        std::slice::from_raw_parts(ptr.cast::<u8>(), *len)
                    };
                    out_buffers.push(Value::String(super::b64_encode(slice)));
                } else {
                    out_buffers.push(Value::Null);
                }
            }

            Ok(json!({
                "ok": true,
                "device": dev_name,
                "duration_us": t0.elapsed().as_micros() as u64,
                "buffers": out_buffers,
            }))
        })
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) mod server {
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use serde_json::{Value, json};

    const MAX_WORKERS: usize = 32;
    const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
    const MAX_HTTP_BODY_BYTES: usize = 16 << 20;

    static ACTIVE_WORKERS: AtomicUsize = AtomicUsize::new(0);

    struct WorkerPermit;

    impl WorkerPermit {
        fn try_acquire() -> Option<Self> {
            let mut cur = ACTIVE_WORKERS.load(Ordering::Acquire);
            loop {
                if cur >= MAX_WORKERS {
                    return None;
                }
                match ACTIVE_WORKERS.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return Some(Self),
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    impl Drop for WorkerPermit {
        fn drop(&mut self) {
            ACTIVE_WORKERS.fetch_sub(1, Ordering::Release);
        }
    }

    pub struct Handle {
        sock_path: PathBuf,
        dev_ino: Option<(u64, u64)>,
        stop: Arc<AtomicBool>,
        join: Option<std::thread::JoinHandle<()>>,
    }

    impl Handle {
        pub fn stop(mut self) {
            self.stop.store(true, Ordering::Release);
            // Wake the accept loop cleanly and wait for it to exit BEFORE
            // unlinking, so an old listener can never unlink its replacement.
            let _ = UnixStream::connect(&self.sock_path);
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
            if let Some((want_dev, want_ino)) = self.dev_ino
                && let Ok(md) = std::fs::symlink_metadata(&self.sock_path)
                && md.file_type().is_socket()
                && md.dev() == want_dev
                && md.ino() == want_ino
            {
                let _ = std::fs::remove_file(&self.sock_path);
            }
        }
    }

    static SERVER: Mutex<Option<Handle>> = Mutex::new(None);

    pub fn default_sock_path() -> io::Result<PathBuf> {
        Ok(crate::daemon::state_dir()?.join("run/gpu.sock"))
    }

    pub fn start_default() -> io::Result<()> {
        let path = default_sock_path()?;
        let mut guard = SERVER.lock().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().is_some_and(|h| h.sock_path == path && crate::daemon::ports::probe_gpu_bridge_sock(&path)) {
            return Ok(());
        }
        if let Some(old) = guard.take() {
            old.stop();
        }
        let handle = start_at(path)?;
        *guard = Some(handle);
        Ok(())
    }

    pub fn stop() {
        if let Some(h) = SERVER.lock().unwrap_or_else(|e| e.into_inner()).take() {
            h.stop();
        }
    }

    /// Starts an Apple Silicon GPU bridge server listening on `sock_path`
    /// (`0700` parent directory, `0600` socket, verifying `getpeereid` on each
    /// accepted connection). Exposed for unit tests as well as daemon startup.
    pub fn start_at(sock_path: PathBuf) -> io::Result<Handle> {
        let parent = sock_path
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "gpu.sock has no parent dir"))?;
        if let Ok(md) = std::fs::symlink_metadata(parent)
            && md.file_type().is_symlink()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing to bind GPU bridge inside symlink directory {}", parent.display()),
            ));
        }
        std::fs::create_dir_all(parent)?;
        if std::fs::symlink_metadata(parent)?.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing to bind GPU bridge inside symlink directory {}", parent.display()),
            ));
        }
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        // Never follow symlinks or remove non-socket files at `sock_path`.
        if let Ok(md) = std::fs::symlink_metadata(&sock_path) {
            if !md.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to replace non-socket path {}", sock_path.display()),
                ));
            }
            std::fs::remove_file(&sock_path)?;
        }
        let listener = UnixListener::bind(&sock_path)?;
        listener.set_nonblocking(true)?;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
        let dev_ino = std::fs::symlink_metadata(&sock_path)
            .ok()
            .filter(|md| md.file_type().is_socket())
            .map(|md| (md.dev(), md.ino()));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let join = std::thread::Builder::new()
            .name("kiri-gpu-srv".into())
            .spawn(move || {
                let fd = listener.as_raw_fd();
                while !stop_bg.load(Ordering::Acquire) {
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // Bounded poll so stop() always joins cleanly even if the socket file was unlinked externally.
                    // SAFETY: `pfd` points to a single valid `pollfd` struct.
                    let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
                    if rc <= 0 {
                        continue;
                    }
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let stream = match listener.accept() {
                        Ok((s, _)) => s,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(_) => continue,
                    };
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = stream.set_nonblocking(false);
                    if !peer_matches_euid(&stream) {
                        continue;
                    }
                    let Some(permit) = WorkerPermit::try_acquire() else {
                        let _ = write_json(&stream, 503, &json!({"error": "GPU bridge busy"}));
                        continue;
                    };
                    let stop_req = stop_bg.clone();
                    let _ = std::thread::Builder::new()
                        .name("kiri-gpu-req".into())
                        .spawn(move || {
                            let _permit = permit;
                            handle_conn(stream, &stop_req);
                        });
                }
            })?;
        Ok(Handle {
            sock_path,
            dev_ino,
            stop,
            join: Some(join),
        })
    }

    fn peer_matches_euid(sock: &UnixStream) -> bool {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: getpeereid writes peer euid/egid of an owned UnixStream.
        if unsafe { libc::getpeereid(sock.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return false;
        }
        // SAFETY: geteuid only reads this process's effective UID.
        uid == unsafe { libc::geteuid() }
    }

    fn valid_header_name(name: &str) -> bool {
        !name.is_empty()
            && name.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                    )
            })
    }

    fn handle_conn(stream: UnixStream, stop: &AtomicBool) {
        if stop.load(Ordering::Acquire) {
            return;
        }
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
        let Ok(reader_stream) = stream.try_clone() else { return };
        let mut reader = BufReader::new(reader_stream);

        let mut req_line = String::new();
        let Ok(n) = reader.by_ref().take(MAX_HTTP_HEADER_BYTES as u64).read_line(&mut req_line) else {
            return;
        };
        if n == 0 {
            return;
        }
        if !req_line.ends_with('\n') {
            let _ = write_json(&stream, 431, &json!({"error": "HTTP request line too large"}));
            return;
        }
        let parts: Vec<&str> = req_line.trim_end_matches(['\r', '\n']).split_whitespace().collect();
        if parts.len() < 2 {
            let _ = write_json(&stream, 400, &json!({"error": "malformed HTTP request line"}));
            return;
        }
        let method = parts[0].to_owned();
        let raw_target = parts[1].to_owned();
        let path = raw_target.split('?').next().unwrap_or(&raw_target).to_owned();

        let mut headers: Vec<(String, String)> = Vec::new();
        let mut content_len: Option<usize> = None;
        let mut total_hdr = n;
        loop {
            let mut line = String::new();
            let Ok(k) = reader.by_ref().take(MAX_HTTP_HEADER_BYTES as u64).read_line(&mut line) else {
                return;
            };
            if k == 0 {
                // Premature EOF before blank header terminator line.
                return;
            }
            if !line.ends_with('\n') {
                let _ = write_json(&stream, 431, &json!({"error": "HTTP header line too large"}));
                return;
            }
            total_hdr += k;
            if total_hdr > MAX_HTTP_HEADER_BYTES {
                let _ = write_json(&stream, 431, &json!({"error": "HTTP headers too large"}));
                return;
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            let Some((name, val)) = line.trim_end_matches(['\r', '\n']).split_once(':') else {
                let _ = write_json(&stream, 400, &json!({"error": "malformed HTTP header"}));
                return;
            };
            let name_trim = name.trim();
            let val_trim = val.trim();
            if !valid_header_name(name_trim) || val_trim.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                let _ = write_json(&stream, 400, &json!({"error": "invalid HTTP header"}));
                return;
            }
            if name_trim.eq_ignore_ascii_case("content-length") {
                if content_len.is_some() {
                    let _ = write_json(&stream, 400, &json!({"error": "duplicate Content-Length header"}));
                    return;
                }
                match val_trim.parse::<usize>() {
                    Ok(len) if len <= MAX_HTTP_BODY_BYTES => content_len = Some(len),
                    Ok(_) => {
                        let _ = write_json(&stream, 413, &json!({"error": "request body exceeds 16 MiB"}));
                        return;
                    }
                    Err(_) => {
                        let _ = write_json(&stream, 400, &json!({"error": "invalid Content-Length header"}));
                        return;
                    }
                }
            } else if name_trim.eq_ignore_ascii_case("transfer-encoding") {
                let _ = write_json(&stream, 501, &json!({"error": "chunked request bodies are not supported"}));
                return;
            }
            headers.push((name_trim.to_owned(), val_trim.to_owned()));
        }

        if stop.load(Ordering::Acquire) {
            let _ = write_json(&stream, 503, &json!({"error": "GPU bridge stopping"}));
            return;
        }

        let content_len = content_len.unwrap_or(0);
        // Acquire the single Metal compute permit BEFORE allocating or parsing
        // a large compute body so concurrent callers cannot exhaust daemon RAM.
        let compute_permit = if method == "POST" && path == "/v1/metal/compute" {
            match super::metal::ComputePermit::try_acquire() {
                Some(p) => Some(p),
                None => {
                    let _ = write_json(&stream, 429, &json!({"error": "GPU compute bridge is busy; retry"}));
                    return;
                }
            }
        } else {
            None
        };

        let mut body = Vec::with_capacity(content_len.min(64 * 1024));
        if content_len > 0 {
            let body_deadline = std::time::Instant::now() + Duration::from_secs(30);
            let mut remaining = content_len;
            let mut buf = [0u8; 16 * 1024];
            while remaining > 0 {
                let Some(rem_time) = body_deadline.checked_duration_since(std::time::Instant::now())
                else {
                    let _ = write_json(&stream, 408, &json!({"error": "request body read timed out"}));
                    return;
                };
                if rem_time.is_zero() {
                    let _ = write_json(&stream, 408, &json!({"error": "request body read timed out"}));
                    return;
                }
                let _ = reader.get_ref().set_read_timeout(Some(rem_time));
                let want = remaining.min(buf.len());
                match reader.read(&mut buf[..want]) {
                    Ok(0) => {
                        let _ = write_json(&stream, 400, &json!({"error": "incomplete request body"}));
                        return;
                    }
                    Ok(n) => {
                        if std::time::Instant::now() > body_deadline {
                            let _ = write_json(&stream, 408, &json!({"error": "request body read timed out"}));
                            return;
                        }
                        body.extend_from_slice(&buf[..n]);
                        remaining -= n;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                        ) =>
                    {
                        let _ = write_json(&stream, 408, &json!({"error": "request body read timed out"}));
                        return;
                    }
                    Err(_) => {
                        let _ = write_json(&stream, 400, &json!({"error": "incomplete request body"}));
                        return;
                    }
                }
            }
        }

        match (method.as_str(), path.as_str()) {
            ("GET", "/v1/info" | "/health") => {
                let info = super::metal::device_info();
                let inf_url = super::effective_inference_url();
                let inf_ok = inf_url.as_deref().is_some_and(super::probe_inference_reachable);
                let payload = match info {
                    Some(d) => json!({
                        "ok": true,
                        "backend": "metal",
                        "device": d.name,
                        "recommendedMaxWorkingSetSize": d.recommended_max_working_set_bytes,
                        "memoryMib": d.recommended_max_working_set_bytes / (1024 * 1024),
                        "hasUnifiedMemory": d.has_unified_memory,
                        "maxBufferLength": d.max_buffer_length,
                        "maxThreadsPerThreadgroup": d.max_threads_per_threadgroup,
                        "inference": {
                            "configured": inf_url.is_some(),
                            "reachable": inf_ok,
                        }
                    }),
                    None => json!({"ok": false, "error": "no Metal GPU device available"}),
                };
                let _ = write_json(&stream, 200, &payload);
            }
            ("POST", "/v1/metal/compute") => {
                let permit = compute_permit.expect("permit acquired for /v1/metal/compute");
                let req: super::metal::ComputeRequest = match serde_json::from_slice(&body) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = write_json(&stream, 400, &json!({"error": format!("invalid compute request JSON: {e}")}));
                        return;
                    }
                };
                match super::metal::execute_compute(req, permit) {
                    Ok(resp) => {
                        let _ = write_json(&stream, 200, &resp);
                    }
                    Err((status, msg)) => {
                        let _ = write_json(&stream, status, &json!({"error": msg}));
                    }
                }
            }
            ("GET", "/v1/models")
            | ("POST", "/v1/chat/completions" | "/v1/completions" | "/v1/embeddings") => {
                proxy_inference(&stream, &method, &raw_target, &headers, &body);
            }
            _ => {
                let _ = write_json(&stream, 404, &json!({"error": format!("unknown GPU bridge endpoint {method} {path}")}));
            }
        }
    }

    fn proxy_inference(
        mut client: &UnixStream,
        method: &str,
        raw_target: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) {
        if !raw_target.starts_with('/')
            || raw_target.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            let _ = write_json(client, 400, &json!({"error": "invalid request target"}));
            return;
        }
        let Some(url) = super::effective_inference_url() else {
            let _ = write_json(
                client,
                503,
                &json!({"error": "host inference server not configured; run `kiri gpu inference --url http://127.0.0.1:8080`"}),
            );
            return;
        };
        let Some((addr, host_hdr)) = super::parse_loopback_addr(&url) else {
            let _ = write_json(client, 502, &json!({"error": "invalid loopback inference URL"}));
            return;
        };
        let Ok(mut upstream) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else {
            let _ = write_json(
                client,
                502,
                &json!({"error": "could not connect to configured host inference server"}),
            );
            return;
        };
        let _ = upstream.set_read_timeout(Some(Duration::from_secs(120)));
        let _ = upstream.set_write_timeout(Some(Duration::from_secs(30)));

        // Collect connection-nominated hop-by-hop headers so they are stripped too.
        let mut conn_tokens: Vec<String> = Vec::new();
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("connection") {
                for tok in v.split(',') {
                    let t = tok.trim();
                    if !t.is_empty() {
                        conn_tokens.push(t.to_ascii_lowercase());
                    }
                }
            }
        }

        let mut req_buf = format!("{method} {raw_target} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n");
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("connection")
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("proxy-connection")
                || k.eq_ignore_ascii_case("transfer-encoding")
                || k.eq_ignore_ascii_case("expect")
                || k.eq_ignore_ascii_case("upgrade")
                || k.eq_ignore_ascii_case("te")
                || k.eq_ignore_ascii_case("keep-alive")
                || k.eq_ignore_ascii_case("trailer")
                || conn_tokens.iter().any(|t| k.eq_ignore_ascii_case(t))
            {
                continue;
            }
            if !valid_header_name(k) || v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                continue;
            }
            req_buf.push_str(k);
            req_buf.push_str(": ");
            req_buf.push_str(v);
            req_buf.push_str("\r\n");
        }
        if !body.is_empty() {
            req_buf.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req_buf.push_str("\r\n");
        if upstream.write_all(req_buf.as_bytes()).is_err() || upstream.write_all(body).is_err() {
            let _ = write_json(client, 502, &json!({"error": "failed sending request to host inference server"}));
            return;
        }
        // Stream response directly (supports SSE streaming for chat completions).
        let _ = io::copy(&mut upstream, &mut client);
    }

    fn status_text(code: u16) -> &'static str {
        match code {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            408 => "Request Timeout",
            413 => "Payload Too Large",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            501 => "Not Implemented",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            _ => "Error",
        }
    }

    fn write_json(mut stream: &UnixStream, status: u16, body: &Value) -> io::Result<()> {
        let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
        let head = format!(
            "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            status_text(status),
            bytes.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(&bytes)?;
        stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inference_url_allows_only_loopback_http() {
        assert_eq!(validate_inference_url("http://127.0.0.1:8080").unwrap(), "http://127.0.0.1:8080");
        assert_eq!(validate_inference_url("http://localhost:11434/").unwrap(), "http://127.0.0.1:11434");
        assert_eq!(validate_inference_url("http://[::1]:8080").unwrap(), "http://[::1]:8080");
        for bad in [
            "",
            "https://127.0.0.1:8080",
            "http://169.254.169.254:80",
            "http://192.168.1.5:8080",
            "http://example.com:8080",
            "http://127.0.0.1:8080/v1",
            "http://user:pass@127.0.0.1:8080",
            "http://127.0.0.1:0",
            "http://127.0.0.1",
        ] {
            assert!(validate_inference_url(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn base64_round_trips_and_rejects_malformed() {
        for sample in [b"".as_slice(), b"a", b"ab", b"abc", b"hello metal gpu!", &[0u8, 1, 254, 255]] {
            let enc = b64_encode(sample);
            assert_eq!(b64_decode(&enc).unwrap(), sample);
        }
        assert!(b64_decode("abc").is_err());
        assert!(b64_decode("a=aa").is_err());
        assert!(b64_decode("!!!!").is_err());
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn apple_silicon_metal_bridge_executes_real_shader_over_unix_socket() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;

        // Keep path short enough for macOS sockaddr_un SUN_LEN (104 bytes).
        let dir = PathBuf::from(format!("/tmp/kiri-metal-t-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sock = dir.join("g.sock");
        let handle = server::start_at(sock.clone()).unwrap();

        // 1. Live probe succeeds against our bridge.
        assert!(crate::daemon::ports::probe_gpu_bridge_sock(&sock));

        // 2. GET /v1/info returns real Apple Silicon GPU info.
        let mut s = UnixStream::connect(&sock).unwrap();
        s.write_all(b"GET /v1/info HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\n\r\n").unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        let (_, body) = raw.split_once("\r\n\r\n").unwrap();
        let info: Value = serde_json::from_str(body).unwrap();
        assert_eq!(info["ok"], true, "{info}");
        assert_eq!(info["backend"], "metal");
        assert!(info["device"].as_str().is_some_and(|n| !n.is_empty()), "{info}");
        assert!(info["memoryMib"].as_u64().unwrap_or(0) > 0, "{info}");

        // 3. POST /v1/metal/compute runs a real vector-add MSL kernel on the Mac's GPU!
        let a: [f32; 4] = [1.5, 2.5, 3.5, 4.5];
        let b: [f32; 4] = [10.0, 20.0, 30.0, 40.0];
        let a_bytes: Vec<u8> = a.iter().flat_map(|f| f.to_le_bytes()).collect();
        let b_bytes: Vec<u8> = b.iter().flat_map(|f| f.to_le_bytes()).collect();
        let payload = serde_json::to_vec(&json!({
            "source": "
                #include <metal_stdlib>
                using namespace metal;
                kernel void vec_add(device const float* a [[buffer(0)]],
                                    device const float* b [[buffer(1)]],
                                    device float* out [[buffer(2)]],
                                    uint id [[thread_position_in_grid]]) {
                    out[id] = a[id] + b[id];
                }
            ",
            "function": "vec_add",
            "buffers": [
                {"data": b64_encode(&a_bytes), "readback": false},
                {"data": b64_encode(&b_bytes), "readback": false},
                {"length": 16, "readback": true}
            ],
            "grid": [4, 1, 1]
        }))
        .unwrap();
        let mut s2 = UnixStream::connect(&sock).unwrap();
        let req = format!(
            "POST /v1/metal/compute HTTP/1.1\r\nHost: kiri\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        s2.write_all(req.as_bytes()).unwrap();
        s2.write_all(&payload).unwrap();
        let mut raw2 = String::new();
        s2.read_to_string(&mut raw2).unwrap();
        let (_, body2) = raw2.split_once("\r\n\r\n").unwrap();
        let res: Value = serde_json::from_str(body2).unwrap();
        assert_eq!(res["ok"], true, "{res}");
        let out_b64 = res["buffers"][2].as_str().unwrap();
        let out_bytes = b64_decode(out_b64).unwrap();
        let out_f32: Vec<f32> = out_bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes(*c))
            .collect();
        assert_eq!(out_f32, vec![11.5, 22.5, 33.5, 44.5]);

        // 4. Duplicate Content-Length and out-of-range threadgroup are rejected with 400.
        let mut s_dup = UnixStream::connect(&sock).unwrap();
        s_dup
            .write_all(b"POST /v1/metal/compute HTTP/1.1\r\nHost: kiri\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            .unwrap();
        let mut raw_dup = String::new();
        s_dup.read_to_string(&mut raw_dup).unwrap();
        assert!(raw_dup.starts_with("HTTP/1.1 400 "), "{raw_dup}");

        // 5. Loopback inference proxy returns 503 when unconfigured (unless KIRI_LLAMA_UPSTREAM is set in env).
        if effective_inference_url().is_none() {
            let mut s3 = UnixStream::connect(&sock).unwrap();
            s3.write_all(b"GET /v1/models HTTP/1.1\r\nHost: kiri\r\nConnection: close\r\n\r\n").unwrap();
            let mut raw3 = String::new();
            s3.read_to_string(&mut raw3).unwrap();
            assert!(raw3.starts_with("HTTP/1.1 503 "), "{raw3}");
        }

        // 6. Stop + immediate restart never unlinks the replacement socket, and non-socket paths are refused.
        handle.stop();
        assert!(!sock.exists(), "stop() should clean up its own socket");
        let handle2 = server::start_at(sock.clone()).unwrap();
        assert!(crate::daemon::ports::probe_gpu_bridge_sock(&sock));
        handle2.stop();

        let regular = dir.join("not-a-sock");
        std::fs::write(&regular, b"keep").unwrap();
        assert!(server::start_at(regular.clone()).is_err());
        assert_eq!(std::fs::read(&regular).unwrap(), b"keep");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inference_server_probe_discovers_loopback_openai_models() {
        use std::io::Read;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req);
                let body = r#"{"object":"list","data":[{"id":"llama-3.2-3b"},{"id":"qwen2.5-coder"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let found = probe_inference_server_at(addr, "llama.cpp / MLX").expect("should detect mock OpenAI server");
        assert_eq!(found["name"], "llama.cpp / MLX");
        assert_eq!(found["url"], format!("http://{addr}"));
        assert_eq!(found["models"], json!(["llama-3.2-3b", "qwen2.5-coder"]));
        srv.join().unwrap();

        // Chunked transfer-encoding responses (e.g. Ollama with many models) are decoded cleanly.
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener2.accept() {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req);
                let p1 = br#"{"object":"list","data":["#;
                let p2 = br#"{"id":"ollama-chunked"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    p1.len(),
                    std::str::from_utf8(p1).unwrap(),
                    p2.len(),
                    std::str::from_utf8(p2).unwrap(),
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        let found2 = probe_inference_server_at(addr2, "Ollama").expect("should decode chunked response");
        assert_eq!(found2["models"], json!(["ollama-chunked"]));
        srv2.join().unwrap();

        // Generic /health endpoints from unrelated web apps do NOT produce false positives.
        let listener3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let srv3 = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = listener3.accept() {
                    let mut req = [0u8; 512];
                    let _ = s.read(&mut req);
                    let _ = s.write_all(b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                }
            }
        });
        assert!(probe_inference_server_at(addr3, "web").is_none());
        srv3.join().unwrap();

        // Non-loopback addresses are refused immediately without connecting.
        assert!(probe_inference_server_at(SocketAddr::from(([169, 254, 169, 254], 80)), "bad").is_none());
    }

    #[test]
    fn linux_cdi_report_redacts_host_paths_hardware_and_raw_errors_for_non_host() {
        let dir = std::env::temp_dir().join(format!("kiri-cdi-redact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Spec with a hook so resolution fails with a detailed error message.
        std::fs::write(
            dir.join("nvidia.json"),
            r#"{"cdiVersion":"0.6.0","kind":"nvidia.com/gpu","devices":[{"name":"0","containerEdits":{"hooks":[{"hookName":"createContainer","path":"/usr/bin/nvidia-cdi-hook"}]}}]}"#,
        )
        .unwrap();

        let dirs = vec![dir.clone()];
        let hw = vec!["/dev/nvidia0".to_owned()];
        let host = linux_cdi_report(true, true, &dirs, true, hw.clone());
        assert_eq!(host["cdi_dirs"], json!([dir.display().to_string()]));
        assert_eq!(host["cdi_dirs_env"], json!("KIRI_CDI_SPEC_DIRS"));
        assert_eq!(host["detected_hardware"], json!(["/dev/nvidia0"]));
        assert!(
            host["hint"].as_str().unwrap_or("").contains("sudo kiri gpu setup"),
            "host hint should include actionable remediation: {host}"
        );

        let container = linux_cdi_report(false, true, &dirs, true, hw);
        assert_eq!(container["cdi_dirs"], json!([]));
        assert!(container["cdi_dirs_env"].is_null());
        assert_eq!(container["detected_hardware"], json!([]));
        let c_hint = container["hint"].as_str().unwrap_or("");
        assert_eq!(c_hint, "GPU passthrough is not ready on the host");
        assert!(!c_hint.contains("nvidia"), "non-host hint leaked vendor/error: {c_hint}");
        assert!(!c_hint.contains(&dir.display().to_string()), "non-host hint leaked host path: {c_hint}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
