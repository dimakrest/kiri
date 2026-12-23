//! `kiri gpu`: inspect, configure, set up, and self-test GPU passthrough
//! across macOS Apple Silicon (native Metal compute & llama.cpp bridge),
//! Windows WSL2 (`/dev/dxg`), and Linux (hook-free CNCF CDI).
//! On Windows, `kiri.exe` forwards `kiri gpu` into the WSL engine (`wsl.rs`).

use std::io;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::client;

const USAGE: &str = "usage: kiri gpu [status] [--json]                         show detected GPUs and bridge/CDI readiness
       kiri gpu enable | disable [--json]                 enable or disable GPU passthrough (gpu.json)
       kiri gpu setup [--output PATH] [--dry-run] [--force]   generate hook-free Linux CDI spec (/etc/cdi/kiri-*.yaml)
       kiri gpu inference --url http://127.0.0.1:8080     proxy a local llama.cpp / OpenAI server over gpu.sock (Apple Silicon)
       kiri gpu inference --detect                        auto-detect local loopback inference servers (Ollama, llama.cpp, LM Studio)
       kiri gpu inference --off                           disable host inference proxying
       kiri gpu dra-plugin [OPTIONS]                      run Kiri's Kubernetes 1.37 DRA kubelet plugin (NodePrepareResources)
       kiri gpu dra-manifest [--node NAME] [--driver D]   print Kubernetes 1.37 DRA DeviceClass and ResourceSlice YAML
       kiri gpu test [--json]                             run a live GPU self-test (Metal compute on Apple Silicon)";

#[derive(Debug, PartialEq, Eq)]
enum Cmd {
    Status,
    Enable,
    Disable,
    Setup { output: Option<PathBuf>, dry_run: bool, force: bool },
    Inference { url: Option<String> },
    InferenceDetect,
    DraPlugin(Vec<String>),
    DraManifest { node: Option<String>, driver: Option<String> },
    Test,
}

fn parse(args: &[String]) -> Result<(Cmd, bool), String> {
    let mut json_out = false;
    let mut clean: Vec<&str> = Vec::with_capacity(args.len());
    for a in args {
        if a == "--json" {
            json_out = true;
        } else {
            clean.push(a.as_str());
        }
    }
    match clean.first().copied() {
        None | Some("status") if clean.len() <= 1 => Ok((Cmd::Status, json_out)),
        Some("enable") if clean.len() == 1 => Ok((Cmd::Enable, json_out)),
        Some("disable") if clean.len() == 1 => Ok((Cmd::Disable, json_out)),
        Some("test") if clean.len() == 1 => Ok((Cmd::Test, json_out)),
        Some("setup") => {
            let mut output = None;
            let mut dry_run = false;
            let mut force = false;
            let mut it = clean[1..].iter().copied();
            while let Some(a) = it.next() {
                if a == "--dry-run" {
                    dry_run = true;
                } else if a == "--force" {
                    force = true;
                } else if a == "--output" || a == "-o" {
                    let p = it.next().ok_or_else(|| "--output requires a file path".to_owned())?;
                    output = Some(PathBuf::from(p));
                } else if let Some(p) = a.strip_prefix("--output=") {
                    if p.is_empty() {
                        return Err("--output requires a file path".to_owned());
                    }
                    output = Some(PathBuf::from(p));
                } else {
                    return Err(USAGE.to_owned());
                }
            }
            Ok((Cmd::Setup { output, dry_run, force }, json_out))
        }
        Some("inference") => {
            if clean.len() == 2 && clean[1] == "--detect" {
                return Ok((Cmd::InferenceDetect, json_out));
            }
            let mut url: Option<Option<String>> = None;
            let mut it = clean[1..].iter().copied();
            while let Some(a) = it.next() {
                if a == "--off" {
                    url = Some(None);
                } else if a == "--url" {
                    let u = it.next().ok_or_else(|| "--url requires http://127.0.0.1:<port>".to_owned())?;
                    url = Some(Some(crate::daemon::gpu_bridge::validate_inference_url(u)?));
                } else if let Some(u) = a.strip_prefix("--url=") {
                    url = Some(Some(crate::daemon::gpu_bridge::validate_inference_url(u)?));
                } else {
                    return Err(USAGE.to_owned());
                }
            }
            let Some(chosen) = url else {
                return Err(USAGE.to_owned());
            };
            Ok((Cmd::Inference { url: chosen }, json_out))
        }
        Some("dra-plugin") => Ok((
            Cmd::DraPlugin(args[1..].to_vec()),
            json_out,
        )),
        Some("dra-manifest") => {
            let mut node = None;
            let mut driver = None;
            let mut it = clean[1..].iter().copied();
            while let Some(a) = it.next() {
                if a == "--node" {
                    let n = it.next().ok_or_else(|| "--node requires a Kubernetes node name".to_owned())?;
                    node = Some(n.to_owned());
                } else if let Some(n) = a.strip_prefix("--node=") {
                    if n.is_empty() {
                        return Err("--node requires a Kubernetes node name".to_owned());
                    }
                    node = Some(n.to_owned());
                } else if a == "--driver" {
                    let d = it.next().ok_or_else(|| "--driver requires a DRA driver name".to_owned())?;
                    driver = Some(d.to_owned());
                } else if let Some(d) = a.strip_prefix("--driver=") {
                    if d.is_empty() {
                        return Err("--driver requires a DRA driver name".to_owned());
                    }
                    driver = Some(d.to_owned());
                } else {
                    return Err(USAGE.to_owned());
                }
            }
            Ok((Cmd::DraManifest { node, driver }, json_out))
        }
        _ => Err(USAGE.to_owned()),
    }
}

fn answer(r: client::Response) -> io::Result<Value> {
    if r.ok() {
        Ok(r.json())
    } else {
        Err(io::Error::other(r.error()))
    }
}

pub(crate) fn format_status(v: &Value) -> String {
    let backend = v["backend"].as_str().unwrap_or("unknown");
    let enabled = v["enabled"].as_bool().unwrap_or(false);
    let ready = v["ready"].as_bool().unwrap_or(false);
    let mut out = format!(
        "GPU: {} (backend: {backend}, enabled: {})\n",
        if ready { "ready" } else { "not ready" },
        if enabled { "yes" } else { "no" }
    );
    if let Some(sock) = v["bridge_socket"].as_str() {
        let kind = if v["external_bridge"].as_bool() == Some(true) {
            "external"
        } else {
            "built-in"
        };
        out.push_str(&format!("Bridge: {sock} ({kind})\n"));
    }
    if let Some(devs) = v["devices"].as_array() {
        if devs.is_empty() {
            out.push_str("Devices: none\n");
        } else {
            out.push_str("Devices:\n");
            for d in devs {
                let name = d["name"].as_str().unwrap_or("gpu");
                let cdi = d["cdi_name"].as_str().unwrap_or("");
                if let Some(mib) = d["memory_mib"].as_u64().filter(|&m| m > 0) {
                    out.push_str(&format!("  - {name} ({mib} MiB) [{cdi}]\n"));
                } else if !cdi.is_empty() {
                    out.push_str(&format!("  - {name} [{cdi}]\n"));
                } else {
                    out.push_str(&format!("  - {name}\n"));
                }
            }
        }
    }
    if let Some(inf) = v.get("inference")
        && inf["configured"].as_bool() == Some(true)
    {
        let up = inf["upstream"].as_str().unwrap_or("");
        let reach = if inf["reachable"].as_bool() == Some(true) {
            "reachable"
        } else {
            "not reachable"
        };
        out.push_str(&format!("Inference: {up} ({reach})\n"));
    }
    if let Some(hint) = v["hint"].as_str().filter(|s| !s.is_empty()) {
        out.push_str(&format!("Hint: {hint}\n"));
    }
    out
}

fn sanitize_terminal_text(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

pub fn run(args: &[String]) -> io::Result<()> {
    if matches!(args.first().map(String::as_str), Some("dra-plugin")) {
        return crate::dra_plugin::run(&args[1..]);
    }
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
        || matches!(args.first().map(String::as_str), Some("help"))
    {
        println!("{USAGE}");
        return Ok(());
    }
    let (cmd, json_out) =
        parse(args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let alive = client::alive();

    match cmd {
        Cmd::Status => {
            let v = if alive {
                client::get("/kiri/gpu")?
            } else {
                crate::daemon::gpu_bridge::report()
            };
            if json_out {
                println!("{v}");
            } else {
                print!("{}", format_status(&v));
            }
            Ok(())
        }
        Cmd::Enable | Cmd::Disable => {
            let body = json!({"enabled": matches!(cmd, Cmd::Enable)});
            let v = if alive {
                answer(client::request("POST", "/kiri/gpu", Some(&body))?)?
            } else {
                #[cfg(target_os = "linux")]
                {
                    return Err(io::Error::other(
                        "kiri daemon is not running: start Kiri or run `kiri daemon` before changing GPU settings",
                    ));
                }
                #[cfg(not(target_os = "linux"))]
                crate::daemon::gpu_bridge::save_config_update(&body).map_err(io::Error::other)?
            };
            if json_out {
                println!("{v}");
            } else {
                print!("{}", format_status(&v));
            }
            Ok(())
        }
        Cmd::Inference { url } => {
            let body = json!({"inference_url": url});
            let v = if alive {
                answer(client::request("POST", "/kiri/gpu", Some(&body))?)?
            } else {
                #[cfg(target_os = "linux")]
                {
                    return Err(io::Error::other(
                        "kiri daemon is not running: start Kiri or run `kiri daemon` before changing GPU settings",
                    ));
                }
                #[cfg(not(target_os = "linux"))]
                crate::daemon::gpu_bridge::save_config_update(&body).map_err(io::Error::other)?
            };
            if json_out {
                println!("{v}");
            } else {
                print!("{}", format_status(&v));
            }
            Ok(())
        }
        Cmd::InferenceDetect => {
            let detected = if alive {
                answer(client::request("POST", "/kiri/gpu/detect", None)?)?
            } else {
                crate::daemon::gpu_bridge::detect_local_inference_servers()
            };
            if json_out {
                println!("{detected}");
                return Ok(());
            }
            let servers = detected["servers"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            if servers.is_empty() {
                println!("No local inference servers detected on 127.0.0.1 (checked ports 8080, 11434, 1234, 8000)");
                return Ok(());
            }
            println!("Detected local inference servers:");
            for s in servers {
                let name = sanitize_terminal_text(s["name"].as_str().unwrap_or("server"));
                let url = sanitize_terminal_text(s["url"].as_str().unwrap_or(""));
                let models: Vec<String> = s["models"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .take(4)
                    .map(sanitize_terminal_text)
                    .collect();
                if models.is_empty() {
                    println!("  - {name}: {url}");
                } else {
                    println!("  - {name}: {url} ({})", models.join(", "));
                }
            }
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            if let Some(first_url) = servers.first().and_then(|s| s["url"].as_str()) {
                println!(
                    "To proxy over /run/kiri/gpu.sock: kiri gpu inference --url {}",
                    sanitize_terminal_text(first_url)
                );
            }
            Ok(())
        }
        Cmd::DraPlugin(plugin_args) => crate::dra_plugin::run(&plugin_args),
        Cmd::DraManifest { node, driver } => {
            let gpu = if alive {
                client::get("/kiri/gpu")?
            } else {
                crate::daemon::gpu_bridge::report()
            };
            let node_name = node.unwrap_or_else(crate::dra_plugin::default_node_name);
            let drv = driver.as_deref().unwrap_or(crate::dra_plugin::DEFAULT_DRIVER);
            let yaml = crate::dra_plugin::render_dra_manifest(&gpu, &node_name, drv)
                .map_err(io::Error::other)?;
            print!("{yaml}");
            Ok(())
        }
        Cmd::Setup { output, dry_run, force } => {
            // On Linux, running `sudo kiri gpu setup` directly as root writes
            // `/etc/cdi/kiri-*.yaml` without requiring the daemon to run as root.
            let run_local = {
                #[cfg(target_os = "linux")]
                {
                    // SAFETY: geteuid cannot fail.
                    let is_root = unsafe { libc::geteuid() == 0 };
                    is_root || !alive || dry_run
                }
                #[cfg(not(target_os = "linux"))]
                {
                    !alive
                }
            };
            let v = if run_local {
                crate::daemon::gpu::setup_host_cdi(output.as_deref(), dry_run, force)
                    .map_err(io::Error::other)?
            } else {
                let mut body = json!({"dry_run": dry_run, "force": force});
                if let Some(ref p) = output {
                    body["output"] = json!(p.display().to_string());
                }
                answer(client::request("POST", "/kiri/gpu/setup", Some(&body))?)?
            };
            if json_out {
                println!("{v}");
            } else if let Some(yaml) = v["yaml"].as_str() {
                print!("{yaml}");
            } else if let Some(path) = v["path"].as_str() {
                println!("wrote hook-free CDI spec to {path}");
                if let Some(warn) = v["warning"].as_str() {
                    eprintln!("warning: {warn}");
                }
                if let Some(st) = v.get("status") {
                    print!("{}", format_status(st));
                }
            } else if let Some(msg) = v["message"].as_str() {
                println!("{msg}");
            } else {
                println!("{v}");
            }
            Ok(())
        }
        Cmd::Test => run_self_test(alive, json_out),
    }
}

fn run_self_test(alive: bool, json_out: bool) -> io::Result<()> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let _ = alive;
        let sock = std::env::var_os("KIRI_GPU_SOCK")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| crate::daemon::state_dir().ok().map(|d| d.join("run/gpu.sock")))
            .ok_or_else(|| io::Error::other("could not locate Kiri GPU bridge socket"))?;

        let a: [f32; 4] = [1.5, 2.5, 3.5, 4.5];
        let b: [f32; 4] = [10.0, 20.0, 30.0, 40.0];
        let a_bytes: Vec<u8> = a.iter().flat_map(|f| f.to_le_bytes()).collect();
        let b_bytes: Vec<u8> = b.iter().flat_map(|f| f.to_le_bytes()).collect();
        let payload = serde_json::to_vec(&json!({
            "source": "#include <metal_stdlib>\nusing namespace metal;\nkernel void vec_add(device const float* a [[buffer(0)]], device const float* b [[buffer(1)]], device float* out [[buffer(2)]], uint id [[thread_position_in_grid]]) { out[id] = a[id] + b[id]; }\n",
            "function": "vec_add",
            "buffers": [
                {"data": crate::daemon::gpu_bridge::b64_encode(&a_bytes), "readback": false},
                {"data": crate::daemon::gpu_bridge::b64_encode(&b_bytes), "readback": false},
                {"length": 16, "readback": true}
            ],
            "grid": [4, 1, 1]
        }))
        .map_err(io::Error::other)?;

        let mut stream = UnixStream::connect(&sock).map_err(|e| {
            io::Error::other(format!(
                "could not connect to Apple Silicon GPU bridge at {} ({e}); start Kiri or run `kiri gpu enable`",
                sock.display()
            ))
        })?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let req = format!(
            "POST /v1/metal/compute HTTP/1.1\r\nHost: kiri\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        stream.write_all(req.as_bytes())?;
        stream.write_all(&payload)?;
        let mut raw = String::new();
        stream.read_to_string(&mut raw)?;
        let (_, body) = raw
            .split_once("\r\n\r\n")
            .ok_or_else(|| io::Error::other("malformed response from GPU bridge"))?;
        let res: Value = serde_json::from_str(body)
            .map_err(|e| io::Error::other(format!("invalid JSON from GPU bridge: {e}")))?;
        if res["ok"].as_bool() != Some(true) {
            let err = res["error"].as_str().unwrap_or("Metal compute failed");
            return Err(io::Error::other(err));
        }
        let out_b64 = res["buffers"][2]
            .as_str()
            .ok_or_else(|| io::Error::other("missing Metal output buffer"))?;
        let out_bytes = crate::daemon::gpu_bridge::b64_decode(out_b64)
            .map_err(io::Error::other)?;
        let got: Vec<f32> = out_bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes(*c))
            .collect();
        if got != [11.5, 22.5, 33.5, 44.5] {
            return Err(io::Error::other(format!(
                "unexpected Metal compute result: {got:?}"
            )));
        }
        let dev = res["device"].as_str().unwrap_or("Apple GPU");
        let dur = res["duration_us"].as_u64().unwrap_or(0);
        if json_out {
            println!("{}", json!({"ok": true, "backend": "apple-metal", "device": dev, "duration_us": dur, "result": got}));
        } else {
            println!("Metal compute OK on {dev} ({dur} us): [1.5, 2.5, 3.5, 4.5] + [10, 20, 30, 40] = {got:?}");
        }
        Ok(())
    }

    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        let v = if alive {
            client::get("/kiri/gpu")?
        } else {
            crate::daemon::gpu_bridge::report()
        };
        if v["ready"].as_bool() != Some(true) {
            let hint = v["hint"].as_str().unwrap_or("GPU is not ready");
            return Err(io::Error::other(hint));
        }
        if json_out {
            println!("{}", json!({"ok": true, "status": v}));
        } else {
            print!("{}", format_status(&v));
            println!("GPU ready: verify in a container with `kiri run --rm --gpus all nvidia/cuda:12.6.0-base-ubuntu24.04 nvidia-smi`");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses_gpu_subcommands_and_rejects_bad_flags() {
        assert_eq!(parse(&[]), Ok((Cmd::Status, false)));
        assert_eq!(parse(&args("status --json")), Ok((Cmd::Status, true)));
        assert_eq!(parse(&args("enable")), Ok((Cmd::Enable, false)));
        assert_eq!(parse(&args("disable --json")), Ok((Cmd::Disable, true)));
        assert_eq!(parse(&args("test")), Ok((Cmd::Test, false)));
        assert_eq!(
            parse(&args("setup --dry-run --force --output /tmp/nv.yaml")),
            Ok((
                Cmd::Setup {
                    output: Some(PathBuf::from("/tmp/nv.yaml")),
                    dry_run: true,
                    force: true,
                },
                false
            ))
        );
        assert_eq!(
            parse(&args("inference --url http://127.0.0.1:8080")),
            Ok((
                Cmd::Inference {
                    url: Some("http://127.0.0.1:8080".to_owned())
                },
                false
            ))
        );
        assert_eq!(
            parse(&args("inference --off")),
            Ok((Cmd::Inference { url: None }, false))
        );
        assert_eq!(parse(&args("inference --detect")), Ok((Cmd::InferenceDetect, false)));
        assert_eq!(
            parse(&args("dra-manifest --node worker-1 --driver custom.gpu.runkiri.com")),
            Ok((
                Cmd::DraManifest {
                    node: Some("worker-1".to_owned()),
                    driver: Some("custom.gpu.runkiri.com".to_owned()),
                },
                false
            ))
        );
        assert!(parse(&args("inference --url http://169.254.169.254:80")).is_err());
        assert!(parse(&args("inference")).is_err());
        assert!(parse(&args("bogus")).is_err());
    }

    #[test]
    fn formats_status_output_cleanly() {
        let out = format_status(&json!({
            "backend": "apple-metal",
            "enabled": true,
            "ready": true,
            "external_bridge": false,
            "bridge_socket": "/Users/test/.kiri/run/gpu.sock",
            "devices": [{"name": "Apple Silicon GPU", "memory_mib": 36864, "cdi_name": "gpu.runkiri.com/apple=metal"}],
            "inference": {"configured": true, "upstream": "http://127.0.0.1:8080", "reachable": true},
            "hint": null
        }));
        assert!(out.contains("GPU: ready (backend: apple-metal, enabled: yes)"), "{out}");
        assert!(out.contains("Apple Silicon GPU (36864 MiB)"), "{out}");
        assert!(out.contains("http://127.0.0.1:8080 (reachable)"), "{out}");
    }
}
