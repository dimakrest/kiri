//! The Docker Engine API: the subset `docker run`, `ps`, `logs`, `stop`,
//! `rm`, `images`, `pull`, `rmi`, `version` and `info` use. Anything else
//! answers 404 with a message saying Kiri does not support it yet.

use std::io::{self, BufReader};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use kiri_image::{Client, Platform, Progress, Reference};
use kiri_proto::Stream;

use super::caller::Caller;
use super::engine::{Container, Engine, Error, ExecConfig, RestartPolicy, Spec, Status};
use super::filters::Filters;
use super::http::{self, Request};
use super::time;

/// Serves one client connection until it closes. `caller`: where it
/// arrived (caller.rs), which decides whether Kiri's settings are open to it.
pub fn serve(stream: UnixStream, engine: Arc<Engine>, caller: Caller) -> io::Result<()> {
    let mut w = stream.try_clone()?;
    let mut r = BufReader::new(stream);
    loop {
        let req = match http::read_request_with_timeout(&mut r, http::HEADER_TIMEOUT, streams_body) {
            Ok(Some(req)) => req,
            Ok(None) => break,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return http::refuse_bad_request(&mut w, &mut r, &e.to_string()).or(Ok(()));
            }
            Err(e) => return Err(e),
        };
        // A body too large to hold: answered and ended, never routed.
        if req.too_large() {
            return http::refuse_too_large(&req, &mut w, &mut r).or(Ok(()));
        }
        // The window's action this request is part of: the engine's lines
        // for it carry the same op.
        let _op = req.header("X-Kiri-Op").filter(|o| crate::diag::valid_op(o)).map(|o| crate::diag::enter_op(o.to_owned()));
        http::serving(&req);
        // Kiri's own window checks in every few seconds; that isn't use, and
        // counting it would keep the VM from ever sleeping while it's open.
        if req.header("X-Kiri-Background").is_none() {
            engine.touch();
        }
        match route(&req, &engine, &caller, &mut w, &mut r) {
            // `Connection: close` or HTTP/1.0: the client reads to the end of
            // the stream (a 204 has no length to read by), which `close`
            // gives it cleanly.
            Ok(Next::KeepAlive) if req.wants_close() => {
                http::close(&w, &mut r);
                return Ok(());
            }
            // A body its handler left unread that can't be read out would be
            // taken for the next request: the connection ends here instead.
            Ok(Next::KeepAlive) if !http::finish_body(&req, &mut r) => {
                http::close(&w, &mut r);
                return Ok(());
            }
            Ok(Next::KeepAlive) => {}
            // An upload answered before its body was read to the end (a
            // refusal, an archive's padding): the client may still be sending.
            Ok(Next::Close) if req.body_left() => {
                http::close(&w, &mut r);
                return Ok(());
            }
            Ok(Next::Close) => return Ok(()),
            Err(e) => {
                // The response may be half written; closing is the only safe
                // answer. A client hanging up first (the docker CLI does, with
                // spare wait connections) is not worth a log line.
                if !matches!(e.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset) {
                    crate::diag::warn!("request failed midway", method = req.method, path = req.path, error = e);
                }
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Requests whose bodies can be any size: archives and image tarballs
/// (`/images/create` is `docker import`'s; a pull's, when a client sends
/// one, is read out after it, by `http::finish_body`).
fn streams_body(method: &str, path: &str) -> bool {
    matches!((method, path), ("PUT", p) if p.starts_with("/containers/") && p.ends_with("/archive"))
        || matches!((method, path), ("POST", p) if p.starts_with("/kiri/containers/") && p.ends_with("/upper"))
        || (method == "POST" && matches!(path, "/images/load" | "/images/create" | "/build"))
}

pub(super) enum Next {
    KeepAlive,
    Close,
}

pub(super) fn reply(w: &mut UnixStream, result: Result<Value, Error>, ok: u16) -> io::Result<Next> {
    match result {
        // An empty answer keeps the status Docker gives it: 204 for most,
        // 201 for a tag, 200 for a network connect or disconnect. Client
        // libraries that check the exact status need it.
        Ok(Value::Null) => http::empty(w, ok)?,
        Ok(v) => http::json(w, ok, &v.to_string())?,
        Err(e) => error(w, e)?,
    }
    Ok(Next::KeepAlive)
}

pub(super) fn error(w: &mut UnixStream, e: Error) -> io::Result<()> {
    let (status, m) = status_of(e);
    http::error(w, status, &m)
}

/// `error` for a request whose connection closes after it (`http::CLOSE`).
pub(super) fn error_closing(w: &mut UnixStream, e: Error) -> io::Result<()> {
    let (status, m) = status_of(e);
    http::error_closing(w, status, &m)
}

fn status_of(e: Error) -> (u16, String) {
    match e {
        Error::NotFound(m) => (404, m),
        Error::Conflict(m) => (409, m),
        Error::BadRequest(m) => (400, m),
        Error::Unauthorized(m) => (401, m),
        Error::Forbidden(m) => (403, m),
        Error::Io(e) => (500, kiri_proto::fmt_err_chain(&e)),
    }
}

/// Kiri's own endpoints (`/kiri/…`) that change something and that a
/// container given the engine's socket may still call: starting the VM it
/// already runs in (`kiri start` in a container's shell). Every other one
/// that is not a GET (the settings, Stop, Sleep, ports, USB, the builder's
/// limits, and any added later) is for this machine's programs only, as
/// Docker's API has nothing that changes the engine's own settings.
const CONTAINER_MAY: &[(&str, &str)] = &[("POST", "/kiri/wake")];

/// Returns `true` if `id` resolves to an active or labeled Kiri plugin container.
/// Checked by both the in-memory registry and the immutable host-only `kiri.plugin` label
/// so renaming a container can never bypass isolation.
fn is_protected_plugin_container(engine: &Engine, id: &str) -> bool {
    let clean = id.trim();
    !clean.is_empty()
        && engine
            .with(clean, |c| {
                crate::plugins::runtime::is_plugin_container(&c.name)
                    || c.spec.labels.get("kiri.plugin").is_some()
            })
            .unwrap_or(false)
}

/// Returns `true` if a non-host caller (`Caller::Container` or `Caller::Wsl`) is trying
/// to inspect, mutate, rename, export, commit, attach networks to, or join namespaces of
/// a Kiri plugin container. Runs before `ops::route` so no route can bypass it.
fn targets_protected_plugin_container(req: &Request, engine: &Engine, m: &str, p: &str) -> bool {
    if let Some(rest) = p.strip_prefix("/containers/") {
        let (id, _) = rest.split_once('/').unwrap_or((rest, ""));
        if !matches!(id, "" | "json" | "create" | "prune") && is_protected_plugin_container(engine, id) {
            return true;
        }
    }
    if let Some(rest) = p.strip_prefix("/kiri/containers/") {
        let (id, _) = rest.split_once('/').unwrap_or((rest, ""));
        if !id.is_empty() && is_protected_plugin_container(engine, id) {
            return true;
        }
    }
    if m == "POST" && p == "/commit" {
        if let Some(id) = req.query("container") {
            if is_protected_plugin_container(engine, id) {
                return true;
            }
        }
    }
    if m == "POST" && p.starts_with("/networks/") && (p.ends_with("/connect") || p.ends_with("/disconnect")) {
        if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
            if let Some(id) = v["Container"].as_str() {
                if is_protected_plugin_container(engine, id) {
                    return true;
                }
            }
        }
    }
    if m == "POST" && p == "/containers/create" {
        if let Ok(v) = serde_json::from_slice::<Value>(&req.body) {
            let hc = &v["HostConfig"];
            for field in ["PidMode", "NetworkMode", "IpcMode", "UTSMode"] {
                if let Some(target) = hc[field].as_str().and_then(|s| s.strip_prefix("container:")) {
                    if is_protected_plugin_container(engine, target) {
                        return true;
                    }
                }
            }
            if let Some(arr) = hc["VolumesFrom"].as_array() {
                for item in arr.iter().filter_map(Value::as_str) {
                    let target = item.split(':').next().unwrap_or(item);
                    if is_protected_plugin_container(engine, target) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Whether a container's connection may make this request.
fn container_may(method: &str, path: &str) -> bool {
    if path == "/kiri/plugins" || path.starts_with("/kiri/plugins/") || path.starts_with("/kiri/machines/") {
        return false;
    }
    let kiri = path == "/kiri" || path.starts_with("/kiri/");
    !kiri || matches!(method, "GET" | "HEAD") || CONTAINER_MAY.contains(&(method, path))
}

/// Whether an integrated WSL distro (`Caller::Wsl`) may make this request.
/// Refuses host-level engine administration, store-migration, machine control, and mutating plugin endpoints.
fn wsl_may(method: &str, path: &str) -> bool {
    if path.starts_with("/kiri/machines/") {
        return false;
    }
    if (path == "/kiri/plugins" || path.starts_with("/kiri/plugins/")) && !matches!(method, "GET" | "HEAD") {
        return false;
    }
    !matches!(
        (method, path),
        ("POST", "/kiri/storage" | "/kiri/storage/check" | "/kiri/storage/reset" | "/kiri/storage/retry")
            | ("DELETE", "/kiri/storage/old")
            | ("POST", "/kiri/proxy")
            | ("PUT", "/kiri/proxy/system")
            | ("PUT", "/kiri/addresses")
            | ("POST", "/kiri/registries")
            | ("POST" | "DELETE", "/kiri/domains")
            | ("POST", "/kiri/resources")
            | ("POST", "/kiri/builder" | "/kiri/builder/update")
            | ("POST", "/kiri/fs-events")
            | ("POST", "/kiri/win-ports")
            | ("PUT", "/kiri/roots/host")
            | ("POST", "/kiri/wsl")
            | ("PUT", "/kiri/update-auto")
            | ("POST", "/kiri/gpu" | "/kiri/gpu/setup" | "/kiri/gpu/detect" | "/kiri/gpu/test")
    )
}

fn route(req: &Request, engine: &Arc<Engine>, caller: &Caller, w: &mut UnixStream, r: &mut BufReader<UnixStream>) -> io::Result<Next> {
    if req.api_version.is_some_and(|v| v < http::MIN_API_VERSION) {
        let (major, minor) = req.api_version.unwrap_or_default();
        let (min_major, min_minor) = http::MIN_API_VERSION;
        return reply(w, Err(Error::BadRequest(format!("client version {major}.{minor} is too old. Minimum supported API version is {min_major}.{min_minor}, please upgrade your client to a newer version"))), 200);
    }
    let p = req.path.as_str();
    let m = req.method.as_str();
    // Kiri's own endpoints that change something are for this machine's
    // programs (caller.rs), not for a container given the socket.
    if *caller == Caller::Container && !container_may(m, p) {
        // Closed after the answer: a body the request carried is not left
        // on the connection to be read as the next request.
        http::error(w, 403, "this is changed in Kiri's window or with the kiri command on this machine, not from a container")?;
        return Ok(Next::Close);
    }
    if caller.wsl_distro().is_some() && !wsl_may(m, p) {
        http::error(w, 403, "this setting is changed in Kiri on the host, not from an integrated WSL distro")?;
        return Ok(Next::Close);
    }
    // While Settings → Storage moves the data, nothing may change it.
    if super::storage::moving() && !matches!(m, "GET" | "HEAD") {
        super::storage::refuse_while_moving(w)?;
        return Ok(Next::Close);
    }
    // Enforce plugin container isolation before ops::route and all other routes so
    // non-host callers can never rename, export, commit, attach networks to, exec into,
    // or join namespaces of a Kiri plugin container.
    if !matches!(caller, Caller::Host) && targets_protected_plugin_container(req, engine, m, p) {
        http::error(w, 403, "plugin containers cannot be accessed from containers or WSL")?;
        return Ok(Next::KeepAlive);
    }
    if let Some(done) = super::ops::route(req, engine, caller, w) {
        return done;
    }
    if let Some(done) = crate::plugins::api::route(req, engine, w) {
        return done.map(|keep| if keep { Next::KeepAlive } else { Next::Close });
    }
    match (m, p) {
        ("GET" | "HEAD", "/_ping") => {
            // Builder-Version 1 keeps classic CLIs, older Compose and SDKs
            // without buildx on POST /build (served by builder.rs), while
            // buildx probes POST /grpc directly and uses the docker driver.
            http::respond_with(w, 200, "text/plain; charset=utf-8", "Builder-Version: 1\r\n", if m == "HEAD" { b"" } else { b"OK" })?;
            return Ok(Next::KeepAlive);
        }
        ("GET", "/version") => return reply(w, Ok(version()), 200),
        ("POST", "/auth") => return reply(w, auth(req), 200),
        // Kiri's own: the window's Start and Stop.
        // Start: no longer stopped, and the VM up.
        ("POST", "/kiri/wake") => {
            engine.unstop();
            return reply(w, engine.vm().map(|_| Value::Null).map_err(Error::Io), 204);
        }
        // The window's Stop: off until Start, whatever asks for the VM meanwhile.
        // Test-only routes: built only with the `build-test-routes` feature,
        // never in a release.
        #[cfg(feature = "build-test-routes")]
        ("POST", "/kiri/build/steps") => {
            let _awake = engine.hold_awake();
            return reply(w, super::buildports::try_steps(&req.body, engine), 200);
        }
        #[cfg(feature = "build-test-routes")]
        ("POST", "/kiri/build/golden") => {
            let _awake = engine.hold_awake();
            return reply(w, super::buildports::golden_build(&req.body, engine, super::nativebuild::peer_cred(w)), 200);
        }
        ("POST", "/kiri/stop") => return reply(w, engine.stop_all().map(|()| Value::Null), 204),
        ("POST", "/kiri/keeper/stop") => return reply(w, super::containerd::stop_all_node_pods(), 200),
        ("POST", "/kiri/sleep") => return reply(w, engine.sleep_now().map(|()| Value::Null), 204),
        ("GET", "/kiri/proxy") => return reply(w, Ok(network_report(engine, caller)), 200),
        ("POST", "/kiri/proxy") => return reply(w, set_proxy(req).map(|_| network_report(engine, caller)), 200),
        ("PUT", "/kiri/proxy/system") => return reply(w, set_host_proxy(req, engine), 200),
        // Settings -> Network -> Container addresses: the pool new networks' subnets come from.
        ("GET", "/kiri/addresses") => return reply(w, Ok(addresses(engine, caller)), 200),
        ("PUT", "/kiri/addresses") => return reply(w, set_addresses(req).map(|()| addresses(engine, caller)), 200),
        // kiri-win's Windows roots, for the engine in WSL (#303).
        #[cfg(target_os = "linux")]
        ("PUT", "/kiri/roots/host") => return reply(w, set_host_roots(req, caller), 200),
        // daemon.json's registry keys: Settings → Registries, `kiri registry`.
        ("GET", "/kiri/registries") => return reply(w, Ok(super::daemon_json::report()), 200),
        ("POST", "/kiri/registries") => return reply(w, set_registries(req, engine), 200),
        ("GET", "/kiri/resources") => return reply(w, Ok(resources(engine)), 200),
        // Where the VM's memory is, for "why does Kiri hold this much".
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        ("GET", "/kiri/debug/memory") => return reply(w, Ok(super::memview::report(engine)), 200),
        // The containerd API's live objects, for leak checks.
        ("GET", "/kiri/debug/containerd") => return reply(w, Ok(super::containerd::debug()), 200),
        // Settings → Domains: the container-domain routers' ports.
        ("GET", "/kiri/domains") => return reply(w, Ok(super::domains::report()), 200),
        ("POST", "/kiri/domains") => return reply(w, set_domain_ports(req, engine), 200),
        // Back to the ports a start gives (a test copy's routers stop).
        ("DELETE", "/kiri/domains") => return reply(w, super::domains::reset(engine).map_err(Error::Conflict), 200),
        // Settings → Resources → WSL integration: per-distro sockets in /mnt/wsl/kiri.
        ("GET", "/kiri/wsl") => return reply(w, Ok(super::wsl_report()), 200),
        ("POST", "/kiri/wsl") => return reply(w, set_wsl(req, caller), 200),
        ("PUT", "/kiri/update-auto") => return reply(w, set_update_auto(req), 200),
        ("GET", "/kiri/gpu") => return reply(w, Ok(super::gpu_bridge::report_for(caller)), 200),
        ("POST", "/kiri/gpu") => {
            if !matches!(caller, Caller::Host) {
                http::error(w, 403, "containers cannot change host GPU settings")?;
                return Ok(Next::KeepAlive);
            }
            let body: Value = match serde_json::from_slice::<Value>(&req.body) {
                Ok(v) if v.is_object() => v,
                Ok(_) => {
                    http::error(w, 400, "GPU settings body must be a JSON object")?;
                    return Ok(Next::KeepAlive);
                }
                Err(e) => {
                    http::error(w, 400, &format!("invalid GPU settings JSON: {e}"))?;
                    return Ok(Next::KeepAlive);
                }
            };
            return reply(w, super::gpu_bridge::update_config(&body).map_err(Error::BadRequest), 200);
        }
        ("POST", "/kiri/gpu/setup") => {
            if !matches!(caller, Caller::Host) {
                http::error(w, 403, "containers cannot run host GPU setup")?;
                return Ok(Next::KeepAlive);
            }
            let body: Value = if req.body.is_empty() {
                json!({})
            } else {
                match serde_json::from_slice::<Value>(&req.body) {
                    Ok(v) if v.is_object() => v,
                    Ok(_) => {
                        http::error(w, 400, "GPU setup body must be a JSON object")?;
                        return Ok(Next::KeepAlive);
                    }
                    Err(e) => {
                        http::error(w, 400, &format!("invalid GPU setup JSON: {e}"))?;
                        return Ok(Next::KeepAlive);
                    }
                }
            };
            let dry_run = body["dry_run"].as_bool().unwrap_or(false);
            let force = body["force"].as_bool().unwrap_or(false);
            let output = body["output"].as_str().filter(|s| !s.is_empty()).map(std::path::PathBuf::from);
            return reply(
                w,
                super::gpu::setup_host_cdi_api(output.as_deref(), dry_run, force).map_err(Error::BadRequest),
                200,
            );
        }
        ("POST", "/kiri/gpu/detect") => {
            if !matches!(caller, Caller::Host) {
                http::error(w, 403, "containers cannot probe host inference servers")?;
                return Ok(Next::KeepAlive);
            }
            return reply(w, Ok(super::gpu_bridge::detect_local_inference_servers()), 200);
        }
        ("POST", "/kiri/gpu/test") => {
            if !matches!(caller, Caller::Host) {
                http::error(w, 403, "containers cannot trigger host GPU self-test")?;
                return Ok(Next::KeepAlive);
            }
            return reply(
                w,
                super::gpu_bridge::run_self_test().map_err(Error::BadRequest),
                200,
            );
        }
        // USB passthrough (macOS: the root helper `kiri usb serve` connects here).
        #[cfg(target_os = "macos")]
        ("POST", "/kiri/usb") => return super::usb::attach(req, engine, w, r),
        #[cfg(target_os = "macos")]
        ("GET", "/kiri/usb") => return reply(w, Ok(super::usb::list(engine)), 200),
        // Linux and WSL: where each of this machine's USB devices shows up.
        #[cfg(not(target_os = "macos"))]
        ("GET", "/kiri/usb/nodes") => return reply(w, Ok(crate::usb::host_nodes()), 200),
        #[cfg(target_os = "macos")]
        ("DELETE", p) if p.strip_prefix("/kiri/usb/").is_some_and(|l| !l.is_empty()) => {
            return reply(w, super::usb::detach(p.strip_prefix("/kiri/usb/").unwrap_or_default()), 200);
        }
        ("POST", "/kiri/resources") => {
            engine.sync_vmm_if_asleep();
            return reply(w, set_resources(req, engine).map(|()| resources(engine)), 200);
        }
        ("POST", p) if p.strip_prefix("/kiri/containers/").and_then(|r| r.strip_suffix("/ports")).is_some_and(|id| !id.is_empty()) => {
            let id = p.strip_prefix("/kiri/containers/").and_then(|r| r.strip_suffix("/ports")).unwrap_or_default();
            return reply(w, set_ports(req, engine, id), 204);
        }
        // Kiri's own: the TCP ports a container listens on, for publishing
        // ones its image never declared. `local` are the ones only it can
        // reach (bound to loopback).
        ("GET", p) if p.strip_prefix("/kiri/containers/").and_then(|r| r.strip_suffix("/listening")).is_some_and(|id| !id.is_empty()) => {
            let id = p.strip_prefix("/kiri/containers/").and_then(|r| r.strip_suffix("/listening")).unwrap_or_default();
            return reply(w, engine.listening(id).map(|(tcp, local)| json!({"tcp": tcp, "local": local})), 200);
        }
        // Kiri machines (Host-only): read-only port snapshot, on-demand sync, autoports toggle, and live settings/limits update.
        ("GET", p) if p.strip_prefix("/kiri/machines/").and_then(|r| r.strip_suffix("/ports")).is_some_and(|id| !id.is_empty()) => {
            let id = p.strip_prefix("/kiri/machines/").and_then(|r| r.strip_suffix("/ports")).unwrap_or_default();
            return reply(w, engine.machine_ports_snapshot(id), 200);
        }
        ("POST", p) if p.strip_prefix("/kiri/machines/").and_then(|r| r.strip_suffix("/ports/sync")).is_some_and(|id| !id.is_empty()) => {
            let id = p.strip_prefix("/kiri/machines/").and_then(|r| r.strip_suffix("/ports/sync")).unwrap_or_default();
            return reply(w, engine.sync_machine_ports(id), 200);
        }
        ("POST", p) if p.strip_prefix("/kiri/machines/").and_then(|r| r.strip_suffix("/autoports")).is_some_and(|id| !id.is_empty()) => {
            let id = p.strip_prefix("/kiri/machines/").and_then(|r| r.strip_suffix("/autoports")).unwrap_or_default();
            let parsed = serde_json::from_slice::<Value>(&req.body)
                .ok()
                .and_then(|v| v.get("enabled").and_then(Value::as_bool));
            let Some(enabled) = parsed else {
                return reply(w, Err(Error::BadRequest("missing boolean `enabled` field".into())), 200);
            };
            return reply(w, engine.set_machine_autoports(id, enabled), 200);
        }
        ("POST", p) if p.strip_prefix("/kiri/machines/").and_then(|r| r.strip_suffix("/settings")).is_some_and(|id| !id.is_empty()) => {
            let id = p.strip_prefix("/kiri/machines/").and_then(|r| r.strip_suffix("/settings")).unwrap_or_default();
            let v: Value = match serde_json::from_slice::<Value>(&req.body) {
                Ok(v) if v.is_object() => v,
                _ => return reply(w, Err(Error::BadRequest("invalid JSON body".into())), 200),
            };
            let cpus = match v.get("cpus") {
                None => None,
                Some(Value::Null) => Some(None),
                Some(x) => match x.as_f64() {
                    Some(n) => Some(Some(n)),
                    None => return reply(w, Err(Error::BadRequest("cpus must be a number or null".into())), 200),
                },
            };
            let memory_mb = match v.get("memory_mb") {
                None => None,
                Some(Value::Null) => Some(None),
                Some(x) => match x.as_u64() {
                    Some(n) => Some(Some(n)),
                    None => return reply(w, Err(Error::BadRequest("memory_mb must be an integer or null".into())), 200),
                },
            };
            let storage_mb = match v.get("storage_mb") {
                None => None,
                Some(x) => match x.as_u64() {
                    Some(n) => Some(n),
                    None => return reply(w, Err(Error::BadRequest("storage_mb must be an integer".into())), 200),
                },
            };
            let auto_start = match v.get("auto_start") {
                None => None,
                Some(x) => match x.as_bool() {
                    Some(b) => Some(b),
                    None => return reply(w, Err(Error::BadRequest("auto_start must be a boolean".into())), 200),
                },
            };
            let autoports = match v.get("autoports") {
                None => None,
                Some(x) => match x.as_bool() {
                    Some(b) => Some(b),
                    None => return reply(w, Err(Error::BadRequest("autoports must be a boolean".into())), 200),
                },
            };
            return reply(
                w,
                engine.update_machine_settings(id, cpus, memory_mb, storage_mb, auto_start, autoports).map(|()| json!({})),
                200,
            );
        }
        // Kiri's own: a loopback port reaching a Kubernetes service or pod,
        // for Share. `{"ip": "10.43.0.5", "port": 80}` → `{"port": 50123}`.
        ("POST", "/kiri/k8s/forward") => return reply(w, k8s_forward(req, engine), 200),
        ("DELETE", p) if p.strip_prefix("/kiri/k8s/forward/").is_some_and(|n| n.parse::<u16>().is_ok()) => {
            engine.k8s_unforward(p.strip_prefix("/kiri/k8s/forward/").and_then(|n| n.parse().ok()).unwrap_or(0));
            return reply(w, Ok(Value::Null), 204);
        }
        ("POST", p) if p.strip_prefix("/kiri/containers/").and_then(|r| r.strip_suffix("/env")).is_some_and(|id| !id.is_empty()) => {
            let id = p.strip_prefix("/kiri/containers/").and_then(|r| r.strip_suffix("/env")).unwrap_or_default();
            return reply(w, set_env(req, engine, id), 204);
        }
        // `kiri import`: the writable layer a container had on the engine
        // it came from (an OCI layer tar), before it first runs here.
        ("POST", p) if p.strip_prefix("/kiri/containers/").and_then(|r| r.strip_suffix("/upper")).is_some_and(|id| !id.is_empty()) => {
            let id = p.strip_prefix("/kiri/containers/").and_then(|r| r.strip_suffix("/upper")).unwrap_or_default();
            return upper_put(req, engine, id, w, r);
        }
        // An image's page for kiri-win, whose window can't read the store
        // inside WSL: its layers and its Grype scans (crate::scan), as the
        // Mac's window reads them itself.
        ("GET", "/kiri/images/layers") => return reply(w, crate::builds::image_layers(req.query("name").unwrap_or_default()).map_err(Error::Io), 200),
        ("POST", "/kiri/images/scan") => return image_scan(req, engine, w),
        ("GET", "/kiri/images/scans") => return reply(w, crate::scan::history(req.query("name").unwrap_or_default()).map_err(Error::Io), 200),
        ("GET", "/kiri/images/scan") => {
            let at = req.query("at").and_then(|a| a.parse().ok());
            return reply(w, crate::scan::open(req.query("name").unwrap_or_default(), at).map(Option::unwrap_or_default).map_err(Error::Io), 200);
        }
        ("GET", "/kiri/images/sbom") => {
            let at = req.query("at").and_then(|a| a.parse().ok()).unwrap_or(0);
            match crate::scan::sbom(req.query("name").unwrap_or_default(), at).and_then(std::fs::read) {
                Ok(b) => http::respond(w, 200, "application/json", &b)?,
                Err(e) => error(w, Error::Io(e))?,
            }
            return Ok(Next::KeepAlive);
        }
        ("GET", "/info") => return reply(w, Ok(info(engine)), 200),
        ("POST", "/build") => return super::builder::build(req, engine, w, r),
        ("POST", "/kiri/build") => return super::nativebuild::build(req, engine, caller, w, r),
        // `kiri build --ssh`: the client's agents for its build (buildssh.rs).
        ("POST", "/kiri/build/ssh") => {
            let uid = super::nativebuild::peer_cred(w).map(|c| c.uid);
            return super::buildssh::open_session(req, w, uid);
        }
        ("GET", "/kiri/build-path") => return super::nativebuild::get_path(req, engine, w),
        ("POST", "/kiri/build-path") => return reply(w, super::nativebuild::post_path(req), 204),
        ("GET", "/kiri/builds") => return reply(w, super::nativebuild::list_builds(), 200),
        ("GET", p) if p.strip_prefix("/kiri/builds/").and_then(|r| r.strip_suffix("/layers")).is_some_and(super::nativebuild::valid_build_id) => return reply(w, super::nativebuild::build_layers(engine, p.strip_prefix("/kiri/builds/").and_then(|r| r.strip_suffix("/layers")).unwrap_or_default()), 200),
        ("GET", p) if p.strip_prefix("/kiri/builds/").is_some_and(super::nativebuild::valid_build_id) => return reply(w, super::nativebuild::build_detail(p.strip_prefix("/kiri/builds/").unwrap_or_default()), 200),
        ("DELETE", p) if p.strip_prefix("/kiri/builds/").is_some_and(super::nativebuild::valid_build_id) => return reply(w, super::nativebuild::remove_build(p.strip_prefix("/kiri/builds/").unwrap_or_default()), 204),
        ("POST", "/build/cancel") => return reply(w, super::builder::cancel(req, engine), 200),
        ("POST", "/build/prune") => return reply(w, super::builder::prune(req, engine), 200),
        ("POST", "/grpc") => return super::grpc::grpc(req, engine, w, r),
        ("POST", "/session") => return super::grpc::session(req, engine, w, r),
        // Settings → Storage: where the data is, and moving it (storage.rs).
        ("GET", "/kiri/storage") => return reply(w, Ok(super::storage::report(engine)), 200),
        ("POST", "/kiri/storage/check") => return reply(w, super::storage::check_request(req, engine), 200),
        ("POST", "/kiri/storage") => return reply(w, super::storage::start(req, engine), 202),
        ("POST", "/kiri/storage/reset") => return reply(w, super::storage::start_reset(engine), 202),
        ("POST", "/kiri/storage/reclaim") => return reply(w, super::storage::reclaim(engine), 200),
        ("DELETE", "/kiri/storage/old") => return reply(w, super::storage::remove_old(engine), 200),
        ("GET", "/kiri/builder") => return reply(w, Ok(super::builder::settings_report(engine)), 200),
        ("GET", "/kiri/builder/check") => return reply(w, super::builder::check_forge_update(), 200),
        ("POST", "/kiri/builder") => return reply(w, super::builder::set_settings(req, engine).map(|()| super::builder::settings_report(engine)), 200),
        ("POST", "/kiri/builder/update") => return reply(w, super::builder::update_forge(engine), 200),
        ("GET", "/kiri/watch-roots") => return reply(w, Ok(watch_roots(engine)), 200),
        ("POST", "/kiri/fs-events") => return reply(w, fs_events(req, engine), 204),
        ("GET", "/kiri/win-ports") => return reply(w, Ok(win_ports(engine)), 200),
        ("POST", "/kiri/win-ports") => return reply(w, sync_win_ports(req, engine), 200),
        ("GET", "/images/json") => return reply(w, images(req, engine), 200),
        ("POST", "/images/create") if req.query("fromSrc").is_some_and(|s| !s.is_empty()) => return image_import(req, engine, w, r),
        ("POST", "/images/create") => return pull(req, engine, caller, w),
        ("POST", "/images/load") => return image_load(req, engine, w, r),
        ("GET", "/images/get") => {
            let names: Vec<String> = req.queries("names").map(str::to_owned).collect();
            return image_save(req, engine, &names, w);
        }
        ("POST", "/containers/create") => {
            if let Some(made) = super::builder::create_for_buildx(engine, req) {
                return reply(w, made, 201);
            }
            return reply(w, create_by(req, engine, caller), 201);
        }
        ("GET", "/containers/json") => return reply(w, list(req, engine), 200),
        ("GET", "/networks") => return reply(w, networks(req, engine), 200),
        ("POST", "/networks/create") => return reply(w, network_create(req, engine), 201),
        ("POST", "/networks/prune") => return reply(w, network_prune(req, engine), 200),
        ("GET", "/volumes") => return reply(w, volumes(req, engine), 200),
        ("POST", "/volumes/create") => return reply(w, volume_create(req, engine, caller), 201),
        ("POST", "/volumes/prune") => return reply(w, volume_prune(req, engine), 200),
        _ => {}
    }
    if let Some(name) = p.strip_prefix("/distribution/").and_then(|r| r.strip_suffix("/json")) {
        if m == "GET" {
            return reply(w, distribution(req, name), 200);
        }
    }
    if let Some(rest) = p.strip_prefix("/images/") {
        if let Some(name) = rest.strip_suffix("/json") {
            if m == "GET" {
                return reply(w, image_inspect(engine, name), 200);
            }
        } else if let Some(name) = rest.strip_suffix("/get") {
            if m == "GET" {
                return image_save(req, engine, &[name.to_owned()], w);
            }
        } else if let Some(name) = rest.strip_suffix("/push") {
            if m == "POST" {
                return push(req, engine, name, w);
            }
        } else if let Some(name) = rest.strip_suffix("/tag") {
            if m == "POST" {
                if !matches!(caller, Caller::Host)
                    && req.query("repo").is_some_and(|r| r == "kiri-plugin" || r.starts_with("kiri-plugin/"))
                {
                    http::error(w, 403, "cannot tag images into reserved kiri-plugin/ namespace")?;
                    return Ok(Next::KeepAlive);
                }
                return reply(w, image_tag(req, engine, name).map(|()| Value::Null), 201);
            }
        } else if m == "DELETE" {
            return reply(w, image_remove(engine, rest, req.flag("force")), 200);
        }
    }
    if let Some(rest) = p.strip_prefix("/containers/") {
        let (id, action) = rest.split_once('/').unwrap_or((rest, ""));
        // H2: non-host callers (containers with the Docker socket, WSL) can never inspect,
        // exec, attach, logs, kill, archive, or remove Kiri's active plugin containers.
        if !matches!(caller, Caller::Host)
            && engine
                .with(id, |c| crate::plugins::runtime::is_plugin_container(&c.name))
                .unwrap_or(false)
        {
            http::error(w, 403, "plugin containers cannot be accessed from containers or WSL")?;
            return Ok(Next::KeepAlive);
        }
        match (m, action) {
            ("GET", "json") => return reply(w, container_inspect(engine, id), 200),
            ("POST", "start") => {
                // An idle BuildKit container that Kiri paused itself counts
                // as running: the next build resumes it.
                match engine.with(id, |c| (c.status == Status::Running, c.paused && !super::engine::is_builder(c))) {
                    Ok((_, true)) => return reply(w, Err(Error::Conflict("cannot start a paused container, try unpause instead".into())), 204),
                    Ok((true, _)) => {
                        http::respond(w, 304, "", b"")?;
                        return Ok(Next::KeepAlive);
                    }
                    Err(e) => return reply(w, Err(e), 204),
                    _ => {}
                }
                let allow_anyway = req.header("x-kiri-anyway").is_some() && matches!(caller, Caller::Host);
                if !allow_anyway {
                    if let Ok((img, is_plugin)) = engine.with(id, |c| {
                        (c.spec.image.clone(), crate::plugins::runtime::is_plugin_container(&c.name))
                    }) {
                        if !is_plugin {
                            let checks = engine.plugins.run_checks("before-run", &img);
                            if let Some(b) = checks.iter().find(|c| c.answer == "block") {
                                http::error(w, 403, &format!("{} blocked starting {}: {}", b.plugin_name, img, b.reason))?;
                                return Ok(Next::KeepAlive);
                            }
                        }
                    }
                }
                let started = super::builder::start(engine, id).unwrap_or_else(|| engine.start(id));
                return reply(w, started.map(|()| Value::Null), 204);
            }
            ("POST", "stop") => {
                let t = stop_timeout(req, engine, id);
                // The engine decides: a stop that only cancels a pending
                // restart still changed something.
                return match engine.stop(id, t) {
                    Ok(false) => {
                        http::respond(w, 304, "", b"")?;
                        Ok(Next::KeepAlive)
                    }
                    r => reply(w, r.map(|_| Value::Null), 204),
                };
            }
            ("POST", "restart") => {
                let allow_anyway = req.header("x-kiri-anyway").is_some() && matches!(caller, Caller::Host);
                if !allow_anyway {
                    if let Ok((img, is_plugin)) = engine.with(id, |c| {
                        (c.spec.image.clone(), crate::plugins::runtime::is_plugin_container(&c.name))
                    }) {
                        if !is_plugin {
                            let checks = engine.plugins.run_checks("before-run", &img);
                            if let Some(b) = checks.iter().find(|c| c.answer == "block") {
                                http::error(w, 403, &format!("{} blocked restarting {}: {}", b.plugin_name, img, b.reason))?;
                                return Ok(Next::KeepAlive);
                            }
                        }
                    }
                }
                let t = stop_timeout(req, engine, id);
                let r = engine.stop(id, t).and_then(|_| {
                    // Wait for the exit to be recorded before starting again.
                    engine.wait(id, "not-running")?;
                    super::builder::start(engine, id).unwrap_or_else(|| engine.start(id))
                });
                return reply(w, r.map(|()| Value::Null), 204);
            }
            ("POST", "kill") => {
                let r = parse_signal(req.query("signal").filter(|s| !s.is_empty()).unwrap_or("KILL")).and_then(|sig| engine.kill(id, sig));
                return reply(w, r.map(|()| Value::Null), 204);
            }
            ("POST", "wait") => return wait(req, engine, id, w),
            ("POST", "attach") => return attach(req, engine, id, w, r),
            ("GET", "logs") => return logs(req, engine, id, w),
            ("POST", "resize") => return reply(w, resize(req, engine, id).map(|()| json!({})), 200),
            ("POST", "exec") => {
                super::builder::before_exec(engine, id);
                return reply(w, exec_create(req, engine, id), 201);
            }
            ("HEAD" | "GET", "archive") => return archive_get(req, engine, id, caller, w),
            ("PUT", "archive") => return archive_put(req, engine, id, w, r),
            ("DELETE", "") => return reply(w, engine.remove(id, req.flag("force"), req.flag("v")).map(|()| Value::Null), 204),
            _ => {}
        }
    }
    if let Some(name) = p.strip_prefix("/volumes/") {
        match m {
            "GET" => return reply(w, engine.volume_get(name).map(|v| volume_json(&v)).ok_or_else(|| Error::NotFound(format!("get {name}: no such volume"))), 200),
            "DELETE" => return reply(w, engine.volume_remove(name, req.flag("force")).map(|()| Value::Null), 204),
            _ => {}
        }
    }
    if let Some(rest) = p.strip_prefix("/networks/") {
        let (id, action) = rest.split_once('/').unwrap_or((rest, ""));
        match (m, action) {
            ("GET", "") => return reply(w, network_inspect(engine, id), 200),
            ("DELETE", "") => return reply(w, engine.network_remove(id).map(|()| Value::Null).map_err(network_remove_error), 204),
            _ => {}
        }
    }
    if let Some(rest) = p.strip_prefix("/exec/") {
        let (id, action) = rest.split_once('/').unwrap_or((rest, ""));
        match (m, action) {
            ("POST", "start") => return exec_start(req, engine, id, w, r),
            ("POST", "resize") => return reply(w, resize(req, engine, id).map(|()| json!({})), 200),
            ("GET", "json") => return reply(w, engine.with_exec(id, exec_inspect), 200),
            _ => {}
        }
    }
    crate::diag::warn!("unsupported request", method = m, path = p);
    http::error(w, 404, &format!("Kiri does not support {m} {p} yet"))?;
    Ok(Next::KeepAlive)
}

/// The engine's architecture as Docker names it (arm64, amd64): the Mac's
/// VM is the Mac's own (arm64 on Apple Silicon, amd64 on Intel), a Linux
/// host or WSL2 is whatever it runs on.
fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        a => a,
    }
}

/// On an Intel Mac the VM is x86-64 and there is no Rosetta for Linux:
/// amd64 images run natively, and Kiri does not emulate Arm (no qemu), so
/// an image with no amd64 build is refused with the reason rather than
/// failing later with `exec format error`. `None` elsewhere, and when
/// `platforms` has a linux/amd64 one.
fn intel_mac_refusal(image: &str, platforms: &[String]) -> Option<String> {
    if !cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        return None;
    }
    amd64_only_refusal(image, platforms)
}

fn amd64_only_refusal(image: &str, platforms: &[String]) -> Option<String> {
    if platforms.iter().any(|p| p == "linux/amd64" || p.starts_with("linux/amd64/")) {
        return None;
    }
    let built = if platforms.is_empty() { "no platform Kiri can run".to_owned() } else { platforms.join(", ") };
    Some(format!(
        "{image} is built for {built}, and this Intel Mac runs linux/amd64 images (Kiri does not emulate Arm): use an image with a linux/amd64 build"
    ))
}

fn hvf_amd64_pull_hint(backend: &str, wanted: &Platform, platforms: &[String]) -> Option<&'static str> {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        return None;
    }
    hvf_amd64_pull_hint_for(backend, wanted, platforms)
}

fn hvf_amd64_pull_hint_for(backend: &str, wanted: &Platform, platforms: &[String]) -> Option<&'static str> {
    let has_amd64 = platforms.iter().any(|p| p == "linux/amd64" || p.starts_with("linux/amd64/"));
    let has_arm64 = platforms.iter().any(|p| p == "linux/arm64" || p.starts_with("linux/arm64/"));
    if backend == "hvf" && wanted.os == "linux" && wanted.architecture == "arm64" && has_amd64 && !has_arm64 {
        Some("Apple Silicon amd64 emulation requires Rosetta on the vz backend: run `kiri vm set --vmm vz && kiri engine restart`")
    } else {
        None
    }
}

/// The kernel containers run on, as `uname -r` prints it. On Linux (native
/// and WSL 2) the engine runs straight on the host kernel, so that is read;
/// on macOS it is Kiri's own guest kernel in the VM.
fn kernel_version() -> String {
    #[cfg(target_os = "linux")]
    if let Some(release) = linux_kernel_release() {
        return release;
    }
    GUEST_KERNEL.to_owned()
}

const GUEST_KERNEL: &str = "6.18-kiri";

/// The release of the kernel containers run on, when the daemon can read it:
/// the host's on Linux, nothing on macOS (the VM agent does not report one).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn kernel_release() -> Option<String> {
    #[cfg(target_os = "linux")]
    return linux_kernel_release();
    #[cfg(not(target_os = "linux"))]
    None
}

#[cfg(target_os = "linux")]
fn linux_kernel_release() -> Option<String> {
    parse_release(&std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_release(raw: &str) -> Option<String> {
    let release = raw.trim();
    (!release.is_empty()).then(|| release.to_owned())
}

/// The Docker Engine release whose API Kiri serves (`http::API_VERSION`,
/// 1.48: Docker 28.0), reported as the engine's `Version`. Clients
/// gate on it as a Docker version (Testcontainers wants at least 1.6.0), so
/// Kiri's own version there read as an ancient engine. Kiri's own version is
/// `KiriVersion`, and a component named "Kiri". Moves with `API_VERSION`.
pub const ENGINE_VERSION: &str = "28.0.0";

pub(super) fn version() -> Value {
    let kiri = env!("CARGO_PKG_VERSION");
    json!({
        "Platform": {"Name": "Kiri"},
        "Components": [
            {"Name": "Engine", "Version": ENGINE_VERSION, "Details": {"ApiVersion": http::API_VERSION, "MinAPIVersion": "1.24", "Arch": go_arch(), "Os": "linux", "KernelVersion": kernel_version(), "GoVersion": "n/a (Rust)", "GitCommit": ""}},
            {"Name": "Kiri", "Version": kiri, "Details": {}},
        ],
        "Version": ENGINE_VERSION,
        "KiriVersion": kiri,
        "ApiVersion": http::API_VERSION,
        "MinAPIVersion": "1.24",
        "Os": "linux",
        "Arch": go_arch(),
        "KernelVersion": kernel_version(),
        "GitCommit": "",
        "GoVersion": "n/a (Rust)",
    })
}

fn info_mem_total(guest_memory: Option<(u64, u64)>, fallback: u64) -> u64 {
    guest_memory
        .map(|(total, _)| total)
        .filter(|&total| total > 0)
        .unwrap_or(fallback)
}

fn info(engine: &Engine) -> Value {
    let states = engine.each(|c| Some(c.status));
    let running = states.iter().filter(|s| **s == Status::Running).count();
    let images = engine.store.images().map(|v| v.len()).unwrap_or(0);
    // Asleep, there is no guest to ask: report the current configured memory
    // ceiling on macOS (or physical memory on Linux/WSL), not 0, which tools
    // such as minikube refuse. Also fall back if guest stats reported 0.
    let fallback_mem = if cfg!(target_os = "macos") {
        crate::daemon::engine::memory_ceiling()
    } else {
        engine.memory().0
    };
    let mem_total = info_mem_total(engine.guest_memory(), fallback_mem);
    let mem_status = engine.memory_status();
    let awake = engine.is_awake();
    let mut v = json!({
        "ID": "kiri",
        "Name": "kiri",
        "Containers": states.len(),
        "ContainersRunning": running,
        "ContainersPaused": 0,
        "ContainersStopped": states.len() - running,
        "Images": images,
        "Driver": "overlayfs",
        "ServerVersion": ENGINE_VERSION,
        "KiriVersion": env!("CARGO_PKG_VERSION"),
        "OperatingSystem": "Kiri",
        "OSType": "linux",
        "Architecture": std::env::consts::ARCH,
        "KernelVersion": kernel_version(),
        "NCPU": engine.cpus(),
        "MemTotal": mem_total,
        "DockerRootDir": "/var/lib/kiri",
        "CgroupDriver": "cgroupfs",
        "CgroupVersion": "2",
        "DefaultRuntime": "kiri",
        "Runtimes": {"kiri": {"path": "kiri-init"}},
        "SecurityOptions": super::apparmor::info_option()
            .into_iter()
            .chain(super::selinux::info_option())
            .chain(["name=seccomp,profile=builtin", "name=cgroupns"])
            .collect::<Vec<_>>(),
        // Compose needs it to attach in `up` and `logs -f` (#346).
        "SystemTime": time::rfc3339(std::time::SystemTime::now()),
        // Not in Docker's /info (the ping's Builder-Version header is), but
        // tools print it: the classic builder API, served by builder.rs.
        "BuilderVersion": "1",
        // `docker info`'s Registry, Insecure Registries and Registry Mirrors:
        // daemon.json's, as Docker reports its own.
        "IndexServerAddress": "https://index.docker.io/v1/",
        "RegistryConfig": super::daemon_json::info(),
        "KiriAgentMemory": engine.agent_rss().unwrap_or(0),
        "KiriVmAwake": awake,
        "KiriVmBackend": engine.vmm_backend(),
        "KiriVmBackendSource": super::engine::vmm_backend_source(),
        "KiriVmUplink": engine.uplink_info(),
        "KiriStopped": engine.is_stopped(),
        "KiriMemoryCeiling": engine.memory().0,
        "KiriMemoryTarget": engine.memory().1,
        "KiriMemoryUsed": engine.memory_used(),
        "KiriMemoryStall": engine.memory_trouble().0,
        "KiriOomKills": engine.memory_trouble().1,
        "KiriCpuPercent": engine.cpu_percent(),
        "KiriStorageReadOnly": engine.storage_readonly(),
        "KiriStorageZfs": engine.storage_zfs(),
        "Warnings": engine.records_damage().into_iter().chain(engine.image_damage()).chain(engine.host_warnings()).collect::<Vec<_>>(),
    });
    v["KiriMemoryAvailable"] = json!(engine.memory_available_bytes());
    v["KiriMemoryBalloon"] = json!(mem_status.balloon_bytes);
    v["KiriMemoryCommitted"] = json!(mem_status.committed_bytes);
    v["KiriMemoryReason"] = json!(mem_status.reason.map(|r| r.as_str()));
    #[cfg(target_os = "macos")]
    {
        if let Some(env_vmm) = super::engine::vmm_env() {
            v["KiriVmBackendEnv"] = json!(env_vmm);
        }
        if let Some(env_fast) = super::engine::fast_cores_env() {
            v["KiriFastCoresEnv"] = json!(env_fast);
        }
        v["KiriFastCores"] = json!(awake && engine.fast_cores());
        v["KiriNestedVirtualization"] = json!(engine.nested_virtualization());
        v["KiriNestedVirtualizationConfigured"] = json!(super::engine::nested_virtualization());
        v["KiriNestedVirtualizationSupported"] = json!(super::engine::nested_virtualization_supported());
        if !super::engine::nested_virtualization_supported() {
            v["KiriNestedVirtualizationReason"] = json!(super::engine::nested_virtualization_unsupported_reason());
        }
    }
    v
}

pub(super) fn filters(req: &Request, known: &[&str]) -> Result<Filters, Error> {
    let f = Filters::parse(req.query("filters")).map_err(Error::BadRequest)?;
    f.only(known).map_err(Error::BadRequest)?;
    Ok(f)
}

/// Docker's reference filter (`reference.FamiliarMatch`, plus canonical Docker
/// Hub prefixes as in moby `daemon/images/image_list.go`): the pattern is Go's
/// `path.Match`, tried on the name and on its repository alone, so `alpine`,
/// `alpine:3.?`, `busy*:*libc`, `*/*`, `ghcr.io/*/*` and
/// `docker.io/library/alpine` match as in Docker. A colon followed by a `/` is
/// a registry's port (`localhost:5000/app`), not a tag; a name without a tag
/// or digest is its `:latest`.
pub(super) fn reference_matches(pattern: &str, name: &str) -> bool {
    let without_digest = name.split_once('@').map_or(name, |(n, _)| n);
    let repo = without_digest.rsplit_once(':').filter(|(_, t)| !t.contains('/')).map_or(without_digest, |(r, _)| r);
    let full = if without_digest == name && repo == name { format!("{name}:latest") } else { name.to_owned() };
    let has_tagged = without_digest != full && without_digest != repo;
    let matches_basic = |p: &str| path_match(p, &full) || path_match(p, repo) || (has_tagged && path_match(p, without_digest));
    if matches_basic(pattern) {
        return true;
    }
    let is_hub = match repo.split_once('/') {
        Some((first, _)) => !(first.contains('.') || first.contains(':') || first == "localhost"),
        None => true,
    };
    if !is_hub {
        return false;
    }
    let hub_repo = if repo.contains('/') { repo.to_owned() } else { format!("library/{repo}") };
    let hub_full = if repo.contains('/') { full.clone() } else { format!("library/{full}") };
    let matches_hub = |p: &str| {
        path_match(p, &hub_full)
            || path_match(p, &hub_repo)
            || (has_tagged && path_match(p, &if repo.contains('/') { without_digest.to_owned() } else { format!("library/{without_digest}") }))
            || (!repo.contains('/') && matches_basic(p))
    };
    match pattern.split_once('/') {
        Some(("docker.io" | "index.docker.io", rest)) => matches_hub(rest),
        Some(("library", _)) => path_match(pattern, &hub_full) || path_match(pattern, &hub_repo),
        _ => false,
    }
}

/// Go's `path.Match`: `*` is any run of characters but `/`, `?` any one but
/// `/`, `[...]` one of a class (`[^...]` one not in it, `a-z` a range), and
/// `\` takes the next character as it is. A malformed pattern matches
/// nothing.
fn path_match(pattern: &str, name: &str) -> bool {
    let (pattern, name): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut p, mut s) = (&pattern[..], &name[..]);
    while !p.is_empty() {
        let star = p[0] == '*';
        while p.first() == Some(&'*') {
            p = &p[1..];
        }
        // A chunk runs to the next `*` outside a class.
        let (mut end, mut class) = (0, false);
        while end < p.len() && (class || p[end] != '*') {
            match p[end] {
                '\\' => end += 1,
                '[' => class = true,
                ']' => class = false,
                _ => {}
            }
            end += 1;
        }
        let (chunk, rest) = p.split_at(end.min(p.len()));
        p = rest;
        if star && chunk.is_empty() {
            return !s.contains(&'/');
        }
        // As Go: the first place the chunk fits (the last chunk only at the
        // end), a `*` before it skipping ahead but never past a `/`.
        let reach = if star { s.iter().position(|&c| c == '/').unwrap_or(s.len()) } else { 0 };
        match (0..=reach).find_map(|i| match_chunk(chunk, &s[i..]).filter(|left| left.is_empty() || !p.is_empty())) {
            Some(left) => s = left,
            None => return false,
        }
    }
    s.is_empty()
}

/// What is left of `s` once `chunk` (no `*`) matches its start.
fn match_chunk<'a>(mut chunk: &[char], mut s: &'a [char]) -> Option<&'a [char]> {
    while let Some((&c, rest)) = chunk.split_first() {
        let (&got, left) = s.split_first()?;
        chunk = rest;
        let ok = match c {
            '?' => got != '/',
            '\\' => {
                let (&want, rest) = chunk.split_first()?;
                chunk = rest;
                got == want
            }
            '[' => {
                let negated = chunk.first() == Some(&'^');
                if negated {
                    chunk = &chunk[1..];
                }
                let mut found = false;
                loop {
                    let lo = class_char(&mut chunk)?;
                    let hi = if chunk.first() == Some(&'-') {
                        chunk = &chunk[1..];
                        class_char(&mut chunk)?
                    } else {
                        lo
                    };
                    found |= (lo..=hi).contains(&got);
                    if chunk.first() == Some(&']') {
                        chunk = &chunk[1..];
                        break;
                    }
                }
                found != negated
            }
            c => got == c,
        };
        if !ok {
            return None;
        }
        s = left;
    }
    Some(s)
}

/// One character of a class, `\` taking the next as it is; the class must
/// go on to its `]`.
fn class_char(chunk: &mut &[char]) -> Option<char> {
    let (&c, rest) = chunk.split_first().filter(|(c, _)| !matches!(c, '-' | ']'))?;
    let (c, rest) = if c == '\\' { rest.split_first().map(|(&c, r)| (c, r))? } else { (c, rest) };
    *chunk = rest;
    (!rest.is_empty()).then_some(c)
}

pub(super) fn image_config_json(engine: &Engine, digest: &str) -> Value {
    engine.store.read_config(digest).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

pub(super) fn image_labels_from(cfg: &Value) -> Value {
    match &cfg["config"]["Labels"] {
        Value::Object(m) if !m.is_empty() => Value::Object(m.clone()),
        _ => Value::Null,
    }
}

fn is_image_reserved_label(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "dev.kiri"
        || lower.starts_with("dev.kiri.")
        || lower == "kiri.io_uring"
        || lower == "kiri.plugin"
        || lower.starts_with("kiri.plugin.")
        || lower == "com.docker.compose"
        || lower.starts_with("com.docker.compose.")
}

pub(crate) fn is_host_only_control_label(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(lower.as_str(), "dev.kiri.k8s" | "dev.kiri.machine" | "dev.kiri.builder" | "kiri.plugin")
        || lower.starts_with("dev.kiri.k8s.")
        || lower.starts_with("dev.kiri.machine.")
        || lower.starts_with("dev.kiri.builder.")
        || lower.starts_with("kiri.plugin.")
}

fn sanitize_request_labels(body_labels: &Value, caller: &Caller) -> Value {
    if *caller == Caller::Host {
        return body_labels.clone();
    }
    let Value::Object(map) = body_labels else { return body_labels.clone() };
    let filtered: serde_json::Map<String, Value> = map
        .iter()
        .filter(|(k, _)| !is_host_only_control_label(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    Value::Object(filtered)
}

fn merge_labels(image_cfg: &Value, body_labels: &Value) -> Value {
    let mut merged = serde_json::Map::new();
    if let Value::Object(img) = &image_cfg["config"]["Labels"] {
        for (k, v) in img {
            if !is_image_reserved_label(k) {
                merged.insert(k.clone(), v.clone());
            }
        }
    }
    if let Value::Object(req) = body_labels {
        for (k, v) in req {
            merged.insert(k.clone(), v.clone());
        }
    }
    if merged.is_empty() && !body_labels.is_object() {
        Value::Null
    } else {
        Value::Object(merged)
    }
}

fn images(req: &Request, engine: &Engine) -> Result<Value, Error> {
    let f = filters(req, &["reference", "dangling", "label", "label!", "before", "since", "until"])?;
    let mut list = engine.store.images()?;
    // Newest first, as Docker lists them (#364).
    list.sort_by_key(|i| std::cmp::Reverse(time::parse_unix(&i.created)));
    let now = std::time::SystemTime::now();
    let created = |i: &kiri_image::Image| time::docker_timestamp(&i.created, now);
    // Docker's rules (moby daemon/images/image_list.go): `dangling` is a
    // strict boolean; `before`/`since` name images (the oldest `before`,
    // the newest `since`, an unknown name is an error); `until` is a time
    // and narrows `before`; `reference` never lists an untagged image.
    let dangling = f.bool("dangling").map_err(Error::BadRequest)?;
    let mut before: Option<f64> = None;
    let mut since: Option<f64> = None;
    for (key, slot) in [("before", &mut before), ("since", &mut since)] {
        for name in f.values(key).unwrap_or_default() {
            let i = engine.image(name)?.ok_or_else(|| Error::NotFound(format!("No such image: {name}")))?;
            if let Some(t) = created(&i) {
                *slot = Some(match (*slot, key) {
                    (None, _) => t,
                    (Some(s), "before") => s.min(t),
                    (Some(s), _) => s.max(t),
                });
            }
        }
    }
    for v in f.values("until").unwrap_or_default() {
        let t = time::docker_timestamp(v, now).ok_or_else(|| Error::BadRequest(format!("failed to parse value as time or duration: {v:?}")))?;
        before = Some(before.map_or(t, |b| b.min(t)));
    }
    let legacy_filter = req.query("filter").filter(|s| !s.is_empty() && f.values("reference").is_none());
    let has_ref_filter = f.values("reference").is_some() || legacy_filter.is_some();
    let old_api = req.api_version.is_some_and(|v| v < (1, 43));
    let labels = engine.image_labels(&list);
    // Kiri stores one record per reference (tag, digest pin, or bare `sha256:`
    // ID). Docker's `/images/json` returns one summary per image `Id` with all
    // tags in `RepoTags` and all digest references in `RepoDigests`.
    let mut group_order: Vec<usize> = Vec::new();
    let mut groups: std::collections::HashMap<&str, (Vec<&kiri_image::Image>, Value)> = std::collections::HashMap::new();
    for (idx, (i, lbl)) in list.iter().zip(labels).enumerate() {
        groups
            .entry(i.config_digest.as_str())
            .and_modify(|(recs, _)| recs.push(i))
            .or_insert_with(|| {
                group_order.push(idx);
                (vec![i], lbl)
            });
    }
    Ok(Value::Array(
        group_order
            .into_iter()
            .filter_map(|first_idx| {
                let first = &list[first_idx];
                let (recs, labels) = groups.remove(first.config_digest.as_str())?;
                let (mut repo_tags, mut repo_digests) = collect_image_refs(recs.iter().copied());
                let untagged = repo_tags.is_empty() && repo_digests.is_empty();
                if dangling.is_some_and(|d| d != untagged) {
                    return None;
                }
                if has_ref_filter {
                    let matches_ref = |name: &str| match legacy_filter {
                        Some(p) => reference_matches(p, name),
                        None => f.any("reference", |p| reference_matches(p, name)),
                    };
                    repo_tags.retain(|t| matches_ref(t));
                    repo_digests.retain(|d| matches_ref(d));
                    if repo_tags.is_empty() && repo_digests.is_empty() {
                        return None;
                    }
                }
                if !f.labels(&labels) {
                    return None;
                }
                let t = created(first);
                if before.is_some_and(|b| !t.is_some_and(|t| t < b)) || since.is_some_and(|s| !t.is_some_and(|t| t > s)) {
                    return None;
                }
                // Digest-only images carry their digest reference in `RepoTags`
                // on modern APIs so Docker 29 `docker images` and Kiri's UI
                // list them instead of hiding them as untagged (#1507); tagged
                // images keep tags only (#1335). Before API 1.43 Docker wrote
                // `<none>` placeholders for empty lists.
                let tags = if !repo_tags.is_empty() {
                    repo_tags
                } else if old_api {
                    vec!["<none>:<none>".to_owned()]
                } else if !repo_digests.is_empty() {
                    repo_digests.clone()
                } else {
                    Vec::new()
                };
                let digests = if repo_digests.is_empty() && untagged && old_api { vec!["<none>@<none>".to_owned()] } else { repo_digests };
                let pulled = recs.iter().map(|i| i.pulled_at).max().unwrap_or(first.pulled_at);
                Some(json!({
                    "Id": first.config_digest,
                    "ParentId": "",
                    "RepoTags": tags,
                    "RepoDigests": digests,
                    "Created": time::parse_unix(&first.created),
                    "Size": first.size,
                    "SharedSize": -1,
                    "VirtualSize": first.size,
                    "Labels": labels,
                    "Containers": -1,
                    // Not Docker's: when this image arrived here, for the window.
                    "Pulled": pulled,
                }))
            })
            .collect(),
    ))
}

/// Splits Kiri's per-reference image records for one image ID into Docker's
/// `RepoTags` (tags only, never `@digest` refs or bare `sha256:` IDs) and
/// deduplicated `RepoDigests`.
fn collect_image_refs<'a>(records: impl IntoIterator<Item = &'a kiri_image::Image>) -> (Vec<String>, Vec<String>) {
    let mut tags = Vec::new();
    let mut digests = Vec::new();
    let push_unique = |out: &mut Vec<String>, s: String| {
        if !out.iter().any(|existing| existing == &s) {
            out.push(s);
        }
    };
    for i in records {
        if i.name.starts_with("sha256:") {
            continue;
        }
        if i.name.contains('@') {
            push_unique(&mut digests, i.name.clone());
        } else {
            push_unique(&mut tags, i.name.clone());
        }
        if let Some(rd) = i.repo_digest() {
            push_unique(&mut digests, rd);
        }
    }
    (tags, digests)
}

fn image_inspect(engine: &Engine, name: &str) -> Result<Value, Error> {
    let (i, _blob_pins) = engine.inspect_image_pinned(name)?.ok_or_else(|| Error::NotFound(format!("No such image: {name}")))?;
    let cfg = image_config_json(engine, &i.config_digest);
    // The config as Docker shows it: every field the image's config has
    // (ports, volumes, stop signal, shell, onbuild, ...), not only the ones
    // Kiri runs with.
    let mut config = cfg["config"].as_object().cloned().unwrap_or_default();
    config.insert("Env".into(), json!(i.config.env));
    config.insert("Cmd".into(), json!(i.config.cmd));
    config.insert("Entrypoint".into(), if i.config.entrypoint.is_empty() { Value::Null } else { json!(i.config.entrypoint) });
    config.insert("WorkingDir".into(), json!(i.config.working_dir));
    config.insert("User".into(), json!(i.config.user));
    config.insert("Labels".into(), image_labels_from(&cfg));
    config.insert("Healthcheck".into(), cfg["config"]["Healthcheck"].clone());
    // Docker's RootFS.Layers are the image config's uncompressed diff_ids,
    // not the manifest's compressed blob digests (scanners like Trivy match
    // them against the tar layers from `docker save`).
    let rootfs_layers: Vec<Value> = match kiri_image::diffid::config_diff_ids(&cfg) {
        Some(ids) => ids.clone(),
        None => i.layers.iter().map(|l| Value::String(l.digest.clone())).collect(),
    };
    // Keep `image_inspect` scoped to the inspected record while ensuring bare
    // `sha256:` IDs and `@sha256:` digest pins never appear in `RepoTags`.
    let (repo_tags, repo_digests) = collect_image_refs([&i]);
    let mut plat_parts = i.platform.split('/');
    let os = plat_parts.next().filter(|s| !s.is_empty()).unwrap_or("linux");
    let arch = plat_parts.next().filter(|s| !s.is_empty()).unwrap_or(go_arch());
    let variant = plat_parts.next().filter(|s| !s.is_empty());
    let mut out = json!({
        "Id": i.config_digest,
        "RepoTags": repo_tags,
        "RepoDigests": repo_digests,
        "Created": i.created,
        "Size": i.size,
        "Architecture": arch,
        "Os": os,
        "Config": Value::Object(config),
        "RootFS": {"Type": kiri_image::diffid::config_rootfs_type(&cfg).unwrap_or("layers"), "Layers": rootfs_layers},
    });
    if let Some(v) = variant {
        out["Variant"] = json!(v);
    }
    Ok(out)
}

fn image_remove(engine: &Engine, name: &str, force: bool) -> Result<Value, Error> {
    let i = engine.image(name)?.ok_or_else(|| Error::NotFound(format!("No such image: {name}")))?;
    // With another tag on the same image, removing this one only untags it.
    // Another image sharing `config_digest` with different layer blobs is NOT
    // another tag on these blobs, so removing this one still checks containers.
    let same_layers = |a: &[kiri_image::Layer], b: &[kiri_image::Layer]| {
        a.len() == b.len()
            && a.iter()
                .zip(b)
                .all(|(x, y)| x.digest == y.digest && x.size == y.size && x.media_type == y.media_type)
    };
    let other_tags = engine
        .store
        .images()?
        .iter()
        .any(|o| o.config_digest == i.config_digest && o.name != i.name && same_layers(&o.layers, &i.layers));
    let mine = |c: &super::engine::Container| c.layers.is_empty() || c.layers.iter().eq(i.layers.iter().rev().map(|l| &l.digest));
    let in_use = if other_tags { Vec::new() } else { engine.each(|c| (c.spec.image_id == i.config_digest && mine(c)).then(|| c.short_id().to_owned())) };
    if let Some(c) = in_use.first() {
        return Err(Error::Conflict(format!(
            "conflict: unable to remove repository reference \"{name}\" (must force) - container {c} is using its referenced image"
        )));
    }
    // The last tag takes the image: no listed container uses it, but while
    // the list may be missing some, only a forced removal goes ahead.
    if !other_tags
        && !force
        && let Some(why) = engine.refusal(&format!("Image {name} was not removed, because the container list may be missing a container that uses it; `docker rmi --force` removes it anyway"))
    {
        return Err(Error::Conflict(why));
    }
    engine.store.remove_image(&i.name)?;
    engine.emit_image("untag", &i.config_digest, &i.name);
    if other_tags {
        return Ok(json!([{"Untagged": i.name}]));
    }
    engine.prune_layers();
    let _ = engine.prune_blobs();
    engine.emit_image("delete", &i.config_digest, &i.name);
    // The blobs go now, unless a containerd namespace or another image holds them.
    if let Err(e) = super::gc::collect(engine, false) {
        crate::diag::warn!("storage collection failed", error = e);
    }
    Ok(json!([{"Untagged": i.name}, {"Deleted": i.config_digest}]))
}

/// `docker tag SOURCE TARGET`: another name for the same image.
fn image_tag(req: &Request, engine: &Engine, source: &str) -> Result<(), Error> {
    let (i, _blob_pins) = engine.image_pinned(source)?.ok_or_else(|| Error::NotFound(format!("No such image: {source}")))?;
    let repo = req.query("repo").unwrap_or_default();
    if repo.is_empty() {
        return Err(Error::BadRequest("repository name must have at least one component".into()));
    }
    let tag = req.query("tag").filter(|t| !t.is_empty()).unwrap_or("latest");
    if tag.contains('@') || repo.contains('@') {
        return Err(Error::BadRequest("image tag cannot contain '@'".into()));
    }
    let full = format!("{repo}:{tag}");
    let parsed = Reference::parse(&full).map_err(|e| Error::BadRequest(format!("invalid reference format: {e}")))?;
    let name = parsed.short();
    if name.starts_with("sha256:") || name.contains('@') || name == "kiri-plugin" || name.starts_with("kiri-plugin/") {
        return Err(Error::BadRequest(format!("cannot tag image into reserved reference `{name}`")));
    }
    engine.store.put_image(i.tagged(name.clone()))?;
    // Tagging an untagged (`sha256:...`) image gives it a real name; drop its
    // bare untagged placeholder so `docker rmi` and `docker image prune` see
    // only the named tag.
    if i.name == i.config_digest && name != i.name {
        let _ = engine.store.remove_image(&i.name);
    }
    engine.prune_layers();
    engine.emit_image("tag", &i.config_digest, &name);
    Ok(())
}

fn platform_value(v: &Value) -> Option<Platform> {
    if let Some(s) = v.as_str() {
        return Platform::parse(s);
    }
    let arch = v["architecture"].as_str().filter(|s| !s.is_empty())?;
    let os = v["os"].as_str().filter(|s| !s.is_empty()).unwrap_or("linux");
    Platform::parse(&format!("{os}/{arch}"))
}

/// Platforms asked for by `POST /images/load?platform=...`, accepting both
/// Kiri/plain `os/arch` strings and Docker API v1.48 JSON `ocispec.Platform`
/// objects or arrays.
fn parse_load_platforms(req: &Request) -> Result<Vec<Platform>, Error> {
    let mut out = Vec::new();
    for raw in req.queries("platform").filter(|p| !p.is_empty()) {
        let trimmed = raw.trim();
        if trimmed.starts_with('[') {
            let list: Vec<Value> = serde_json::from_str(trimmed).map_err(|_| Error::BadRequest(format!("invalid platform: {raw}")))?;
            if list.is_empty() {
                return Err(Error::BadRequest(format!("invalid platform: {raw}")));
            }
            for item in list {
                out.push(platform_value(&item).ok_or_else(|| Error::BadRequest(format!("invalid platform: {raw}")))?);
            }
        } else if trimmed.starts_with('{') {
            let v: Value = serde_json::from_str(trimmed).map_err(|_| Error::BadRequest(format!("invalid platform: {raw}")))?;
            out.push(platform_value(&v).ok_or_else(|| Error::BadRequest(format!("invalid platform: {raw}")))?);
        } else {
            out.push(Platform::parse(trimmed).ok_or_else(|| Error::BadRequest(format!("invalid platform: {raw}")))?);
        }
    }
    Ok(out)
}

/// `docker load`: an image archive, plain or gzip- or zstd-compressed as Docker
/// accepts it, streamed into the store.
fn image_load(req: &Request, engine: &Engine, w: &mut UnixStream, r: &mut BufReader<UnixStream>) -> io::Result<Next> {
    use std::io::Read;
    // Blobs land before the images are recorded: hold the collector off them.
    let _gc = engine.gc.job();
    let mut body = http::Body::new(req, r);
    let platforms = match parse_load_platforms(req) {
        Ok(p) => p,
        Err(e) => {
            let _ = io::copy(&mut body, &mut io::sink());
            error_closing(w, e)?;
            return Ok(Next::Close);
        }
    };
    let mut head = Vec::with_capacity(6);
    (&mut body).take(6).read_to_end(&mut head)?;
    let loaded = upload_reader(head, &mut body).map(|archive| kiri_image::archive::load_platforms(&engine.store, archive, &platforms));
    let loaded = match loaded {
        Ok(loaded) => loaded,
        Err(e) => {
            // Refused from its first bytes: read the rest first, or the
            // client, still sending, gets a broken pipe and not the reason.
            let _ = io::copy(&mut body, &mut io::sink());
            error_closing(w, e)?;
            return Ok(Next::Close);
        }
    };
    match loaded {
        Ok(images) => {
            // Drain any trailing tar padding or unread bytes before responding
            // so HTTP/1.1 clients (e.g. Buildpacks / Docker SDK) can reuse the
            // keep-alive connection cleanly instead of hitting an unexpected EOF
            // mid-upload or on the next request (#1478).
            let drained = io::copy(&mut body, &mut io::sink()).is_ok();
            engine.prune_layers();
            if drained {
                http::begin_stream(w, 200, "application/json")?;
            } else {
                http::begin_stream_with(w, 200, "application/json", http::CLOSE)?;
            }
            for i in &images {
                engine.emit_image("load", &i.config_digest, &i.name);
                let line = if i.name.starts_with("sha256:") { format!("Loaded image ID: {}\n", i.name) } else { format!("Loaded image: {}\n", i.name) };
                http::chunk(w, format!("{}\n", json!({"stream": line})).as_bytes())?;
            }
            http::end(w)?;
            Ok(if drained { Next::KeepAlive } else { Next::Close })
        }
        Err(e) => {
            let _ = io::copy(&mut body, &mut io::sink());
            error_closing(w, Error::BadRequest(e.to_string()))?;
            Ok(Next::Close)
        }
    }
}

/// `docker import`: a root filesystem tarball, the body (`fromSrc=-`) or a
/// URL, plain, gzip or zstd, becomes a one-layer image as Docker makes it.
fn image_import(req: &Request, engine: &Engine, w: &mut UnixStream, r: &mut BufReader<UnixStream>) -> io::Result<Next> {
    let mut body = http::Body::new(req, r);
    match import(req, engine, &mut body) {
        Ok(id) => {
            http::begin_stream_with(w, 200, "application/json", http::CLOSE)?;
            http::chunk(w, format!("{}\n", json!({"status": id})).as_bytes())?;
            http::end(w)?;
        }
        Err(e) => {
            // The CLI may still be sending the archive: read it out unless it
            // is still waiting on an unsent `100 Continue`.
            if !req.needs_continue() {
                let _ = io::copy(&mut body, &mut io::sink());
            }
            error_closing(w, e)?;
        }
    }
    Ok(Next::Close)
}

fn import(req: &Request, engine: &Engine, stdin: &mut dyn io::Read) -> Result<String, Error> {
    use std::io::Read;
    let _gc = engine.gc.job();
    let name = import_name(req.query("repo").unwrap_or_default(), req.query("tag").unwrap_or_default())?;
    let platform = match req.query("platform").filter(|p| !p.is_empty()) {
        Some(p) => Platform::parse(p).ok_or_else(|| Error::BadRequest(format!("invalid platform: {p}")))?,
        None => Platform::host_linux(),
    };
    let src = req.query("fromSrc").unwrap_or_default();
    let now = time::rfc3339(std::time::SystemTime::now());
    let comment = req.query("message").filter(|m| !m.is_empty()).map_or_else(|| format!("Imported from {src}"), str::to_owned);
    let mut cfg = json!({
        "architecture": platform.architecture,
        "os": platform.os,
        "created": now,
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": []},
        "history": [{"created": now, "comment": comment}],
    });
    // Checked before the body is read, so a bad change costs no upload.
    for change in req.queries("changes") {
        for line in change.lines().filter(|l| !l.trim().is_empty()) {
            super::ops::apply_change(&mut cfg, line)?;
        }
    }
    let mut body: Box<dyn Read + '_> = if src == "-" {
        Box::new(stdin)
    } else {
        // Docker takes `host/path` as http.
        let url = if src.contains("://") { src.to_owned() } else { format!("http://{src}") };
        let resp = crate::tools::agent().get(&url).call().map_err(|e| Error::BadRequest(format!("{url}: {e}")))?;
        Box::new(resp.into_body().into_reader())
    };
    let mut head = Vec::with_capacity(6);
    (&mut body).take(6).read_to_end(&mut head)?;
    let gzip = upload_compression(&head) == Upload::Gzip;
    let mut tar = upload_reader(head, body)?;
    let mut block = Vec::with_capacity(512);
    (&mut tar).take(512).read_to_end(&mut block).map_err(|e| upload_error(gzip, e))?;
    if !tar_header(&block) {
        return Err(Error::BadRequest("the archive isn't a tar archive (plain, gzip or zstd)".into()));
    }
    // An uncompressed layer: its digest is its diff id. Cap total decompressed
    // bytes so a gzip/zstd bomb cannot fill the store disk.
    let mut layer = engine.store.ingest()?;
    copy_bounded(&mut io::Cursor::new(block).chain(tar), &mut layer, kiri_proto::MAX_IMAGE_UNPACK_BYTES)
        .map_err(|e| upload_error(gzip, e))?;
    let (digest, size, layer_pin) = layer.finish_pinned()?;
    cfg["rootfs"]["diff_ids"] = json!([digest]);
    let bytes = match serde_json::to_vec(&cfg) {
        Ok(b) => b,
        Err(e) => {
            drop(layer_pin);
            let _ = engine.store.remove_if_unused(&digest);
            return Err(Error::Io(io::Error::other(e)));
        }
    };
    let (config_digest, _, config_pin) = match (|| -> io::Result<(String, u64, kiri_image::store::Pin)> {
        let mut w = engine.store.ingest()?;
        io::Write::write_all(&mut w, &bytes)?;
        w.finish_pinned()
    })() {
        Ok(v) => v,
        Err(e) => {
            drop(layer_pin);
            let _ = engine.store.remove_if_unused(&digest);
            return Err(Error::Io(e));
        }
    };
    let layers = vec![kiri_image::Layer::new(digest.clone(), size, "application/vnd.oci.image.layer.v1.tar".into())];
    let name = name.unwrap_or_else(|| config_digest.clone());
    if let Err(e) = engine.store.put_image(kiri_image::archive::from_config(name.clone(), &config_digest, &cfg, layers)) {
        drop((config_pin, layer_pin));
        let _ = engine.store.remove_if_unused(&config_digest);
        let _ = engine.store.remove_if_unused(&digest);
        return Err(Error::Io(e));
    }
    engine.prune_layers();
    engine.emit_image("import", &config_digest, &name);
    Ok(config_digest)
}

/// The name `docker import` gives its image. The CLI sends the tag in
/// `repo` (`repo=my/rootfs:1`, no `tag`); no `repo` is an untagged image.
fn import_name(repo: &str, tag: &str) -> Result<Option<String>, Error> {
    if repo.is_empty() {
        return Ok(None);
    }
    let name = if tag.is_empty() { repo.to_owned() } else { format!("{repo}:{tag}") };
    if name.contains('@') {
        return Err(Error::BadRequest(format!("cannot import digest reference: {name}")));
    }
    Reference::parse(&name).map(|r| Some(r.short())).map_err(|e| Error::BadRequest(format!("invalid reference format: {e}")))
}

/// Whether `block` begins a tar archive: a header whose checksum adds up,
/// or the zero block that ends an empty archive.
fn tar_header(block: &[u8]) -> bool {
    if block.len() < 512 {
        return false;
    }
    if block.iter().all(|&b| b == 0) {
        return true;
    }
    let want = std::str::from_utf8(&block[148..156]).ok().and_then(|s| u32::from_str_radix(s.trim_matches([' ', '\0']), 8).ok());
    // The checksum is taken with its own field as spaces.
    let sum: u32 = block[..512].iter().enumerate().map(|(i, &b)| if (148..156).contains(&i) { 32 } else { u32::from(b) }).sum();
    want == Some(sum)
}

fn platform_spec_value(v: &Value) -> Option<(String, String, Option<String>)> {
    if let Some(s) = v.as_str() {
        return Platform::parse_with_variant(s);
    }
    let arch = v["architecture"].as_str().filter(|s| !s.is_empty())?;
    let os = v["os"].as_str().filter(|s| !s.is_empty()).unwrap_or("linux");
    let variant = v["variant"].as_str().filter(|s| !s.is_empty());
    Some(kiri_image::registry::normalize_platform_spec(os, arch, variant))
}

/// Platform asked for by a `platform` query parameter (`docker save
/// --platform`, `docker history --platform`). Docker API v1.48 accepts at
/// most a single platform (JSON `ocispec.Platform` object or
/// `os/arch[/variant]` string) and rejects repeated `platform` query
/// parameters or multi-platform arrays.
pub(super) fn parse_platform_query(req: &Request) -> Result<Option<(String, String, Option<String>)>, Error> {
    let raw_params: Vec<&str> = req.queries("platform").collect();
    if raw_params.len() > 1 {
        return Err(Error::BadRequest("invalid platform: multiple platform parameters are not supported".into()));
    }
    let Some(raw) = raw_params.first().copied() else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with('[') {
        let list: Vec<Value> = serde_json::from_str(trimmed).map_err(|_| Error::BadRequest(format!("invalid platform: {raw}")))?;
        if list.len() != 1 {
            return Err(Error::BadRequest(format!("invalid platform: {raw}")));
        }
        platform_spec_value(&list[0]).map(Some).ok_or_else(|| Error::BadRequest(format!("invalid platform: {raw}")))
    } else if trimmed.starts_with('{') {
        let v: Value = serde_json::from_str(trimmed).map_err(|_| Error::BadRequest(format!("invalid platform: {raw}")))?;
        platform_spec_value(&v).map(Some).ok_or_else(|| Error::BadRequest(format!("invalid platform: {raw}")))
    } else {
        Platform::parse_with_variant(trimmed).map(Some).ok_or_else(|| Error::BadRequest(format!("invalid platform: {raw}")))
    }
}

/// `docker save`: the named images as one archive.
fn image_save(req: &Request, engine: &Engine, names: &[String], w: &mut UnixStream) -> io::Result<Next> {
    let platform = match parse_platform_query(req) {
        Ok(p) => p,
        Err(e) => return reply(w, Err(e), 200),
    };
    let mut images = Vec::new();
    let mut _lookup_pins = Vec::new();
    let mut _layer_pins = Vec::new();
    for n in names {
        match engine.image_pinned_with_layers_for_platform(n, platform.as_ref()) {
            Ok(Some((i, pins, layer_pin))) => {
                images.push(i);
                _lookup_pins.extend(pins);
                _layer_pins.push(layer_pin);
            }
            Ok(None) => return reply(w, Err(Error::NotFound(format!("No such image: {n}"))), 200),
            Err(e) => return reply(w, Err(Error::Io(e)), 200),
        }
    }
    // A pulled layer whose blob Kiri dropped once it was unpacked comes
    // back from its registry, as it was served: rebuilt from the guest, its
    // tar would differ, and so would the saved config and image ID (#1424).
    // Those that can't be fetched are rebuilt as before. Dropped again below.
    let client = Client::new();
    let cancel = kiri_image::Cancel::new();
    let (mut restored, mut restored_pins) = (Vec::new(), Vec::new());
    for i in &images {
        let (digests, pins) = client.restore_evicted(&engine.store, i, &cancel);
        restored.extend(digests);
        restored_pins.extend(pins);
    }
    let sent = save_images(engine, &images, w);
    drop((restored_pins, _lookup_pins, _layer_pins));
    for d in &restored {
        engine.store.evict_refetchable_blob(d);
    }
    sent
}

/// The archive itself, for [`image_save`].
fn save_images(engine: &Engine, images: &[kiri_image::Image], w: &mut UnixStream) -> io::Result<Next> {
    // Held from here to the end of the stream; a blob already gone (and not
    // unpacked in the guest) is an error reply, not an archive cut short.
    let _held = match kiri_image::archive::hold_with_pack(&engine.store, images, true) {
        Ok(p) => p,
        Err(e) => return reply(w, Err(Error::Io(e)), 200),
    };
    http::begin_stream(w, 200, "application/x-tar")?;
    struct Chunked<'a>(&'a mut UnixStream);
    impl io::Write for Chunked<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            http::chunk(self.0, buf)?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            io::Write::flush(self.0)
        }
    }
    let out = io::BufWriter::with_capacity(256 * 1024, Chunked(w));
    let pack = |d: &str, buf: &mut dyn io::Write| engine.pack_layer(d, buf);
    kiri_image::archive::save_with_pack(&engine.store, images, out, Some(&pack))?;
    http::end(w)?;
    Ok(Next::KeepAlive)
}

/// Scans an image with Grype, streamed as JSON lines: `{phase, pct}` as it
/// goes (crate::scan::scan's progress), then `{result}` or `{error}`.
fn image_scan(req: &Request, engine: &Engine, w: &mut UnixStream) -> io::Result<Next> {
    let line = |w: &mut UnixStream, v: Value| {
        let mut s = v.to_string();
        s.push('\n');
        http::chunk(w, s.as_bytes())
    };
    http::begin_stream(w, 200, "application/json")?;
    let pack = |d: &str, out: &mut dyn io::Write| engine.pack_layer(d, out);
    let pin_guest = |img: &kiri_image::Image| -> Box<dyn std::any::Any> {
        let digests: Vec<String> = img.layers.iter().map(|l| l.digest.clone()).collect();
        Box::new(engine.pin_layers_owned(&digests))
    };
    let r = crate::scan::scan_with_hooks(
        Some(engine.store.root()),
        req.query("name").unwrap_or_default(),
        Some(&pack),
        Some(&pin_guest),
        &mut |phase, pct| {
            let _ = line(w, json!({"phase": phase, "pct": pct}));
        },
    );
    line(w, match r {
        Ok(res) => json!({"result": res}),
        Err(e) => json!({"error": e.to_string()}),
    })?;
    http::end(w)?;
    Ok(Next::KeepAlive)
}

/// `docker pull`, streamed as JSON progress lines like dockerd sends.
/// `{"ports": [{"container_port": 80, "host_port": 8080, "proto": "tcp", "host_ip": ""}]}`;
/// host_port 0 picks a free one.
/// Settings → Resources: what the VM has now, what it boots with next, and
/// the limits of this Mac.
fn resources(engine: &Engine) -> Value {
    use super::engine as e;
    #[cfg(target_os = "macos")]
    let disk = Some((crate::guest::disk::current_gb(), e::vm_disk_gb(), engine.disk_gb()));
    #[cfg(not(target_os = "macos"))]
    let disk: Option<(u64, u64, u64)> = None;
    let overridden = std::env::var_os("KIRI_CPUS").is_some()
        || std::env::var_os("KIRI_MEMORY_MIB").is_some()
        || (cfg!(target_os = "macos")
            && (std::env::var_os("KIRI_DISK_GB").is_some()
                || std::env::var_os("KIRI_SWAP_MIB").is_some()
                || std::env::var_os("KIRI_NESTED_VIRTUALIZATION").is_some()));
    let mut v = resources_payload(
        e::vm_cpus(),
        e::memory_ceiling() >> 20,
        engine.cpus(),
        engine.memory().0 >> 20,
        engine.is_awake(),
        e::max_cpus(),
        e::physical_memory_bytes() >> 20,
        overridden,
        disk,
    );
    // Swap is a macOS VM setting; nested virtualization is configurable on
    // macOS and reported read-only from host /dev/kvm on Linux and WSL2 (#1437).
    #[cfg(target_os = "macos")]
    {
        engine.sync_vmm_if_asleep();
        swap_payload(&mut v, e::vm_swap_mib(), engine.swap_mib());
        nested_virtualization_payload(
            &mut v,
            e::nested_virtualization(),
            engine.nested_virtualization(),
            e::nested_virtualization_supported(),
            e::nested_virtualization_unsupported_reason(),
            e::nested_virtualization_env().is_some(),
            false,
        );
    }
    #[cfg(not(target_os = "macos"))]
    {
        let kvm = std::path::Path::new("/dev/kvm").exists();
        let reason = if super::rofs::is_wsl() {
            "enable nestedVirtualization=true in .wslconfig and restart WSL"
        } else {
            "/dev/kvm not found on this host"
        };
        nested_virtualization_payload(&mut v, kvm, kvm, kvm, reason, false, true);
    }
    v
}

/// The swap the VM boots with next, what it has now, and the most it may have.
fn swap_payload(v: &mut Value, swap_mib: u64, running_swap_mib: u64) {
    v["swap_mib"] = json!(swap_mib);
    v["running_swap_mib"] = json!(running_swap_mib);
    v["max_swap_mib"] = json!(super::engine::MAX_SWAP_MIB);
}

/// Nested virtualization (`/dev/kvm`) state for Settings -> Resources (#1437).
fn nested_virtualization_payload(
    v: &mut Value,
    configured: bool,
    running: bool,
    supported: bool,
    unsupported_reason: &str,
    env_override: bool,
    readonly: bool,
) {
    v["nested_virtualization"] = json!(configured);
    v["running_nested_virtualization"] = json!(running);
    v["nested_virtualization_supported"] = json!(supported);
    if !supported {
        v["nested_virtualization_reason"] = json!(unsupported_reason);
    }
    if env_override {
        v["nested_virtualization_env"] = json!(true);
    }
    if readonly {
        v["nested_virtualization_readonly"] = json!(true);
    }
}

#[allow(clippy::too_many_arguments)]
fn resources_payload(
    cpus: usize,
    memory_mib: u64,
    running_cpus: usize,
    running_memory_mib: u64,
    awake: bool,
    max_cpus: usize,
    max_memory_mib: u64,
    overridden: bool,
    disk: Option<(u64, u64, u64)>,
) -> Value {
    let mut v = json!({
        "cpus": cpus,
        "memory_mib": memory_mib,
        "running_cpus": running_cpus,
        "running_memory_mib": running_memory_mib,
        "awake": awake,
        "max_cpus": max_cpus,
        "max_memory_mib": max_memory_mib,
        "overridden": overridden,
    });
    if let Some((current_disk_gb, disk_gb, running_disk_gb)) = disk {
        let (min_disk_gb, max_disk_gb) = crate::guest::disk::ui_bounds(current_disk_gb, disk_gb);
        v["disk_gb"] = json!(disk_gb);
        v["running_disk_gb"] = json!(running_disk_gb);
        v["min_disk_gb"] = json!(min_disk_gb);
        v["max_disk_gb"] = json!(max_disk_gb);
    }
    v
}

/// The host's system proxy, from kiri-win on Windows: `{http, https,
/// no_proxy: [..], pac}`, used while the mode is "system".
/// Settings -> Network: the proxy, and the container address pool.
fn network_report(engine: &Arc<Engine>, caller: &Caller) -> Value {
    let mut v = super::proxy::report_for(caller);
    v["pool"] = addresses(engine, caller);
    v
}

/// The pool, where the default bridge is now and this computer's networks.
fn addresses(engine: &Arc<Engine>, caller: &Caller) -> Value {
    let bridge = engine.lock_net().find("bridge").map(|n| (n.subnet, n.prefix));
    super::pool::report_for(bridge, caller)
}

/// `{"pool": "10.200.0.0/16"}`; new networks take theirs from it.
fn set_addresses(req: &Request) -> Result<(), Error> {
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let pool = body["pool"].as_str().ok_or_else(|| Error::BadRequest("pool must be a range, like 10.200.0.0/16".into()))?;
    let pool = super::pool::parse(pool).map_err(Error::BadRequest)?;
    super::pool::save(pool).map_err(Error::Io)
}

fn set_host_proxy(req: &Request, engine: &Arc<Engine>) -> Result<Value, Error> {
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    // Windows' own networks and VPNs, for Container addresses: a kiri-win
    // without them sends none, and the distro's own are used.
    if body["networks"].is_array() {
        super::pool::set_windows(super::pool::read_list(&body["networks"]));
        // Move an idle default bridge off any Windows VPN that arrived after cold start.
        engine.lock_net().refresh_default_bridge();
    }
    let url = |k: &str| body[k].as_str().and_then(super::proxy::normalize_proxy_url);
    let no_proxy = body["no_proxy"].as_array().into_iter().flatten().filter_map(|v| v.as_str()).map(str::to_owned).collect();
    super::proxy::set_host(super::proxy::Effective { http: url("http"), https: url("https"), no_proxy, pac: body["pac"].as_bool().unwrap_or(false) });
    // kiri-win's relay to Windows' loopback: {"7892": 41234}. A kiri-win
    // without one sends none, and proxies are dialled as set.
    if let Some(relay) = body["relay"].as_object() {
        super::proxy::set_relay(relay.iter().filter_map(|(k, v)| Some((k.parse().ok()?, u16::try_from(v.as_u64()?).ok()?))).collect());
    }
    Ok(super::proxy::report())
}

#[cfg(any(target_os = "linux", test))]
fn set_host_roots(req: &Request, caller: &Caller) -> Result<Value, Error> {
    // Only the Windows host (via kiri-win over the daemon's own socket) may
    // supply host roots: never a container or an integrated WSL distro (#303).
    if *caller != Caller::Host {
        return Err(Error::Forbidden("the Windows roots can only be set from Kiri on Windows".into()));
    }
    // Only the engine in WSL takes them: a native Linux daemon has its own
    // certificate store.
    if !super::hostroots::in_wsl() {
        return Err(Error::BadRequest("the Windows roots are for the engine in WSL".into()));
    }
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    super::hostroots::set(&body).map_err(Error::Io)
}

fn validate_custom_proxy(k: &str, v: &str) -> Result<(), Error> {
    super::proxy::validate_custom_proxy_url(k, v).map_err(Error::BadRequest)
}

fn set_proxy(req: &Request) -> Result<Value, Error> {
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let mode = body["mode"].as_str().filter(|m| ["system", "custom", "none"].contains(m)).ok_or_else(|| Error::BadRequest("mode must be system, custom or none".into()))?;
    let field = |k: &str| body[k].as_str().unwrap_or("").trim().to_owned();
    let http = field("http");
    let https = field("https");
    let no_proxy = field("no_proxy");
    super::proxy::validate_no_proxy(&no_proxy).map_err(Error::BadRequest)?;
    if mode == "custom" {
        validate_custom_proxy("http", &http)?;
        validate_custom_proxy("https", &https)?;
    }
    // The container address pool is saved by the same Save. Checked first,
    // so a bad one saves nothing; a window that doesn't send one keeps it.
    let pool = match body.get("pool") {
        None | Some(Value::Null) => None,
        Some(Value::String(p)) => Some(super::pool::parse(p).map_err(Error::BadRequest)?),
        Some(_) => return Err(Error::BadRequest("pool must be a range, like 10.200.0.0/16".into())),
    };
    super::proxy::save(&json!({"mode": mode, "http": http, "https": https, "no_proxy": no_proxy, "containers": body["containers"].as_bool().unwrap_or(false)}))
        .map_err(Error::Io)?;
    if let Some(pool) = pool {
        super::pool::save(pool).map_err(Error::Io)?;
    }
    Ok(super::proxy::report())
}

fn set_registries(req: &Request, engine: &Engine) -> Result<Value, Error> {
    set_registries_with(req, super::daemon_json::set, || super::builder::refresh(engine))
}

fn set_registries_with(
    req: &Request,
    save: impl FnOnce(&Value) -> Result<(Value, bool), String>,
    refresh: impl FnOnce(),
) -> Result<Value, Error> {
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let (report, changed) = save(&body).map_err(Error::BadRequest)?;
    // BuildKit reads its registries from buildkitd.toml at each start; an
    // unchanged save leaves the builder alone. A stopped builder gets the
    // new file now if nothing holds ENSURE; a running one is left to the
    // next build or the idle watch rather than stopped from a detached
    // thread after this save has answered.
    if changed {
        refresh();
    }
    Ok(report)
}

fn set_domain_ports(req: &Request, engine: &Arc<Engine>) -> Result<Value, Error> {
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let port = |k: &str| body[k].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|&p| p != 0).ok_or_else(|| Error::BadRequest(format!("{k} must be a port from 1 to 65535")));
    super::domains::set_ports(engine, port("http")?, port("https")?).map_err(Error::Conflict)
}

fn set_wsl(req: &Request, caller: &Caller) -> Result<Value, Error> {
    if caller.wsl_distro().is_some() {
        return Err(Error::Forbidden("WSL integration settings can only be changed from Kiri on Windows".into()));
    }
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let mut distros = Vec::new();
    for item in body["distros"].as_array().ok_or_else(|| Error::BadRequest("distros must be an array".into()))? {
        let name = item["name"].as_str().unwrap_or_default();
        if !super::binds::valid_distro_name(name) {
            return Err(Error::BadRequest(format!("invalid WSL distro name: {name}")));
        }
        let gid = item["gid"]
            .as_u64()
            .and_then(|g| u32::try_from(g).ok())
            .ok_or_else(|| Error::BadRequest(format!("invalid gid for WSL distro {name}")))?;
        distros.push(super::WslDistroConfig { name: name.to_owned(), gid });
    }
    super::sync_wsl_sockets(&distros).map_err(Error::Io)?;
    Ok(super::wsl_report())
}

fn set_update_auto(req: &Request) -> Result<Value, Error> {
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let enabled = body["enabled"]
        .as_bool()
        .ok_or_else(|| Error::BadRequest("enabled must be a boolean".into()))?;
    crate::update::write_update_auto_pref(enabled).map_err(Error::Io)?;
    Ok(json!({"enabled": enabled}))
}

fn set_resources(req: &Request, engine: &Engine) -> Result<(), Error> {
    use super::engine as e;
    engine.sync_vmm_if_asleep();
    let path = e::resources_path().ok_or_else(|| Error::Io(io::Error::other("HOME is not set")))?;
    let current_disk = cfg!(target_os = "macos").then(crate::guest::disk::current_gb);
    let nested_virt_supported = cfg!(target_os = "macos").then(e::nested_virtualization_supported);
    save_resources(
        &req.body,
        &path,
        e::max_cpus() as u64,
        e::physical_memory_bytes() >> 20,
        current_disk,
        e::vm_disk_gb_config(),
        e::vm_shared_nat_config(),
        nested_virt_supported,
    )
}

#[allow(clippy::too_many_arguments)]
fn save_resources(
    raw_body: &[u8],
    path: &std::path::Path,
    max_cpus: u64,
    max_mem: u64,
    current_disk_gb: Option<u64>,
    existing_disk_gb: Option<u64>,
    existing_shared_nat: Option<bool>,
    nested_virt_supported: Option<bool>,
) -> Result<(), Error> {
    let body: Value = serde_json::from_slice(raw_body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let cpus = body["cpus"].as_u64().filter(|c| (1..=max_cpus).contains(c)).ok_or_else(|| Error::BadRequest(format!("cpus must be 1 to {max_cpus}")))?;
    let mem = body["memory_mib"].as_u64().filter(|m| (1024..=max_mem).contains(m)).ok_or_else(|| Error::BadRequest(format!("memory_mib must be 1024 to {max_mem}")))?;
    let mut out = std::fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.file_type().is_file())
        .and_then(|_| std::fs::read_to_string(path).ok())
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    out["cpus"] = json!(cpus);
    out["memory_mib"] = json!(mem);
    // Left out, the saved swap stays (#326).
    if let Some(val) = body.get("swap_mib").filter(|v| !v.is_null()) {
        let max = super::engine::MAX_SWAP_MIB;
        let swap = val.as_u64().filter(|s| *s <= max).ok_or_else(|| Error::BadRequest(format!("swap_mib must be 0 to {max}")))?;
        out["swap_mib"] = json!(swap);
    }
    if let Some(val) = body.get("disk_gb").filter(|v| !v.is_null()) {
        let current = current_disk_gb.unwrap_or(crate::guest::disk::DEFAULT_GB);
        let (min_disk, max_disk) = crate::guest::disk::ui_bounds(current, existing_disk_gb.unwrap_or(current));
        let disk_gb = val
            .as_u64()
            .filter(|d| (min_disk..=max_disk).contains(d))
            .ok_or_else(|| Error::BadRequest(format!("disk_gb must be {min_disk} to {max_disk}")))?;
        out["disk_gb"] = json!(disk_gb);
    } else if let Some(prev) = existing_disk_gb {
        out["disk_gb"] = json!(prev);
    }
    if let Some(val) = body.get("shared_nat").filter(|v| !v.is_null()) {
        let shared_nat = val.as_bool().ok_or_else(|| Error::BadRequest("shared_nat must be a boolean".into()))?;
        out["shared_nat"] = json!(shared_nat);
    } else if let Some(prev) = existing_shared_nat {
        out["shared_nat"] = json!(prev);
    }
    // Left out, the saved userspace NAT setting stays (#1467).
    if let Some(val) = body.get("userspace_nat").filter(|v| !v.is_null()) {
        let enabled = val.as_bool().ok_or_else(|| Error::BadRequest("userspace_nat must be a boolean".into()))?;
        out["userspace_nat"] = json!(enabled);
    }
    if let Some(val) = body.get("nested_virtualization").filter(|v| !v.is_null()) {
        let enabled = val.as_bool().ok_or_else(|| Error::BadRequest("nested_virtualization must be a boolean".into()))?;
        if enabled && nested_virt_supported == Some(false) {
            return Err(Error::BadRequest(format!(
                "nested virtualization is not supported on this Mac ({})",
                super::engine::nested_virtualization_unsupported_reason()
            )));
        }
        out["nested_virtualization"] = json!(enabled);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(Error::Io)?;
    }
    kiri_image::jsonfile::replace(path, out.to_string().as_bytes(), kiri_image::jsonfile::Durable::Now).map_err(Error::Io)
}

fn set_ports(req: &Request, engine: &Engine, id: &str) -> Result<Value, Error> {
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let mut ports = Vec::new();
    for p in body["ports"].as_array().into_iter().flatten() {
        let container_port = p["container_port"].as_u64().filter(|v| (1..=65535).contains(v)).ok_or_else(|| Error::BadRequest("container_port must be 1 to 65535".into()))? as u16;
        let host_port = p["host_port"].as_u64().filter(|v| *v <= 65535).ok_or_else(|| Error::BadRequest("host_port must be 0 to 65535".into()))? as u16;
        let proto = p["proto"].as_str().unwrap_or("tcp");
        if proto != "tcp" && proto != "udp" {
            return Err(Error::BadRequest(format!("proto must be tcp or udp, not {proto}")));
        }
        ports.push(super::ports::Binding { container_port, proto: proto.into(), host_ip: p["host_ip"].as_str().unwrap_or("").into(), host_port });
    }
    engine.set_ports(id, ports)?;
    Ok(Value::Null)
}

/// Kiri's own: a container's whole environment, `NAME=value` each. A running
/// container restarts with it; its files are kept.
fn k8s_forward(req: &Request, engine: &Engine) -> Result<Value, Error> {
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let ip: std::net::Ipv4Addr = body["ip"].as_str().and_then(|s| s.parse().ok()).ok_or_else(|| Error::BadRequest("ip must be an IPv4 address".into()))?;
    let port = body["port"].as_u64().and_then(|p| u16::try_from(p).ok()).ok_or_else(|| Error::BadRequest("port must be a port number".into()))?;
    Ok(json!({"port": engine.k8s_forward(ip.octets(), port)?}))
}

fn set_env(req: &Request, engine: &Engine, id: &str) -> Result<Value, Error> {
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let env = strings(&body["env"]).ok_or_else(|| Error::BadRequest("env must be a list of NAME=value".into()))?;
    if let Some(bad) = env.iter().find(|e| !e.split_once('=').is_some_and(|(k, _)| !k.is_empty() && !k.contains(char::is_whitespace))) {
        return Err(Error::BadRequest(format!("{bad:?} is not NAME=value")));
    }
    if engine.set_env(id, env)? {
        engine.stop(id, engine.stop_timeout(id))?;
        engine.wait(id, "not-running")?;
        engine.start(id)?;
    }
    Ok(Value::Null)
}

/// Active WSL drive bind sources of running containers, for `kiri-win`'s
/// opt-in bind-mount watcher.
fn watch_roots(engine: &Engine) -> Value {
    let root = super::binds::wsl().map_or("/mnt/", |w| w.root.as_str());
    json!({
        "automount_root": root,
        "roots": engine.wsl_bind_sources(root),
    })
}

/// Parses `POST /kiri/fs-events` (`{"events": ["OP\tPATH", ...]}` or newline-
/// separated `OP\tPATH` text), filters to valid WSL automount paths under
/// `automount_root` with no `..` traversal, and caps per-request volume. OP is
/// a change (`C`, `M`, `A`, `D`) or a watched root's pin (`P`) or unpin (`U`).
fn parse_fs_events(body: &[u8], automount_root: &str) -> Result<Vec<String>, Error> {
    const MAX_EVENTS: usize = 4096;
    let raw: Vec<String> = if body.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
        let v: Value = serde_json::from_slice(body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
        strings(&v["events"]).ok_or_else(|| Error::BadRequest("events must be a list of OP\\tPATH lines".into()))?
    } else {
        let text = std::str::from_utf8(body).map_err(|_| Error::BadRequest("invalid UTF-8 body".into()))?;
        text.lines().filter(|l| !l.is_empty()).map(str::to_owned).collect()
    };
    if raw.len() > MAX_EVENTS {
        return Err(Error::BadRequest(format!("too many events ({}, limit is {MAX_EVENTS})", raw.len())));
    }
    Ok(raw
        .into_iter()
        .filter(|line| {
            let Some((op, path)) = line.split_once('\t') else { return false };
            matches!(op, "C" | "M" | "A" | "D" | "P" | "U") && super::binds::is_wsl_drive_path(path, automount_root, false)
        })
        .collect())
}

fn fs_events(req: &Request, engine: &Engine) -> Result<Value, Error> {
    let root = super::binds::wsl().map_or("/mnt/", |w| w.root.as_str());
    let lines = parse_fs_events(&req.body, root)?;
    engine.send_fs_events(&lines);
    Ok(Value::Null)
}

/// Active published ports and WSL's internal `eth0` IPv4 address for
/// `kiri-win`'s Windows UDP and host-IP port forwarder.
fn win_ports(engine: &Engine) -> Value {
    let wsl_ip = super::ports::wsl_ipv4().map(|ip| ip.to_string());
    let ports: Vec<Value> = engine
        .published_ports()
        .into_iter()
        .map(|p| json!({"proto": p.proto, "host_ip": p.host_ip, "host_port": p.host_port}))
        .collect();
    json!({
        "wsl_ip": wsl_ip,
        "ports": ports,
    })
}

fn sync_win_ports(req: &Request, engine: &Engine) -> Result<Value, Error> {
    if !req.body.is_empty() {
        let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
        if let Some(ips) = strings(&body["host_ips"]) {
            super::ports::set_windows_host_ips(&ips);
        }
    }
    Ok(win_ports(engine))
}

/// A registry client with the credentials the CLI sent, if any.
fn client_for(req: &Request) -> Client {
    Client::new().with_credentials(req.header("x-registry-auth").and_then(kiri_image::Credentials::from_header))
}

/// `GET /distribution/{name}/json`: what the registry serves for an image
/// reference now (its digest and platforms), without pulling it. Update
/// checkers (Watchtower, Arcane) and `docker manifest inspect` ask this (#257).
fn distribution(req: &Request, name: &str) -> Result<Value, Error> {
    let reference = kiri_image::Reference::parse(name).map_err(|e| Error::BadRequest(format!("invalid reference format: {e}")))?;
    client_for(req).distribution(&reference).map_err(|e| match e {
        kiri_image::registry::Error::NotFound(m) => Error::NotFound(m),
        kiri_image::registry::Error::Status { status: 401 | 403, .. } => Error::Unauthorized(format!("{name}: authentication required")),
        e => Error::Io(io::Error::other(e.to_string())),
    })
}

/// `docker login`: the CLI asks the daemon to check the password, then
/// stores it itself.
fn auth(req: &Request) -> Result<Value, Error> {
    let creds: kiri_image::Credentials = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let server = if creds.server_address.is_empty() { "https://index.docker.io/v1/".to_owned() } else { creds.server_address.clone() };
    match Client::new().with_credentials(Some(creds)).login(&server) {
        Ok(()) => Ok(json!({"Status": "Login Succeeded", "IdentityToken": ""})),
        Err(kiri_image::registry::Error::Status { status: 401 | 403, body, .. }) => {
            Err(Error::Unauthorized(if body.is_empty() { "unauthorized: incorrect username or password".into() } else { body }))
        }
        Err(e) => {
            let detail = format_registry_transport_error(&e, &server, false);
            Err(Error::BadRequest(format!("login to {server} failed: {detail}")))
        }
    }
}

/// `docker push`: progress as a JSON stream, like a pull.
fn push(req: &Request, engine: &Engine, name: &str, w: &mut UnixStream) -> io::Result<Next> {
    let tag = req.query("tag").unwrap_or_default();
    let full = if tag.is_empty() { name.to_owned() } else { format!("{name}:{tag}") };
    let (image, _blob_pins, _layer_pin, target) = match (engine.image_pinned_with_layers(&full), Reference::parse(&full)) {
        (Ok(Some((i, pins, layer_pin))), Ok(r)) => (i, pins, layer_pin, r),
        (Ok(None), _) => return reply(w, Err(Error::NotFound(format!("An image does not exist locally with the tag: {full}"))), 200),
        (Err(e), _) => return reply(w, Err(Error::Io(e)), 200),
        (_, Err(e)) => return reply(w, Err(Error::BadRequest(e.to_string())), 200),
    };
    http::begin_stream(w, 200, "application/json")?;
    let out = Mutex::new(w.try_clone()?);
    let line = |v: Value| {
        let mut s = v.to_string();
        s.push('\n');
        let _ = http::chunk(&mut *out.lock().unwrap_or_else(|e| e.into_inner()), s.as_bytes());
    };
    let short = |d: &str| d.strip_prefix("sha256:").unwrap_or(d).chars().take(12).collect::<String>();
    line(json!({"status": format!("The push refers to repository [{}]", if target.registry == "docker.io" { format!("docker.io/{}", target.repository) } else { format!("{}/{}", target.registry, target.repository) })}));
    let pack = |d: &str, buf: &mut dyn io::Write| engine.pack_layer(d, buf);
    let result = client_for(req).push_with_pack(
        &engine.store,
        &image,
        &target,
        &|p| match p {
            kiri_image::PushProgress::Exists { digest } => line(json!({"status": "Layer already exists", "progressDetail": {}, "id": short(&digest)})),
            kiri_image::PushProgress::Uploading { digest, .. } => line(json!({"status": "Pushing", "progressDetail": {}, "id": short(&digest)})),
            kiri_image::PushProgress::Pushed { digest } => line(json!({"status": "Pushed", "progressDetail": {}, "id": short(&digest)})),
        },
        Some(&pack),
    );
    match result {
        Ok((digest, size)) => {
            if let Err(e) = engine.store.set_pushed(&image.name, &image.config_digest, &digest) {
                crate::diag::warn!("pushed digest not recorded", image = image.name, error = e);
            }
            line(json!({"status": format!("{}: digest: {digest} size: {size}", target.reference)}));
            line(json!({"progressDetail": {}, "aux": {"Tag": target.reference, "Digest": digest, "Size": size}}));
        }
        Err(e) => line(json!({"errorDetail": {"message": e.to_string()}, "error": e.to_string()})),
    }
    http::end(w)?;
    Ok(Next::KeepAlive)
}

/// `docker pull`, streamed as JSON progress lines like dockerd sends. A
/// pull of the same image already under way is followed rather than
/// started again, and one whose every client hangs up stops
/// (super::pulls).
fn pull(req: &Request, engine: &Engine, caller: &Caller, w: &mut UnixStream) -> io::Result<Next> {
    let from = req.query("fromImage").unwrap_or_default();
    let tag = req.query("tag").unwrap_or_default();
    let name = match tag {
        "" => from.to_owned(),
        t if t.starts_with("sha256:") => format!("{from}@{t}"),
        t => format!("{from}:{t}"),
    };
    let reference = match Reference::parse(&name) {
        Ok(r) => r,
        Err(e) => {
            http::error(w, 400, &e.to_string())?;
            return Ok(Next::KeepAlive);
        }
    };
    let allow_anyway = req.header("x-kiri-anyway").is_some() && matches!(caller, Caller::Host);
    if !allow_anyway {
        let checks = engine.plugins.run_checks("before-pull", &reference.short());
        if let Some(b) = checks.iter().find(|c| c.answer == "block") {
            http::error(w, 403, &format!("{} blocked pulling {}: {}", b.plugin_name, reference.short(), b.reason))?;
            return Ok(Next::KeepAlive);
        }
    }
    http::begin_stream(w, 200, "application/json")?;
    let wanted = super::pulls::resolve_platform(req.query("platform"));
    let auth = super::pulls::auth_key(req.header("x-registry-auth").unwrap_or_default());
    let auth_label = super::pulls::auth_label(&auth);
    let key = super::pulls::key(&reference.short(), &wanted, &auth);
    let (follower, lead) = super::pulls::join(&key);
    if !lead {
        crate::diag::info!("image pull joined one under way", image = reference.short(), platform = wanted, auth = auth_label);
        return Ok(if follower.stream(w)? { Next::KeepAlive } else { Next::Close });
    }
    let job = follower.job.clone();
    // This client follows on a thread of its own, as any other would, so
    // the pull carries on for the rest when it hangs up.
    std::thread::scope(|s| {
        let following = s.spawn(move || follower.stream(w));
        run_pull(req, engine, &reference, &wanted, auth_label, &job);
        job.finish();
        match following.join() {
            Ok(Ok(true)) => Ok(Next::KeepAlive),
            Ok(Ok(false)) => Ok(Next::Close),
            Ok(Err(e)) => Err(e),
            Err(_) => Ok(Next::Close),
        }
    })
}

/// The pull itself, its lines going to `job`'s followers; stops early when
/// they have all gone.
fn run_pull(req: &Request, engine: &Engine, reference: &Reference, wanted: &Platform, auth_label: &str, job: &super::pulls::Job) {
    // Blobs land before the image is recorded: hold the collector off them.
    let _gc = engine.gc.job();
    let line = |v: Value| job.send(v);
    let short = |d: &str| d.strip_prefix("sha256:").unwrap_or(d).chars().take(12).collect::<String>();
    line(json!({"status": format!("Pulling from {}", reference.repository), "id": reference.reference}));
    let client = client_for(req);
    let on_progress = |p: Progress| match p {
        Progress::Resolved { .. } | Progress::Layer { cached: true, .. } => {}
        // A mirror that did not have the image: say which, and carry on.
        Progress::MirrorFallback { mirror, reason } => {
            let reason: String = reason.chars().take(120).collect();
            line(json!({"status": format!("{mirror}: {reason}; trying the next registry")}));
        }
        Progress::FromMirror { mirror } => line(json!({"status": format!("Pulled from the mirror {mirror}")})),
        // Docker's own lines, so `docker pull` draws its bars; `size` is
        // extra, for the window's overall bar, and the CLI ignores it.
        Progress::Layer { digest, size, .. } => line(json!({"status": "Pulling fs layer", "progressDetail": {}, "id": short(&digest), "size": size})),
        Progress::Downloading { digest, got, size } => {
            line(json!({"status": "Downloading", "progressDetail": {"current": got, "total": size}, "id": short(&digest)}));
        }
        Progress::LayerDone { digest, cached, .. } => {
            let status = if cached { "Already exists" } else { "Pull complete" };
            line(json!({"status": status, "progressDetail": {}, "id": short(&digest)}));
        }
    };
    let began = std::time::Instant::now();
    crate::diag::info!("image pull started", image = reference.short(), platform = wanted, auth = auth_label);
    // With the native builder in use, layers unpack in the guest as they
    // arrive, when the VM is up. On a Linux host the guest is a process of
    // this machine, cheap to start, so a pull starts it; a Mac's VM is not
    // booted for a pull. Loopback registries skip the tee: reading from this
    // machine is already local, and streaming bytes out of a guest registry
    // over vsock only to stream them straight back in wastes the link; they
    // unpack at first use instead.
    // Only for the native builder: with it switched off a pull starts
    // nothing and unpacks nothing, as before the builder.
    let loopback = is_loopback_registry(&reference.registry);
    let _pull_awake = (!loopback && cfg!(target_os = "linux") && engine.store.native_checks()).then(|| engine.hold_awake());
    if _pull_awake.is_some() {
        let _ = engine.vm();
    }
    let tee_owner = engine.pull_tee(!loopback);
    let tee = tee_owner.as_ref().map(|t| t as &dyn kiri_image::registry::LayerTee);
    let mut result = client.pull_tee(&engine.store, reference, wanted, &on_progress, &job.cancel, tee);
    // An image built only for amd64 runs through Rosetta, as on Docker Desktop.
    if let Err(kiri_image::registry::Error::NoPlatform { available, .. }) = &result {
        engine.sync_vmm_if_asleep();
        let amd64 = Platform { os: "linux".into(), architecture: "amd64".into() };
        if req.query("platform").is_none_or(str::is_empty) && *wanted != amd64 && available.iter().any(|a| a == "linux/amd64") && amd64_runs() {
            line(json!({"status": format!("{} has no {wanted} image; using linux/amd64 through Rosetta", reference.short())}));
            result = client.pull_tee(&engine.store, reference, &amd64, &on_progress, &job.cancel, tee);
        }
    }
    // Release stream-unpack guards and layer pins right after `pull_tee` has
    // published the image and run `finish_pull`, before `prune_layers` below (#1480).
    drop(tee_owner);
    match result {
        Ok(image) => {
            engine.prune_layers();
            // Docker reports the digest it was asked for: the index's, if any.
            line(json!({"status": format!("Digest: {}", image.index_digest.as_ref().unwrap_or(&image.digest))}));
            line(json!({"status": format!("Status: Downloaded newer image for {}", image.name)}));
            engine.emit_image("pull", &image.config_digest, &image.name);
            crate::diag::info!("image pulled", image = reference.short(), ms = began.elapsed().as_millis());
        }
        // Nobody is left to tell.
        Err(kiri_image::registry::Error::Cancelled) => {
            crate::diag::info!("image pull stopped", image = reference.short(), ms = began.elapsed().as_millis());
        }
        Err(e) => {
            crate::diag::warn!("image pull failed", image = reference.short(), error = e);
            let mut message = e.to_string();
            if let kiri_image::registry::Error::NoPlatform { available, .. } = &e {
                if let Some(why) = intel_mac_refusal(&reference.short(), available) {
                    message = why;
                } else if let Some(why) = hvf_amd64_pull_hint(engine.vmm_backend(), wanted, available) {
                    message = format!("{message}. {why}");
                }
            }
            let eff = super::proxy::effective();
            let proxy = super::proxy::shown();
            let has_mirrors = super::daemon_json::current().usable_mirrors().next().is_some();
            if let Some(why) = local_network_hint(&e, &reference.registry, proxy.is_some(), &crate::flavor::APP.to_string()) {
                message = format!("{message}. {why}");
            } else if let Some(why) = pull_hint_with(&e, &reference.registry, proxy.as_deref(), eff.pac, has_mirrors) {
                message = format!("{why} ({message})");
            }
            line(json!({"errorDetail": {"message": message}, "error": message}))
        }
    }
}

/// macOS answers "No route to host" (EHOSTUNREACH, os error 65) to an app
/// that may not use the local network, though the Mac itself reaches it:
/// for a pull from a registry at a private or link-local address, the
/// sentence that says where that is allowed. None anywhere else, for
/// another error, a public registry, or a pull through a proxy.
fn local_network_hint(e: &kiri_image::registry::Error, registry: &str, proxied: bool, app: &str) -> Option<String> {
    let kiri_image::registry::Error::Http(m) = e else { return None };
    if !cfg!(target_os = "macos") || proxied || !m.contains("os error 65") {
        return None;
    }
    // Looked up only now, on this one error: the address the pull failed to reach.
    registry_addrs(registry).iter().any(|a| private_addr(*a)).then(|| {
        format!("{registry} is on the local network: {app} not allowed under Local Network in Privacy & Security (System Settings) usually causes this")
    })
}

/// Whether `registry` addresses loopback (`localhost`, `*.localhost`,
/// `127.0.0.0/8`, `::1` or `[::1]:port`), checked without a DNS lookup.
fn is_loopback_registry(registry: &str) -> bool {
    let loopback_ip = |ip: std::net::IpAddr| match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
    };
    if let Ok(ip) = registry.parse::<std::net::IpAddr>() {
        return loopback_ip(ip);
    }
    if let Some(rest) = registry.strip_prefix('[') {
        return rest
            .split_once(']')
            .filter(|(_, tail)| tail.is_empty() || tail.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok()))
            .and_then(|(h, _)| h.parse::<std::net::IpAddr>().ok())
            .is_some_and(loopback_ip);
    }
    let host = match registry.split_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => h,
        Some(_) => return false,
        None => registry,
    };
    let host = host.trim_end_matches('.');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return loopback_ip(ip);
    }
    host.eq_ignore_ascii_case("localhost")
        || (host.len() > ".localhost".len()
            && host.as_bytes()[host.len() - ".localhost".len()..].eq_ignore_ascii_case(b".localhost"))
}

/// The registry host's addresses: `host`, `host:port`, an IP or `[v6]:port`.
fn registry_addrs(registry: &str) -> Vec<std::net::IpAddr> {
    use std::net::ToSocketAddrs;
    if let Ok(ip) = registry.parse::<std::net::IpAddr>() {
        return vec![ip];
    }
    let with_port = if registry.parse::<std::net::SocketAddr>().is_ok() || registry.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) {
        registry.to_owned()
    } else {
        format!("{registry}:443")
    };
    with_port.to_socket_addrs().map(|a| a.map(|s| s.ip()).collect()).unwrap_or_default()
}

/// RFC 1918 and IPv4 link-local, IPv6 unique-local (fc00::/7) and link-local (fe80::/10).
fn private_addr(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments()[0];
            (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80 || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_private() || v4.is_link_local())
        }
    }
}

fn is_hub_registry(registry: &str) -> bool {
    let r = registry.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = r.strip_prefix("https://").or_else(|| r.strip_prefix("http://")).unwrap_or(&r);
    let host = host.split('/').next().unwrap_or(host);
    let host = match host.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => h,
        _ => host,
    };
    host.is_empty() || host == "docker.io" || host.ends_with(".docker.io") || host == "hub.docker.com"
}

/// Formats a registry error, enriching transport/TLS failures (such as Docker
/// Hub TLS handshake resets or un-evaluated PAC scripts) with actionable
/// `Settings → Registries` / `Settings → Network` guidance while leaving status
/// and `NotFound` errors untouched.
pub(crate) fn format_registry_transport_error(
    e: &kiri_image::registry::Error,
    registry: &str,
    mirrors_apply: bool,
) -> String {
    let raw = e.to_string();
    if !matches!(e, kiri_image::registry::Error::Http(_)) {
        return raw;
    }
    let eff = super::proxy::effective();
    let proxy = super::proxy::shown();
    let suppress_mirrors = !mirrors_apply
        || super::daemon_json::current().usable_mirrors().next().is_some();
    match pull_hint_with(e, registry, proxy.as_deref(), eff.pac, suppress_mirrors) {
        Some(why) => format!("{why} ({raw})"),
        None => raw,
    }
}

/// What a failed pull most likely means, in words that say what to fix: the
/// network, the proxy, a login or the registry's rate limit. None when the
/// error says it well enough itself.
#[cfg(test)]
fn pull_hint(e: &kiri_image::registry::Error, registry: &str, proxy: Option<&str>) -> Option<String> {
    pull_hint_with(e, registry, proxy, false, false)
}

fn pull_hint_with(
    e: &kiri_image::registry::Error,
    registry: &str,
    proxy: Option<&str>,
    pac: bool,
    has_mirrors: bool,
) -> Option<String> {
    use kiri_image::registry::Error;
    let is_hub = is_hub_registry(registry);
    let name = if is_hub { "Docker Hub".to_owned() } else { registry.to_owned() };
    let auth_scheme = |p: &str| {
        if p.starts_with("socks5h://") {
            "socks5h"
        } else if p.starts_with("socks") {
            "socks5"
        } else if p.starts_with("https://") {
            "https"
        } else {
            "http"
        }
    };
    match e {
        Error::Http(m) => {
            let m = m.to_ascii_lowercase();
            let proxy_auth = m.contains("proxy authentication") || m.contains("proxy server responded 407");
            let conn_reset = m.contains("reset")
                || m.contains("unexpected eof")
                || m.contains("unexpected end of file")
                || m.contains("connection aborted");
            let refused = m.contains("refused") || conn_reset || m.contains("broken pipe");
            let tls_reset = m.contains("tls handshake eof")
                || m.contains("close_notify")
                || m.contains("received corrupt message")
                || m.starts_with("tls:")
                || m.contains(" tls:")
                || (is_hub && m.contains("rustls:"));
            let timeout = m.contains("timeout") || m.contains("timed out");
            let lookup = ["lookup", "resolve", "dns", "not known", "host not found", "no address"]
                .iter()
                .any(|w| m.contains(w));
            let unreachable = m.contains("unreachable");
            Some(match proxy {
                Some(p) if proxy_auth => format!(
                    "the proxy {p} asked for a login: put it in the proxy address, {}://user:password@host:port",
                    auth_scheme(p)
                ),
                Some(p) if refused => format!("the proxy {p} refused the connection or closed it: is it running?"),
                Some(p) if timeout => format!("no answer from the proxy {p}"),
                Some(p) if lookup => format!("couldn't look up the proxy {p}"),
                Some(p) => format!("couldn't reach {name} through the proxy {p}"),
                None if pac && (lookup || refused || tls_reset || timeout || unreachable) => {
                    if is_hub && !has_mirrors {
                        "couldn't reach Docker Hub: automatic proxy configuration (PAC) scripts are not evaluated; set an HTTP or SOCKS5 proxy in Settings → Network (kiri proxy) or a mirror in Settings → Registries".to_owned()
                    } else {
                        format!("couldn't reach {name}: automatic proxy configuration (PAC) scripts are not evaluated; set an HTTP or SOCKS5 proxy in Settings → Network (kiri proxy)")
                    }
                }
                None if lookup => {
                    if is_hub && !has_mirrors {
                        "couldn't look up Docker Hub: check DNS, set a mirror in Settings → Registries, or set an HTTP or SOCKS5 proxy in Settings → Network (kiri proxy)".to_owned()
                    } else {
                        format!("couldn't look up {name}: check the network or DNS, or set a proxy in Settings → Network (kiri proxy)")
                    }
                }
                None if is_hub && (tls_reset || conn_reset) => {
                    if !has_mirrors {
                        "Docker Hub's TLS handshake was reset or blocked: set a mirror in Settings → Registries (registry-mirrors) or an HTTP or SOCKS5 proxy in Settings → Network (kiri proxy)".to_owned()
                    } else {
                        "Docker Hub's TLS handshake was reset or blocked: set an HTTP or SOCKS5 proxy in Settings → Network (kiri proxy)".to_owned()
                    }
                }
                None if is_hub && !has_mirrors && (timeout || refused || unreachable) => {
                    "couldn't reach Docker Hub: check the network, set a mirror in Settings → Registries (registry-mirrors), or set an HTTP or SOCKS5 proxy in Settings → Network (kiri proxy)".to_owned()
                }
                None if refused || tls_reset || timeout || unreachable => {
                    format!("couldn't reach {name}: check the network, or set a proxy in Settings → Network (kiri proxy)")
                }
                None => return None,
            })
        }
        Error::Status { status: 429, .. } => Some(format!("{name} limits how many pulls it serves: docker login raises the limit, or try again later")),
        Error::Status { status: 401 | 403, .. } => Some(format!("{name} asked for a login: docker login{}", if is_hub { String::new() } else { format!(" {registry}") })),
        Error::Status { status: 407, .. } => Some(match proxy {
            Some(p) => format!(
                "the proxy {p} asked for a login: put it in the proxy address, {}://user:password@host:port",
                auth_scheme(p)
            ),
            None => "a proxy asked for a login".to_owned(),
        }),
        _ => None,
    }
}

/// `-p` (`HostConfig.PortBindings`) and `-P` (`PublishAllPorts`: every port
/// the image or `--expose` declares, on a free host port).
fn port_bindings(body: &Value, exposed: &[String]) -> Result<Vec<super::ports::Binding>, Error> {
    let parse = |key: &str| -> Result<(u16, String), Error> {
        let (port, proto) = key.split_once('/').unwrap_or((key, "tcp"));
        let port: u16 = port
            .parse()
            .ok()
            .filter(|&p| p > 0 && port.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| Error::BadRequest(format!("invalid port {key}")))?;
        let proto = proto.to_ascii_lowercase();
        if proto != "tcp" && proto != "udp" {
            return Err(Error::BadRequest(format!("Kiri forwards TCP and UDP ports, not {key}")));
        }
        Ok((port, proto))
    };
    let mut out = Vec::new();
    if let Some(map) = body["HostConfig"]["PortBindings"].as_object() {
        for (key, list) in map {
            let (container_port, proto) = parse(key)?;
            for b in list.as_array().into_iter().flatten() {
                let host_port = match b["HostPort"].as_str().unwrap_or("") {
                    "" => 0,
                    p => p.parse().map_err(|_| Error::BadRequest(format!("invalid host port {p}")))?,
                };
                out.push(super::ports::Binding {
                    container_port,
                    proto: proto.clone(),
                    host_ip: b["HostIp"].as_str().unwrap_or("").to_owned(),
                    host_port,
                });
            }
        }
    }
    if body["HostConfig"]["PublishAllPorts"].as_bool() == Some(true) {
        for key in exposed {
            let Ok((container_port, proto)) = parse(key) else { continue };
            if !out.iter().any(|b| b.container_port == container_port && b.proto == proto) {
                out.push(super::ports::Binding { container_port, proto, host_ip: String::new(), host_port: 0 });
            }
        }
    }
    Ok(out)
}

/// The VM path containers mount to reach the Mac's SSH agent (Docker
/// Desktop's and OrbStack's name for it).
const SSH_AGENT_SOCK: &str = "/run/host-services/ssh-auth.sock";
const HOST_SSH_AGENT_SOCK: &str = "/run/kiri/host-services/ssh-auth.sock";

/// What the guest is given for that bind: the VM's path, or on a Linux host
/// where the agent listens, under Kiri's own /run/kiri. The host's
/// /run/host-services belongs to Docker Desktop for Linux, and the agent
/// never creates it there (#420). Inspect still shows the path asked for.
fn ssh_agent_source() -> &'static str {
    ssh_agent_source_for(cfg!(target_os = "linux"))
}

fn ssh_agent_source_for(linux: bool) -> &'static str {
    if linux { HOST_SSH_AGENT_SOCK } else { SSH_AGENT_SOCK }
}

fn is_ssh_agent_sock(src: &str) -> bool {
    src.starts_with('/') && lexical_path(src) == SSH_AGENT_SOCK
}

/// Classification of a container bind mount source that should be backed by
/// Kiri's SSH agent relay socket instead of a plain filesystem bind.
#[derive(Debug, PartialEq, Eq)]
enum SshAgentBind {
    /// Docker Desktop / OrbStack's virtual `/run/host-services/ssh-auth.sock`.
    Virtual,
    /// A macOS host SSH agent Unix socket (virtiofs cannot forward host Unix
    /// domain sockets into the Linux VM). Holds `Some(canonical_path)` when a
    /// live, current-UID-owned socket exists on disk; `None` when a well-known
    /// agent socket path does not exist yet.
    MacHost(Option<std::path::PathBuf>),
}

fn ssh_agent_bind_for(src: &str, mac: bool) -> Option<SshAgentBind> {
    if is_ssh_agent_sock(src) {
        return Some(SshAgentBind::Virtual);
    }
    if !mac || !src.starts_with('/') {
        return None;
    }
    let p = std::path::Path::new(src);
    match std::fs::symlink_metadata(p) {
        Ok(_) => {
            // Resolve symlinks first so a link named `S.gpg-agent.ssh` pointing
            // to `docker.sock` or another socket is judged by its real target.
            let canon = std::fs::canonicalize(p).ok()?;
            if !super::ports::is_owned_unix_socket(&canon) || super::ports::is_kiri_socket_path(&canon) {
                return None;
            }
            if super::ports::is_known_mac_ssh_agent_sock_path(&canon)
                || super::ports::matches_default_ssh_auth_sock(&canon)
            {
                Some(SshAgentBind::MacHost(Some(canon)))
            } else {
                None
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Not on disk yet (e.g. gpg-agent not started): still translate
            // well-known Mac agent socket paths to the guest relay so `-v` does
            // not create a directory over `S.gpg-agent.ssh`.
            let clean = std::path::PathBuf::from(lexical_path(src));
            if !super::ports::is_kiri_socket_path(&clean)
                && super::ports::is_known_mac_ssh_agent_sock_path(&clean)
            {
                Some(SshAgentBind::MacHost(None))
            } else {
                None
            }
        }
        Err(_) => None,
    }
}

/// Restores a strict host SSH agent bind mount as the preferred upstream on
/// container start (macOS only), so restarting a container after a daemon
/// reboot keeps reaching the agent it mounted without allowing container-created
/// specs to point `serve_ssh_agent` at arbitrary sockets.
pub(super) fn refresh_ssh_agent_mounts(info: &[Value]) {
    if !cfg!(target_os = "macos") {
        return;
    }
    for m in info {
        if m["Type"] != "bind" {
            continue;
        }
        let Some(src) = m["Source"].as_str() else { continue };
        if super::binds::engine_socket(src).is_some() {
            continue;
        }
        if let Some(SshAgentBind::MacHost(Some(host_path))) = ssh_agent_bind_for(src, true) {
            super::ports::set_preferred_ssh_auth_sock_strict(&host_path);
        }
    }
}

/// A container's mounts, worked out at create time.
pub(super) struct Mounts {
    /// For the guest: `source\ttarget\tflags`.
    pub(super) guest: Vec<String>,
    /// Docker's `Mounts` for inspect.
    pub(super) info: Vec<Value>,
    pub(super) volumes: Vec<String>,
    pub(super) anon: Vec<String>,
}

/// Where the Mac's filesystem appears in the VM (virtiofs). On a Linux host
/// the agent sees the host's own paths.
#[cfg(target_os = "macos")]
const MAC_ROOT: &str = "/mnt/mac";
#[cfg(not(target_os = "macos"))]
const MAC_ROOT: &str = "";

/// Bind sources under these come from the Mac (Docker Desktop's default file
/// shares; /tmp and /var/folders are the Mac's links into /private, so they
/// resolve to a path under it). Any other path is the VM's own, as on Docker
/// Desktop and OrbStack: kind's `-v /lib/modules:/lib/modules:ro` must not
/// try to make /lib/modules on the Mac's read-only root.
///
/// Only the folders these resolve to are shared with the guest (see
/// `crate::guest::mac_share_dirs`), so this list cannot widen the share.
const MAC_SHARES: &[&str] = &["/Users", "/Volumes", "/private", "/tmp", "/var/folders", "/opt", "/usr/local"];

fn mac_shared(src: &str) -> bool {
    let clean = lexical_path(src);
    MAC_SHARES.iter().any(|s| clean.strip_prefix(s).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')))
}

/// Resolves the deepest existing prefix of `clean` (an already `lexical_path`-normalized
/// path) via `std::fs::canonicalize`, following dangling symlinks up to 40 hops,
/// and appends any trailing non-existent components.
fn resolve_mac_deepest(raw_src: &str, clean: &str) -> Result<String, Error> {
    use std::path::{Component, Path, PathBuf};
    let bad = |why: &str| Error::BadRequest(format!("invalid mount source {raw_src}: {why}"));
    let mut cur = PathBuf::from(clean);
    let mut hops = 0usize;
    loop {
        let mut prefix = cur.clone();
        let mut tail: Vec<String> = Vec::new();
        while prefix != Path::new("/") {
            match std::fs::symlink_metadata(&prefix) {
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let Some(name) = prefix.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
                        return Err(bad("invalid path encoding"));
                    };
                    tail.push(name);
                    if !prefix.pop() {
                        break;
                    }
                }
                Err(e) => return Err(Error::Io(e)),
            }
        }
        match std::fs::canonicalize(&prefix) {
            Ok(mut real) => {
                for comp in tail.into_iter().rev() {
                    real.push(comp);
                }
                let s = real.into_os_string().into_string().map_err(|_| bad("invalid UTF-8 in resolved path"))?;
                return Ok(lexical_path(&s));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // `prefix` or an ancestor is a dangling symlink: expand the first symlink along `cur`.
                let comps: Vec<String> = cur
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(n) => n.to_str().map(str::to_owned),
                        _ => None,
                    })
                    .collect();
                let mut built = PathBuf::from("/");
                let mut expanded = false;
                for (i, comp) in comps.iter().enumerate() {
                    let next = built.join(comp);
                    if let Ok(link) = std::fs::read_link(&next) {
                        hops += 1;
                        if hops > 40 {
                            return Err(bad("too many levels of symbolic links"));
                        }
                        let mut target = if link.is_absolute() { link } else { built.join(link) };
                        for rest in &comps[i + 1..] {
                            target.push(rest);
                        }
                        let t_str = target.to_str().ok_or_else(|| bad("invalid UTF-8 in symlink target"))?;
                        cur = PathBuf::from(lexical_path(t_str));
                        expanded = true;
                        break;
                    }
                    built = next;
                }
                if !expanded {
                    let c_str = cur.to_str().ok_or_else(|| bad("invalid UTF-8 in path"))?;
                    return Ok(lexical_path(c_str));
                }
            }
            Err(e) => return Err(bad(&e.to_string())),
        }
    }
}

/// A bind source that is the Mac's, as the path the Mac really keeps it at;
/// `Ok(None)` for one that is the VM's own, or `Err(BadRequest)` if a path in
/// `MAC_SHARES` traverses a symlink escaping `MAC_SHARES`.
///
/// Links are followed here, on the Mac, as Docker follows a bind source's:
/// the guest sees the Mac under /mnt/mac, where a link to an absolute path
/// (/private/etc/localtime, a project folder linked from elsewhere) leads
/// nowhere.
///
/// /etc is the Mac's link to /private/etc, and Compose files written for a
/// Linux host mount paths in it:
/// - /etc/passwd, /etc/os-release and the others in `hostetc::FILES` are
///   expected to be Linux's, so they are the ones Kiri keeps; and /etc
///   itself is the folder of them.
/// - anything else the Mac has there (/etc/hosts, /etc/localtime) is the
///   Mac's.
/// - what the Mac lacks stays the VM's.
fn mac_source(src: &str) -> Result<Option<String>, Error> {
    let clean = lexical_path(src);
    if mac_shared(&clean) {
        let resolved = resolve_mac_deepest(src, &clean)?;
        if !mac_shared(&resolved) {
            return Err(Error::BadRequest(format!(
                "invalid mount source {src}: symlink target {resolved} leaves shared Mac directories"
            )));
        }
        return Ok(Some(resolved));
    }
    let kept = match clean.strip_prefix("/etc/") {
        Some(name) if super::hostetc::FILES.contains(&name) => Some(super::hostetc::file(name)),
        None if clean == "/etc" => Some(super::hostetc::all()),
        _ => None,
    };
    if let Some(kept) = kept {
        // Kiri's data folder is in the person's home, which is shared. If
        // it cannot be written, the path is the VM's, as it was.
        return Ok(kept.ok().and_then(|p| p.into_os_string().into_string().ok()).filter(|p| mac_shared(p)));
    }
    if clean.strip_prefix("/etc").is_some_and(|rest| rest.is_empty() || rest.starts_with('/')) {
        let real = std::fs::canonicalize(&clean)
            .ok()
            .and_then(|p| p.into_os_string().into_string().ok())
            .filter(|p| mac_shared(p));
        Ok(real)
    } else {
        Ok(None)
    }
}

/// Where the guest finds a host path given for a bind: the Mac's own under
/// the shares, else the VM's (on Linux, the host's).
pub(super) fn guest_bind_source(src: &str) -> Result<String, Error> {
    if super::gpu::is_reserved_gpu_sock_path(&lexical_path(src), cfg!(target_os = "macos")) {
        return Err(Error::BadRequest(format!(
            "mount source {src}: reserved for Kiri --gpus containers"
        )));
    }
    if !cfg!(target_os = "macos") {
        return Ok(src.to_owned());
    }
    match mac_source(src)? {
        Some(real) => {
            if let Some(root) = crate::guest::mac_optional_share_missing_at_boot(&real) {
                return Err(Error::BadRequest(format!(
                    "cannot mount {src}: {root} was not present when Kiri started; restart Kiri to share it with the VM"
                )));
            }
            Ok(crate::guest::mac_guest_path(&real))
        }
        None => Ok(src.to_owned()),
    }
}

#[cfg(test)]
fn fresh_bind_sources(guest: &[String], info: &[Value]) -> Vec<String> {
    fresh_bind_sources_with(guest, info, super::binds::engine_socket, cfg!(target_os = "macos"))
}

#[cfg(test)]
fn fresh_bind_sources_with(guest: &[String], info: &[Value], engine_socket: impl Fn(&str) -> Option<String>, mac: bool) -> Vec<String> {
    let paired = guest.len() == info.len();
    if mac && !paired {
        return guest.to_vec();
    }
    guest
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            let Some((old, rest)) = line.split_once('\t') else { return line.clone() };
            let src = info.get(idx).filter(|i| paired && i["Type"] == "bind").and_then(|i| i["Source"].as_str());
            if !mac {
                if is_ssh_agent_sock(old) || src.is_some_and(is_ssh_agent_sock) {
                    return format!("{}\t{rest}", ssh_agent_source_for(!mac));
                }
                let given = src.and_then(&engine_socket).or_else(|| old.starts_with('/').then(|| engine_socket(old)).flatten());
                return given.map_or_else(|| line.clone(), |given| format!("{given}\t{rest}"));
            }
            let Some(src) = src else { return line.clone() };
            if engine_socket(src).is_some() {
                return line.clone();
            }
            if ssh_agent_bind_for(src, mac).is_some() {
                return format!("{}\t{rest}", ssh_agent_source_for(!mac));
            }
            if !old.strip_prefix(MAC_ROOT).is_some_and(|p| p.starts_with('/')) {
                return line.clone();
            }
            guest_bind_source(src).map_or_else(|_| line.clone(), |fresh| format!("{fresh}\t{rest}"))
        })
        .collect()
}

/// A guest mount line for a CRI image volume: three fields, the last with
/// `image` among its flags.
fn is_image_volume_line(line: &str) -> bool {
    let f: Vec<&str> = line.split('\t').collect();
    f.len() == 3 && f[2].split(',').any(|w| w == "image")
}

/// An image volume line is what the CRI service writes and nothing more:
/// layer digests, an absolute target, and only `image`, `ro` and a relative
/// `sub=` path as flags.
fn check_image_volume_line(line: &str) -> Result<(), Error> {
    let bad = || Error::BadRequest(format!("invalid image volume mount line {line:?}"));
    if line.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return Err(bad());
    }
    let f: Vec<&str> = line.split('\t').collect();
    let [layers, dst, flags] = f[..] else { return Err(bad()) };
    let digest = |d: &str| d.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    if layers.is_empty() || !layers.split(',').all(digest) {
        return Err(bad());
    }
    if !dst.starts_with('/') || dst.split('/').any(|c| c == "..") {
        return Err(bad());
    }
    let mut ro = false;
    for w in flags.split(',') {
        match w {
            "image" => {}
            "ro" => ro = true,
            _ => {
                let Some(sub) = w.strip_prefix("sub=") else { return Err(bad()) };
                if sub.is_empty() || sub.starts_with('/') || sub.split('/').any(|c| c == "..") {
                    return Err(bad());
                }
            }
        }
    }
    if !ro {
        return Err(bad());
    }
    Ok(())
}

/// Revalidates stored `spec.mounts` and `spec.mount_info` at container `start`
/// and `docker cp` time, refusing stale pre-fix `/mnt/mac` shares, symlink
/// escapes, tab-smuggled `Destination` fields, and disallowed volume drivers,
/// while refreshing Mac bind symlinks and Linux/WSL socket paths and making
/// a `-v` bind's folder again if it has gone.
/// Image volume lines are kept only for a container the containerd or CRI
/// service owns (`owned`): Docker's API never makes one.
pub(super) fn revalidate_and_refresh_mounts(
    engine: &Engine,
    guest: &[String],
    info: &[Value],
    selinux_relabels: bool,
    owned: bool,
) -> Result<Vec<String>, Error> {
    if !owned && guest.iter().any(|l| is_image_volume_line(l)) {
        return Err(Error::BadRequest("an image volume mount on a Docker container".into()));
    }
    let fresh = revalidate_mounts_for_selinux(engine, guest, info, super::binds::engine_socket, cfg!(target_os = "macos"), selinux_relabels)?;
    remake_bind_sources(&fresh, info)?;
    Ok(fresh)
}

#[cfg(test)]
fn revalidate_mounts_for(
    engine: &Engine,
    guest: &[String],
    info: &[Value],
    engine_socket: impl Fn(&str) -> Option<String>,
    mac: bool,
) -> Result<Vec<String>, Error> {
    revalidate_mounts_for_selinux(engine, guest, info, engine_socket, mac, false)
}

fn revalidate_mounts_for_selinux(
    engine: &Engine,
    guest: &[String],
    info: &[Value],
    engine_socket: impl Fn(&str) -> Option<String>,
    mac: bool,
    selinux_relabels: bool,
) -> Result<Vec<String>, Error> {
    // A CRI image volume (`<layer>,…\t<target>\timage,ro[,sub=<path>]`)
    // names layers by digest, not a path on any host: it is checked here on
    // its own and kept in its place, and the rest are revalidated as usual
    // (with `info`, which has no entry for it).
    if guest.iter().any(|l| is_image_volume_line(l)) {
        for l in guest.iter().filter(|l| is_image_volume_line(l)) {
            check_image_volume_line(l)?;
        }
        let rest: Vec<String> = guest.iter().filter(|l| !is_image_volume_line(l)).cloned().collect();
        let mut fresh = revalidate_mounts_for_selinux(engine, &rest, info, engine_socket, mac, selinux_relabels)?.into_iter();
        let out: Vec<String> = guest.iter().filter_map(|l| if is_image_volume_line(l) { Some(l.clone()) } else { fresh.next() }).collect();
        if out.len() != guest.len() || fresh.next().is_some() {
            return Err(Error::BadRequest("mount lines changed in number when revalidated".into()));
        }
        return Ok(out);
    }
    let mac_root = if mac { "/mnt/mac" } else { "" };
    for m in info {
        let dst = m["Destination"].as_str().unwrap_or("");
        if !dst.starts_with('/') || dst.split('/').any(|c| c == "..") {
            return Err(Error::BadRequest(format!("invalid mount target {dst:?}")));
        }
        wire_text("mount target", dst)?;
        let src = m["Source"].as_str().unwrap_or("");
        wire_text("mount source", src)?;
        if let Some(sub) = m["Subpath"].as_str().filter(|s| !s.is_empty()) {
            validate_volume_subpath(sub)?;
        }
    }

    let paired = info.len() == guest.len();
    let mut out = Vec::with_capacity(guest.len());

    for (idx, line) in guest.iter().enumerate() {
        if line.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
            return Err(Error::BadRequest(format!("invalid mount line {line:?}: contains control character")));
        }
        let f: Vec<&str> = line.split('\t').collect();
        if !matches!(f.len(), 3 | 4 | 7 | 8) {
            return Err(Error::BadRequest(format!("invalid mount line {line:?}: unexpected field count")));
        }
        let (old_src, dst, words) = (f[0], f[1], f[2]);
        if words.split(',').any(|w| w == "gpu_bridge") {
            return Err(Error::BadRequest(format!(
                "invalid mount line {line:?}: gpu_bridge flag is internal"
            )));
        }
        if !words.split(',').any(|w| w == "tmpfs") && super::gpu::is_reserved_gpu_sock_path(&lexical_path(old_src), mac) {
            return Err(Error::BadRequest(format!(
                "invalid mount source {old_src}: reserved for Kiri --gpus containers"
            )));
        }
        let has_driver_fields = matches!(f.len(), 7 | 8);
        let line_subpath = match f.len() {
            4 => Some(f[3]),
            8 => Some(f[7]),
            _ => None,
        };
        let line_subpath = match line_subpath {
            Some(raw) => {
                let Some(sub) = raw.strip_prefix("subpath=") else {
                    return Err(Error::BadRequest(format!("invalid mount line {line:?}: bad subpath field")));
                };
                validate_volume_subpath(sub)?;
                Some(sub)
            }
            None => None,
        };
        if !dst.starts_with('/') || dst.split('/').any(|c| c == "..") {
            return Err(Error::BadRequest(format!("invalid mount target {dst:?}")));
        }
        let is_tmpfs_line = words.split(',').any(|w| w == "tmpfs");
        let mut has_relabel = false;
        for w in words.split(',').filter(|w| !w.is_empty()) {
            if matches!(w, "relabel=z" | "relabel=Z") {
                has_relabel = true;
            } else if w.starts_with("relabel=") {
                return Err(Error::BadRequest(format!("invalid mount line {line:?}: bad relabel option")));
            }
        }

        if paired {
            let m = &info[idx];
            if m["Destination"].as_str() != Some(dst) {
                return Err(Error::BadRequest(format!(
                    "mount target mismatch between mount_info ({:?}) and guest mount ({dst:?})",
                    m["Destination"].as_str()
                )));
            }
            match m["Type"].as_str() {
                Some("bind") => {
                    if f.len() != 3 || is_tmpfs_line {
                        return Err(Error::BadRequest(format!("invalid bind mount line {line:?}")));
                    }
                    let src = m["Source"].as_str().unwrap_or("");
                    if src.is_empty() {
                        return Err(Error::BadRequest("invalid bind mount: empty source".into()));
                    }
                    if super::gpu::is_reserved_gpu_sock_path(&lexical_path(src), mac) {
                        return Err(Error::BadRequest(format!(
                            "invalid mount source {src}: reserved for Kiri --gpus containers"
                        )));
                    }
                    if guest_share_path(src, mac_root) {
                        return Err(Error::BadRequest(format!(
                            "invalid mount source {src}: {mac_root} exists only inside the VM; name the Mac's own path, such as /Users/…"
                        )));
                    }
                    if has_relabel && selinux_relabels {
                        super::selinux::check_relabel_source(src, std::path::Path::new("/")).map_err(Error::BadRequest)?;
                        if !mac && old_src.starts_with('/') {
                            super::selinux::check_relabel_source(old_src, std::path::Path::new("/")).map_err(Error::BadRequest)?;
                        }
                    }
                    if !mac {
                        if is_ssh_agent_sock(old_src) || is_ssh_agent_sock(src) {
                            out.push(format!("{}\t{dst}\t{words}", ssh_agent_source_for(true)));
                            continue;
                        }
                        let given = engine_socket(src).or_else(|| old_src.starts_with('/').then(|| engine_socket(old_src)).flatten());
                        if let Some(given) = given {
                            out.push(format!("{given}\t{dst}\t{words}"));
                        } else {
                            if !old_src.starts_with('/') {
                                return Err(Error::BadRequest(format!("invalid bind mount source {old_src:?}")));
                            }
                            out.push(line.clone());
                        }
                        continue;
                    }
                    // Once a container's mount has been bound to the VM engine
                    // socket relay, keep it on the relay across restarts even if
                    // another engine later creates `~/.docker/run/docker.sock`.
                    if old_src == super::binds::VM_ENGINE_SOCK {
                        out.push(line.clone());
                        continue;
                    }
                    if let Some(given) = engine_socket(src) {
                        out.push(format!("{given}\t{dst}\t{words}"));
                        continue;
                    }
                    if ssh_agent_bind_for(src, true).is_some() {
                        out.push(format!("{}\t{dst}\t{words}", ssh_agent_source_for(false)));
                        continue;
                    }
                    if !src.starts_with('/') {
                        return Err(Error::BadRequest(format!("invalid mount source {src}: must be an absolute path")));
                    }
                    let fresh = match mac_source(src)? {
                        Some(real) => {
                            let is_optional_share = real == "/opt"
                                || real.starts_with("/opt/")
                                || real == "/usr/local"
                                || real.starts_with("/usr/local/");
                            let was_mac = old_src.strip_prefix(mac_root).is_some_and(|p| p.starts_with('/'));
                            if !was_mac && is_optional_share && std::fs::symlink_metadata(&real).is_err() {
                                // Pre-upgrade VM-local path under /opt or /usr/local that does not
                                // exist on the Mac: keep the VM path so upgrading does not hide it.
                                old_src.to_owned()
                            } else {
                                if let Some(root) = crate::guest::mac_optional_share_missing_at_boot(&real) {
                                    return Err(Error::BadRequest(format!(
                                        "cannot mount {src}: {root} was not present when Kiri started; restart Kiri to share it with the VM"
                                    )));
                                }
                                crate::guest::mac_guest_path(&real)
                            }
                        }
                        None => {
                            if guest_share_path(old_src, mac_root) {
                                return Err(Error::BadRequest(format!(
                                    "invalid mount source {old_src}: {mac_root} exists only inside the VM"
                                )));
                            }
                            old_src.to_owned()
                        }
                    };
                    out.push(format!("{fresh}\t{dst}\t{words}"));
                }
                Some("volume") => {
                    if !old_src.starts_with("/var/lib/kiri/volumes/") || old_src.split('/').any(|c| c == "..") {
                        return Err(Error::BadRequest(format!("invalid volume mount source {old_src:?}")));
                    }
                    let info_subpath = m["Subpath"].as_str().filter(|s| !s.is_empty());
                    if info_subpath != line_subpath {
                        return Err(Error::BadRequest(format!(
                            "volume subpath mismatch between mount_info ({info_subpath:?}) and guest mount ({line_subpath:?})"
                        )));
                    }
                    let vol_name = m["Name"].as_str().unwrap_or("");
                    let vol_record = (!vol_name.is_empty()).then(|| engine.volume_get(vol_name)).flatten();
                    if let Some(v) = &vol_record {
                        check_volume_device_for(&v.options, mac_root)?;
                        let (opt_flags, _) = super::volumes::mount_options(v.options.get("o").map_or("", String::as_str));
                        if opt_flags & 4096 != 0 {
                            let raw_dev = v.options.get("device").map_or("", String::as_str);
                            let trans = volume_bind_source(raw_dev, super::binds::wsl(), v.wsl_distro.as_deref(), false)?;
                            if guest_share_path(&trans, mac_root) {
                                return Err(Error::BadRequest(format!("invalid volume bind device {raw_dev}")));
                            }
                            if mac {
                                mac_source(&trans)?;
                            }
                        }
                        if v.options.is_empty() && has_driver_fields {
                            return Err(Error::BadRequest(format!(
                                "plain volume {vol_name:?} cannot carry driver mount fields"
                            )));
                        }
                    }
                    if has_driver_fields {
                        let (kind, dev, flags_hex, data) = (f[3], f[4], f[5], f[6]);
                        let flags = u64::from_str_radix(flags_hex, 16)
                            .map_err(|_| Error::BadRequest(format!("invalid volume mount flags {flags_hex:?}")))?;
                        if flags & 4096 != 0 {
                            if mac && vol_record.is_none() {
                                return Err(Error::BadRequest(format!(
                                    "bind volume {vol_name:?} is missing its volume record"
                                )));
                            }
                            check_volume_fields(kind, dev, flags, data, false, mac_root)?;
                            if let Some(v) = &vol_record
                                && mac
                            {
                                let raw_dev = v.options.get("device").map_or("", String::as_str);
                                let trans = volume_bind_source(raw_dev, super::binds::wsl(), v.wsl_distro.as_deref(), false)?;
                                let fresh_dev = match mac_source(&trans)? {
                                    Some(r) => {
                                        if let Some(root) = crate::guest::mac_optional_share_missing_at_boot(&r) {
                                            return Err(Error::BadRequest(format!(
                                                "cannot mount volume device {raw_dev}: {root} was not present when Kiri started; restart Kiri to share it with the VM"
                                            )));
                                        }
                                        crate::guest::mac_guest_path(&r)
                                    }
                                    None => trans,
                                };
                                let sub_tail = line_subpath.map_or_else(String::new, |s| format!("\tsubpath={s}"));
                                out.push(format!("{old_src}\t{dst}\t{words}\t{kind}\t{fresh_dev}\t{flags_hex}\t{data}{sub_tail}"));
                                continue;
                            }
                        } else {
                            check_volume_fields(kind, dev, flags, data, false, mac_root)?;
                        }
                    }
                    out.push(line.clone());
                }
                Some("tmpfs") => {
                    if f.len() != 3 || !is_tmpfs_line {
                        return Err(Error::BadRequest(format!("invalid tmpfs mount line {line:?}")));
                    }
                    out.push(line.clone());
                }
                other => {
                    return Err(Error::BadRequest(format!("unsupported mount type {other:?}")));
                }
            }
            continue;
        }

        // Unpaired (`info.len() != guest.len()`).
        if has_driver_fields {
            if !old_src.starts_with("/var/lib/kiri/volumes/") || old_src.split('/').any(|c| c == "..") {
                return Err(Error::BadRequest(format!("invalid volume mount source {old_src:?}")));
            }
            let (kind, dev, flags_hex, data) = (f[3], f[4], f[5], f[6]);
            let flags = u64::from_str_radix(flags_hex, 16)
                .map_err(|_| Error::BadRequest(format!("invalid volume mount flags {flags_hex:?}")))?;
            if mac && flags & 4096 != 0 {
                return Err(Error::BadRequest(
                    "bind volume mount without matching mount_info is refused on macOS".into(),
                ));
            }
            check_volume_fields(kind, dev, flags, data, false, mac_root)?;
            out.push(line.clone());
            continue;
        }
        if f.len() == 4 {
            if is_tmpfs_line || !old_src.starts_with("/var/lib/kiri/volumes/") || old_src.split('/').any(|c| c == "..") {
                return Err(Error::BadRequest(format!("invalid volume subpath mount source {old_src:?}")));
            }
            out.push(line.clone());
            continue;
        }

        if is_tmpfs_line {
            out.push(line.clone());
            continue;
        }
        if !old_src.starts_with('/') {
            return Err(Error::BadRequest(format!("invalid mount source {old_src:?}")));
        }
        if !mac {
            if is_ssh_agent_sock(old_src) {
                out.push(format!("{}\t{dst}\t{words}", ssh_agent_source_for(true)));
                continue;
            }
            if let Some(given) = engine_socket(old_src) {
                out.push(format!("{given}\t{dst}\t{words}"));
                continue;
            }
            out.push(line.clone());
            continue;
        }
        // Unpaired 3-field mount on macOS: allow plain volumes, tmpfs, and VM
        // paths/sockets; refuse any raw `/mnt/mac` share path, ancestor, or `/proc` escape.
        if old_src.starts_with("/var/lib/kiri/volumes/") && !old_src.split('/').any(|c| c == "..") {
            out.push(line.clone());
            continue;
        }
        if is_ssh_agent_sock(old_src) || engine_socket(old_src).is_some() {
            out.push(line.clone());
            continue;
        }
        if guest_share_path(old_src, mac_root) {
            return Err(Error::BadRequest(format!(
                "invalid mount source {old_src}: {mac_root} exists only inside the VM"
            )));
        }
        out.push(line.clone());
    }

    Ok(out)
}

/// Parses `--add-host name:ip` (or `name=ip`) entries into:
/// - `/etc/hosts` lines (`ip\tname`), where `host-gateway` is stored as
///   `HOST_ADDR` so `kiri-init`'s `host_etc_target` maps it dynamically at
///   container start time across macOS, WSL relay, and plain Linux bridge gateway;
/// - normalized `HostConfig.ExtraHosts` entries (`name:host-gateway` or `name:ip`)
///   for faithful `inspect` round-trip.
fn extra_hosts_with_spec(raw: &[String]) -> Result<(Vec<String>, Vec<String>), Error> {
    let mut extra_hosts = Vec::with_capacity(raw.len());
    let mut inspect_hosts = Vec::with_capacity(raw.len());
    for h in raw {
        let sep = match (h.find(':'), h.find('=')) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => return Err(Error::BadRequest(format!("bad format for add-host: {h}"))),
        };
        let (name, raw_ip) = (&h[..sep], &h[sep + 1..]);
        let is_gateway = raw_ip == "host-gateway";
        let ip = if is_gateway { super::ports::HOST_ADDR } else { raw_ip };
        let ip = ip.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(ip);
        if ip.parse::<std::net::IpAddr>().is_err() {
            return Err(Error::BadRequest(format!("invalid IP address: {ip}")));
        }
        if !valid_hosts_name(name) {
            return Err(Error::BadRequest(format!("invalid host name ({name})")));
        }
        extra_hosts.push(format!("{ip}\t{name}"));
        inspect_hosts.push(if is_gateway {
            format!("{name}:host-gateway")
        } else {
            format!("{name}:{ip}")
        });
    }
    Ok((extra_hosts, inspect_hosts))
}

#[cfg(test)]
fn extra_hosts_from(raw: &[String]) -> Result<Vec<String>, Error> {
    extra_hosts_with_spec(raw).map(|(h, _)| h)
}

/// True when a container create request is for Testcontainers' Ryuk reaper
/// container (by standard Testcontainers label or exact `testcontainers/ryuk`
/// repository).
fn is_ryuk_container(body: &Value) -> bool {
    if body["Labels"]["org.testcontainers.ryuk"].as_str() == Some("true") {
        return true;
    }
    let img = body["Image"].as_str().unwrap_or_default().trim();
    kiri_image::Reference::parse(img)
        .ok()
        .is_some_and(|r| r.repository.eq_ignore_ascii_case("testcontainers/ryuk"))
}

/// An NFS or CIFS server name as an address the guest kernel can use.
/// `host.docker.internal` is the Mac (or the Windows host under WSL 2),
/// as it is for containers.
fn resolve_server(host: &str) -> Option<String> {
    use std::net::ToSocketAddrs;
    if matches!(host, "host.docker.internal" | "host.kiri.internal") {
        if cfg!(target_os = "macos") {
            return Some(super::ports::HOST_ADDR.to_owned());
        }
        if crate::hostrelay::wsl_host_active() {
            return Some(crate::hostrelay::WSL_HOST_ADDR_STR.to_owned());
        }
    }
    let addrs: Vec<std::net::SocketAddr> = (host, 0).to_socket_addrs().ok()?.collect();
    addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).map(|a| a.ip().to_string())
}

/// Whether a lexically normalized `/proc/...` path is `/proc` itself or
/// traverses `/proc/<pid|self|thread-self>` magic links (`root`, `cwd`, `fd`,
/// `fdinfo`, `map_files`, or `task/<tid>/...`).
fn is_proc_magic_path(clean: &str) -> bool {
    if clean == "/proc" {
        return true;
    }
    let Some(rest) = clean.strip_prefix("/proc/") else { return false };
    let parts: Vec<&str> = rest.split('/').collect();
    let is_pid = |s: &str| matches!(s, "self" | "thread-self") || (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
    if !parts.first().is_some_and(|p| is_pid(p)) {
        return false;
    }
    if parts.len() == 1 || matches!(parts[1], "root" | "cwd" | "fd" | "fdinfo" | "map_files") {
        return true;
    }
    if parts[1] == "task" {
        return parts.len() <= 3
            || (is_pid(parts[2]) && matches!(parts[3], "root" | "cwd" | "fd" | "fdinfo" | "map_files"));
    }
    false
}

/// Whether `src` names the mount point the guest keeps the Mac's folders at,
/// an ancestor of it (`/` or `/mnt`), or a `/proc/<pid>/root` traversal that
/// could reach it inside the VM.
///
/// `root` is empty on a Linux host, where the agent sees the host's own
/// paths and there is no share to name.
fn guest_share_path(src: &str, root: &str) -> bool {
    if !src.starts_with('/') || !root.starts_with('/') {
        return false;
    }
    let clean = lexical_path(src);
    let r = lexical_path(root);
    clean == r
        || clean.strip_prefix(&r).is_some_and(|rest| rest.starts_with('/'))
        || clean == "/"
        || r.strip_prefix(&clean).is_some_and(|rest| rest.starts_with('/'))
        || is_proc_magic_path(&clean)
}

/// An absolute path with empty and `.` components dropped and `..` applied.
fn lexical_path(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    format!("/{}", out.join("/"))
}

fn is_dev_volume_device(device: &str) -> bool {
    if device == "/dev" || device.starts_with("/dev/") {
        return true;
    }
    if device.starts_with('/') {
        let clean = lexical_path(device);
        return clean == "/dev" || clean.starts_with("/dev/");
    }
    false
}

fn check_volume_fields(
    kind: &str,
    device: &str,
    flags: u64,
    data: &str,
    check_host_mac_bind: bool,
    mac_root: &str,
) -> Result<(), Error> {
    wire_text("volume option type", kind)?;
    wire_text("volume option device", device)?;
    wire_text("volume option o", data)?;
    if flags & 32 != 0 {
        return Err(Error::BadRequest("invalid volume option o=remount: remount is not allowed".into()));
    }
    if flags & 4096 != 0 {
        if kind.eq_ignore_ascii_case("virtiofs") {
            return Err(Error::BadRequest(
                "invalid volume option type=virtiofs: the VM's shares cannot be mounted as a volume".into(),
            ));
        }
        if !device.starts_with('/') {
            return Err(Error::BadRequest(format!(
                "invalid volume option device={device}: bind volume device must be an absolute path"
            )));
        }
        if super::gpu::is_reserved_gpu_sock_path(&lexical_path(device), mac_root.starts_with('/')) {
            return Err(Error::BadRequest(format!(
                "invalid volume option device={device}: reserved for Kiri --gpus containers"
            )));
        }
        if check_host_mac_bind {
            if guest_share_path(device, mac_root) {
                return Err(Error::BadRequest(format!(
                    "invalid volume option device={device}: {mac_root} exists only inside the VM; name the Mac's own path, such as /Users/…"
                )));
            }
            if mac_root.starts_with('/') {
                mac_source(device)?;
            }
        }
        return Ok(());
    }
    match kind {
        "tmpfs" => {
            if device.is_empty() || is_dev_volume_device(device) {
                return Err(Error::BadRequest(format!("invalid tmpfs volume device: {device:?}")));
            }
        }
        "nfs" | "nfs4" => {
            if !device.contains(':') || is_dev_volume_device(device) {
                return Err(Error::BadRequest(format!("invalid {kind} volume device: {device:?}")));
            }
        }
        "cifs" | "smb3" => {
            if !device.starts_with("//") || device.len() <= 2 || device[2..].starts_with('/') {
                return Err(Error::BadRequest(format!("invalid {kind} volume device: {device:?}")));
            }
        }
        _ => {
            return Err(Error::BadRequest(format!(
                "invalid volume option type={kind}: Kiri supports only bind, tmpfs, nfs/nfs4, and cifs/smb3 volumes"
            )));
        }
    }
    Ok(())
}

/// Validates local volume driver options against Kiri's strict allowlist so
/// arbitrary block devices (`/dev/vda`), kernel filesystems (`virtiofs`,
/// `ext4`, `proc`, `sysfs`, …), `remount`, and VM share escapes are refused.
fn check_volume_device(options: &std::collections::BTreeMap<String, String>) -> Result<(), Error> {
    check_volume_device_for(options, MAC_ROOT)
}

fn check_volume_device_for(options: &std::collections::BTreeMap<String, String>, mac_root: &str) -> Result<(), Error> {
    for (k, val) in options {
        wire_text(&format!("volume option {k}"), val)?;
    }
    let kind = options.get("type").map_or("", String::as_str);
    let device = options.get("device").map_or("", String::as_str);
    let o = options.get("o").map_or("", String::as_str);
    if kind.is_empty() && device.is_empty() && o.is_empty() {
        return Ok(());
    }
    let (flags, data) = super::volumes::mount_options(o);
    if kind.is_empty() && flags & 4096 == 0 {
        return Err(Error::BadRequest("invalid volume options: missing volume filesystem type".into()));
    }
    check_volume_fields(kind, device, flags, &data, true, mac_root)
}

/// Resolves a local bind volume's `device` path for WSL integration or Windows
/// drive-letter paths before passing it to the guest, while keeping the raw
/// `device` option in `volumes.json` for `docker volume inspect`.
fn volume_bind_source(
    device: &str,
    wsl: Option<&super::binds::Wsl>,
    wsl_distro: Option<&str>,
    windows_compose: bool,
) -> Result<String, Error> {
    super::binds::mount_source(device, wsl, wsl_distro, windows_compose)
}

fn validate_volume_options(
    options: &std::collections::BTreeMap<String, String>,
    wsl: Option<&super::binds::Wsl>,
    wsl_distro: Option<&str>,
    windows_compose: bool,
) -> Result<(), Error> {
    let (flags, _) = super::volumes::mount_options(options.get("o").map_or("", String::as_str));
    if flags & 4096 != 0 && (wsl.is_some() || wsl_distro.is_some()) {
        let device = options.get("device").map_or("", String::as_str);
        let translated = volume_bind_source(device, wsl, wsl_distro, windows_compose)?;
        let mut checked = options.clone();
        checked.insert("device".into(), translated);
        return check_volume_device(&checked);
    }
    check_volume_device(options)
}

/// Refuses text that would forge a field in the tab-separated mount line the
/// guest parses.
///
/// Each mount reaches the guest as `source\ttarget\tflags`, and a volume with
/// driver options adds `\tkind\tdevice\tflags\tdata`. Targets come from the
/// image's `VOLUME` lines and volume options from its driver config, so a tab
/// (or a newline, or NUL) in one is an untrusted field separator: the fields
/// after it would be read as a mount type, device and flags instead.
fn wire_text(what: &str, s: &str) -> Result<(), Error> {
    let Some(b) = s.bytes().find(|b| matches!(b, b'\t' | b'\n' | b'\r' | 0)) else { return Ok(()) };
    let named = match b {
        b'\t' => "a tab",
        b'\n' => "a newline",
        b'\r' => "a carriage return",
        _ => "NUL",
    };
    Err(Error::BadRequest(format!("invalid {what} {s:?}: {named} is not allowed")))
}

/// A hostname as the guest writes it into `/etc/hostname` and `/etc/hosts`.
/// Docker takes nearly anything here (`my_app`, `-db`, `a..b`), and Compose
/// files rely on it, so only what would add a line or a field of its own is
/// refused: a newline, carriage return, tab, NUL or other control character.
fn valid_hostname(name: &str) -> bool {
    !name.is_empty() && !name.bytes().any(|b| b.is_ascii_control())
}

/// A `--add-host` name, one field of a hosts line. Docker takes any name
/// here too (`my_app.local`, even `a b`), so, as for a hostname, only a
/// control character, which would add a line or a field of its own, is refused.
fn valid_hosts_name(name: &str) -> bool {
    !name.is_empty() && !name.bytes().any(|b| b.is_ascii_control())
}

/// One `--volumes-from` entry, `container[:mode]`, as the container and
/// whether the mounts are made read-only. Docker's modes: `ro` or `rw`, with
/// `z`, `Z` or `nocopy` beside them.
fn parse_volumes_from(spec: &str) -> Result<(&str, bool), Error> {
    if spec.is_empty() {
        return Err(Error::BadRequest("volumes-from specification cannot be an empty string".into()));
    }
    let (name, mode) = spec.split_once(':').unwrap_or((spec, ""));
    let parts: Vec<&str> = mode.split(',').filter(|m| !m.is_empty()).collect();
    let rw_modes = parts.iter().filter(|m| matches!(**m, "ro" | "rw")).count();
    let both_z = parts.contains(&"z") && parts.contains(&"Z");
    if name.is_empty() || rw_modes > 1 || both_z || parts.iter().any(|m| !matches!(*m, "ro" | "rw" | "z" | "Z" | "nocopy")) || (!mode.is_empty() && parts.is_empty()) {
        return Err(Error::BadRequest(format!("invalid mode: {mode}")));
    }
    Ok((name, parts.contains(&"ro")))
}

/// The mounts `--volumes-from` takes from a container: its guest lines and
/// inspect entries (one per line), without tmpfs mounts, which Docker does
/// not share either. With `ro` each becomes read-only; otherwise each keeps
/// its own mode, so `:rw` does not make a read-only mount writable. Private
/// `:Z` relabelling (`relabel=Z`) is stripped so borrowing a mount does not
/// overwrite the donor container's private MCS label.
fn volumes_from_mounts(guest: &[String], info: &[Value], ro: bool) -> Vec<(String, Value)> {
    guest
        .iter()
        .zip(info)
        .filter(|(_, i)| i["Type"] != "tmpfs")
        .map(|(line, i)| {
            let mut i = i.clone();
            let has_private_relabel = line.split('\t').nth(2).is_some_and(|w| w.split(',').any(|f| f == "relabel=Z"));
            if !ro && !has_private_relabel {
                return (line.clone(), i);
            }
            // `source\ttarget\tflags[\t…]`: "ro" joins the flags.
            let mut fields: Vec<String> = line.split('\t').map(str::to_owned).collect();
            if fields.len() < 3 {
                fields.resize(3, String::new());
            }
            let mut flags: Vec<&str> = fields[2].split(',').filter(|f| !f.is_empty() && *f != "relabel=Z").collect();
            if ro && !flags.contains(&"ro") {
                flags.push("ro");
            }
            fields[2] = flags.join(",");
            if ro {
                i["RW"] = json!(false);
            }
            (fields.join("\t"), i)
        })
        .collect()
}

/// Prepares a host bind-mount source path before adding it to a container spec.
/// On Linux/WSL, `/etc/localtime` and `/etc/timezone` are never created as
/// directories: if missing (for `-v`) or an empty directory (left by an earlier
/// version before #938), they are created/repaired as valid timezone files.
fn prepare_bind_source(src: &str, here: &str, create_missing: bool) -> Result<(), Error> {
    let tz = std::env::var("TZ").ok();
    prepare_bind_source_at(std::path::Path::new("/"), src, here, create_missing, !cfg!(target_os = "macos"), tz.as_deref())
}

fn prepare_bind_source_at(
    root: &std::path::Path,
    src: &str,
    here: &str,
    create_missing: bool,
    linux_tz_guard: bool,
    tz_env: Option<&str>,
) -> Result<(), Error> {
    let norm = lexical_path(here);
    let p = if root == std::path::Path::new("/") {
        std::path::PathBuf::from(here)
    } else {
        root.join(norm.trim_start_matches('/'))
    };
    if linux_tz_guard && matches!(norm.as_str(), "/etc/localtime" | "/etc/timezone") {
        let heal = || match norm.as_str() {
            "/etc/localtime" => super::localtime::ensure_localtime_at(root, tz_env).map_err(Error::Io),
            _ => super::localtime::ensure_timezone_at(root, tz_env).map_err(Error::Io),
        };
        let is_dir = std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_dir());
        if is_dir {
            return heal();
        }
        if !super::localtime::is_valid_timezone_file_at(root, &p) {
            if !create_missing && !std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()) {
                return Err(Error::BadRequest(format!(
                    "invalid mount config for type \"bind\": bind source path does not exist: {src}"
                )));
            }
            return heal();
        }
        return Ok(());
    }
    if !p.exists() {
        if !create_missing {
            return Err(Error::BadRequest(format!("invalid mount config for type \"bind\": bind source path does not exist: {src}")));
        }
        super::binds::make_source(&p).map_err(|e| {
            if cfg!(target_os = "macos")
                && matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem)
                && (src == "/opt" || src.starts_with("/opt/") || src == "/usr/local" || src.starts_with("/usr/local/"))
            {
                Error::BadRequest(format!(
                    "cannot create bind source {src} on the Mac ({e}): create the folder on the Mac first"
                ))
            } else {
                Error::Io(e)
            }
        })?;
    }
    Ok(())
}

/// Makes a `-v` bind's source again when it has gone since the container was
/// created, as Docker does at every start: a folder under /run is not there
/// after a reboot, and a container with a restart policy must still come back.
/// A `--mount` bind's is refused instead, there as at create.
fn remake_bind_sources(guest: &[String], info: &[Value]) -> Result<(), Error> {
    for m in info.iter().filter(|m| m["Type"] == "bind") {
        let (Some(src), Some(dst)) = (m["Source"].as_str(), m["Destination"].as_str()) else { continue };
        let guest_src = guest.iter().find_map(|line| {
            let mut f = line.split('\t');
            let line_src = f.next()?;
            (f.next() == Some(dst) && f.next().is_some_and(|words| words.split(',').any(|w| w == "create"))).then_some(line_src)
        });
        let Some(guest_src) = guest_src else {
            continue;
        };
        // Pre-upgrade containers on macOS can still carry VM-local `/opt` or
        // `/usr/local` lines (without `/mnt/mac/`); let the guest make those
        // inside the VM instead of attempting `mkdir` on the Mac.
        if cfg!(target_os = "macos") && !guest_src.starts_with("/mnt/mac/") {
            continue;
        }
        // `None` is a path of the VM's own: the guest makes that one.
        let here = if cfg!(target_os = "macos") { mac_source(src)? } else { Some(src.to_owned()) };
        if let Some(here) = here {
            prepare_bind_source(src, &here, true)?;
        }
    }
    Ok(())
}

/// Validates `VolumeOptions.Subpath` against Go's `filepath.IsLocal` rules
/// plus separator and wire control-character guards:
/// - must be relative (no leading `/`)
/// - no Windows backslashes or NUL/tab/CR/LF control characters
/// - no `..` path traversal segment that escapes above the volume root
fn validate_volume_subpath(subpath: &str) -> Result<(), Error> {
    let bad = || {
        Error::BadRequest(format!(
            "invalid subpath {subpath:?}: subpath must be relative and within the volume"
        ))
    };
    if subpath.is_empty()
        || subpath.starts_with('/')
        || subpath.bytes().any(|b| matches!(b, b'\\' | b'\0' | b'\t' | b'\n' | b'\r'))
    {
        return Err(bad());
    }
    let mut depth = 0usize;
    for seg in subpath.split('/') {
        match seg {
            "" | "." => {}
            ".." => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return Err(bad()),
            },
            _ => depth += 1,
        }
    }
    Ok(())
}

/// `-v`, `--mount`, `--tmpfs`, `--volumes-from`, `-v /path` and the image's
/// VOLUME lines.
#[cfg(test)]
fn mounts(body: &Value, engine: &Engine, image: &kiri_image::Image) -> Result<Mounts, Error> {
    mounts_for(body, engine, Some(image), &super::caller::Caller::Host)
}

#[cfg(test)]
fn mounts_with_selinux(body: &Value, engine: &Engine, image: &kiri_image::Image, selinux_relabels: bool) -> Result<Mounts, Error> {
    mounts_for_selinux(body, engine, Some(image), &super::caller::Caller::Host, selinux_relabels)
}

/// [`mounts_for`] for a containerd task or a CRI container: no image, so
/// no VOLUME lines are made into volumes (its spec lists every mount it
/// wants), and from no WSL distro.
pub(super) fn spec_mounts(body: &Value, engine: &Engine) -> Result<Mounts, Error> {
    mounts_for(body, engine, None, &super::caller::Caller::Host)
}

/// `image` None: its VOLUME lines are not made into volumes.
fn mounts_for(body: &Value, engine: &Engine, image: Option<&kiri_image::Image>, caller: &super::caller::Caller) -> Result<Mounts, Error> {
    let host = &body["HostConfig"];
    let security_opt = strings(&host["SecurityOpt"]).unwrap_or_default();
    let unconfined_by_mode = host["Privileged"].as_bool().unwrap_or(false)
        || host["IpcMode"].as_str() == Some("host")
        || host["PidMode"].as_str() == Some("host");
    let selinux_relabels = super::selinux::host_relabels(&security_opt, unconfined_by_mode);
    mounts_for_selinux(body, engine, image, caller, selinux_relabels)
}

fn mounts_for_selinux(
    body: &Value,
    engine: &Engine,
    image: Option<&kiri_image::Image>,
    caller: &super::caller::Caller,
    selinux_relabels: bool,
) -> Result<Mounts, Error> {
    let wsl_distro = caller.wsl_distro();
    let host = &body["HostConfig"];
    let mounts = host["Mounts"].as_array().into_iter().flatten();
    // Validate `VolumeOptions.Subpath` across all mounts before creating or
    // ensuring any volumes or bind directories.
    for m in mounts.clone() {
        let kind = m["Type"].as_str().unwrap_or("bind");
        let subpath = m["VolumeOptions"]["Subpath"].as_str().unwrap_or_default();
        if !subpath.is_empty() {
            if kind != "volume" {
                return Err(Error::BadRequest(
                    "invalid mount config: VolumeOptions.Subpath is only valid for volume mounts".into(),
                ));
            }
            if m["Source"].as_str().unwrap_or_default().is_empty() {
                return Err(Error::BadRequest(
                    "invalid mount config for type \"volume\": must not set Subpath when using anonymous volumes".into(),
                ));
            }
            validate_volume_subpath(subpath)?;
        }
    }
    let mut out = Mounts { guest: Vec::new(), info: Vec::new(), volumes: Vec::new(), anon: Vec::new() };
    // From the docker CLI on Windows (into WSL), `C:\src:/app` and the like,
    // or from an integrated WSL distro (`wsl_distro`).
    let wsl = super::binds::wsl();
    let windows_compose = is_windows_compose(caller, &body["Labels"]);
    let check_target = |t: &str| -> Result<(), Error> {
        if !t.starts_with('/') {
            return Err(Error::BadRequest(format!("invalid mount target {t}: must be an absolute path")));
        }
        wire_text("mount target", t)?;
        Ok(())
    };
    // One entry: kind is "bind" | "volume" | "tmpfs"; for binds `create_missing`
    // says whether a missing source directory is made (-v) or an error (--mount).
    let add = |kind: &str, src: &str, dst: &str, ro: bool, extra: &str, mode: &str, subpath: &str, create_missing: bool, out: &mut Mounts| -> Result<(), Error> {
        check_target(dst)?;
        // A source and a target are joined with tabs for the guest; so are
        // tmpfs options. Reject a separator or NUL inside any of them.
        wire_text("mount source", src)?;
        wire_text("tmpfs option", extra)?;
        // `/mnt/mac` is the guest's view of the Mac's folders, not a path on
        // the Mac: a bind of it would hand the container the share itself.
        if guest_share_path(src, MAC_ROOT) {
            return Err(Error::BadRequest(format!(
                "invalid mount source {src}: {MAC_ROOT} exists only inside the VM; name the Mac's own path, such as /Users/…"
            )));
        }
        let flag = |more: &str| {
            let mut f: Vec<&str> = more.split(',').filter(|x| !x.is_empty()).collect();
            if ro {
                f.push("ro");
            }
            f.join(",")
        };
        let relabel = extra.split(',').find(|x| matches!(*x, "relabel=z" | "relabel=Z")).unwrap_or("");
        let prop = extra
            .split(',')
            .find(|x| matches!(*x, "rprivate" | "private" | "rslave" | "slave" | "rshared" | "shared"))
            .unwrap_or("");
        let rro = ro && extra.split(',').any(|x| x == "rro");
        let nro = ro && !rro && extra.split(',').any(|x| x == "nro");
        let idmap = extra.split(',').any(|x| x == "idmap");
        let info_prop = if prop.is_empty() { "rprivate" } else { prop };
        let bind_extra = |create: bool| -> String {
            let mut parts = Vec::new();
            if create {
                parts.push("create");
            }
            if !relabel.is_empty() {
                parts.push(relabel);
            }
            if !prop.is_empty() && prop != "rprivate" {
                parts.push(prop);
            }
            if rro {
                parts.push("rro");
            } else if nro {
                parts.push("nro");
            }
            if idmap {
                parts.push("idmap");
            }
            parts.join(",")
        };
        // The engine's own socket (Testcontainers' Ryuk, CI runners): the VM's
        // relay to this daemon on a Mac, or Kiri's socket on a Linux host.
        let engine_sock = if kind == "bind" {
            super::binds::engine_socket_for_container(src, wsl_distro, is_ryuk_container(body))
        } else {
            None
        };
        let ssh_sock = if kind == "bind" && engine_sock.is_none() {
            ssh_agent_bind_for(src, cfg!(target_os = "macos"))
        } else {
            None
        };
        match kind {
            "bind" if engine_sock.is_some() => {
                out.guest.push(format!("{}\t{dst}\t{}", engine_sock.as_deref().unwrap_or_default(), flag("")));
                out.info.push(json!({"Type": "bind", "Source": src, "Destination": dst, "Mode": mode, "RW": !ro, "Propagation": "rprivate"}));
                // A containerd client in here reads its snapshots' rootfs
                // views (users and groups for its specs) at the path the
                // daemon gives, which is the host's: so that path, read-only.
                if super::binds::is_containerd_socket(src) {
                    let views = super::containerd::snapshots::view_root();
                    let v = views.to_string_lossy();
                    if std::fs::create_dir_all(&views).is_ok() && !out.guest.iter().any(|g| g.split('\t').nth(1) == Some(&*v)) {
                        out.guest.push(format!("{MAC_ROOT}{v}\t{v}\tro"));
                    }
                }
            }
            "bind" if ssh_sock.is_some() => {
                if let Some(SshAgentBind::MacHost(Some(ref host_path))) = ssh_sock
                    && *caller == super::caller::Caller::Host
                {
                    super::ports::set_preferred_ssh_auth_sock(host_path);
                }
                out.guest.push(format!("{}\t{dst}\t{}", ssh_agent_source(), flag("")));
                out.info.push(json!({"Type": "bind", "Source": src, "Destination": dst, "Mode": mode, "RW": !ro, "Propagation": "rprivate"}));
            }
            "bind" => {
                if !src.starts_with('/') {
                    return Err(Error::BadRequest(format!("invalid mount source {src}: must be an absolute path")));
                }
                if !relabel.is_empty() && selinux_relabels {
                    super::selinux::check_relabel_source(src, std::path::Path::new("/")).map_err(Error::BadRequest)?;
                }
                if super::gpu::is_reserved_gpu_sock_path(&lexical_path(src), cfg!(target_os = "macos")) {
                    return Err(Error::BadRequest(format!(
                        "mount source {src}: reserved for Kiri --gpus containers"
                    )));
                }
                // Where the source is on this machine: itself, or on a Mac
                // the path it leads to (a file Kiri keeps for /etc/passwd).
                let here = if cfg!(target_os = "macos") { mac_source(src)? } else { Some(src.to_owned()) };
                let Some(here) = here else {
                    // The guest makes a missing source itself, as Docker does on Linux.
                    let base_flags = bind_extra(create_missing);
                    out.guest.push(format!("{src}\t{dst}\t{}", flag(&base_flags)));
                    out.info.push(json!({"Type": "bind", "Source": src, "Destination": dst, "Mode": mode, "RW": !ro, "Propagation": info_prop}));
                    return Ok(());
                };
                if !relabel.is_empty() && selinux_relabels && here != src {
                    super::selinux::check_relabel_source(&here, std::path::Path::new("/")).map_err(Error::BadRequest)?;
                }
                prepare_bind_source(src, &here, create_missing)?;
                // After a missing source was made, so its links are followed too.
                // `create` stays with the line: a source gone by a later start
                // is made again then (see `remake_bind_sources`).
                let base_flags = bind_extra(create_missing);
                out.guest.push(format!("{}\t{dst}\t{}", guest_bind_source(src)?, flag(&base_flags)));
                out.info.push(json!({"Type": "bind", "Source": src, "Destination": dst, "Mode": mode, "RW": !ro, "Propagation": info_prop}));
            }
            "volume" => {
                let (name, anonymous) = if src.is_empty() { (super::engine::random_hex(32), true) } else { (src.to_owned(), false) };
                if !subpath.is_empty() {
                    if anonymous {
                        return Err(Error::BadRequest(
                            "invalid mount config for type \"volume\": must not set Subpath when using anonymous volumes".into(),
                        ));
                    }
                    validate_volume_subpath(subpath)?;
                }
                let v = engine.volume_ensure(&name, json!({}), anonymous)?;
                // `type`, `device` and `o` reach the guest in the same
                // tab-separated line, so neither may carry a separator.
                for (k, val) in &v.options {
                    wire_text(&format!("volume option {k}"), val)?;
                }
                // The guest mounts a volume's device as root, so the share
                // must not be reachable this way either: not as a virtiofs
                // tag, and not as a bind of /mnt/mac.
                let vol_distro = v.wsl_distro.as_deref().or(wsl_distro);
                validate_volume_options(&v.options, wsl, vol_distro, windows_compose)?;
                let (opt_flags, _) = super::volumes::mount_options(v.options.get("o").map_or("", String::as_str));
                let bind_guest_dev = if opt_flags & 4096 != 0 {
                    let raw_dev = v.options.get("device").map_or("", String::as_str);
                    let translated = volume_bind_source(raw_dev, wsl, vol_distro, windows_compose)?;
                    Some(guest_bind_source(&translated)?)
                } else {
                    None
                };
                let path = super::volumes::guest_path(&name);
                // When mounting a subpath, never auto-copy the container target's
                // image contents into the volume root.
                let has_nocopy = extra.split(',').any(|x| x == "nocopy");
                let mut copy = if has_nocopy || !subpath.is_empty() { "create".to_owned() } else { "create,copyup".to_owned() };
                if !relabel.is_empty() {
                    copy.push(',');
                    copy.push_str(relabel);
                }
                // A volume with driver options (`type=nfs`, `o=bind` …) is
                // mounted at its path by the guest at start, then bound in.
                let vol = super::volumes::guest_mount_fields(
                    &v.options,
                    |_| bind_guest_dev.clone().unwrap_or_default(),
                    resolve_server,
                );
                let sub_field = if subpath.is_empty() { String::new() } else { format!("\tsubpath={subpath}") };
                out.guest.push(format!("{path}\t{dst}\t{}{vol}{sub_field}", flag(&copy)));
                let mut info = json!({"Type": "volume", "Name": name, "Source": path, "Destination": dst, "Driver": "local", "Mode": "z", "RW": !ro, "Propagation": ""});
                if !subpath.is_empty() {
                    info["Subpath"] = json!(subpath);
                }
                out.info.push(info);
                if anonymous {
                    out.anon.push(name);
                } else if !out.volumes.iter().any(|x| x == &name) {
                    out.volumes.push(name);
                }
            }
            "tmpfs" => {
                // Docker's tmpfs defaults; the options given come after, so
                // `exec` or `suid` there wins.
                out.guest.push(format!("tmpfs\t{dst}\t{}", flag(&format!("tmpfs,noexec,nosuid,nodev,{extra}"))));
                out.info.push(json!({"Type": "tmpfs", "Source": "", "Destination": dst, "Mode": "", "RW": !ro, "Propagation": ""}));
            }
            other => return Err(Error::BadRequest(format!("Kiri does not support {other} mounts"))),
        }
        Ok(())
    };
    for b in strings(&host["Binds"]).unwrap_or_default() {
        let (src, dst, opts) = super::binds::split_for(&b, wsl, wsl_distro, windows_compose)?;
        let (src, dst, opts) = (src.as_str(), dst.as_str(), opts.as_str());
        let has_z = opts.split(',').any(|o| o == "z");
        let has_big_z = opts.split(',').any(|o| o == "Z");
        if has_z && has_big_z {
            return Err(Error::BadRequest(format!("invalid mode: {opts}")));
        }
        let ro = opts.split(',').any(|o| o == "ro");
        let kind = if src.starts_with('/') { "bind" } else { "volume" };
        let mut extra_parts = Vec::new();
        if opts.split(',').any(|o| o == "nocopy") {
            extra_parts.push("nocopy");
        }
        if has_z {
            extra_parts.push("relabel=z");
        } else if has_big_z {
            extra_parts.push("relabel=Z");
        }
        let extra = extra_parts.join(",");
        add(kind, src, dst, ro, &extra, opts, "", true, &mut out)?;
    }
    for m in mounts {
        let kind = m["Type"].as_str().unwrap_or("bind");
        let src = m["Source"].as_str().unwrap_or("");
        let src = if kind == "bind" {
            super::binds::mount_source(src, wsl, wsl_distro, windows_compose)?
        } else {
            src.to_owned()
        };
        let src = src.as_str();
        let dst = m["Target"].as_str().unwrap_or("");
        let ro = m["ReadOnly"].as_bool().unwrap_or(false);
        let subpath = if kind == "volume" {
            m["VolumeOptions"]["Subpath"].as_str().unwrap_or("")
        } else {
            ""
        };
        let extra = match kind {
            "bind" => {
                let mut parts: Vec<&str> = Vec::new();
                match m["BindOptions"]["Propagation"].as_str().unwrap_or("") {
                    "" => {}
                    p @ ("rprivate" | "private" | "rslave" | "slave" | "rshared" | "shared") => parts.push(p),
                    other => {
                        return Err(Error::BadRequest(format!(
                            "invalid mount config for type \"bind\": invalid propagation mode {other:?}"
                        )));
                    }
                }
                if ro && m["BindOptions"]["ReadOnlyForceRecursive"].as_bool() == Some(true) {
                    parts.push("rro");
                } else if ro && m["BindOptions"]["ReadOnlyNonRecursive"].as_bool() == Some(true) {
                    parts.push("nro");
                }
                if m["BindOptions"]["IdMap"].as_bool() == Some(true) {
                    parts.push("idmap");
                }
                match m["BindOptions"]["SELinuxRelabel"].as_str().unwrap_or("") {
                    "" => {}
                    "z" => parts.push("relabel=z"),
                    "Z" => parts.push("relabel=Z"),
                    other => {
                        return Err(Error::BadRequest(format!(
                            "invalid mount config for type \"bind\": invalid SELinux relabel mode {other:?}"
                        )));
                    }
                }
                parts.join(",")
            }
            "volume" if m["VolumeOptions"]["NoCopy"].as_bool() == Some(true) => "nocopy".to_owned(),
            "tmpfs" => {
                let mut o = Vec::new();
                if let Some(size) = m["TmpfsOptions"]["SizeBytes"].as_u64() {
                    o.push(format!("size={size}"));
                }
                if let Some(mode) = m["TmpfsOptions"]["Mode"].as_u64() {
                    o.push(format!("mode={mode:o}"));
                }
                // API 1.46+: `[["exec"], ["nr_inodes", "1000"]]`.
                for kv in m["TmpfsOptions"]["Options"].as_array().into_iter().flatten() {
                    let kv: Vec<&str> = kv.as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                    if !kv.is_empty() {
                        o.push(kv.join("="));
                    }
                }
                o.join(",")
            }
            _ => String::new(),
        };
        // `--mount type=volume,volume-opt=…` creates the volume with those
        // options when it does not exist yet, as Docker does.
        let driver_opts = &m["VolumeOptions"]["DriverConfig"];
        if kind == "volume" && !src.is_empty() && engine.volume_get(src).is_none() && !driver_opts.is_null() {
            match driver_opts["Name"].as_str().unwrap_or("") {
                "" | "local" => {}
                d => return Err(Error::BadRequest(format!("Kiri supports only local volumes, not {d}"))),
            }
            let options = super::volumes::local_options(&driver_opts["Options"]).map_err(Error::BadRequest)?;
            validate_volume_options(&options, wsl, wsl_distro, windows_compose)?;
            engine.volume_ensure_with_distro(src, m["VolumeOptions"]["Labels"].clone(), options, wsl_distro.map(str::to_owned))?;
        }
        add(kind, src, dst, ro, &extra, "", subpath, false, &mut out)?;
    }
    if let Some(map) = host["Tmpfs"].as_object() {
        for (dst, opts) in map {
            // `--tmpfs /x:noexec,size=64m`: flags and options alike.
            let opts = opts.as_str().unwrap_or("").split(',').filter(|o| !o.is_empty() && *o != "tmpfs").collect::<Vec<_>>().join(",");
            add("tmpfs", "", dst, false, &opts, "", "", false, &mut out)?;
        }
    }
    // `--volumes-from other[:ro]`: every volume and bind of the other
    // container (running or not) at the same path. A mount given here at
    // the same path wins, as in Docker.
    let mut borrowed_guest = Vec::new();
    let mut borrowed_info = Vec::new();
    for spec in strings(&host["VolumesFrom"]).unwrap_or_default() {
        let (name, ro) = parse_volumes_from(&spec)?;
        let id = engine.resolve(name).map_err(|e| missing_container(e, ""))?;
        let (guest, info) = engine.with(&id, |c| (c.spec.mounts.clone(), c.spec.mount_info.clone()))?;
        for (line, i) in volumes_from_mounts(&guest, &info, ro) {
            let dst = i["Destination"].as_str().unwrap_or_default().trim_end_matches('/').to_owned();
            if out.info.iter().chain(borrowed_info.iter()).any(|m| m["Destination"].as_str().map(|d| d.trim_end_matches('/')) == Some(dst.as_str())) {
                continue;
            }
            if selinux_relabels
                && i["Type"] == "bind"
                && line.split('\t').nth(2).is_some_and(|w| w.split(',').any(|f| matches!(f, "relabel=z" | "relabel=Z")))
                && let Some(bsrc) = i["Source"].as_str()
            {
                super::selinux::check_relabel_source(bsrc, std::path::Path::new("/")).map_err(Error::BadRequest)?;
            }
            borrowed_guest.push(line);
            borrowed_info.push(i);
        }
    }
    if !borrowed_guest.is_empty() {
        // Validate borrowed donor mount lines at create time as well as start
        // time so poisoned donor specs cannot be persisted into new containers.
        let validated = revalidate_and_refresh_mounts(engine, &borrowed_guest, &borrowed_info, selinux_relabels, false)?;
        for (line, i) in validated.into_iter().zip(borrowed_info.into_iter()) {
            // The volume is the other container's too: kept, never taken
            // with this one on `--rm`.
            if let Some(v) = i["Name"].as_str().filter(|_| i["Type"] == "volume")
                && !out.volumes.iter().any(|x| x == v)
            {
                out.volumes.push(v.to_owned());
            }
            out.guest.push(line);
            out.info.push(i);
        }
    }
    // `-v /path` (no source) arrives in `Volumes`; the image's VOLUME lines
    // are in its config. Each becomes an anonymous volume, unless something
    // else is already mounted there.
    let mut anonymous: Vec<String> = body["Volumes"].as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
    if let Some(Ok(bytes)) = image.map(|i| engine.store.read_config(&i.config_digest)) {
        if let Ok(cfg) = serde_json::from_slice::<Value>(&bytes) {
            if let Some(m) = cfg["config"]["Volumes"].as_object() {
                anonymous.extend(m.keys().cloned());
            }
        }
    }
    for dst in anonymous {
        let taken = out.info.iter().any(|i| i["Destination"].as_str().map(|d| d.trim_end_matches('/')) == Some(dst.trim_end_matches('/')));
        if !taken {
            add("volume", "", &dst, false, "", "", "", false, &mut out)?;
        }
    }
    Ok(out)
}

/// What inspect gives back of a create's mounts: HostConfig's `Binds`,
/// `Mounts` and `Tmpfs` as they came, and `Volumes` (`-v /path`) with the
/// image's VOLUME lines, as Docker's Config has them. Tools that recreate a
/// container from its inspect (Watchtower, Portainer, Arcane) copy these (#610).
fn mount_request(body: &Value, image_cfg: &Value) -> Value {
    let host = &body["HostConfig"];
    let mut volumes = serde_json::Map::new();
    for given in [&body["Volumes"], &image_cfg["config"]["Volumes"]] {
        for path in given.as_object().into_iter().flat_map(|m| m.keys()) {
            volumes.entry(path.clone()).or_insert_with(|| json!({}));
        }
    }
    json!({
        "Binds": host["Binds"],
        "Mounts": host["Mounts"],
        "Tmpfs": host["Tmpfs"],
        "Volumes": if volumes.is_empty() { Value::Null } else { Value::Object(volumes) },
    })
}

/// [`mount_request`] for inspect. A container saved before it was kept has
/// only Docker's `Mounts` entries, so they are made from those: a bind or a
/// named volume as a `Binds` line, a tmpfs in `Tmpfs` (or `Mounts` when
/// read-only), an anonymous volume in `Volumes` (or `Mounts` when read-only),
/// never leaking generated anonymous volume IDs or internal paths.
fn inspect_mounts(spec: &Spec, is_anon_volume: impl Fn(&str) -> bool) -> Value {
    if !spec.mount_request.is_null() {
        return spec.mount_request.clone();
    }
    let (mut binds, mut mounts, mut tmpfs, mut volumes) = (Vec::new(), Vec::new(), serde_json::Map::new(), serde_json::Map::new());
    let mut seen = std::collections::HashSet::new();
    for m in &spec.mount_info {
        let dst = m["Destination"].as_str().unwrap_or_default();
        if dst.is_empty() || !seen.insert(dst.trim_end_matches('/').to_owned()) {
            continue;
        }
        let rw = m["RW"] != false;
        let ro = if rw { "" } else { ":ro" };
        match (m["Type"].as_str(), m["Name"].as_str()) {
            (Some("bind"), _) => {
                let src = m["Source"].as_str().unwrap_or_default();
                if !src.is_empty() {
                    binds.push(format!("{src}:{dst}{ro}"));
                }
            }
            (Some("volume"), Some(name)) if spec.anon_volumes.iter().any(|a| a == name) || is_anon_volume(name) => {
                if rw {
                    volumes.insert(dst.to_owned(), json!({}));
                } else {
                    mounts.push(json!({"Type": "volume", "Target": dst, "ReadOnly": true}));
                }
            }
            (Some("volume"), Some(name)) if !name.is_empty() => {
                if let Some(subpath) = m["Subpath"].as_str().filter(|s| !s.is_empty()) {
                    mounts.push(json!({"Type": "volume", "Source": name, "Target": dst, "ReadOnly": !rw, "VolumeOptions": {"Subpath": subpath}}));
                } else {
                    binds.push(format!("{name}:{dst}{ro}"));
                }
            }
            (Some("tmpfs"), _) => {
                if rw {
                    tmpfs.insert(dst.to_owned(), json!(""));
                } else {
                    mounts.push(json!({"Type": "tmpfs", "Target": dst, "ReadOnly": true}));
                }
            }
            _ => {}
        }
    }
    let or_null = |v: Value, empty: bool| if empty { Value::Null } else { v };
    json!({
        "Binds": or_null(json!(binds), binds.is_empty()),
        "Mounts": or_null(json!(mounts), mounts.is_empty()),
        "Tmpfs": or_null(json!(tmpfs), tmpfs.is_empty()),
        "Volumes": or_null(json!(volumes), volumes.is_empty()),
    })
}

fn volume_json(v: &super::volumes::Volume) -> Value {
    json!({
        "Name": v.name,
        "Driver": "local",
        "Mountpoint": super::volumes::guest_path(&v.name),
        "CreatedAt": time::rfc3339(std::time::UNIX_EPOCH + Duration::from_nanos(v.created_ns)),
        "Labels": if v.labels.is_object() { v.labels.clone() } else { json!({}) },
        "Scope": "local",
        "Options": v.options,
    })
}

fn volume_create(req: &Request, engine: &Engine, caller: &super::caller::Caller) -> Result<Value, Error> {
    let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
    match body["Driver"].as_str().unwrap_or("local") {
        "" | "local" => {}
        d => return Err(Error::BadRequest(format!("Kiri supports only local volumes, not {d}"))),
    }
    let name = match body["Name"].as_str().unwrap_or("") {
        "" => super::engine::random_hex(32),
        n => n.to_owned(),
    };
    let options = super::volumes::local_options(&body["DriverOpts"]).map_err(Error::BadRequest)?;
    let wsl_distro = caller.wsl_distro();
    let windows_compose = is_windows_compose(caller, &body["Labels"]);
    validate_volume_options(&options, super::binds::wsl(), wsl_distro, windows_compose)?;
    let v = engine.volume_ensure_with_distro(&name, body["Labels"].clone(), options, wsl_distro.map(str::to_owned))?;
    Ok(volume_json(&v))
}

/// Docker's default prune: anonymous volumes no container uses.
/// `all=true` takes named ones too.
fn volume_prune(req: &Request, engine: &Engine) -> Result<Value, Error> {
    // While the container list may be missing containers, "unused" can't
    // be told; say so rather than quietly pruning less.
    if let Some(why) = engine.refusal("Volumes were not pruned, because the container list may be missing containers that use them") {
        return Err(Error::Conflict(why));
    }
    let f = filters(req, &["label", "label!", "all"])?;
    // `all` as Docker's withPrune reads it (strconv.ParseBool, one value).
    let all = match f.values("all") {
        None => false,
        Some([v]) => match v.as_str() {
            "1" | "t" | "T" | "TRUE" | "true" | "True" => true,
            "0" | "f" | "F" | "FALSE" | "false" | "False" => false,
            _ => return Err(Error::BadRequest(format!("invalid filter 'all': strconv.ParseBool: parsing {v:?}: invalid syntax"))),
        },
        Some(v) => return Err(Error::BadRequest(format!("invalid filter 'all=[{}]': only one value is expected", v.join(" ")))),
    };
    // Docker never prunes a volume made with driver options (a bind or
    // tmpfs `--opt`): its prune takes only those with none.
    let unused: Vec<String> = engine
        .volume_list()
        .into_iter()
        .filter(|v| (all || v.anonymous) && v.options.is_empty() && f.labels(&v.labels) && engine.volume_users(&v.name).is_empty())
        .map(|v| v.name)
        .collect();
    let mut deleted = Vec::new();
    for n in unused {
        if engine.volume_remove(&n, false).is_ok() {
            deleted.push(n);
        }
    }
    Ok(json!({"VolumesDeleted": deleted, "SpaceReclaimed": 0}))
}

fn volumes(req: &Request, engine: &Engine) -> Result<Value, Error> {
    let f = filters(req, &["name", "label", "label!", "dangling", "driver"])?;
    let dangling = f.bool("dangling").map_err(Error::BadRequest)?;
    let list: Vec<Value> = engine
        .volume_list()
        .iter()
        .filter(|v| {
            f.stored_name(&v.name)
                && f.labels(&v.labels)
                && f.any("driver", |d| d == "local")
                && dangling.is_none_or(|d| d == engine.volume_users(&v.name).is_empty())
        })
        .map(volume_json)
        .collect();
    Ok(json!({"Volumes": list, "Warnings": []}))
}

/// The image's and create request's ExposedPorts keys; a bare port means TCP.
fn exposed_ports(body: &Value, image_cfg: &Value) -> Vec<String> {
    let mut ports = Vec::new();
    for map in [body["ExposedPorts"].as_object(), image_cfg["config"]["ExposedPorts"].as_object()].into_iter().flatten() {
        for key in map.keys() {
            if let Some(norm) = super::engine::normalize_exposed_key(key) {
                ports.push(norm);
            }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// What is published right now: Docker's `Ports` list for `ps`.
fn ports_list(c: &Container) -> Value {
    let Some(fw) = &c.forwards else { return json!([]) };
    Value::Array(
        fw.bound
            .iter()
            .map(|(b, ip, port)| json!({"IP": ip, "PrivatePort": b.container_port, "PublicPort": port, "Type": b.proto}))
            .collect(),
    )
}

/// What `-p` asked for, as Docker's inspect keeps it in HostConfig: the
/// container port and protocol, each with the host address and port given
/// (an empty HostPort for "any free port"). Empty, not null, with none.
fn inspect_bindings(ports: &[super::ports::Binding]) -> Value {
    let mut m = serde_json::Map::new();
    for b in ports {
        let entry = m.entry(format!("{}/{}", b.container_port, b.proto)).or_insert_with(|| json!([]));
        if let Some(a) = entry.as_array_mut() {
            a.push(json!({"HostIp": b.host_ip, "HostPort": if b.host_port == 0 { String::new() } else { b.host_port.to_string() }}));
        }
    }
    Value::Object(m)
}

/// Returns `Config.Labels` for container inspect. Strips any historical
/// `kiri.io_uring` label when `spec.allow_io_uring` is false so an
/// inspect-and-recreate cycle on a pre-upgrade container cannot promote an
/// untrusted image label into an explicit `io_uring` opt-in (#1238).
fn inspected_labels(spec: &super::engine::Spec) -> Value {
    let mut map = match &spec.labels {
        Value::Object(m) => m.clone(),
        _ => return json!({}),
    };
    if !spec.allow_io_uring {
        map.retain(|k, _| !k.eq_ignore_ascii_case("kiri.io_uring"));
    }
    Value::Object(map)
}

/// Config.ExposedPorts: the image's and `--expose`'s ports, and every
/// published one, as Docker lists them (`"80/tcp": {}`); null with none,
/// as Docker leaves it out.
fn inspect_exposed(ports: &[super::ports::Binding], exposed: &[String]) -> Value {
    let mut m = serde_json::Map::new();
    for b in ports {
        m.insert(format!("{}/{}", b.container_port, b.proto), json!({}));
    }
    for key in exposed {
        m.entry(key.clone()).or_insert_with(|| json!({}));
    }
    if m.is_empty() { Value::Null } else { Value::Object(m) }
}

/// Docker's `NetworkSettings.Ports` map for inspect and `docker port`.
fn ports_map(c: &Container) -> Value {
    let bound: &[(super::ports::Binding, String, u16)] = c.forwards.as_ref().map_or(&[], |fw| &fw.bound);
    // Docker lists the exposed ports only while the container has its own
    // network endpoint: running, and not on host, none or another's network.
    let mode = c.spec.network_mode.as_str();
    let endpoint = c.status == Status::Running && mode != "host" && mode != "none" && !mode.starts_with("container:");
    ports_map_of(bound, if endpoint { Some((&c.spec.ports, &c.spec.exposed)) } else { None })
}

/// The published ports with their host addresses, then (when `exposed` is
/// given) every exposed or `-p` port that has none as a key with a null value
/// (`"80/tcp": null`), as Docker shows them. Traefik's docker provider picks
/// a container's port from these keys alone.
fn ports_map_of(bound: &[(super::ports::Binding, String, u16)], exposed: Option<(&[super::ports::Binding], &[String])>) -> Value {
    let mut m = serde_json::Map::new();
    for (b, ip, port) in bound {
        let key = format!("{}/{}", b.container_port, b.proto);
        let entry = m.entry(key).or_insert_with(|| json!([]));
        if let Some(a) = entry.as_array_mut() {
            a.push(json!({"HostIp": ip, "HostPort": port.to_string()}));
        }
    }
    if let Some((asked, exposed)) = exposed {
        for b in asked {
            m.entry(format!("{}/{}", b.container_port, b.proto)).or_insert(Value::Null);
        }
        for key in exposed {
            m.entry(key.clone()).or_insert(Value::Null);
        }
    }
    Value::Object(m)
}

/// `[rows, cols]`, as Docker sends `ConsoleSize`; zeros mean unknown.
fn console_size(v: &Value) -> Option<(u16, u16)> {
    let a = v.as_array()?;
    let (h, w) = (a.first()?.as_u64()? as u16, a.get(1)?.as_u64()? as u16);
    (h > 0 && w > 0).then_some((h, w))
}

/// A create's Entrypoint and Cmd with the image's, by Docker's rules: a
/// non-empty Entrypoint drops the image's Cmd; otherwise an empty or missing
/// Cmd takes the image's (Testcontainers sends `"Cmd": []`), and a missing
/// Entrypoint the image's (`[]` clears it). `--entrypoint=` and
/// `--entrypoint ""` reach here as `[""]`: Docker counts that as given, so the
/// image's Cmd is dropped, then clears it, so only the request's Cmd runs, and
/// with none there is nothing to run. Kept as `[""]`, the empty name was looked
/// up on PATH and came back as the first PATH directory. An image built with
/// `ENTRYPOINT [""]` holds `[""]` too: Docker clears it after taking the
/// image's, so the Cmd runs alone.
fn command(entry: Option<Vec<String>>, cmd: Option<Vec<String>>, image_entry: &[String], image_cmd: &[String]) -> Result<(Vec<String>, Vec<String>), Error> {
    let mut cmd = cmd.unwrap_or_default();
    let entry = match entry {
        Some(e) if !e.is_empty() => e,
        e => {
            if cmd.is_empty() {
                cmd = image_cmd.to_vec();
            }
            e.unwrap_or_else(|| image_entry.to_vec())
        }
    };
    if entry != [""] {
        return Ok((entry, cmd));
    }
    if cmd.is_empty() {
        return Err(Error::BadRequest("no command specified".into()));
    }
    Ok((vec![], cmd))
}

/// The primary network when NetworkMode is empty, `default` or `bridge`: the first
/// resolved endpoint's name, unless bridge is listed. No match keeps bridge.
/// Unknown endpoints are left for create to reject. `keys` come from the
/// request's JSON map, so they are sorted and "first" is the same every time.
/// `resolve` gives a key's network name and whether it is internal. Only the
/// primary network gets the default route, so a network that reaches outside
/// is preferred, as Docker picks its gateway: an internal one is primary only
/// when every listed network is internal.
fn endpoints_primary<'a>(keys: impl Iterator<Item = &'a str>, resolve: impl Fn(&str) -> Option<(String, bool)>) -> Option<String> {
    let (mut outside, mut internal) = (None, None);
    for (name, is_internal) in keys.filter(|key| !key.starts_with("container:")).filter_map(resolve) {
        if name == "bridge" {
            return None;
        }
        let slot = if is_internal { &mut internal } else { &mut outside };
        if slot.is_none() {
            *slot = Some(name);
        }
    }
    outside.or(internal)
}

fn strings(v: &Value) -> Option<Vec<String>> {
    match v {
        Value::Array(a) => Some(a.iter().filter_map(|s| s.as_str().map(str::to_owned)).collect()),
        Value::String(s) => Some(vec![s.clone()]),
        _ => None,
    }
}

/// cgroup limits from a HostConfig (create) or an update body, on top of `base`.
/// Capability names as Docker writes them (`NET_ADMIN`, `CAP_NET_ADMIN`, `ALL`).
pub(super) const CAPS: [&str; 41] = [
    "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP", "LINUX_IMMUTABLE",
    "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER", "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT",
    "SYS_PTRACE", "SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE",
    "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ",
    "PERFMON", "BPF", "CHECKPOINT_RESTORE",
];

/// Docker's default set: what a container keeps without `--cap-add`.
const DEFAULT_CAPS: [&str; 14] =
    ["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP", "NET_BIND_SERVICE", "NET_RAW", "SYS_CHROOT", "MKNOD", "AUDIT_WRITE", "SETFCAP"];

/// The capabilities a container keeps, one bit each: `caps` as stored (0 is
/// Docker's default set).
pub(super) fn effective_caps(caps: u64) -> u64 {
    if caps != 0 {
        return caps;
    }
    DEFAULT_CAPS.iter().filter_map(|d| CAPS.iter().position(|c| c == d)).fold(0, |m, i| m | 1u64 << i)
}

/// Docker's default capability set as a mask (`caps` 0 means it).
pub(super) fn default_caps_mask() -> u64 {
    effective_caps(0)
}

/// The capabilities a profile's `includes`/`excludes` see: all of them for a
/// privileged container, as in moby.
pub(super) fn profile_caps(caps: u64, privileged: bool) -> u64 {
    if privileged { (1u64 << CAPS.len()) - 1 } else { effective_caps(caps) }
}

/// `--cap-add`/`--cap-drop` as a mask; 0 when they change nothing.
fn caps_from(host: &Value) -> Result<u64, Error> {
    let add = strings(&host["CapAdd"]).unwrap_or_default();
    let drop = strings(&host["CapDrop"]).unwrap_or_default();
    if add.is_empty() && drop.is_empty() {
        return Ok(0);
    }
    let bit = |name: &str| -> Result<u64, Error> {
        let n = name.trim().to_ascii_uppercase();
        let n = n.strip_prefix("CAP_").unwrap_or(&n);
        if n == "ALL" {
            return Ok((1u64 << CAPS.len()) - 1);
        }
        CAPS.iter().position(|c| *c == n).map(|i| 1u64 << i).ok_or_else(|| Error::BadRequest(format!("unknown capability: {name:?}")))
    };
    let mut mask = DEFAULT_CAPS.iter().map(|c| bit(c)).sum::<Result<u64, Error>>()?;
    for d in &drop {
        mask &= !bit(d)?;
    }
    for a in &add {
        mask |= bit(a)?;
    }
    // Dropping everything still has to be told apart from "default".
    Ok(if mask == 0 { 1u64 << 63 } else { mask })
}

/// Whether this machine runs amd64 programs: Rosetta on a Mac; on a Linux
/// host (and Windows' engine in WSL 2) an emulator the kernel has been told
/// to use for them. Then a repository with no image for this machine gives
/// its amd64 one, as on the Mac.
fn amd64_runs() -> bool {
    if cfg!(target_os = "linux") {
        let Ok(entries) = std::fs::read_dir("/proc/sys/fs/binfmt_misc") else { return false };
        return entries.flatten().filter_map(|e| std::fs::read_to_string(e.path()).ok()).any(|rule| binfmt_runs_amd64(&rule));
    }
    kiri_vmm::rosetta_installed()
}

/// One binfmt_misc rule, as the kernel prints it: enabled, and its magic is
/// an x86-64 ELF header (class 64, little-endian, machine 0x3e).
fn binfmt_runs_amd64(rule: &str) -> bool {
    rule.lines().next() == Some("enabled") && rule.lines().any(|l| l.strip_prefix("magic ").is_some_and(|m| m.starts_with("7f454c460201") && m.get(36..40) == Some("3e00")))
}

/// cgroup v1 CPU shares (2–262144) as a v2 weight (1–10000), on the curve
/// runc and crun use since 2025: 1024, Docker's default, is 100, the
/// kernel's default weight. The older straight line made it 39, less than
/// a container that asked for nothing.
pub(super) fn cpu_weight(shares: u64) -> u32 {
    if shares <= 2 {
        return 1;
    }
    if shares >= 262_144 {
        return 10_000;
    }
    let l = (shares as f64).log2();
    // Rounded to 9 places first: the exact powers of ten (1024 → 100) must
    // not be pushed over by the last bit of the float.
    let w = 10f64.powf((l * l + 125.0 * l) / 612.0 - 7.0 / 34.0);
    ((w * 1e9).round() / 1e9).ceil() as u32
}

/// Parses Docker's `HostConfig.StorageOpt` (`{"size": "20G"}`) into bytes.
/// Returns `0` when omitted or null; rejects unknown keys or sizes outside 64 MiB..=16 TiB.
pub(super) fn parse_storage_opt(v: &Value) -> Result<u64, Error> {
    if v.is_null() {
        return Ok(0);
    }
    let Some(obj) = v.as_object() else {
        return Err(Error::BadRequest("StorageOpt must be a JSON object".into()));
    };
    let mut size = 0u64;
    for (k, val) in obj {
        if k != "size" {
            return Err(Error::BadRequest(format!("unsupported storage-opt: {k}")));
        }
        let Some(raw) = val.as_str() else {
            return Err(Error::BadRequest("storage-opt size must be a string".into()));
        };
        size = parse_storage_bytes(raw).map_err(Error::BadRequest)?;
    }
    Ok(size)
}

fn parse_storage_bytes(raw: &str) -> Result<u64, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("storage size cannot be empty".into());
    }
    let (num, mult): (&str, f64) = if let Some(n) = s.strip_suffix("tib").or_else(|| s.strip_suffix("tb")).or_else(|| s.strip_suffix('t')) {
        (n, (1u64 << 40) as f64)
    } else if let Some(n) = s.strip_suffix("gib").or_else(|| s.strip_suffix("gb")).or_else(|| s.strip_suffix('g')) {
        (n, (1u64 << 30) as f64)
    } else if let Some(n) = s.strip_suffix("mib").or_else(|| s.strip_suffix("mb")).or_else(|| s.strip_suffix('m')) {
        (n, (1u64 << 20) as f64)
    } else if let Some(n) = s.strip_suffix("kib").or_else(|| s.strip_suffix("kb")).or_else(|| s.strip_suffix('k')) {
        (n, (1u64 << 10) as f64)
    } else if let Some(n) = s.strip_suffix('b') {
        (n, 1.0)
    } else {
        (s.as_str(), 1.0)
    };
    let v: f64 = num.trim().parse().map_err(|_| format!("invalid storage size: {raw}"))?;
    if !v.is_finite() || v <= 0.0 {
        return Err(format!("storage size must be positive: {raw}"));
    }
    let bytes_f = (v * mult).round();
    if !bytes_f.is_finite() || bytes_f < (64u64 << 20) as f64 || bytes_f > (16u64 << 40) as f64 {
        return Err("storage size must be between 64M and 16T".into());
    }
    Ok(bytes_f as u64)
}

fn format_storage_opt(bytes: u64) -> String {
    if bytes % (1u64 << 30) == 0 {
        format!("{}G", bytes >> 30)
    } else if bytes % (1u64 << 20) == 0 {
        format!("{}M", bytes >> 20)
    } else {
        bytes.to_string()
    }
}

pub(super) fn limits_from(h: &Value, base: super::engine::Limits) -> Result<super::engine::Limits, Error> {
    let mut l = base;
    // Normalize pre-#545 containers (`memory_max > 0, memory_swap == 0`) to
    // Docker's effective `2 * memory` limit before checking updates against it.
    l.memory_swap = l.memory_swap();
    // Docker's checks for `--memory-swap`, in Docker's words.
    let swap = h["MemorySwap"].as_i64().filter(|s| *s != 0);
    if let Some(m) = h["Memory"].as_u64().filter(|m| *m > 0) {
        if swap.is_none() && l.memory_swap > 0 && m > l.memory_swap as u64 {
            return Err(Error::BadRequest("Memory limit should be smaller than already set memoryswap limit, update the memoryswap at the same time".into()));
        }
        l.memory_max = m;
    }
    if let Some(s) = swap {
        if s > 0 && l.memory_max == 0 {
            return Err(Error::BadRequest("You should always set the Memory limit when using Memoryswap limit, see usage".into()));
        }
        if s > 0 && (s as u64) < l.memory_max {
            return Err(Error::BadRequest("Minimum memoryswap limit should be larger than memory limit, see usage".into()));
        }
        l.memory_swap = s.max(-1);
    }
    // Only a memory limit: as much swap again, which Docker writes down.
    l.memory_swap = l.memory_swap();
    const MAX_CPU_QUOTA: i64 = (1 << 44) - 1;
    let nano_cpus = match &h["NanoCpus"] {
        Value::Null => None,
        v if v.as_i64() == Some(0) => None,
        v => match v.as_i64() {
            Some(n) if n >= 10_000_000 && n / 10_000 <= MAX_CPU_QUOTA => Some(n),
            _ => {
                return Err(Error::BadRequest(
                    "range of CPUs is from 0.01 (NanoCpus cannot be less than 10000000)".into(),
                ));
            }
        },
    };
    let cpu_period = match &h["CpuPeriod"] {
        Value::Null => None,
        v if v.as_i64() == Some(0) => None,
        v => match v.as_i64() {
            Some(p) if (1_000..=1_000_000).contains(&p) => Some(p as u32),
            _ => {
                return Err(Error::BadRequest(
                    "CPU cfs period can not be less than 1ms (i.e. 1000) or larger than 1s (i.e. 1000000)".into(),
                ));
            }
        },
    };
    let cpu_quota = match &h["CpuQuota"] {
        Value::Null => None,
        v if v.as_i64() == Some(0) => None,
        v => match v.as_i64() {
            Some(-1) => Some(-1),
            Some(q) if (1_000..=MAX_CPU_QUOTA).contains(&q) => Some(q),
            _ => {
                return Err(Error::BadRequest(
                    "CPU cfs quota can not be less than 1ms (i.e. 1000)".into(),
                ));
            }
        },
    };
    if nano_cpus.is_some() {
        if cpu_quota.is_some_and(|q| q > 0) {
            return Err(Error::BadRequest(
                "Conflicting options: Nano CPUs and CPU Quota cannot both be set".into(),
            ));
        }
        if cpu_period.is_some() {
            return Err(Error::BadRequest(
                "Conflicting options: Nano CPUs and CPU Period cannot both be set".into(),
            ));
        }
        if cpu_quota != Some(-1) {
            if l.cpu_period > 0 {
                return Err(Error::Conflict(
                    "Conflicting options: Nano CPUs cannot be updated as CPU Period has already been set".into(),
                ));
            }
            if l.cpu_quota > 0 {
                return Err(Error::Conflict(
                    "Conflicting options: Nano CPUs cannot be updated as CPU Quota has already been set".into(),
                ));
            }
        }
    }
    if cpu_quota.is_some_and(|q| q > 0) && l.nano_cpus > 0 {
        return Err(Error::Conflict(
            "Conflicting options: CPU Quota cannot be updated as NanoCPUs has already been set".into(),
        ));
    }
    if cpu_period.is_some() && l.nano_cpus > 0 {
        return Err(Error::Conflict(
            "Conflicting options: CPU Period cannot be updated as NanoCPUs has already been set".into(),
        ));
    }
    if let Some(n) = nano_cpus {
        // --cpus 1.5 -> 150 ms of CPU time every 100 ms on the guest wire.
        l.nano_cpus = n;
        l.cpu_quota = 0;
        l.cpu_period = 0;
    }
    if let Some(period) = cpu_period {
        l.cpu_period = period;
    }
    if let Some(q) = cpu_quota {
        l.cpu_quota = q;
        if q < 0 {
            l.nano_cpus = 0;
        }
    }
    if let Some(shares) = h["CpuShares"].as_u64().filter(|s| *s > 0) {
        l.cpu_shares = shares;
        l.cpu_weight = cpu_weight(shares);
    }
    if h["PidsLimit"].as_i64().is_some_and(|p| p <= 0) {
        l.pids_max = 0;
        l.pids_limit_cleared = true;
    } else if let Some(p) = h["PidsLimit"].as_u64() {
        l.pids_max = u32::try_from(p).map_err(|_| Error::BadRequest("PidsLimit is too large".into()))?;
        l.pids_limit_cleared = false;
    }
    Ok(l)
}

pub(super) fn restart_policy(v: &Value, creating: bool) -> Result<RestartPolicy, Error> {
    let name = match v["Name"].as_str() {
        Some("") | None => "no",
        Some(n) => n,
    };
    if !matches!(name, "no" | "always" | "unless-stopped" | "on-failure") {
        let message = if creating {
            format!("invalid restart policy {name}")
        } else {
            format!(
                "invalid restart policy: unknown policy '{name}'; use one of 'no', 'always', 'on-failure', or 'unless-stopped'"
            )
        };
        return Err(Error::BadRequest(message));
    }
    if v["MaximumRetryCount"].as_i64().is_some_and(|n| n < 0) {
        return Err(Error::BadRequest(
            "invalid restart policy: maximum retry count cannot be negative".into(),
        ));
    }
    let max_retries = v["MaximumRetryCount"].as_u64().unwrap_or(0);
    if max_retries > 0 && name != "on-failure" {
        return Err(Error::BadRequest(
            "invalid restart policy: maximum retry count can only be used with 'on-failure'".into(),
        ));
    }
    let max_retries = u32::try_from(max_retries)
        .map_err(|_| Error::BadRequest("invalid restart policy: maximum retry count is too large".into()))?;
    Ok(RestartPolicy {
        name: name.to_owned(),
        max_retries,
    })
}

/// Returned in `POST /containers/create`'s `Warnings` when the caller asks for
/// `--security-opt seccomp=unconfined` (or `seccomp:unconfined`). Kiri lifts
/// the default syscall filter there, but `kiri-init` still installs the host
/// boundary on both VM and Linux-host containers (no `io_uring`, no `AF_VSOCK`
/// sockets), so workloads that ask for `seccomp=unconfined` to get `io_uring`
/// are told up front instead of failing silently with `EPERM` (#516, #1238).
const SECCOMP_UNCONFINED_WARNING: &str =
    "seccomp=unconfined lifts the default syscall filter, but Kiri keeps its host boundary: io_uring and vsock sockets stay blocked (pass --security-opt io_uring=allow or label kiri.io_uring=true to opt in to io_uring)";

/// Returned in `POST /containers/create`'s `Warnings` when the caller asks for
/// `seccomp=unconfined` together with the explicit `io_uring` opt-in: `io_uring`
/// is enabled, while `AF_VSOCK` sockets still remain blocked (#1238).
const SECCOMP_UNCONFINED_IO_URING_WARNING: &str =
    "seccomp=unconfined lifts the default syscall filter and io_uring is enabled; vsock sockets stay blocked by the guest kernel on macOS or by kernel/AppArmor enforcement on Linux";

const SECCOMP_CUSTOM_IO_URING_WARNING: &str =
    "custom seccomp profile is active alongside io_uring=allow: if the custom profile denies io_uring syscalls, io_uring calls will still fail with EPERM, and io_uring operations bypass syscall rules in the custom profile";

pub(super) fn create(req: &Request, engine: &Engine) -> Result<Value, Error> {
    create_by(req, engine, &super::caller::Caller::Host)
}

fn unc_wsl_distro(s: &str) -> Option<String> {
    if s.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let rest = if let Some(after_q) = s.strip_prefix(r"\\?\") {
        if s.contains('/') || after_q.len() < 4 || !after_q[..4].eq_ignore_ascii_case(r"UNC\") {
            return None;
        }
        after_q[4..].to_owned()
    } else {
        let norm = s.replace('/', "\\");
        if norm.starts_with(r"\\?\") || norm.starts_with(r"\\.\") {
            return None;
        }
        norm.strip_prefix(r"\\")?.to_owned()
    };
    let (host, after_host) = rest.split_once('\\')?;
    if !(host.eq_ignore_ascii_case("wsl.localhost") || host.eq_ignore_ascii_case("wsl$")) {
        return None;
    }
    let (distro, _) = after_host.split_once('\\').unwrap_or((after_host, ""));
    super::binds::valid_distro_name(distro).then(|| distro.to_owned())
}

fn looks_windows_drive_path(s: &str) -> bool {
    let s = s.strip_prefix(r"\\?\").unwrap_or(s);
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/')
}

/// Whether `caller` is the Windows host CLI running Docker Compose against a
/// project located on a Windows drive (`C:\...`, `I:/...`), rather than inside
/// a `\\wsl.localhost\<distro>\...` UNC folder (#417).
fn is_windows_compose(caller: &Caller, labels: &Value) -> bool {
    if *caller != Caller::Host {
        return false;
    }
    let mut saw_drive = false;
    for p in [
        "com.docker.compose.project.working_dir",
        "com.docker.compose.project.config_files",
        "com.docker.compose.project.environment_file",
    ]
    .into_iter()
    .filter_map(|k| labels[k].as_str())
    .flat_map(|v| v.split(',').map(str::trim))
    .filter(|v| !v.is_empty())
    {
        if unc_wsl_distro(p).is_some() {
            return false;
        }
        if looks_windows_drive_path(p) {
            saw_drive = true;
        }
    }
    saw_drive
}

fn created_wsl_distro(caller: &Caller, engine_distro: Option<&str>, labels: &Value) -> Option<String> {
    match caller {
        Caller::Wsl(d) if super::binds::valid_distro_name(d) => Some(d.clone()),
        Caller::Host => {
            let paths = [
                "com.docker.compose.project.working_dir",
                "com.docker.compose.project.config_files",
                "com.docker.compose.project.environment_file",
            ]
            .into_iter()
            .filter_map(|k| labels[k].as_str())
            .flat_map(|v| v.split(',').map(str::trim))
            .filter(|v| !v.is_empty());
            let mut saw_drive = false;
            for p in paths {
                if let Some(d) = unc_wsl_distro(p) {
                    return Some(d);
                }
                if looks_windows_drive_path(p) {
                    saw_drive = true;
                }
            }
            if saw_drive {
                None
            } else {
                engine_distro.filter(|d| super::binds::valid_distro_name(d)).map(str::to_owned)
            }
        }
        _ => None,
    }
}

fn create_by(req: &Request, engine: &Engine, caller: &Caller) -> Result<Value, Error> {
    let body_labels = serde_json::from_slice::<Value>(&req.body).ok().map(|b| b["Labels"].clone()).unwrap_or(Value::Null);
    let record_distro = created_wsl_distro(caller, super::binds::wsl().and_then(|w| w.distro.as_deref()), &body_labels);
    create_inner(req, engine, caller, record_distro)
}

#[cfg(test)]
pub(super) fn create_for(req: &Request, engine: &Engine, wsl_distro: Option<&str>) -> Result<Value, Error> {
    let record_distro = wsl_distro.filter(|d| super::binds::valid_distro_name(d)).map(str::to_owned);
    let caller = match wsl_distro {
        Some(d) => Caller::Wsl(d.to_owned()),
        None => Caller::Host,
    };
    create_inner(req, engine, &caller, record_distro)
}

fn create_inner(req: &Request, engine: &Engine, caller: &Caller, record_wsl_distro: Option<String>) -> Result<Value, Error> {
    if *caller != Caller::Host
        && req
            .query("name")
            .is_some_and(|n| n.trim_start_matches('/').starts_with("machine-"))
    {
        return Err(Error::Forbidden("only host callers may create machine-* containers".into()));
    }
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let image_name = body["Image"].as_str().unwrap_or_default();
    if image_name.is_empty() {
        return Err(Error::BadRequest("no image specified".into()));
    }
    let host = &body["HostConfig"];
    let security_opt = strings(&host["SecurityOpt"]).unwrap_or_default();
    let req_labels = sanitize_request_labels(&body["Labels"], caller);
    // A seccomp profile Kiri cannot apply fails the create, before anything
    // (volumes) is made for it.
    let (seccomp_unconfined, seccomp_custom) = match super::seccomp::choice(&security_opt).map_err(Error::BadRequest)? {
        super::seccomp::Choice::Profile(json) => {
            super::seccomp::compile(json, profile_caps(caps_from(host)?, host["Privileged"].as_bool().unwrap_or(false))).map_err(Error::BadRequest)?;
            (false, true)
        }
        super::seccomp::Choice::Unconfined => (true, false),
        super::seccomp::Choice::Default => (false, false),
    };
    let allow_io_uring = super::seccomp::allow_io_uring(&security_opt, &req_labels).map_err(Error::BadRequest)?;
    // So is an AppArmor profile name or SELinux label option the kernel could not be asked for.
    super::apparmor::choice(&security_opt).map_err(Error::BadRequest)?;
    super::selinux::parse_label_opts(&security_opt).map_err(Error::BadRequest)?;
    // NetworkMode `bridge` too: Docker joins only the endpoints' networks
    // when there are any, whatever the mode names (k3d sends `bridge` with
    // its cluster network, #727), unless they list bridge.
    let network_mode = match host["NetworkMode"].as_str().unwrap_or("default") {
        "" | "default" | "bridge" => body["NetworkingConfig"]["EndpointsConfig"].as_object()
            .and_then(|eps| endpoints_primary(eps.keys().map(String::as_str), |key| engine.lock_net().find(key).map(|n| (n.name.clone(), n.internal))))
            .unwrap_or_else(|| "bridge".to_owned()),
        m => m.to_owned(),
    };
    let network = match network_mode.strip_prefix("container:") {
        Some(target) => Some(container_network_mode(&body, engine, target)?),
        None => engine.lock_net().find(&network_mode).map(|n| n.name.clone()),
    };
    // A network that doesn't exist is refused at start, as Docker does. A
    // 404 here would be read by the docker CLI as a missing image, which it
    // then pulls before trying again.
    let network_mode = network.unwrap_or(network_mode);
    // One endpoint per network (API 1.44+ allows several at create, which
    // Compose uses); NetworkMode or the endpoints above pick the primary.
    let mut aliases = Vec::new();
    let mut extra_networks = Vec::new();
    // `--ip`, `--mac-address` (Config.MacAddress before API 1.44).
    let mut ipv4_address = String::new();
    let mut ipv6_address = String::new();
    let mut mac_address = body["MacAddress"].as_str().unwrap_or_default().to_owned();
    if let Some(eps) = body["NetworkingConfig"]["EndpointsConfig"].as_object() {
        for (net, ep) in eps {
            if net.starts_with("container:") {
                continue;
            }
            if network_mode.starts_with("container:") {
                return Err(Error::BadRequest("container sharing network namespace with another container or host cannot be connected to any other network".into()));
            }
            let names = strings(&ep["Aliases"]).unwrap_or_default();
            let Some(found) = engine.lock_net().find(net).cloned() else {
                if *net == network_mode {
                    // The missing primary network: start refuses it.
                    aliases.extend(names);
                    continue;
                }
                return Err(Error::NotFound(format!("network {net} not found")));
            };
            let canonical = found.name.clone();
            let (ip, ip6, mac) = endpoint_address(ep)?;
            if let Some(a) = super::network::parse_ip(&ip) {
                found.check_static(a).map_err(Error::BadRequest)?;
            }
            if let Some(a) = super::network::parse_ip6(&ip6) {
                found.check_static6(a).map_err(Error::BadRequest)?;
            }
            if canonical == network_mode {
                aliases.extend(names);
                ipv4_address = ip;
                ipv6_address = ip6;
                if !mac.is_empty() {
                    mac_address = mac;
                }
            } else if !extra_networks.iter().any(|x: &super::engine::ExtraNetwork| x.name == canonical) {
                extra_networks.push(super::engine::ExtraNetwork { name: canonical, aliases: names, ipv4_address: ip, ipv6_address: ip6, mac_address: mac });
            }
        }
    }
    if !mac_address.is_empty() && super::network::parse_mac(&mac_address).is_none() {
        return Err(Error::BadRequest(format!("invalid MAC address: {mac_address}")));
    }
    if !mac_address.is_empty() && network_mode == "host" {
        return Err(Error::BadRequest("conflicting options: mac-address and the network mode".into()));
    }
    let pid_mode = pid_mode(host["PidMode"].as_str().unwrap_or(""), engine)?;
    let links = links_from(&strings(&host["Links"]).unwrap_or_default(), engine)?;
    if !links.is_empty() && network_mode == "host" {
        return Err(Error::BadRequest("conflicting options: host type networking can't be used with links. This would result in undefined behavior".into()));
    }
    // `--add-host name:ip` arrives as "name:ip"; /etc/hosts wants "ip name".
    // Both are written into the container's /etc/hosts by the guest, so a
    // newline in either would add lines of its own.
    let (extra_hosts, extra_hosts_spec) = extra_hosts_with_spec(&strings(&host["ExtraHosts"]).unwrap_or_default())?;
    let mut warnings: Vec<&str> = Vec::new();
    if seccomp_unconfined {
        warnings.push(if allow_io_uring { SECCOMP_UNCONFINED_IO_URING_WARNING } else { SECCOMP_UNCONFINED_WARNING });
    } else if seccomp_custom && allow_io_uring {
        warnings.push(SECCOMP_CUSTOM_IO_URING_WARNING);
    }
    // --ulimit, --sysctl, --device, --device-cgroup-rule, --group-add,
    // --cgroupns, --ipc, --uts: refused now with Docker's error rather than at start.
    let mut host_opts = super::hostopts::from_host(host);
    if let Some(target) = host_opts["IpcMode"].as_str().and_then(|m| m.strip_prefix("container:")).filter(|t| !t.is_empty()) {
        let id = engine.resolve(target).map_err(|e| missing_container(e, ""))?;
        host_opts["IpcMode"] = json!(format!("container:{id}"));
    }
    let privileged = host["Privileged"].as_bool().unwrap_or(false);
    // Validate GPU `DeviceRequests` and CDI `--device` entries now so bad
    // requests fail at create; live mounts, devices, groups and env are
    // resolved on every container start in `engine::start` so driver upgrades
    // take effect and runtime GPU env never leaks into `docker commit`.
    super::gpu::resolve_request_for_host(host, privileged).map_err(Error::BadRequest)?;
    super::hostopts::guest_lines(&host_opts, network_mode == "host").map_err(Error::BadRequest)?;
    if host_opts["UTSMode"].as_str() == Some("host")
        && (!body["Hostname"].as_str().unwrap_or_default().is_empty()
            || !body["Domainname"].as_str().unwrap_or_default().is_empty())
    {
        return Err(Error::BadRequest("conflicting options: hostname and the UTS mode".into()));
    }
    let limits = super::engine::Limits {
        shm_size: host["ShmSize"].as_u64().unwrap_or(0),
        // Docker treats a nonpositive limit at create as unset; only an update clears it.
        pids_limit_cleared: false,
        ..limits_from(host, super::engine::Limits::default())?
    };
    let storage_bytes = parse_storage_opt(&host["StorageOpt"])?;
    if let Some(s) = body["StopSignal"].as_str().filter(|s| !s.is_empty()) {
        parse_signal(s)?;
    }

    let (image, _blob_pins, _layer_pin) = engine
        .image_pinned_with_layers(image_name)?
        .ok_or_else(|| Error::NotFound(format!("No such image: {image_name}")))?;
    if let Some(why) = intel_mac_refusal(image_name, std::slice::from_ref(&image.platform)) {
        return Err(Error::BadRequest(why));
    }
    // A local image for another platform is not the one asked for: the CLI
    // pulls the right one when told there is none.
    if let Some(raw_p) = req.query("platform").filter(|p| !p.is_empty())
        && let Some(spec) = Platform::parse_with_variant(raw_p)
    {
        if !Platform::matches_spec(&image.platform, &spec) {
            return Err(Error::NotFound(format!("No such image: {image_name} for {raw_p}")));
        }
    }
    // The image's own config, for what Kiri's image model does not keep.
    let image_cfg = image_config_json(engine, &image.config_digest);
    // Checked before mounts, which may create volumes.
    let pick = |field: &str, fallback: &str| match body[field].as_str() {
        Some(s) if !s.is_empty() => s.to_owned(),
        _ => fallback.to_owned(),
    };
    // The guest writes hostname, domainname, and DNS settings to /etc/hostname,
    // /etc/hosts, and /etc/resolv.conf.
    let hostname = pick("Hostname", "");
    if !hostname.is_empty() && !valid_hostname(&hostname) {
        return Err(Error::BadRequest(format!("invalid hostname ({hostname})")));
    }
    let domainname = body["Domainname"].as_str().unwrap_or_default().to_owned();
    if !domainname.is_empty() && !valid_hostname(&domainname) {
        return Err(Error::BadRequest(format!("invalid domainname ({domainname})")));
    }
    let dns = strings(&host["Dns"]).unwrap_or_default();
    for d in &dns {
        if d.parse::<std::net::IpAddr>().is_err() {
            return Err(Error::BadRequest(format!("{d} is not an ip address")));
        }
    }
    let dns_search = strings(&host["DnsSearch"]).unwrap_or_default();
    for s in &dns_search {
        if s.is_empty() || s.bytes().any(|b| b.is_ascii_control()) {
            return Err(Error::BadRequest(format!("invalid dns search ({s})")));
        }
    }
    let dns_options = strings(&host["DnsOptions"]).unwrap_or_default();
    for o in &dns_options {
        if o.is_empty() || o.bytes().any(|b| b.is_ascii_control()) {
            return Err(Error::BadRequest(format!("invalid dns option ({o})")));
        }
    }
    let healthcheck = healthcheck_from(&body, &image_cfg)?;
    let (entrypoint, cmd) = command(strings(&body["Entrypoint"]), strings(&body["Cmd"]), &image.config.entrypoint, &image.config.cmd)?;
    let restart = restart_policy(&host["RestartPolicy"], true)?;
    let auto_remove = host["AutoRemove"].as_bool().unwrap_or(false);
    if auto_remove && restart.name != "no" {
        return Err(Error::BadRequest(
            "can't create 'AutoRemove' container with restart policy".into(),
        ));
    }
    let mounts = mounts_for(&body, engine, Some(&image), caller)?;
    let exposed = exposed_ports(&body, &image_cfg);
    let ports = port_bindings(&body, &exposed)?;
    if !ports.is_empty() && network_mode == "none" {
        return Err(Error::BadRequest("a container with --network none cannot publish ports".into()));
    }
    let mut env = image.config.env.clone();
    // Settings → Network → "Pass to containers": the proxy, unless set here.
    // Kiri's builder gets today's at each start instead (`builder::add_proxy`).
    let given = strings(&body["Env"]).unwrap_or_default();
    let is_builder = req.query("name") == Some(super::builder::container_name().as_str());
    for p in if is_builder { Vec::new() } else { super::proxy::container_env() } {
        let key = p.split('=').next().unwrap_or_default();
        if !given.iter().chain(&env).any(|e| e.split('=').next() == Some(key)) {
            env.push(p);
        }
    }
    for e in given {
        let key = e.split('=').next().unwrap_or_default().to_owned();
        env.retain(|x| x.split('=').next() != Some(key.as_str()));
        env.push(e);
    }
    let spec = Spec {
        image: image_name.to_owned(),
        image_id: image.config_digest.clone(),
        volume_layers: Vec::new(),
        entrypoint,
        cmd,
        env,
        cwd: pick("WorkingDir", &image.config.working_dir),
        user: pick("User", &image.config.user),
        auto_remove,
        privileged: host["Privileged"].as_bool().unwrap_or(false),
        limits,
        caps: caps_from(host)?,
        cap_add: strings(&host["CapAdd"]).unwrap_or_default(),
        cap_drop: strings(&host["CapDrop"]).unwrap_or_default(),
        security_opt,
        seccomp_flags_as_listed: false,
        allow_io_uring,
        readonly_rootfs: host["ReadonlyRootfs"].as_bool().unwrap_or(false),
        hostname,
        stop_signal: body["StopSignal"].as_str().filter(|s| !s.is_empty()).map(signal).or_else(|| {
            image_cfg["config"]["StopSignal"].as_str().filter(|s| !s.is_empty()).map(signal)
        }),
        stop_timeout: body["StopTimeout"].as_i64(),
        healthcheck,
        shell: strings(&body["Shell"]).filter(|s| !s.is_empty()).or_else(|| strings(&image_cfg["config"]["Shell"])).unwrap_or_default(),
        init: host["Init"].as_bool(),
        extra_networks,
        log_config: super::logfile::LogConfig::from_host(&host["LogConfig"]).map_err(Error::BadRequest)?,
        network_mode,
        ipv4_address,
        ipv6_address,
        mac_address,
        left_all_networks: false,
        dns,
        dns_search,
        dns_options,
        domainname,
        links,
        labels: merge_labels(&image_cfg, &req_labels),
        tty: body["Tty"].as_bool().unwrap_or(false),
        open_stdin: body["OpenStdin"].as_bool().unwrap_or(false),
        console_size: console_size(&host["ConsoleSize"]),
        aliases,
        extra_hosts,
        extra_hosts_spec,
        ports,
        publish_all_ports: host["PublishAllPorts"].as_bool().unwrap_or(false),
        exposed,
        host_opts,
        volumes_from: strings(&host["VolumesFrom"]).unwrap_or_default(),
        pid_mode,
        wsl_distro: record_wsl_distro,
        process_label: String::new(),
        mount_label: String::new(),
        storage_bytes,
        mounts: mounts.guest,
        mount_info: mounts.info,
        mount_request: mount_request(&body, &image_cfg),
        volumes: mounts.volumes,
        anon_volumes: mounts.anon,
        restart,
        owner: None,
        pod: None,
        pause: false,
        pod_id: None,
        netns_path: None,
    };
    let id = engine.create(req.query("name").map(str::to_owned), spec, &image)?;
    drop(_blob_pins);
    engine.evict_image_blobs(&image);
    Ok(json!({"Id": id, "Warnings": warnings}))
}

/// A container that create's options name (`--volumes-from`, `--pid
/// container:`, `--link`, `--network container:`) and that does not exist:
/// a 400, as Docker answers. A 404 at create tells the docker CLI the image
/// is missing, so it pulled the image and tried again before showing this.
fn missing_container(e: Error, context: &str) -> Error {
    match e {
        Error::NotFound(m) => Error::BadRequest(format!("{context}{m}")),
        e => e,
    }
}

/// `--pid`: empty, `host`, or `container:<target>`, kept as
/// `container:<full id>` as Docker does. The target must exist now and run
/// at start.
fn pid_mode(mode: &str, engine: &Engine) -> Result<String, Error> {
    match mode.split_once(':') {
        None if mode.is_empty() || mode == "host" => Ok(mode.to_owned()),
        Some(("container", target)) if !target.is_empty() => Ok(format!("container:{}", engine.resolve(target).map_err(|e| missing_container(e, ""))?)),
        _ => Err(Error::BadRequest(format!("invalid PID mode: {mode}"))),
    }
}

/// `--network container:<target>`: Docker's checks, then the mode as it is
/// kept, `container:<full id>`. The target must exist now and run at start.
fn container_network_mode(body: &Value, engine: &Engine, target: &str) -> Result<String, Error> {
    container_mode_allowed(body, target)?;
    let id = engine.resolve(target).map_err(|e| missing_container(e, "joining network namespace of container: "))?;
    Ok(format!("container:{id}"))
}

/// What Docker refuses beside `--network container:`, in its order and words.
fn container_mode_allowed(body: &Value, target: &str) -> Result<(), Error> {
    let host = &body["HostConfig"];
    let given = |v: &Value| match v {
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::String(s) => !s.is_empty(),
        _ => false,
    };
    let conflict = |what: &str| Err(Error::BadRequest(format!("conflicting options: {what}")));
    if target.is_empty() {
        return Err(Error::BadRequest("Invalid network mode: invalid container format container:<name|id>".into()));
    }
    if given(&body["Hostname"]) {
        return conflict("hostname and the network mode");
    }
    if given(&host["Links"]) {
        return conflict("container type network can't be used with links. This would result in undefined behavior");
    }
    if given(&host["Dns"]) {
        return conflict("dns and the network mode");
    }
    if given(&host["ExtraHosts"]) {
        return conflict("custom host-to-IP mapping and the network mode");
    }
    if given(&body["MacAddress"]) {
        return conflict("mac-address and the network mode");
    }
    if given(&host["PortBindings"]) || host["PublishAllPorts"].as_bool() == Some(true) {
        return conflict("port publishing and the container type network mode");
    }
    if given(&body["ExposedPorts"]) {
        return conflict("port exposing and the container type network mode");
    }
    Ok(())
}

/// An endpoint's `IPAMConfig.IPv4Address`, `IPv6Address` and `MacAddress`,
/// checked for form.
pub(super) fn endpoint_address(ep: &Value) -> Result<(String, String, String), Error> {
    let ip = ep["IPAMConfig"]["IPv4Address"].as_str().unwrap_or_default().to_owned();
    if !ip.is_empty() && super::network::parse_ip(&ip).is_none() {
        return Err(Error::BadRequest(format!("invalid IPv4 address: {ip}")));
    }
    let ip6 = ep["IPAMConfig"]["IPv6Address"].as_str().unwrap_or_default().to_owned();
    if !ip6.is_empty() && super::network::parse_ip6(&ip6).is_none() {
        return Err(Error::BadRequest(format!("invalid IPv6 address: {ip6}")));
    }
    let mac = ep["MacAddress"].as_str().unwrap_or_default().to_owned();
    if !mac.is_empty() && super::network::parse_mac(&mac).is_none() {
        return Err(Error::BadRequest(format!("invalid MAC address: {mac}")));
    }
    Ok((ip, ip6, mac))
}

/// `HostConfig.Links`: `name:alias`, `name` or Docker's own `/name:/me/alias`.
pub(super) fn parse_link(l: &str) -> Option<(&str, &str)> {
    let (name, alias) = l.split_once(':').unwrap_or((l, l));
    let name = name.trim_start_matches('/');
    let alias = alias.rsplit('/').next().unwrap_or(alias);
    (!name.is_empty()
        && !name.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        && valid_hosts_name(alias)
        && !alias.bytes().any(|b| b.is_ascii_whitespace()))
    .then_some((name, alias))
}

fn links_from(list: &[String], engine: &Engine) -> Result<Vec<super::engine::Link>, Error> {
    let mut out = Vec::new();
    for l in list {
        let (name, alias) = parse_link(l).ok_or_else(|| Error::BadRequest(format!("invalid link: {l}")))?;
        let id = engine.resolve(name).map_err(|e| missing_container(e, &format!("could not get container for {name}: ")))?;
        let name = engine.with(&id, |c| c.name.clone())?;
        out.push(super::engine::Link { id, name, alias: alias.to_owned() });
    }
    Ok(out)
}

fn status_text(c: &Container) -> String {
    let ago = |t: Option<std::time::SystemTime>| {
        super::time::human_duration(t.and_then(|t| t.elapsed().ok()).map_or(0, |d| d.as_secs()))
    };
    match c.status {
        Status::Created => "Created".into(),
        Status::Running if c.paused => format!("Up {} (Paused)", ago(c.started)),
        Status::Running => format!("Up {}", ago(c.started)),
        Status::Exited => format!("Exited ({}) {} ago", c.exit_code, ago(c.finished)),
    }
}

/// `t` on stop and restart; without it, the container's `--stop-timeout`, else 10 s.
fn stop_timeout(req: &Request, engine: &Engine, id: &str) -> Duration {
    match req.query("t").and_then(|v| v.parse::<i64>().ok()) {
        Some(t) => super::engine::stop_wait(t),
        None => engine.stop_timeout(id),
    }
}

/// `Config.Healthcheck` merged over the image's HEALTHCHECK, as Docker does at create.
fn healthcheck_from(body: &Value, image_cfg: &Value) -> Result<Option<super::health::Healthcheck>, Error> {
    use super::health::Healthcheck;
    let mine = Healthcheck::from_json(&body["Healthcheck"]);
    if let Some(h) = &mine {
        h.validate().map_err(Error::BadRequest)?;
    }
    Ok(super::health::merge(mine, Healthcheck::from_json(&image_cfg["config"]["Healthcheck"])))
}

/// `docker ps`'s Status: "Up 2 minutes (healthy)" while running unpaused
/// with a healthcheck.
fn ps_status(c: &Container, health: Option<&super::health::Health>) -> String {
    let s = status_text(c);
    match health {
        Some(h) if c.status == Status::Running && !c.paused => format!("{s} ({})", h.ps_word()),
        _ => s,
    }
}

/// Docker's `NetworkSettings.Networks`, the same in inspect and in list
/// rows: Compose compares each `NetworkID` with the network's id (and list
/// `Mounts` by volume name) to decide whether a container is up to date.
/// Addresses are only there while it runs, as in Docker.
fn endpoints(c: &Container, networks: &[super::network::Network]) -> Value {
    // Another container's namespace: no endpoints of its own, as Docker
    // shows it (`{}`), not an entry named `container:<id>`.
    // It left every network it had: none at all, as Docker shows it, not
    // the `none` it is kept on.
    if c.spec.network_mode.starts_with("container:") || c.spec.left_all_networks {
        return json!({});
    }
    let running = c.status == Status::Running;
    let mut out = serde_json::Map::new();
    let mut add = |name: &str, ip: Option<[u8; 4]>, ip6: Option<[u8; 16]>, aliases: &[String], want4: &str, want6: &str| {
        let net = networks.iter().find(|n| n.name == name || n.id == name);
        let ip = ip.filter(|_| running && !net.is_some_and(|n| n.no_ipv4));
        let ip6 = ip6.filter(|_| running);
        let gateway = match (ip, net) {
            (Some(_), Some(n)) if n.gateway != [0; 4] => super::network::ip_str(n.gateway),
            _ => String::new(),
        };
        let v6 = net.and_then(|n| n.v6.as_ref()).filter(|_| ip6.is_some());
        out.insert(
            name.to_owned(),
            json!({
                "IPAMConfig": ipam_config(want4, want6),
                "Links": null,
                "Aliases": if aliases.is_empty() { Value::Null } else { json!(aliases) },
                "MacAddress": "",
                "DriverOpts": null,
                "NetworkID": net.map(|n| n.id.clone()).unwrap_or_default(),
                "EndpointID": if running { c.id.as_str() } else { "" },
                "Gateway": gateway,
                "IPAddress": ip.map(super::network::ip_str).unwrap_or_default(),
                "IPPrefixLen": if ip.is_some() { net.map_or(16, |n| n.prefix) } else { 0 },
                "IPv6Gateway": v6.map(|v| super::network::ip6_str(v.gateway)).unwrap_or_default(),
                "GlobalIPv6Address": ip6.map(super::network::ip6_str).unwrap_or_default(),
                "GlobalIPv6PrefixLen": v6.map_or(0, |v| v.prefix),
                "DNSNames": null,
            }),
        );
    };
    add(&c.spec.network_mode, c.ip, c.ip6, &c.spec.aliases, &c.spec.ipv4_address, &c.spec.ipv6_address);
    for x in &c.spec.extra_networks {
        let ip6 = c.extra_ip6s.iter().find(|(n, _)| *n == x.name).map(|(_, ip)| *ip);
        add(&x.name, c.extra_ips.iter().find(|(n, _)| *n == x.name).map(|(_, ip)| *ip), ip6, &x.aliases, &x.ipv4_address, &x.ipv6_address);
    }
    Value::Object(out)
}

/// An endpoint's `IPAMConfig`: the fixed addresses it asked for, as Docker
/// shows them (null when none).
fn ipam_config(want4: &str, want6: &str) -> Value {
    let mut m = serde_json::Map::new();
    if !want4.is_empty() {
        m.insert("IPv4Address".into(), want4.into());
    }
    if !want6.is_empty() {
        m.insert("IPv6Address".into(), want6.into());
    }
    if m.is_empty() { Value::Null } else { Value::Object(m) }
}

/// `GET /containers/{id}/json`: [`inspect`] plus what needs the engine's
/// networks and healthcheck state.
fn container_inspect(engine: &Engine, key: &str) -> Result<Value, Error> {
    let id = engine.resolve(key)?;
    let health = engine.health(&id);
    let exec_ids = engine.exec_ids(&id);
    let anon_vols: Vec<String> = engine.volume_list().into_iter().filter(|v| v.anonymous).map(|v| v.name).collect();
    engine.with(&id, |c| {
        let net = engine.lock_net();
        let networks = net.all();
        let mut v = inspect(c, networks, &anon_vols);
        if !exec_ids.is_empty() {
            v["ExecIDs"] = json!(exec_ids);
        }
        v["NetworkSettings"]["Networks"] = endpoints(c, networks);
        // The old top-level fields describe the default bridge only.
        if c.spec.network_mode == "bridge" {
            let ep = v["NetworkSettings"]["Networks"]["bridge"].clone();
            for k in ["EndpointID", "Gateway", "IPPrefixLen", "MacAddress"] {
                v["NetworkSettings"][k] = ep[k].clone();
            }
        }
        if let Some(h) = &health {
            v["State"]["Health"] = json!(h);
        }
        if let Some(hc) = &c.spec.healthcheck {
            v["Config"]["Healthcheck"] = hc.to_json();
        }
        if let Some(t) = c.spec.stop_timeout {
            v["Config"]["StopTimeout"] = t.into();
        }
        if !c.spec.shell.is_empty() {
            v["Config"]["Shell"] = json!(c.spec.shell);
        }
        if let Some(init) = c.spec.init {
            v["HostConfig"]["Init"] = init.into();
        }
        v
    })
}

fn spec_wsl_distro(spec: &super::engine::Spec) -> Option<String> {
    if let Some(d) = spec.wsl_distro.as_deref().filter(|d| super::binds::valid_distro_name(d)) {
        return Some(d.to_owned());
    }
    if spec.mount_info.is_empty() {
        return None;
    }
    let custom = format!("{}/roots/", super::binds::wsl_kiri_dir());
    for m in &spec.mount_info {
        let Some(src) = m["Source"].as_str() else { continue };
        for prefix in [custom.as_str(), "/mnt/wsl/kiri/roots/"] {
            if let Some(rest) = src.strip_prefix(prefix) {
                let d = rest.split('/').next().unwrap_or(rest);
                if super::binds::valid_distro_name(d) {
                    return Some(d.to_owned());
                }
            }
        }
    }
    None
}

/// One parsed `publish` or `expose` container-list filter entry:
/// `<port>[/<proto>]` or `<start>-<end>[/<proto>]` (`tcp`, `udp`, or `sctp`,
/// defaulting to `tcp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PortFilter {
    start: u16,
    end: u16,
    proto: &'static str,
}

impl PortFilter {
    fn parse(key: &str, raw: &str) -> Result<Self, Error> {
        if raw.contains(':') {
            return Err(Error::BadRequest(format!("filter for '{key}' should not contain ':': {raw}")));
        }
        let (range_part, proto) = match raw.split_once('/') {
            Some((r, p)) => {
                let proto = match p.to_ascii_lowercase().as_str() {
                    "tcp" => "tcp",
                    "udp" => "udp",
                    "sctp" => "sctp",
                    _ => return Err(Error::BadRequest(format!("invalid filter '{key}={raw}': invalid protocol '{p}'"))),
                };
                (r, proto)
            }
            None => (raw, "tcp"),
        };
        let parse_num = |s: &str| -> Result<u16, Error> {
            s.parse::<u16>()
                .ok()
                .filter(|&p| p > 0 && s.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| Error::BadRequest(format!("invalid filter '{key}={raw}': invalid port '{s}'")))
        };
        let (start, end) = match range_part.split_once('-') {
            Some((lo, hi)) => {
                let start = parse_num(lo)?;
                let end = parse_num(hi)?;
                if end < start {
                    return Err(Error::BadRequest(format!("invalid filter '{key}={raw}': invalid port range '{range_part}'")));
                }
                (start, end)
            }
            None => {
                let port = parse_num(range_part)?;
                (port, port)
            }
        };
        Ok(Self { start, end, proto })
    }

    fn matches(self, port: u16, proto: &str) -> bool {
        (self.start..=self.end).contains(&port) && self.proto.eq_ignore_ascii_case(proto)
    }
}

fn parse_port_filters(f: &Filters, key: &str) -> Result<Vec<PortFilter>, Error> {
    f.values(key)
        .map(|vals| vals.iter().map(|v| PortFilter::parse(key, v)).collect())
        .transpose()
        .map(Option::unwrap_or_default)
}

/// Matches active bound host ports (`PublicPort` + `Type`); stopped
/// containers and `--network host` containers have no active bindings (`Ports`
/// is empty), matching Docker's `publish` filter.
fn matches_published(c: &Container, filters: &[PortFilter]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let Some(fw) = &c.forwards else { return false };
    fw.bound
        .iter()
        .any(|(b, _, host_port)| filters.iter().any(|pf| pf.matches(*host_port, &b.proto)))
}

/// Matches the container's exposed ports: image/create `ExposedPorts`
/// (`c.spec.exposed`) plus published container ports (`c.spec.ports`).
fn matches_exposed(c: &Container, filters: &[PortFilter]) -> bool {
    if filters.is_empty() {
        return true;
    }
    if c.spec.ports.iter().any(|b| filters.iter().any(|pf| pf.matches(b.container_port, &b.proto))) {
        return true;
    }
    c.spec.exposed.iter().any(|key| {
        let (port_str, proto) = key.split_once('/').unwrap_or((key.as_str(), "tcp"));
        let Ok(port) = port_str.parse::<u16>() else { return false };
        filters.iter().any(|pf| pf.matches(port, proto))
    })
}

fn list(req: &Request, engine: &Engine) -> Result<Value, Error> {
    let f = filters(
        req,
        &[
            "id", "name", "label", "label!", "status", "ancestor", "network", "exited", "volume", "health",
            "publish", "expose", "before", "since", "is-task",
            // Linux ignores this Windows-only filter.
            "isolation",
        ],
    )?;
    if let Some(bad) = f.values("health").and_then(|v| v.iter().find(|v| !super::health::valid_filter(v))) {
        return Err(Error::BadRequest(format!("Unrecognised filter value for health: {bad}")));
    }
    if let Some(bad) = f.values("status").and_then(|v| {
        v.iter().find(|v| !matches!(v.as_str(), "created" | "restarting" | "running" | "removing" | "paused" | "exited" | "dead"))
    }) {
        return Err(Error::BadRequest(format!(
            "invalid filter 'status={bad}': invalid value for state ({bad}): must be one of created, running, paused, restarting, removing, exited, dead"
        )));
    }
    let exited: Option<Vec<i32>> = f
        .values("exited")
        .map(|vals| {
            vals.iter()
                .map(|v| v.parse::<i32>().map_err(|e| Error::BadRequest(format!("invalid filter 'exited={v}': {e}"))))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let is_task = f.bool("is-task").map_err(Error::BadRequest)?;
    let publish_filters = parse_port_filters(&f, "publish")?;
    let expose_filters = parse_port_filters(&f, "expose")?;
    let filter_publish = !publish_filters.is_empty();
    let filter_expose = !expose_filters.is_empty();
    let limit = match req.query("limit").filter(|v| !v.is_empty()) {
        Some(v) => {
            let n = v
                .parse::<isize>()
                .map_err(|_| Error::BadRequest(format!("invalid limit: {v}")))?;
            usize::try_from(n).ok().filter(|n| *n > 0)
        }
        None => None,
    };
    let resolve_ids = |key: &str| -> Result<Vec<String>, Error> {
        f.values(key).unwrap_or_default().iter().map(|v| engine.resolve(v)).collect()
    };
    let (before_ids, since_ids) = (resolve_ids("before")?, resolve_ids("since")?);
    let health = engine.health_statuses();
    // Docker matches the image each `ancestor` value names, by ID (#442).
    let ancestors = f.values("ancestor").map(|v| engine.ancestor_ids(v)).transpose()?;
    // A status filter or a limit lists stopped containers without --all, as Docker does;
    // `before` and `since` keep Docker's default running-only visibility unless `all` is set.
    let all = req.flag("all")
        || limit.is_some()
        || f.values("status").is_some()
        || f.values("exited").is_some();
    let mut rows = engine.each_with_networks(|c, networks| {
        if (!all && c.status != Status::Running) || is_task == Some(true) {
            return Some((c.created, c.id.clone(), None));
        }
        let labels = if c.spec.labels.is_object() { c.spec.labels.clone() } else { json!({}) };
        let first = (!c.spec.left_all_networks)
            .then(|| networks.iter().find(|n| n.name == c.spec.network_mode || n.id == c.spec.network_mode || (c.spec.network_mode == "default" && n.name == "bridge")))
            .flatten();
        let keep = f.any("id", |v| c.id.starts_with(v))
            && f.name(&c.name)
            && f.labels(&labels)
            && f.any("status", |v| v == state_word(c))
            && exited.as_ref().is_none_or(|codes| c.status == Status::Exited && codes.contains(&c.exit_code))
            && ancestors.as_ref().is_none_or(|ids| ids.contains(&c.spec.image_id))
            && f.any("network", |v| {
                first.is_some_and(|n| n.name == v || n.id.starts_with(v))
                    || c.spec.extra_networks.iter().any(|x| networks.iter().find(|n| n.name == x.name).is_some_and(|n| n.name == v || n.id.starts_with(v)))
            })
            && f.any("volume", |v| c.spec.volumes.iter().chain(&c.spec.anon_volumes).any(|n| n == v) || c.spec.mount_info.iter().any(|m| m["Destination"] == v || m["Source"] == v))
            && f.any("health", |v| v == health.get(&c.id).map_or("none", |h| h.status.as_str()))
            && ((!filter_publish && !filter_expose)
                || (filter_publish && matches_published(c, &publish_filters))
                || (filter_expose && matches_exposed(c, &expose_filters)));
        if !keep {
            return Some((c.created, c.id.clone(), None));
        }
        let mut row = json!({
            "Id": c.id,
            "Names": [format!("/{}", c.name)],
            "Image": c.spec.image,
            "ImageID": c.spec.image_id,
            "Command": c.argv().join(" "),
            "Created": time::unix(c.created),
            "State": state_word(c),
            "Status": ps_status(c, health.get(&c.id)),
            // Kiri's own: the window counts "Up 3 s" from these every second.
            // Docker clients ignore fields they don't know.
            "KiriStartedAt": c.started.map(time::unix),
            "KiriFinishedAt": c.finished.map(time::unix),
            "KiriExitCode": c.exit_code,
            "KiriOOMKilled": c.oom_killed,
            "KiriVmStopped": c.vm_stopped,
            "KiriStoppedByUser": c.stopped_by_user,
            "Ports": ports_list(c),
            "Labels": inspected_labels(&c.spec),
            "HostConfig": {"NetworkMode": c.spec.network_mode},
            "NetworkSettings": {"Networks": endpoints(c, networks)},
            "Mounts": c.spec.mount_info,
        });
        if let Some(distro) = spec_wsl_distro(&c.spec) {
            row["KiriWslDistro"] = json!(distro);
        }
        let gpu_labels = super::gpu::requested_gpu_labels(&c.spec.host_opts);
        if !gpu_labels.is_empty() {
            row["KiriGpu"] = json!(gpu_labels);
        }
        Some((c.created, c.id.clone(), Some(row)))
    });
    rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let anchor_pos = |id: &str| {
        rows.iter()
            .position(|(_, cid, _)| cid == id)
            .ok_or_else(|| Error::NotFound(format!("No such container: {id}")))
    };
    let start = before_ids
        .iter()
        .try_fold(0usize, |acc, id| Ok::<_, Error>(acc.max(anchor_pos(id)? + 1)))?;
    let end = since_ids
        .iter()
        .try_fold(rows.len(), |acc, id| Ok::<_, Error>(acc.min(anchor_pos(id)?)))?;
    let mut rows: Vec<Value> = rows
        .into_iter()
        .take(end)
        .skip(start)
        .filter_map(|(_, _, row)| row)
        .collect();
    if let Some(limit) = limit {
        rows.truncate(limit);
    }
    Ok(Value::Array(rows))
}

fn inspect(c: &Container, nets: &[super::network::Network], anon_vols: &[String]) -> Value {
    let when = |t: Option<std::time::SystemTime>| t.map_or_else(|| time::ZERO.to_owned(), time::rfc3339);
    let argv = c.argv();
    let extra_hosts = if !c.spec.extra_hosts_spec.is_empty() {
        json!(c.spec.extra_hosts_spec)
    } else if c.spec.extra_hosts.is_empty() {
        Value::Null
    } else {
        json!(c.spec.extra_hosts.iter().filter_map(|e| e.split_once('\t').map(|(ip, name)| format!("{name}:{ip}"))).collect::<Vec<_>>())
    };
    let host_config = json!({
        "PortBindings": inspect_bindings(&c.spec.ports),
        "PublishAllPorts": c.spec.publish_all_ports,
        "ExtraHosts": extra_hosts,
        "AutoRemove": c.spec.auto_remove,
        "Privileged": c.spec.privileged,
        "CapAdd": c.spec.cap_add,
        "CapDrop": c.spec.cap_drop,
        "SecurityOpt": c.spec.security_opt,
        "ReadonlyRootfs": c.spec.readonly_rootfs,
        "ShmSize": if c.spec.limits.shm_size > 0 { c.spec.limits.shm_size } else { 64 << 20 },
        "Memory": c.spec.limits.memory_max,
        "NanoCpus": c.spec.limits.nano_cpus(),
        "CpuQuota": c.spec.limits.cpu_quota,
        "CpuPeriod": c.spec.limits.cpu_period,
        // Containers saved before the shares were kept have only the
        // weight, from the old straight-line conversion.
        "CpuShares": if c.spec.limits.cpu_shares > 0 {
            c.spec.limits.cpu_shares
        } else if c.spec.limits.cpu_weight > 0 {
            2 + (u64::from(c.spec.limits.cpu_weight) - 1) * 262_142 / 9999
        } else {
            0
        },
        "PidsLimit": c.spec.limits.pids_limit(),
        "NetworkMode": c.spec.network_mode,
        "PidMode": c.spec.pid_mode,
        "VolumesFrom": if c.spec.volumes_from.is_empty() { Value::Null } else { json!(c.spec.volumes_from) },
        "Dns": c.spec.dns,
        "DnsSearch": c.spec.dns_search,
        "DnsOptions": c.spec.dns_options,
        "Links": if c.spec.links.is_empty() { Value::Null } else { json!(c.spec.links.iter().map(|l| format!("/{}:/{}/{}", l.name, c.name, l.alias)).collect::<Vec<_>>()) },
        "RestartPolicy": {"Name": c.spec.restart.name, "MaximumRetryCount": c.spec.restart.max_retries},
        "LogConfig": {"Type": c.spec.log_config.kind, "Config": c.spec.log_config.config},
        "Ulimits": super::hostopts::inspect(&c.spec.host_opts, "Ulimits"),
        "Sysctls": super::hostopts::inspect(&c.spec.host_opts, "Sysctls"),
        "Devices": super::hostopts::inspect(&c.spec.host_opts, "Devices"),
        "DeviceCgroupRules": super::hostopts::inspect(&c.spec.host_opts, "DeviceCgroupRules"),
        "GroupAdd": super::hostopts::inspect(&c.spec.host_opts, "GroupAdd"),
    });
    let mut v = json!({
        "Id": c.id,
        "Created": time::rfc3339(c.created),
        "Path": argv.first().cloned().unwrap_or_default(),
        "Args": argv.iter().skip(1).collect::<Vec<_>>(),
        "State": {
            "Status": state_word(c),
            "Running": c.status == Status::Running,
            "Paused": c.paused,
            "Restarting": false,
            "OOMKilled": c.oom_killed,
            "Dead": false,
            "Pid": c.pid,
            "ExitCode": c.exit_code,
            "Error": "",
            "StartedAt": when(c.started),
            "FinishedAt": when(c.finished),
        },
        "Image": c.spec.image_id,
        "Name": format!("/{}", c.name),
        "RestartCount": c.restart_count,
        "LogPath": Engine::log_path(c),
        "Driver": "overlayfs",
        "Platform": "linux",
        "Config": {
            "Hostname": if c.spec.hostname.is_empty() { c.short_id() } else { c.spec.hostname.as_str() },
            "Domainname": c.spec.domainname,
            "Image": c.spec.image,
            "Entrypoint": if c.spec.entrypoint.is_empty() { Value::Null } else { json!(c.spec.entrypoint) },
            "Cmd": c.spec.cmd,
            "Env": c.spec.env,
            "WorkingDir": c.spec.cwd,
            "User": c.spec.user,
            "Tty": c.spec.tty,
            "OpenStdin": c.spec.open_stdin,
            "AttachStdout": true,
            "AttachStderr": true,
            "Labels": inspected_labels(&c.spec),
            "ExposedPorts": inspect_exposed(&c.spec.ports, &c.spec.exposed),
        },
        "HostConfig": host_config,
        "NetworkSettings": network_settings(c, nets),
        "Mounts": c.spec.mount_info,
    });
    v["ExecIDs"] = Value::Null;
    v["AppArmorProfile"] = json!(super::apparmor::inspect_profile(
        &c.spec.security_opt,
        c.spec.privileged,
        c.started.is_some(),
        super::apparmor::host(),
    ));
    v["ProcessLabel"] = json!(c.spec.process_label);
    v["MountLabel"] = json!(c.spec.mount_label);
    for key in ["MaskedPaths", "ReadonlyPaths"] {
        v["HostConfig"][key] = super::hostopts::system_paths(&c.spec.host_opts, key, c.spec.privileged);
    }
    v["HostConfig"]["CgroupnsMode"] = super::hostopts::inspect(&c.spec.host_opts, "CgroupnsMode");
    v["HostConfig"]["IpcMode"] = super::hostopts::inspect(&c.spec.host_opts, "IpcMode");
    v["HostConfig"]["UTSMode"] = super::hostopts::inspect(&c.spec.host_opts, "UTSMode");
    // Set apart: more keys in the macro above pass its recursion limit.
    v["HostConfig"]["DeviceRequests"] = super::hostopts::inspect(&c.spec.host_opts, "DeviceRequests");
    v["HostConfig"]["MemorySwap"] = json!(c.spec.limits.memory_swap());
    if c.spec.storage_bytes > 0 {
        v["HostConfig"]["StorageOpt"] = json!({"size": format_storage_opt(c.spec.storage_bytes)});
    }
    let mounts = inspect_mounts(&c.spec, |name| anon_vols.iter().any(|a| a == name));
    v["Config"]["Volumes"] = mounts["Volumes"].clone();
    for key in ["Binds", "Mounts", "Tmpfs"] {
        v["HostConfig"][key] = mounts[key].clone();
    }
    v
}

fn network_settings(c: &Container, nets: &[super::network::Network]) -> Value {
    // Another container's namespace: nothing of its own, as Docker shows it.
    if c.spec.network_mode.starts_with("container:") || c.spec.left_all_networks {
        return json!({"IPAddress": "", "IPPrefixLen": 0, "MacAddress": "", "Ports": {}, "Networks": {}});
    }
    let prefix_of = |name: &str, has_ip: bool| if has_ip { nets.iter().find(|n| n.name == name).map_or(16, |n| n.prefix) } else { 0 };
    // An IPv6-only network's IPv4 addresses are Kiri's own, not shown.
    let v4_on = |name: &str| !nets.iter().any(|n| n.name == name && n.no_ipv4);
    let ip = c.ip.filter(|_| v4_on(&c.spec.network_mode)).map(super::network::ip_str).unwrap_or_default();
    let v6 = |name: &str, ip6: Option<[u8; 16]>| {
        let n = nets.iter().find(|n| n.name == name).and_then(|n| n.v6.as_ref()).filter(|_| ip6.is_some());
        (ip6.map(super::network::ip6_str).unwrap_or_default(), n.map_or(0, |v| v.prefix), n.map(|v| super::network::ip6_str(v.gateway)).unwrap_or_default())
    };
    let mut networks = serde_json::Map::new();
    let (ip6, prefix6, gateway6) = v6(&c.spec.network_mode, c.ip6);
    networks.insert(
        c.spec.network_mode.clone(),
        json!({"IPAddress": ip, "IPPrefixLen": prefix_of(&c.spec.network_mode, !ip.is_empty()), "IPAMConfig": ipam_config(&c.spec.ipv4_address, &c.spec.ipv6_address), "Aliases": c.spec.aliases, "NetworkID": "", "MacAddress": c.spec.mac_address, "GlobalIPv6Address": ip6, "GlobalIPv6PrefixLen": prefix6, "IPv6Gateway": gateway6}),
    );
    for x in &c.spec.extra_networks {
        let ip = c.extra_ips.iter().find(|(n, _)| *n == x.name).filter(|_| v4_on(&x.name)).map(|(_, ip)| super::network::ip_str(*ip)).unwrap_or_default();
        let prefix = prefix_of(&x.name, !ip.is_empty());
        let (xip6, xprefix6, xgateway6) = v6(&x.name, c.extra_ip6s.iter().find(|(n, _)| *n == x.name).map(|(_, a)| *a));
        networks.insert(x.name.clone(), json!({"IPAddress": ip, "IPPrefixLen": prefix, "IPAMConfig": ipam_config(&x.ipv4_address, &x.ipv6_address), "Aliases": x.aliases, "NetworkID": "", "MacAddress": x.mac_address, "GlobalIPv6Address": xip6, "GlobalIPv6PrefixLen": xprefix6, "IPv6Gateway": xgateway6}));
    }
    json!({"IPAddress": ip, "IPPrefixLen": prefix_of(&c.spec.network_mode, !ip.is_empty()), "MacAddress": c.spec.mac_address, "GlobalIPv6Address": ip6, "GlobalIPv6PrefixLen": prefix6, "IPv6Gateway": gateway6, "Ports": ports_map(c), "Networks": networks})
}

/// Docker's state word: `paused` is a running container that is frozen.
fn state_word(c: &Container) -> &'static str {
    if c.paused { "paused" } else { c.status.as_str() }
}

fn net_error(m: String) -> Error {
    if m.starts_with("failed to persist ") {
        Error::Io(std::io::Error::other(m))
    } else if m.contains("not found") {
        Error::NotFound(m)
    } else if m.contains("active endpoints") || m.contains("already exists") || m.contains("pre-defined") || m.contains("Pool overlaps") {
        Error::Conflict(m)
    } else {
        Error::BadRequest(m)
    }
}

// Docker returns 403 when a network cannot be removed, even though creating
// a duplicate network returns 409. Keep creation's error mapping separate.
fn network_remove_error(m: String) -> Error {
    if m.ends_with(" has active endpoints") || m.ends_with(" is a pre-defined network and cannot be removed") {
        Error::Forbidden(m)
    } else {
        net_error(m)
    }
}

fn network_json(engine: &Engine, n: &super::network::Network, with_members: bool) -> Value {
    let mut containers = serde_json::Map::new();
    if with_members {
        for (id, name, ip, ip6) in engine.network_members(&n.name) {
            containers.insert(
                id.clone(),
                json!({
                    "Name": name,
                    "EndpointID": id,
                    "MacAddress": "",
                    "IPv4Address": ip.filter(|_| !n.no_ipv4).map(|a| format!("{}/{}", super::network::ip_str(a), n.prefix)).unwrap_or_default(),
                    "IPv6Address": match (ip6, &n.v6) {
                        (Some(a), Some(v)) => format!("{}/{}", super::network::ip6_str(a), v.prefix),
                        _ => String::new(),
                    },
                }),
            );
        }
    }
    let ipam = if n.bridge.is_empty() {
        json!([])
    } else {
        let mut c = json!({"Subnet": n.subnet_str(), "Gateway": super::network::ip_str(n.gateway)});
        if let Some(r) = n.ip_range_str() {
            c["IPRange"] = r.into();
        }
        if !n.aux.is_empty() {
            c["AuxiliaryAddresses"] = n.aux.iter().map(|(k, ip)| (k.clone(), Value::from(super::network::ip_str(*ip)))).collect::<serde_json::Map<_, _>>().into();
        }
        // An IPv6-only network's IPv4 subnet is Kiri's own, not shown.
        let mut configs = if n.no_ipv4 { Vec::new() } else { vec![c] };
        if let Some(v) = &n.v6 {
            let mut c = json!({"Subnet": v.subnet_str(), "Gateway": super::network::ip6_str(v.gateway)});
            if let Some(r) = v.ip_range_str() {
                c["IPRange"] = r.into();
            }
            if !v.aux.is_empty() {
                c["AuxiliaryAddresses"] = v.aux.iter().map(|(k, ip)| (k.clone(), Value::from(super::network::ip6_str(*ip)))).collect::<serde_json::Map<_, _>>().into();
            }
            configs.push(c);
        }
        Value::Array(configs)
    };
    json!({
        "Name": n.name,
        "Id": n.id,
        "Created": time::rfc3339(std::time::UNIX_EPOCH + Duration::from_nanos(n.created_ns)),
        "Scope": "local",
        "Driver": n.driver,
        "EnableIPv4": !n.no_ipv4,
        "EnableIPv6": n.v6.is_some(),
        "IPAM": {"Driver": "default", "Options": if n.ipam_options.is_object() { n.ipam_options.clone() } else { Value::Null }, "Config": ipam},
        "Internal": n.internal,
        "Attachable": n.attachable,
        "Ingress": false,
        "ConfigOnly": false,
        "Containers": containers,
        "Options": super::network::shown_options(n),
        "Labels": if n.labels.is_object() { n.labels.clone() } else { json!({}) },
    })
}

fn network_matches(f: &Filters, dangling: Option<bool>, engine: &Engine, n: &super::network::Network) -> bool {
    let labels = if n.labels.is_object() { n.labels.clone() } else { json!({}) };
    f.stored_name(&n.name)
        && f.network_id(&n.id)
        && f.any("driver", |v| v == n.driver)
        && f.labels(&labels)
        && f.any("scope", |v| v == "local")
        && f.any("type", |v| (v == "custom" && !n.builtin()) || (v == "builtin" && n.builtin()))
        && dangling.is_none_or(|d| d == (!n.builtin() && engine.network_members(&n.name).is_empty()))
}

const NETWORK_FILTERS: &[&str] = &["name", "id", "driver", "label", "label!", "scope", "type", "dangling"];

fn networks(req: &Request, engine: &Engine) -> Result<Value, Error> {
    let f = filters(req, NETWORK_FILTERS)?;
    if f.values("type").is_some_and(|vals| vals.iter().any(|v| !matches!(v.as_str(), "builtin" | "custom"))) {
        return Err(Error::BadRequest("invalid value for filter 'type': must be 'builtin' or 'custom'".into()));
    }
    // Docker's network list (moby daemon/network/filter.go) rejects more than
    // one distinct value (a set, so a repeated string counts once) before parsing.
    if f.values("dangling")
        .is_some_and(|v| v.iter().any(|s| s != &v[0]))
    {
        return Err(Error::BadRequest(
            "got more than one value for filter key \"dangling\"".into(),
        ));
    }
    let dangling = f.bool("dangling").map_err(Error::BadRequest)?;
    let list: Vec<super::network::Network> = engine.lock_net().all().to_vec();
    Ok(Value::Array(list.iter().filter(|n| network_matches(&f, dangling, engine, n)).map(|n| network_json(engine, n, false)).collect()))
}

fn network_inspect(engine: &Engine, key: &str) -> Result<Value, Error> {
    let n = engine.lock_net().find(key).cloned().ok_or_else(|| Error::NotFound(format!("network {key} not found")))?;
    Ok(network_json(engine, &n, true))
}

fn network_create(req: &Request, engine: &Engine) -> Result<Value, Error> {
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let name = body["Name"].as_str().unwrap_or_default();
    match body["Driver"].as_str().unwrap_or("bridge") {
        "" | "bridge" => {}
        d => return Err(Error::BadRequest(format!("Kiri supports only bridge networks, not {d}"))),
    }
    let (ipam, ipam6) = super::network::parse_ipam_both(&body["IPAM"]).map_err(Error::BadRequest)?;
    let settings = super::network::Settings {
        labels: body["Labels"].clone(),
        internal: body["Internal"].as_bool().unwrap_or(false),
        attachable: body["Attachable"].as_bool().unwrap_or(false),
        options: body["Options"].clone(),
        ipam_options: body["IPAM"]["Options"].clone(),
        ipam,
        ipv6: body["EnableIPv6"].as_bool() == Some(true),
        no_ipv4: body["EnableIPv4"].as_bool() == Some(false),
        ipam6,
    };
    let n = engine.network_create(name, settings).map_err(net_error)?;
    Ok(json!({"Id": n.id, "Warning": ""}))
}

fn network_prune(req: &Request, engine: &Engine) -> Result<Value, Error> {
    // While the container list may be missing containers, "unused" can't
    // be told; say so rather than quietly pruning less.
    if let Some(why) = engine.refusal("Networks were not pruned, because the container list may be missing containers that use them") {
        return Err(Error::Conflict(why));
    }
    // Docker takes `until` here too (moby daemon/prune.go); `docker system
    // prune --filter until=…` sends it.
    let f = filters(req, &["label", "label!", "until"])?;
    let until = super::ops::prune_until(&f, "until")?;
    let nets = engine.lock_net();
    let unused: Vec<String> = nets
        .all()
        .iter()
        .filter(|n| {
            !n.builtin()
                && !nets.in_use(&n.name)
                && f.labels(if n.labels.is_object() { &n.labels } else { &Value::Null })
                && super::ops::before(until, n.created_ns as f64 / 1e9)
        })
        .map(|n| n.name.clone())
        .collect();
    drop(nets);
    let mut deleted = Vec::new();
    for n in unused {
        if engine.network_remove(&n).is_ok() {
            deleted.push(n);
        }
    }
    Ok(json!({"NetworksDeleted": deleted}))
}

fn wait(req: &Request, engine: &Engine, id: &str, w: &mut UnixStream) -> io::Result<Next> {
    let id = match engine.resolve(id) {
        Ok(id) => id,
        Err(e) => {
            error(w, e)?;
            return Ok(Next::KeepAlive);
        }
    };
    // Headers go out first: clients take them as "the wait is registered"
    // and only then start the container.
    http::begin_stream(w, 200, "application/json")?;
    let condition = req.query("condition").unwrap_or("not-running");
    let body = match engine.wait(&id, condition) {
        Ok(code) => json!({"StatusCode": code, "Error": null}),
        Err(_) => json!({"StatusCode": 0, "Error": null}),
    };
    http::chunk(w, format!("{body}\n").as_bytes())?;
    http::end(w)?;
    Ok(Next::KeepAlive)
}

fn attach(req: &Request, engine: &Arc<Engine>, key: &str, w: &mut UnixStream, r: &mut BufReader<UnixStream>) -> io::Result<Next> {
    let (want_out, want_err, want_in) = (req.flag("stdout"), req.flag("stderr"), req.flag("stdin"));
    let (id, tty, exits, rx) = match engine.attach(key) {
        Ok(v) => v,
        Err(e) => {
            error(w, e)?;
            return Ok(Next::KeepAlive);
        }
    };
    http::upgrade_if_asked(req, w)?;
    if want_in {
        forward_stdin(engine.clone(), id, Some(exits), r)?;
    }
    pump(rx, tty, want_out, want_err, w)?;
    let _ = w.shutdown(std::net::Shutdown::Write);
    Ok(Next::Close)
}

/// Copies the client's side of a hijacked connection into the process's
/// stdin, on its own thread, ending with CloseStdin at EOF.
fn forward_stdin(engine: Arc<Engine>, id: String, exits: Option<u64>, r: &mut BufReader<UnixStream>) -> io::Result<()> {
    // Anything the client sent right behind the request is already buffered.
    let early = r.buffer().to_vec();
    let mut stream = r.get_ref().try_clone()?;
    std::thread::Builder::new().name("kiri-stdin".into()).spawn(move || {
        if !early.is_empty() && engine.input_for(&id, &early, exits).is_err() {
            return;
        }
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            wait_readable(&stream);
            match io::Read::read(&mut stream, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if engine.input_for(&id, &buf[..n], exits).is_err() {
                        return;
                    }
                }
            }
        }
        let _ = engine.close_stdin_for(&id, exits);
    })?;
    Ok(())
}

/// Waits until a read of `stream` will not block. macOS can leave a thread
/// blocked in recv on a unix socket asleep through the peer's half-close when
/// it closely follows data, though the next read would see the end. For
/// `docker run -i` that was a process waiting forever for the end of its input,
/// in 1 to 5 runs in 100. poll is woken for it.
pub(super) fn wait_readable(stream: &UnixStream) {
    let mut fd = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd. Any other failure leaves the read to block or to
    // report it, as without this.
    while unsafe { libc::poll(&mut fd, 1, -1) } == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {}
}

/// Sends output to an attached client: raw for a terminal, Docker's
/// multiplexed frames otherwise. Ends when the process exits.
fn pump(rx: std::sync::mpsc::Receiver<(Stream, Vec<u8>)>, tty: bool, want_out: bool, want_err: bool, w: &mut UnixStream) -> io::Result<()> {
    for (stream, data) in rx {
        let wanted = match stream {
            Stream::Stdout => want_out,
            Stream::Stderr => want_err,
        };
        if !wanted {
            continue;
        }
        if tty {
            io::Write::write_all(w, &data)?;
        } else {
            http::mux_frame(w, stream as u8, &data)?;
        }
    }
    Ok(())
}

fn resize(req: &Request, engine: &Engine, key: &str) -> Result<(), Error> {
    let n = |k: &str| req.query(k).and_then(|v| v.parse::<u16>().ok()).unwrap_or(0);
    let (rows, cols) = (n("h"), n("w"));
    if rows == 0 || cols == 0 {
        return Ok(());
    }
    engine.resize(key, rows, cols)
}

fn exec_create(req: &Request, engine: &Engine, key: &str) -> Result<Value, Error> {
    let body: Value = serde_json::from_slice(&req.body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?;
    let config = ExecConfig {
        console_size: console_size(&body["ConsoleSize"]),
        argv: strings(&body["Cmd"]).unwrap_or_default(),
        env: strings(&body["Env"]).unwrap_or_default(),
        cwd: body["WorkingDir"].as_str().unwrap_or_default().to_owned(),
        user: body["User"].as_str().unwrap_or_default().to_owned(),
        tty: body["Tty"].as_bool().unwrap_or(false),
        stdin: body["AttachStdin"].as_bool().unwrap_or(false),
        privileged: body["Privileged"].as_bool().unwrap_or(false),
        internal: false,
        caps: None,
        report: false,
    };
    // An exec with no working directory or user inherits the container's.
    let config = engine.with(key, |c| ExecConfig {
        cwd: if config.cwd.is_empty() { c.spec.cwd.clone() } else { config.cwd.clone() },
        user: if config.user.is_empty() { c.spec.user.clone() } else { config.user.clone() },
        privileged: config.privileged || c.spec.privileged,
        ..config.clone()
    })?;
    let id = engine.exec_create(key, config)?;
    Ok(json!({"Id": id}))
}

/// The reason to write on an attached exec's own stream when its process
/// could not be started, as dockerd does: it upgrades the connection first
/// and then reports the failure there, and the exec's exit code is in its
/// inspect. As an HTTP status the docker CLI dropped the reason and said only
/// "unable to upgrade to tcp, received 500" (#1556). None for a request that
/// is itself at fault (no such exec, a paused container), which Docker
/// answers with a status before it upgrades.
fn attached_start_failure(e: &Error) -> Option<String> {
    match e {
        Error::BadRequest(m) if m.starts_with("unable to start container process: ") => Some(m.clone()),
        Error::Io(e) => {
            let msg = kiri_proto::fmt_err_chain(e);
            if msg.contains("is not running") { None } else { Some(msg) }
        }
        _ => None,
    }
}

/// Answers an attached exec that did not start: the connection it asked for,
/// with the reason as its only output.
fn stream_start_failure(req: &Request, tty: bool, why: &str, w: &mut UnixStream) -> io::Result<()> {
    let (tx, rx) = std::sync::mpsc::channel();
    let line = if tty { format!("{why}\r\n") } else { format!("{why}\n") };
    let _ = tx.send((Stream::Stderr, line.into_bytes()));
    drop(tx);
    http::upgrade_if_asked(req, w)?;
    pump(rx, tty, true, true, w)?;
    let _ = w.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn exec_start(req: &Request, engine: &Arc<Engine>, id: &str, w: &mut UnixStream, r: &mut BufReader<UnixStream>) -> io::Result<Next> {
    let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
    let detach = body["Detach"].as_bool().unwrap_or(false);
    if let Some(size) = console_size(&body["ConsoleSize"]) {
        engine.exec_console(id, size);
    }
    let (stdin, tty_cfg) = engine.with_exec(id, |e| (e.config.stdin, e.config.tty)).unwrap_or((false, false));
    let (tty, rx) = match engine.exec_start(id) {
        Ok(v) => v,
        Err(e) => {
            let Some(m) = attached_start_failure(&e).filter(|_| !detach) else {
                error(w, e)?;
                return Ok(Next::KeepAlive);
            };
            if matches!(e, Error::Io(_)) {
                crate::diag::error!("exec did not start", exec = id, error = m);
            }
            stream_start_failure(req, tty_cfg, &m, w)?;
            return Ok(Next::Close);
        }
    };
    if detach {
        // Nobody will read the output; let it drain on its own thread. Out of
        // threads, `rx` is dropped and the engine stops sending it.
        let _ = std::thread::Builder::new().spawn(move || for _ in rx {});
        // 200 with no body, as Docker answers a detached start.
        http::empty(w, 200)?;
        return Ok(Next::KeepAlive);
    }
    http::upgrade_if_asked(req, w)?;
    if stdin {
        forward_stdin(engine.clone(), id.to_owned(), None, r)?;
    }
    pump(rx, tty, true, true, w)?;
    let _ = w.shutdown(std::net::Shutdown::Write);
    Ok(Next::Close)
}

fn exec_inspect(e: &super::engine::Exec) -> Value {
    json!({
        "ID": e.id,
        "ContainerID": e.container_id,
        "Running": e.running,
        "ExitCode": e.exit_code,
        "Pid": e.pid,
        "OpenStdin": e.config.stdin,
        "OpenStdout": true,
        "OpenStderr": true,
        "ProcessConfig": {
            "entrypoint": e.config.argv.first(),
            "arguments": e.config.argv.iter().skip(1).collect::<Vec<_>>(),
            "tty": e.config.tty,
            "user": e.config.user,
            "privileged": false,
        },
    })
}

fn logs(req: &Request, engine: &Engine, id: &str, w: &mut UnixStream) -> io::Result<Next> {
    use super::logfile::{Record, parse_tail, parse_time};
    let (want_out, want_err, stamps) = (req.flag("stdout"), req.flag("stderr"), req.flag("timestamps"));
    if !want_out && !want_err {
        error(w, Error::BadRequest("Bad parameters: you must choose at least one stream".into()))?;
        return Ok(Next::KeepAlive);
    }
    let tail = parse_tail(req.query("tail"));
    let since = req.query("since").and_then(parse_time);
    let until = req.query("until").and_then(parse_time);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    // An `until` already past ends the answer with what is stored.
    let follow = req.flag("follow") && until.is_none_or(|u| u > now);
    let logs = match engine.logs(id, follow) {
        Ok(Some(l)) => l,
        Ok(None) => {
            http::error(w, 501, "configured logging driver does not support reading")?;
            return Ok(Next::KeepAlive);
        }
        Err(e) => {
            error(w, e)?;
            return Ok(Next::KeepAlive);
        }
    };
    let tty = logs.tty;
    let content_type = if tty { "application/vnd.docker.raw-stream" } else { "application/vnd.docker.multiplexed-stream" };
    http::begin_stream(w, 200, content_type)?;
    // Frames are gathered into chunks of up to 32 KiB: one write per line
    // would make a long log slow to read.
    let mut out = Vec::with_capacity(40 << 10);
    let mut line = Vec::new();
    let mut put = |r: &Record, out: &mut Vec<u8>| -> io::Result<()> {
        let wanted = match r.stream {
            Stream::Stdout => want_out,
            Stream::Stderr => want_err,
        };
        if !wanted || since.is_some_and(|s| r.time < s) {
            return Ok(());
        }
        let data = if stamps {
            line.clear();
            line.extend_from_slice(time::rfc3339(std::time::UNIX_EPOCH + std::time::Duration::from_nanos(r.time)).as_bytes());
            line.push(b' ');
            line.extend_from_slice(&r.data);
            &line[..]
        } else {
            &r.data[..]
        };
        if tty { out.extend_from_slice(data) } else { http::mux_frame(out, r.stream as u8, data)? }
        Ok(())
    };
    let past_until = |r: &Record| until.is_some_and(|u| r.time > u);
    let mut ended = false;
    for r in logs.past.tail(tail) {
        if past_until(&r) {
            ended = true;
            break;
        }
        put(&r, &mut out)?;
        if out.len() >= 32 << 10 {
            http::chunk(w, &out)?;
            out.clear();
        }
    }
    http::chunk(w, &out)?;
    out.clear();
    if let (Some(rx), false) = (logs.live, ended) {
        let mut client_gone = false;
        'live: loop {
            let r = match rx.recv_timeout(std::time::Duration::from_millis(200)) {
                Ok(r) => r,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if peer_disconnected(w) {
                        client_gone = true;
                        break 'live;
                    }
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break 'live,
            };
            let mut next = Some(r);
            // Whatever else is already waiting goes in the same chunk.
            while let Some(r) = next {
                if past_until(&r) {
                    http::chunk(w, &out)?;
                    break 'live;
                }
                put(&r, &mut out)?;
                next = if out.len() < 32 << 10 { rx.try_recv().ok() } else { None };
            }
            http::chunk(w, &out)?;
            out.clear();
        }
        if client_gone {
            return Ok(Next::Close);
        }
    }
    http::end(w)?;
    Ok(Next::KeepAlive)
}

/// Returns whether the peer end of `stream` has closed without consuming any
/// unread bytes on the socket.
fn peer_disconnected(stream: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    let mut pfd = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: `pfd` is a valid single-element pollfd for a live socket descriptor.
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    if rc <= 0 {
        return false;
    }
    if pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
        return true;
    }
    if pfd.revents & libc::POLLIN != 0 {
        let mut b = [0u8; 1];
        // SAFETY: `b` is a valid 1-byte buffer; MSG_PEEK | MSG_DONTWAIT neither consumes data nor blocks.
        let n = unsafe { libc::recv(stream.as_raw_fd(), b.as_mut_ptr().cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
        if n == 0 {
            return true;
        }
    }
    false
}

/// `KILL`, `SIGTERM`, `9` … as a Linux signal number: it is delivered in
/// the guest, and macOS numbers several signals differently.
/// One frame from a guest copy connection.
pub(super) fn guest_frame(f: &mut std::fs::File) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut buf = vec![0u8; 4];
    f.read_exact(&mut buf)?;
    let len = kiri_proto::frame_len(buf[..4].try_into().expect("4 bytes")).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
    buf.resize(len, 0);
    f.read_exact(&mut buf[4..])?;
    Ok(buf)
}

/// Sends a copy-in archive as `copy_flags::CHUNKED` chunks, then the empty
/// one that ends it. An error is the archive's own source failing; if the
/// guest stops reading (it refused, and says why) sending just stops.
pub(super) fn send_chunks(archive: &mut dyn io::Read, to_guest: &mut impl io::Write) -> io::Result<()> {
    let mut buf = vec![0u8; 4 + (256 << 10)];
    loop {
        let n = match archive.read(&mut buf[4..]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        buf[..4].copy_from_slice(&(n as u32).to_le_bytes());
        if to_guest.write_all(&buf[..4 + n]).is_err() || n == 0 {
            return Ok(());
        }
    }
}

/// The guest says why a copy failed; Docker's status codes follow from it.
pub(super) fn copy_error(m: &str) -> Error {
    if let Some(m) = m.strip_prefix("notfound: ") {
        Error::NotFound(m.to_owned())
    } else if let Some(m) = m.strip_prefix("forbidden: ") {
        Error::Forbidden(m.to_owned())
    } else if let Some(m) = m.strip_prefix("notdir: ") {
        Error::BadRequest(m.to_owned())
    } else if m.contains("no such container") {
        Error::NotFound(m.to_owned())
    } else {
        Error::BadRequest(m.to_owned())
    }
}

/// Go's `os.FileMode` bits, which the CLI reads from the stat header.
fn go_file_mode(mode: u32) -> u32 {
    let mut m = mode & 0o777;
    m |= match mode & 0o170000 {
        0o040000 => 1 << 31,
        0o120000 => 1 << 27,
        0o060000 => 1 << 26,
        0o020000 => (1 << 26) | (1 << 21),
        0o010000 => 1 << 25,
        0o140000 => 1 << 24,
        _ => 0,
    };
    if mode & 0o4000 != 0 {
        m |= 1 << 23;
    }
    if mode & 0o2000 != 0 {
        m |= 1 << 22;
    }
    if mode & 0o1000 != 0 {
        m |= 1 << 20;
    }
    m
}

fn path_stat_header(e: &kiri_proto::FsEntry<'_>, link: &str) -> String {
    let mtime = std::time::UNIX_EPOCH + Duration::new(e.mtime.max(0) as u64, e.mtime_nsec);
    let stat = json!({"name": e.name, "size": e.size, "mode": go_file_mode(e.mode), "mtime": time::rfc3339(mtime), "linkTarget": link});
    format!("X-Docker-Container-Path-Stat: {}\r\n", kiri_image::b64::encode(stat.to_string().as_bytes()))
}

const COPY_OUT_CHUNK: usize = 64 * 1024;

pub(super) fn use_paced_copy(caller: &Caller) -> bool {
    cfg!(target_os = "macos") && *caller == Caller::Container
}

/// Streams a `COPY_PORT` archive (`OUT` or `EXPORT`) to an HTTP chunked
/// response. When `paced` is true, sends a 1-byte credit ack before reading
/// each `<= 64 KiB` chunk and finishes `f` before `http::chunk` writes to `w`,
/// so `COPY_PORT` never fills its host buffer while `w` blocks on
/// `ENGINE_API_PORT` (#874).
pub(super) fn stream_copy_out(f: &mut (impl io::Read + io::Write), w: &mut impl io::Write, paced: bool) -> io::Result<()> {
    let mut buf = vec![0u8; COPY_OUT_CHUNK];
    if paced {
        let mut hdr = [0u8; 4];
        loop {
            f.write_all(&[1])?;
            f.read_exact(&mut hdr)?;
            let n = u32::from_le_bytes(hdr) as usize;
            if n == 0 {
                return Ok(());
            }
            if n > COPY_OUT_CHUNK {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("oversized paced copy chunk {n}")));
            }
            f.read_exact(&mut buf[..n])?;
            http::chunk(w, &buf[..n])?;
        }
    }
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        http::chunk(w, &buf[..n])?;
    }
}

/// `docker cp` out of a container (GET), or the stat it starts with (HEAD).
pub(super) fn archive_get(req: &Request, engine: &Engine, id: &str, caller: &Caller, w: &mut UnixStream) -> io::Result<Next> {
    let path = req.query("path").unwrap_or("/");
    let (op, paced, flags) = if req.method == "HEAD" {
        (kiri_proto::copy_op::STAT, false, 0)
    } else {
        let paced = use_paced_copy(caller);
        let flags = if paced { kiri_proto::copy_flags::PACED } else { 0 };
        (kiri_proto::copy_op::OUT, paced, flags)
    };
    let stream = match engine.copy(id, op, path, flags) {
        Ok(s) => s,
        Err(e) => return reply(w, Err(e), 200),
    };
    let mut f = stream.try_clone_file()?;
    let frame = guest_frame(&mut f)?;
    let header = match kiri_proto::decode(&frame) {
        Ok(kiri_proto::Msg::CopyStat { entry, link }) => path_stat_header(&entry, link),
        Ok(kiri_proto::Msg::Error(m)) => {
            // HEAD answers carry no body, so the reason goes nowhere; the CLI
            // reports "no such file" from the status alone.
            if req.method == "HEAD" {
                let status = match copy_error(m) {
                    Error::NotFound(_) => 404,
                    Error::Forbidden(_) => 403,
                    _ => 400,
                };
                http::head_only(w, status, "")?;
                return Ok(Next::KeepAlive);
            }
            return reply(w, Err(copy_error(m)), 200);
        }
        other => return reply(w, Err(Error::Io(io::Error::other(format!("unexpected copy reply: {other:?}")))), 200),
    };
    if req.method == "HEAD" {
        http::head_only(w, 200, &header)?;
        return Ok(Next::KeepAlive);
    }
    http::begin_stream_with(w, 200, "application/x-tar", &header)?;
    stream_copy_out(&mut f, w, paced)?;
    http::end(w)?;
    drop(stream);
    Ok(Next::KeepAlive)
}

/// `docker cp` into a container: the body is a tar archive, streamed to the
/// guest as it arrives.
#[derive(Debug, PartialEq)]
enum Upload {
    Tar,
    Gzip,
    Zstd,
    Unsupported(&'static str),
}

/// What an archive upload (`docker cp` in, `docker load`) is, from its first
/// bytes. Docker accepts tar, gzip, bzip2, xz and zstd here; anything that
/// isn't compressed is tar.
fn upload_compression(head: &[u8]) -> Upload {
    match head {
        [0x1f, 0x8b, ..] => Upload::Gzip,
        [b'B', b'Z', b'h', ..] => Upload::Unsupported("bzip2"),
        [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => Upload::Unsupported("xz"),
        [0x28, 0xb5, 0x2f, 0xfd, ..] => Upload::Zstd,
        _ => Upload::Tar,
    }
}

/// A read of the upload failed. A damaged gzip or zstd archive is the
/// client's input, as a damaged tar is (the guest refuses that one with 400).
fn upload_error(gzip: bool, e: io::Error) -> Error {
    if gzip {
        Error::BadRequest(format!("the gzip archive is damaged or cut short: {e}"))
    } else if e.get_ref().is_some_and(|inner| inner.is::<ZstdDamaged>()) {
        Error::BadRequest(e.to_string())
    } else {
        Error::Io(e)
    }
}

/// What `ZstdFrames` fails a read with, so `upload_error` knows the archive
/// and not the connection was at fault.
#[derive(Debug)]
struct ZstdDamaged(String);

impl std::fmt::Display for ZstdDamaged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the zstd archive is damaged or cut short: {}", self.0)
    }
}

impl std::error::Error for ZstdDamaged {}

/// A zstd upload, decompressed: every frame of it, one after the other, as
/// `zstd -d` reads a file (`pzstd` and `zstd` on several inputs write more
/// than one frame). The decoder reads one frame and stops.
struct ZstdFrames<R: io::BufRead> {
    /// None between frames and at the end.
    frame: Option<ruzstd::decoding::StreamingDecoder<R, ruzstd::decoding::FrameDecoder>>,
    /// The source, while no frame holds it.
    source: Option<R>,
}

impl<R: io::BufRead> ZstdFrames<R> {
    fn new(source: R) -> ZstdFrames<R> {
        ZstdFrames { frame: None, source: Some(source) }
    }
}

impl<R: io::BufRead> io::Read for ZstdFrames<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let damaged = |e: String| io::Error::new(io::ErrorKind::InvalidData, ZstdDamaged(e));
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(frame) = &mut self.frame {
                let n = frame.read(buf).map_err(|e| damaged(e.to_string()))?;
                if n > 0 {
                    return Ok(n);
                }
                // This frame is done: the source goes back for the next one.
                self.source = self.frame.take().map(ruzstd::decoding::StreamingDecoder::into_inner);
            }
            let Some(mut source) = self.source.take() else { return Ok(0) };
            if source.fill_buf()?.is_empty() {
                return Ok(0);
            }
            self.frame = Some(ruzstd::decoding::StreamingDecoder::new(source).map_err(|e| damaged(e.to_string()))?);
        }
    }
}

/// Copies at most `limit` bytes from `reader` into `writer`, failing before
/// writing byte `limit + 1` so compressed upload bombs cannot fill disk.
fn copy_bounded(mut reader: impl io::Read, mut writer: impl io::Write, limit: u64) -> io::Result<u64> {
    let mut buf = [0u8; 64 * 1024];
    let mut copied = 0u64;
    loop {
        let remaining = limit.saturating_sub(copied);
        if remaining == 0 {
            let mut probe = [0u8; 1];
            return if reader.read(&mut probe)? == 0 {
                Ok(copied)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("archive exceeds the {limit}-byte limit"),
                ))
            };
        }
        let cap = (buf.len() as u64).min(remaining) as usize;
        let n = reader.read(&mut buf[..cap])?;
        if n == 0 {
            return Ok(copied);
        }
        writer.write_all(&buf[..n])?;
        copied += n as u64;
    }
}

/// The upload as tar: `head` (its first bytes, already read) then `rest`.
fn upload_reader<'a>(head: Vec<u8>, rest: impl io::Read + 'a) -> Result<Box<dyn io::Read + 'a>, Error> {
    use std::io::Read;
    match upload_compression(&head) {
        Upload::Tar => Ok(Box::new(io::Cursor::new(head).chain(rest))),
        Upload::Gzip => Ok(Box::new(flate2::read::MultiGzDecoder::new(io::Cursor::new(head).chain(rest)))),
        Upload::Zstd => Ok(Box::new(ZstdFrames::new(io::BufReader::new(io::Cursor::new(head).chain(rest))))),
        Upload::Unsupported(kind) => Err(Error::BadRequest(format!("a {kind}-compressed archive isn't supported yet: send it as tar, gzip or zstd"))),
    }
}

pub(super) fn archive_put(req: &Request, engine: &Engine, id: &str, w: &mut UnixStream, r: &mut BufReader<UnixStream>) -> io::Result<Next> {
    use kiri_proto::copy_flags;
    let raw_path = req.query("path").unwrap_or("/");
    let mut flags = copy_flags::CHUNKED;
    let path = if req.flag("copyUIDGID") {
        flags |= copy_flags::KEEP_OWNERS;
        let user = engine.with(id, |c| c.spec.user.clone()).unwrap_or_default();
        if user.is_empty() { raw_path.to_owned() } else { format!("{raw_path}\0{user}") }
    } else {
        raw_path.to_owned()
    };
    if req.flag("noOverwriteDirNonDir") {
        flags |= copy_flags::NO_OVERWRITE_DIR_NON_DIR;
    }
    // Resolve the container and open the guest copy session before reading the
    // body so missing containers fail with 404 without emitting `100 Continue`.
    let stream = match engine.copy(id, kiri_proto::copy_op::IN, &path, flags) {
        Ok(s) => s,
        Err(e) => {
            error_closing(w, e)?;
            return Ok(Next::Close);
        }
    };
    // Docker takes the archive plain or compressed; the guest unpacks tar.
    use std::io::Read;
    let mut body = http::Body::new(req, r);
    let mut head = Vec::with_capacity(6);
    (&mut body).take(6).read_to_end(&mut head)?;
    let gzip = upload_compression(&head) == Upload::Gzip;
    let mut archive = match upload_reader(head, body) {
        Ok(a) => a,
        Err(e) => {
            error_closing(w, e)?;
            return Ok(Next::Close);
        }
    };
    let mut to_guest = stream.try_clone_file()?;
    if let Err(e) = send_chunks(&mut archive, &mut to_guest) {
        // The body broke off or isn't valid gzip: dropping the stream ends
        // the guest's copy.
        error_closing(w, upload_error(gzip, e))?;
        return Ok(Next::Close);
    }
    let mut from_guest = stream.try_clone_file()?;
    let result = match guest_frame(&mut from_guest) {
        Ok(frame) => match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => Ok(()),
            Ok(kiri_proto::Msg::Error(m)) => Err(copy_error(m)),
            Ok(other) => Err(Error::Io(io::Error::other(format!("unexpected copy reply: {other:?}")))),
            Err(e) => Err(Error::Io(io::Error::other(format!("bad copy reply: {e:?}")))),
        },
        Err(e) => Err(Error::Io(e)),
    };
    // Docker answers 200 with no body. The archive was read to its end, so
    // the connection serves the client's next request (docker-java pools it
    // and sends `start` next); after a refusal the body may be partly unread.
    match result {
        // Whatever the guest left unread is read here (normally nothing).
        Ok(()) if io::copy(&mut archive, &mut io::sink()).is_ok() => {
            http::respond(w, 200, "text/plain", b"")?;
            Ok(Next::KeepAlive)
        }
        Ok(()) => {
            error_closing(w, Error::BadRequest("the archive could not be read to its end".into()))?;
            Ok(Next::Close)
        }
        Err(e) => {
            error_closing(w, e)?;
            Ok(Next::Close)
        }
    }
}

/// `POST /kiri/containers/{id}/upper`: `kiri import`'s copy of the writable
/// layer a container had on Docker Desktop or OrbStack, an uncompressed OCI
/// layer tar (whiteouts as `.wh.` files), unpacked by the guest into the
/// container's own writable layer (copy.rs, `copy_op::UPPER`). Only for a
/// container that is not running and has no writable layer yet. A
/// container's connection never gets here (`container_may`).
pub(super) fn upper_put(req: &Request, engine: &Engine, id: &str, w: &mut UnixStream, r: &mut BufReader<UnixStream>) -> io::Result<Next> {
    let refused = match engine.with(id, |c| c.status == Status::Running || c.paused) {
        Ok(true) => Some(Error::Conflict(format!("container {id} is running: its writable layer can only be brought in before it runs"))),
        Ok(false) => None,
        Err(e) => Some(e),
    };
    if let Some(e) = refused {
        error_closing(w, e)?;
        return Ok(Next::Close);
    }
    let mut body = http::Body::new(req, r);
    let stream = match engine.copy(id, kiri_proto::copy_op::UPPER, "/", kiri_proto::copy_flags::CHUNKED) {
        Ok(s) => s,
        Err(e) => {
            error_closing(w, e)?;
            return Ok(Next::Close);
        }
    };
    let mut to_guest = stream.try_clone_file()?;
    if let Err(e) = send_chunks(&mut body, &mut to_guest) {
        // Cut short: dropping the stream ends the guest's copy, which then
        // leaves the container as it was.
        error_closing(w, Error::BadRequest(format!("the layer could not be read: {e}")))?;
        return Ok(Next::Close);
    }
    let mut from_guest = stream.try_clone_file()?;
    let result = match guest_frame(&mut from_guest) {
        Ok(frame) => match kiri_proto::decode(&frame) {
            Ok(kiri_proto::Msg::CopyDone) => Ok(()),
            Ok(kiri_proto::Msg::Error(m)) if m.contains("in use") || m.contains("already has") => Err(Error::Conflict(m.to_owned())),
            Ok(kiri_proto::Msg::Error(m)) => Err(copy_error(m)),
            Ok(other) => Err(Error::Io(io::Error::other(format!("unexpected copy reply: {other:?}")))),
            Err(e) => Err(Error::Io(io::Error::other(format!("bad copy reply: {e:?}")))),
        },
        Err(e) => Err(Error::Io(e)),
    };
    match result {
        Ok(()) if io::copy(&mut body, &mut io::sink()).is_ok() => {
            http::empty(w, 204)?;
            Ok(Next::KeepAlive)
        }
        Ok(()) => {
            error_closing(w, Error::BadRequest("the layer could not be read to its end".into()))?;
            Ok(Next::Close)
        }
        Err(e) => {
            error_closing(w, e)?;
            Ok(Next::Close)
        }
    }
}

/// A signal by name or number for a stop signal Docker has already
/// accepted; one it could not parse is SIGTERM, Docker's default.
pub(super) fn signal(name: &str) -> u32 {
    parse_signal(name).unwrap_or(15)
}

/// Linux's signals by name, as Docker's `signal.SignalMap` has them.
const SIGNALS: [(&str, u32); 34] = [
    ("HUP", 1), ("INT", 2), ("QUIT", 3), ("ILL", 4), ("TRAP", 5), ("ABRT", 6), ("IOT", 6), ("BUS", 7),
    ("FPE", 8), ("KILL", 9), ("USR1", 10), ("SEGV", 11), ("USR2", 12), ("PIPE", 13), ("ALRM", 14), ("TERM", 15),
    ("STKFLT", 16), ("CHLD", 17), ("CLD", 17), ("CONT", 18), ("STOP", 19), ("TSTP", 20), ("TTIN", 21), ("TTOU", 22),
    ("URG", 23), ("XCPU", 24), ("XFSZ", 25), ("VTALRM", 26), ("PROF", 27), ("WINCH", 28), ("IO", 29), ("POLL", 29),
    ("PWR", 30), ("SYS", 31),
];

/// Docker's `signal.ParseSignal` plus its platform check: a number, or a
/// name with or without `SIG` in any case (`term`, `SIGPWR`, `RTMIN+3`,
/// `RTMAX-2`). Anything else is Docker's 400, never a guess.
pub(super) fn parse_signal(raw: &str) -> Result<u32, Error> {
    let invalid = || Error::BadRequest(format!("Invalid signal: {raw}"));
    if let Ok(n) = raw.parse::<i64>() {
        return match n {
            0 => Err(invalid()),
            1..=31 | 34..=64 => Ok(n as u32),
            _ => Err(Error::BadRequest(format!("the linux daemon does not support signal {n}"))),
        };
    }
    let upper = raw.to_ascii_uppercase();
    let name = upper.strip_prefix("SIG").unwrap_or(&upper);
    if let Some(&(_, n)) = SIGNALS.iter().find(|(s, _)| *s == name) {
        return Ok(n);
    }
    // Real-time signals: RTMIN is 34, RTMAX 64; Docker names RTMIN+1…+15
    // and RTMAX-14…-1.
    let offset = |rest: &str, sign: char| -> Option<u32> {
        if rest.is_empty() {
            return Some(0);
        }
        let n: u32 = rest.strip_prefix(sign)?.parse().ok()?;
        (1..=15).contains(&n).then_some(n)
    };
    if let Some(n) = name.strip_prefix("RTMIN").and_then(|r| offset(r, '+')) {
        return Ok(34 + n);
    }
    if let Some(n) = name.strip_prefix("RTMAX").and_then(|r| offset(r, '-')).filter(|n| *n <= 14) {
        return Ok(64 - n);
    }
    Err(invalid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_remove_error_matches_docker_status() {
        let (root, engine) = engine_in("network-http", false);
        let request = |method: &str, path: &str, body: Vec<u8>| {
            let (mut w, client) = UnixStream::pair().unwrap();
            let mut r = BufReader::new(w.try_clone().unwrap());
            let req = Request::internal(method, path, &[], body);
            route(&req, &engine, &Caller::Host, &mut w, &mut r).unwrap();
            drop(w);
            drop(r);
            let mut got = String::new();
            io::Read::read_to_string(&mut &client, &mut got).unwrap();
            got
        };
        engine.network_create("example", Default::default()).unwrap();
        let ip = engine.lock_net().allocate_avoiding("example", &[]).unwrap();
        for (path, message) in [("/networks/example", "active endpoints"), ("/networks/bridge", "pre-defined network")] {
            let got = request("DELETE", path, Vec::new());
            assert!(got.starts_with("HTTP/1.1 403") && got.contains(message), "{got}");
        }
        assert!(engine.lock_net().find("example").is_some());
        let got = request("DELETE", "/networks/missing", Vec::new());
        assert!(got.starts_with("HTTP/1.1 404"), "{got}");
        let got = request("POST", "/networks/create", br#"{"Name":"example","CheckDuplicate":true}"#.to_vec());
        assert!(got.starts_with("HTTP/1.1 409"), "{got}");
        engine.lock_net().release("example", ip);
        let got = request("DELETE", "/networks/example", Vec::new());
        assert!(got.starts_with("HTTP/1.1 204"), "{got}");
        assert!(engine.lock_net().find("example").is_none());
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// A loopback registry that takes only `Basic me:pw`.
    fn basic_registry() -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let want = format!("Basic {}", kiri_image::b64::encode(b"me:pw"));
        std::thread::spawn(move || {
            for c in listener.incoming() {
                let Ok(mut c) = c else { break };
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && c.read(&mut b).unwrap_or(0) == 1 {
                    head.push(b[0]);
                }
                let ok = String::from_utf8_lossy(&head).lines().any(|l| l.split_once(':').is_some_and(|(k, v)| k.eq_ignore_ascii_case("authorization") && v.trim() == want));
                let status = if ok { "200 OK" } else { "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"kiri\"" };
                let _ = write!(c, "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        });
        host
    }

    /// docker-java sends every AuthConfig field, unused ones as JSON null,
    /// in `X-Registry-Auth` and in `POST /auth`; Docker reads null as empty (#654).
    #[test]
    fn registry_auth_with_null_fields_signs_in() {
        let host = basic_registry();
        let json = format!(r#"{{"username":"me","password":"pw","serveraddress":"{host}","identitytoken":null,"registrytoken":null,"email":null,"auth":null,"stackOrchestrator":null}}"#);
        let header = kiri_image::b64::encode(json.as_bytes()).replace('+', "-").replace('/', "_").trim_end_matches('=').to_owned();
        let pull = Request::internal("POST", "/images/create", &[], Vec::new()).with_header("X-Registry-Auth", &header);
        client_for(&pull).login(&host).expect("pull client signs in with the header's password");
        assert!(client_for(&Request::internal("POST", "/images/create", &[], Vec::new())).login(&host).is_err(), "no header is anonymous");

        let login = auth(&Request::internal("POST", "/auth", &[], json.into_bytes())).expect("POST /auth with null fields");
        assert_eq!(login["Status"], "Login Succeeded");
        let wrong = format!(r#"{{"username":"me","password":"nope","serveraddress":"{host}","identitytoken":null,"email":null}}"#);
        assert!(matches!(auth(&Request::internal("POST", "/auth", &[], wrong.into_bytes())), Err(Error::Unauthorized(_))));
        assert!(matches!(auth(&Request::internal("POST", "/auth", &[], b"not json".to_vec())), Err(Error::BadRequest(_))));
    }

    /// A null server address, or every field null, in `X-Registry-Auth`.
    #[test]
    fn registry_auth_header_with_null_address_or_all_null() {
        let host = basic_registry();
        let hdr = |json: String| kiri_image::b64::encode(json.as_bytes()).replace('+', "-").replace('/', "_").trim_end_matches('=').to_owned();
        let pull = |h: &str| client_for(&Request::internal("POST", "/images/create", &[], Vec::new()).with_header("X-Registry-Auth", h));
        let null_addr = hdr(r#"{"username":"me","password":"pw","serveraddress":null,"identitytoken":null}"#.into());
        pull(&null_addr).login(&host).expect("a null server address still signs in");
        let all_null = hdr(r#"{"username":null,"password":null,"auth":null,"serveraddress":null,"identitytoken":null,"registrytoken":null}"#.into());
        assert!(pull(&all_null).login(&host).is_err(), "every field null is anonymous");
        let addr_only = hdr(format!(r#"{{"serveraddress":"{host}","username":null,"password":null,"auth":null,"identitytoken":null,"registrytoken":null}}"#));
        assert!(pull(&addr_only).login(&host).is_err(), "an address with no credentials is anonymous");
    }

    /// The builder's test-only routes are not in a build without the
    /// `build-test-routes` feature, whatever the environment says: they
    /// answer as any unknown route. Run in a child process of this test
    /// binary, so the variable is set for it alone.
    #[test]
    fn test_only_build_routes_are_absent_from_a_default_build() {
        if cfg!(feature = "build-test-routes") {
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "daemon::api::tests::test_only_build_routes_child", "--include-ignored", "--nocapture"])
            .env("KIRI_BUILD_PORTS_TEST", "1")
            .env("KIRI_TEST_ROUTES_CHILD", "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && text.contains("1 passed"), "{text}");
    }

    /// A CRI image volume line passes the start-time revalidation in its
    /// place among the others, only for an owned container, and only as
    /// the CRI service writes it.
    #[test]
    fn a_cri_image_volume_line_is_kept_through_revalidation_and_checked() {
        let root = std::env::temp_dir().join(format!("kiri-image-volume-line-{}", super::super::engine::random_hex(8)));
        let engine = super::super::engine::boot_without_vm(&root);
        let (a, b) = (format!("sha256:{}", "a".repeat(64)), format!("sha256:{}", "b".repeat(64)));
        let image = format!("{a},{b}\t/data\timage,ro,sub=etc/app");
        let tmpfs = "tmpfs\t/run/x\ttmpfs,mode=755".to_owned();
        let guest = vec![tmpfs.clone(), image.clone(), tmpfs.clone()];
        assert_eq!(revalidate_mounts_for(&engine, &guest, &[], |_| None, false).unwrap(), guest);
        assert_eq!(revalidate_and_refresh_mounts(&engine, &guest, &[], false, true).unwrap(), guest);
        assert!(revalidate_and_refresh_mounts(&engine, &guest, &[], false, false).is_err(), "a Docker container has no image volume");
        for bad in [
            format!("/etc\t/data\timage,ro"),
            format!("{a}\t/data\timage"),
            format!("{a}\tdata\timage,ro"),
            format!("{a}\t/data/../etc\timage,ro"),
            format!("{a}\t/data\timage,ro,sub=../x"),
            format!("{a}\t/data\timage,ro,sub=/x"),
            format!("{a}\t/data\timage,ro,rw"),
            format!("sha256:{}\t/data\timage,ro", "A".repeat(64)),
            format!("{a},\t/data\timage,ro"),
        ] {
            assert!(revalidate_mounts_for(&engine, &[bad.clone()], &[], |_| None, false).is_err(), "{bad:?}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore = "run by test_only_build_routes_are_absent_from_a_default_build"]
    fn test_only_build_routes_child() {
        assert_eq!(std::env::var("KIRI_TEST_ROUTES_CHILD").as_deref(), Ok("1"));
        let root = std::env::temp_dir().join(format!("kiri-test-routes-{}", super::super::engine::random_hex(8)));
        let engine = super::super::engine::boot_without_vm(&root);
        for path in ["/kiri/build/steps", "/kiri/build/golden"] {
            let (mut w, client) = UnixStream::pair().unwrap();
            let mut r = BufReader::new(w.try_clone().unwrap());
            let req = Request::internal("POST", path, &[], br#"{"context":"/","dockerfile":"FROM scratch"}"#.to_vec());
            route(&req, &engine, &Caller::Host, &mut w, &mut r).unwrap();
            drop(w);
            drop(r);
            let mut got = String::new();
            io::Read::read_to_string(&mut &client, &mut got).unwrap();
            assert!(got.starts_with("HTTP/1.1 404") && got.contains("does not support"), "{path}: {got}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// One prune command sends its filters to every prune: volumes and
    /// networks go only when their labels match, as in Docker; a volume
    /// with driver options is never pruned; networks take `until`.
    #[test]
    fn volume_and_network_prune_follow_labels() {
        let root = std::env::temp_dir().join(format!("kiri-prune-labels-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = super::super::engine::boot_without_vm(&root);
        engine.volume_ensure_with("v-keep", json!({"keep": "1"}), Default::default()).unwrap();
        engine.volume_ensure_with("v-plain", json!({}), Default::default()).unwrap();
        engine.volume_ensure_with("v-opts", json!({}), [("type".to_owned(), "tmpfs".to_owned()), ("device".to_owned(), "tmpfs".to_owned())].into()).unwrap();
        let vp = |f: &str| volume_prune(&Request::internal("POST", "/volumes/prune", &[("filters", f)], Vec::new()), &engine);
        let names = |v: Result<Value, Error>, key: &str| -> Vec<String> { serde_json::from_value(v.unwrap()[key].clone()).unwrap() };
        assert!(names(vp(r#"{"all":["true"],"label":["nope=1"]}"#), "VolumesDeleted").is_empty());
        assert!(names(vp(r#"{"label!":["keep=1"]}"#), "VolumesDeleted").is_empty(), "named volumes need all");
        assert!(matches!(vp(r#"{"all":["yes"]}"#), Err(Error::BadRequest(_))));
        assert_eq!(names(vp(r#"{"all":["True"],"label!":["keep=1"]}"#), "VolumesDeleted"), ["v-plain"]);
        assert!(engine.volume_get("v-opts").is_some() && engine.volume_get("v-keep").is_some());

        let settings = |labels: Value| super::super::network::Settings { labels, ..Default::default() };
        engine.lock_net().create("n-keep", settings(json!({"keep": "1"}))).unwrap();
        engine.lock_net().create("n-plain", settings(Value::Null)).unwrap();
        let np = |f: &str| network_prune(&Request::internal("POST", "/networks/prune", &[("filters", f)], Vec::new()), &engine);
        assert!(names(np(r#"{"label":["nope=1"]}"#), "NetworksDeleted").is_empty());
        assert!(names(np(r#"{"until":["2000-01-01T00:00:00Z"]}"#), "NetworksDeleted").is_empty(), "made after the cut-off");
        assert!(matches!(np(r#"{"until":["soon"]}"#), Err(Error::BadRequest(_))));
        assert!(matches!(np(r#"{"until":["1h","2h"]}"#), Err(Error::BadRequest(_))));
        assert_eq!(names(np(r#"{"until":["2999-01-01"],"label":["keep=1"]}"#), "NetworksDeleted"), ["n-keep"]);

        // When persistence fails (state.db closed), prune must not report
        // rolled-back volumes or networks as deleted.
        engine.db.close();
        assert!(names(vp(r#"{"all":["true"]}"#), "VolumesDeleted").is_empty());
        assert!(engine.volume_get("v-keep").is_some(), "volume must remain after failed prune persist");
        assert!(names(np("{}"), "NetworksDeleted").is_empty());
        assert!(engine.lock_net().find("n-plain").is_some(), "network must remain after failed prune persist");
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// An engine whose container list was damaged (a kept copy is there),
    /// with a named volume and a network no listed container uses: they may
    /// be a lost container's, so prune removes neither and says why.
    #[test]
    fn prune_removes_nothing_while_the_container_list_is_damaged() {
        let root = std::env::temp_dir().join(format!("kiri-prune-damaged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("containers.json.corrupt-1-0"), b"[{\"id\":").unwrap();
        let engine = super::super::engine::boot_without_vm(&root);
        engine.volume_ensure_with("lost-data", json!({}), Default::default()).unwrap();
        engine.lock_net().create("lost-net", Default::default()).unwrap();
        let req = Request::internal("POST", "/volumes/prune", &[("filters", r#"{"all":["true"]}"#)], Vec::new());
        match volume_prune(&req, &engine) {
            Err(Error::Conflict(why)) => assert!(why.starts_with("Volumes were not pruned") && why.contains("containers.json.corrupt-1-0"), "{why}"),
            other => panic!("volume prune: {other:?}"),
        }
        assert!(engine.volume_get("lost-data").is_some(), "the volume is kept");
        match network_prune(&Request::internal("POST", "/networks/prune", &[], Vec::new()), &engine) {
            Err(Error::Conflict(why)) => assert!(why.starts_with("Networks were not pruned") && why.contains("containers.json.corrupt-1-0"), "{why}"),
            other => panic!("network prune: {other:?}"),
        }
        assert!(engine.lock_net().find("lost-net").is_some(), "the network is kept");
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn ps_limit_lists_the_latest_containers_in_any_state() {
        let (root, engine) = engine_in("ps-limit", false);
        let image = test_image("local:1");
        let spec: super::super::engine::Spec = serde_json::from_value(json!({
            "image": image.name, "image_id": image.config_digest, "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        })).unwrap();
        for name in ["first", "second", "third"] {
            engine
                .create(Some(name.into()), spec.clone(), &image)
                .unwrap();
        }
        drop(engine);

        // Give the containers distinct creation times within the same second.
        {
            let db = super::super::statedb::StateDb::open(&root).unwrap();
            let mut saved: Vec<(String, Value)> = db
                .read_containers_snapshot()
                .unwrap()
                .into_iter()
                .map(|(id, b)| (id, serde_json::from_slice(&b).unwrap()))
                .collect();
            saved.sort_by(|a, b| a.1["name"].as_str().cmp(&b.1["name"].as_str()));
            for (i, (_, record)) in saved.iter_mut().enumerate() {
                record["created_ns"] = json!(1_000_000_000 + i);
            }
            let entries: Vec<(String, Vec<u8>)> = saved
                .into_iter()
                .map(|(id, r)| (id, serde_json::to_vec(&r).unwrap()))
                .collect();
            db.save_containers(&entries, super::super::statedb::SaveDurability::Immediate).unwrap();
        }
        let engine = super::super::engine::boot_without_vm(&root);

        let names = |query: &[(&str, &str)]| {
            let req = Request::internal("GET", "/containers/json", query, Vec::new());
            let rows = list(&req, &engine).unwrap();
            rows.as_array()
                .unwrap()
                .iter()
                .map(|row| row["Names"][0].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&[("limit", "1")]), ["/third"]);
        assert_eq!(names(&[("limit", "2")]), ["/third", "/second"]);
        assert!(names(&[]).is_empty());
        for limit in ["0", "-1"] {
            assert!(names(&[("limit", limit)]).is_empty(), "limit={limit}");
        }
        let bad = Request::internal("GET", "/containers/json", &[("limit", "abc")], Vec::new());
        assert!(matches!(list(&bad, &engine), Err(Error::BadRequest(_))));
        assert_eq!(
            names(&[("all", "1"), ("limit", "2")]),
            ["/third", "/second"]
        );
        assert_eq!(
            names(&[("limit", "1"), ("filters", r#"{"name":["first"]}"#)]),
            ["/first"]
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn ps_before_since_and_is_task_filters_follow_docker() {
        let (root, engine) = engine_in("ps-before-since", false);
        let image = test_image("local:1");
        let spec: super::super::engine::Spec = serde_json::from_value(json!({
            "image": image.name, "image_id": image.config_digest, "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        let mut created_ids = Vec::new();
        for name in ["first", "second", "third", "fourth", "tie-a", "tie-b"] {
            let id = engine.create(Some(name.into()), spec.clone(), &image).unwrap();
            created_ids.push((name.to_owned(), id));
        }
        drop(engine);

        // Order: fourth (ns+3) > third (ns+2) > second (ns+1) > first (ns+0),
        // and tie-a / tie-b share ns-10 so tie-breaking follows ascending ID.
        let mut tie_ids = Vec::new();
        {
            let db = super::super::statedb::StateDb::open(&root).unwrap();
            let mut saved: Vec<(String, Value)> = db
                .read_containers_snapshot()
                .unwrap()
                .into_iter()
                .map(|(id, b)| (id, serde_json::from_slice(&b).unwrap()))
                .collect();
            for (_, record) in &mut saved {
                match record["name"].as_str().unwrap() {
                    "first" => record["created_ns"] = json!(1_000_000_000u64),
                    "second" => record["created_ns"] = json!(1_000_000_001u64),
                    "third" => record["created_ns"] = json!(1_000_000_002u64),
                    "fourth" => record["created_ns"] = json!(1_000_000_003u64),
                    "tie-a" | "tie-b" => {
                        record["created_ns"] = json!(900_000_000u64);
                        tie_ids.push(record["id"].as_str().unwrap().to_owned());
                    }
                    other => panic!("unexpected container {other}"),
                }
            }
            let entries: Vec<(String, Vec<u8>)> = saved
                .into_iter()
                .map(|(id, r)| (id, serde_json::to_vec(&r).unwrap()))
                .collect();
            db.save_containers(&entries, super::super::statedb::SaveDurability::Immediate).unwrap();
        }
        let engine = super::super::engine::boot_without_vm(&root);
        let id_of = |name: &str| {
            created_ids
                .iter()
                .find(|(n, _)| n == name)
                .unwrap()
                .1
                .clone()
        };
        // first and third are running; second, fourth, tie-a, tie-b stay created (stopped).
        engine.set_status(&id_of("first"), Status::Running);
        engine.set_status(&id_of("third"), Status::Running);

        let names = |query: &[(&str, &str)]| {
            let req = Request::internal("GET", "/containers/json", query, Vec::new());
            list(&req, &engine)
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["Names"][0].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };

        // Linux ignores the Windows-only `isolation` filter.
        assert_eq!(names(&[("filters", r#"{"isolation":["default"]}"#)]), ["/third", "/first"]);
        assert_eq!(names(&[("filters", r#"{"isolation":["process"],"name":["first"]}"#)]), ["/first"]);

        // `before` and `since` do NOT force `all=true`, and resolve stopped anchors.
        assert_eq!(names(&[("filters", r#"{"before":["fourth"]}"#)]), ["/third", "/first"]);
        assert_eq!(names(&[("filters", r#"{"since":["second"]}"#)]), ["/third"]);
        assert_eq!(names(&[("filters", r#"{"before":["third"]}"#)]), ["/first"]);
        assert_eq!(names(&[("filters", r#"{"since":["third"]}"#)]), Vec::<String>::new());

        // With `all=1`: name, `/name`, short prefix, and full ID all resolve.
        let third_id = id_of("third");
        let second_id = id_of("second");
        // Check exact ordering including tie-a/tie-b sorted by ascending ID.
        tie_ids.sort();
        let tie_earlier = engine.resolve(&tie_ids[0]).unwrap();
        let tie_later = engine.resolve(&tie_ids[1]).unwrap();
        let tie_earlier_name = format!("/{}", engine.with(&tie_earlier, |c| c.name.clone()).unwrap());
        let tie_later_name = format!("/{}", engine.with(&tie_later, |c| c.name.clone()).unwrap());
        assert_eq!(
            names(&[("all", "1"), ("filters", &format!(r#"{{"before":["{}"]}}"#, &third_id[..8]))]),
            vec!["/second".to_owned(), "/first".to_owned(), tie_earlier_name.clone(), tie_later_name.clone()]
        );
        assert_eq!(
            names(&[("all", "1"), ("filters", &format!(r#"{{"since":["first"],"before":["{second_id}"]}}"#))]),
            Vec::<String>::new()
        );
        assert_eq!(
            names(&[("all", "1"), ("filters", r#"{"since":["/first"],"before":["fourth"]}"#)]),
            ["/third", "/second"]
        );
        assert_eq!(
            names(&[("all", "1"), ("filters", r#"{"before":["fourth","third"]}"#)]),
            vec!["/second".to_owned(), "/first".to_owned(), tie_earlier_name.clone(), tie_later_name.clone()]
        );
        assert_eq!(
            names(&[("all", "1"), ("filters", r#"{"since":["first","second"]}"#)]),
            ["/fourth", "/third"]
        );
        assert!(names(&[("all", "1"), ("filters", r#"{"before":["second"],"since":["second"]}"#)]).is_empty());

        // Tie-breaking within identical `created_ns` walks `(c.created, &c.id)` newest-first.
        assert_eq!(
            names(&[("all", "1"), ("filters", &format!(r#"{{"before":["{tie_earlier}"]}}"#))]),
            vec![tie_later_name]
        );
        assert_eq!(
            names(&[("all", "1"), ("filters", &format!(r#"{{"since":["{tie_later}"],"before":["first"]}}"#))]),
            vec![tie_earlier_name]
        );

        // Unknown `before` / `since` return 404; invalid `status` takes 400 precedence before 404.
        for key in ["before", "since"] {
            let f = format!(r#"{{"{key}":["does-not-exist"]}}"#);
            let req = Request::internal("GET", "/containers/json", &[("filters", &f)], Vec::new());
            assert!(matches!(list(&req, &engine), Err(Error::NotFound(m)) if m.contains("No such container")));
        }
        let bad_and_missing = Request::internal(
            "GET",
            "/containers/json",
            &[("filters", r#"{"status":["bogus"],"before":["does-not-exist"]}"#)],
            Vec::new(),
        );
        assert!(matches!(list(&bad_and_missing, &engine), Err(Error::BadRequest(_))));

        // `is-task`: false/0 keep containers without forcing all; true/1 match none; invalid bools return 400.
        assert_eq!(names(&[("filters", r#"{"is-task":["false"]}"#)]), ["/third", "/first"]);
        assert_eq!(names(&[("filters", r#"{"is-task":["0"]}"#)]), ["/third", "/first"]);
        assert!(names(&[("all", "1"), ("filters", r#"{"is-task":["true"]}"#)]).is_empty());
        assert!(names(&[("all", "1"), ("filters", r#"{"is-task":["1"]}"#)]).is_empty());
        for bad in [r#"{"is-task":["yes"]}"#, r#"{"is-task":["TRUE"]}"#, r#"{"is-task":["true","false"]}"#] {
            let req = Request::internal("GET", "/containers/json", &[("filters", bad)], Vec::new());
            assert!(matches!(list(&req, &engine), Err(Error::BadRequest(_))), "{bad}");
        }

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn ps_status_exited_and_network_type_filters_validate_values() {
        let (root, engine) = engine_in("ps-net-validate", false);
        let image = test_image("local:1");
        let spec: super::super::engine::Spec = serde_json::from_value(json!({
            "image": image.name, "image_id": image.config_digest, "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        let c_created = engine.create(Some("c-created".into()), spec.clone(), &image).unwrap();
        let c_running = engine.create(Some("c-running".into()), spec.clone(), &image).unwrap();
        let c_exited_0 = engine.create(Some("c-exited-0".into()), spec.clone(), &image).unwrap();
        let c_exited_42 = engine.create(Some("c-exited-42".into()), spec.clone(), &image).unwrap();
        let c_exited_neg = engine.create(Some("c-exited-neg".into()), spec, &image).unwrap();
        let _ = c_created;
        engine.set_status(&c_running, Status::Running);
        engine.exit_for_test(&c_exited_0, 0);
        engine.exit_for_test(&c_exited_42, 42);
        engine.exit_for_test(&c_exited_neg, -1);

        let ps_names = |f: &str| {
            let req = Request::internal("GET", "/containers/json", &[("filters", f)], Vec::new());
            list(&req, &engine).map(|v| {
                let mut got: Vec<String> = v
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row["Names"][0].as_str().unwrap().to_owned())
                    .collect();
                got.sort();
                got
            })
        };

        for valid_empty in ["restarting", "removing", "paused", "dead"] {
            let f = format!(r#"{{"status":["{valid_empty}"]}}"#);
            assert!(ps_names(&f).unwrap().is_empty(), "status={valid_empty}");
        }
        assert_eq!(ps_names(r#"{"status":["created"]}"#).unwrap(), ["/c-created"]);
        assert_eq!(ps_names(r#"{"status":["running"]}"#).unwrap(), ["/c-running"]);
        assert_eq!(
            ps_names(r#"{"status":["exited"]}"#).unwrap(),
            ["/c-exited-0", "/c-exited-42", "/c-exited-neg"]
        );
        for bad in [r#"{"status":["bogus"]}"#, r#"{"status":["running","bogus"]}"#] {
            assert!(matches!(ps_names(bad), Err(Error::BadRequest(_))), "{bad}");
        }

        // `exited` validates integers upfront and ignores non-exited containers.
        assert_eq!(ps_names(r#"{"exited":["0"]}"#).unwrap(), ["/c-exited-0"]);
        assert_eq!(ps_names(r#"{"exited":["-1","42"]}"#).unwrap(), ["/c-exited-42", "/c-exited-neg"]);
        for bad in [r#"{"exited":["abc"]}"#, r#"{"exited":["0","abc"]}"#, r#"{"exited":[""]}"#] {
            assert!(matches!(ps_names(bad), Err(Error::BadRequest(_))), "{bad}");
        }

        // `GET /networks` validates `type` against `builtin` and `custom`.
        engine.lock_net().create("custom-net", Default::default()).unwrap();
        let net_names = |f: &str| {
            let req = Request::internal("GET", "/networks", &[("filters", f)], Vec::new());
            networks(&req, &engine).map(|v| {
                let mut got: Vec<String> = v
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row["Name"].as_str().unwrap().to_owned())
                    .collect();
                got.sort();
                got
            })
        };
        assert_eq!(net_names(r#"{"type":["builtin"]}"#).unwrap(), ["bridge", "host", "none"]);
        assert_eq!(net_names(r#"{"type":["custom"]}"#).unwrap(), ["custom-net"]);
        assert_eq!(
            net_names(r#"{"type":["builtin","custom"]}"#).unwrap(),
            ["bridge", "custom-net", "host", "none"]
        );
        for bad in [r#"{"type":["bogus"]}"#, r#"{"type":["custom","bogus"]}"#] {
            assert!(matches!(net_names(bad), Err(Error::BadRequest(_))), "{bad}");
        }

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn network_and_volume_name_filters_see_names_without_a_leading_slash() {
        // Docker matches network and volume names as stored, with no `/`;
        // only container names are tried with and without one.
        let (root, engine) = engine_in("net-vol-names", false);
        engine
            .lock_net()
            .create("custom-net", Default::default())
            .unwrap();
        engine.volume_ensure("data", json!({}), false).unwrap();
        let rows = |v: Value, key: &str| {
            let mut got: Vec<String> = v
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r[key].as_str().unwrap().to_owned())
                .collect();
            got.sort();
            got
        };
        let net = |f: &str| {
            rows(
                networks(
                    &Request::internal("GET", "/networks", &[("filters", f)], Vec::new()),
                    &engine,
                )
                .unwrap(),
                "Name",
            )
        };
        let vol = |f: &str| {
            let v = volumes(
                &Request::internal("GET", "/volumes", &[("filters", f)], Vec::new()),
                &engine,
            )
            .unwrap();
            rows(v["Volumes"].clone(), "Name")
        };
        assert!(net(r#"{"name":["^/"]}"#).is_empty());
        assert!(net(r#"{"name":["^/bridge$"]}"#).is_empty());
        assert_eq!(net(r#"{"name":["^bridge$"]}"#), ["bridge"]);
        assert_eq!(net(r#"{"name":["^/?custom-net$"]}"#), ["custom-net"]);
        assert_eq!(net(r#"{"name":["^/host$","^none$"]}"#), ["none"]);
        assert!(vol(r#"{"name":["^/"]}"#).is_empty());
        assert!(vol(r#"{"name":["^/data$"]}"#).is_empty());
        assert_eq!(vol(r#"{"name":["^data$"]}"#), ["data"]);
        assert_eq!(vol(r#"{"name":["^[/]?data$","a["]}"#), ["data"]);

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    fn engine_in(name: &str, damaged: bool) -> (std::path::PathBuf, std::sync::Arc<Engine>) {
        let root = std::env::temp_dir().join(format!("kiri-rm-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        if damaged {
            std::fs::write(root.join("containers.json.corrupt-1-0"), b"[{\"id\":").unwrap();
        }
        let engine = super::super::engine::boot_without_vm(&root);
        (root, engine)
    }

    /// Docker's network list rejects a `dangling` key holding more than one
    /// distinct value on `GET /networks`, even when
    /// they mean the same boolean (`true` and `1`); one value, or the same
    /// string twice, still filters.
    #[test]
    fn network_list_refuses_more_than_one_dangling_value() {
        let (root, engine) = engine_in("net-dangling-multi", false);
        engine
            .lock_net()
            .create("unused-net", Default::default())
            .unwrap();
        let net_names = |f: &str| {
            let req = Request::internal("GET", "/networks", &[("filters", f)], Vec::new());
            networks(&req, &engine).map(|v| {
                let mut got: Vec<String> = v
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row["Name"].as_str().unwrap().to_owned())
                    .collect();
                got.sort();
                got
            })
        };
        let many = "got more than one value for filter key \"dangling\"";
        for bad in [
            r#"{"dangling":["true","1"]}"#,
            r#"{"dangling":["false","0"]}"#,
            r#"{"dangling":["true","false"]}"#,
        ] {
            assert!(
                matches!(net_names(bad), Err(Error::BadRequest(m)) if m == many),
                "{bad}"
            );
        }
        assert_eq!(
            net_names(r#"{"dangling":["true"]}"#).unwrap(),
            ["unused-net"]
        );
        assert_eq!(net_names(r#"{"dangling":["1"]}"#).unwrap(), ["unused-net"]);
        assert_eq!(
            net_names(r#"{"dangling":["true","true"]}"#).unwrap(),
            ["unused-net"]
        );
        assert_eq!(
            net_names(r#"{"dangling":["false"]}"#).unwrap(),
            ["bridge", "host", "none"]
        );
        assert_eq!(
            net_names(r#"{"dangling":["0"]}"#).unwrap(),
            ["bridge", "host", "none"]
        );
        assert_eq!(
            net_names("{}").unwrap(),
            ["bridge", "host", "none", "unused-net"]
        );
        for bad in [r#"{"dangling":["bogus"]}"#, r#"{"dangling":["yes"]}"#] {
            assert!(
                matches!(net_names(bad), Err(Error::BadRequest(m)) if m.starts_with("invalid filter 'dangling")),
                "{bad}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    pub(super) fn test_image(name: &str) -> kiri_image::Image {
        kiri_image::Image { mirror: None,
            name: name.into(), digest: "sha256:0123".into(), index_digest: None, config_digest: "sha256:0123".into(),
            layers: Vec::new(), size: 0, platform: format!("linux/{}", kiri_image::Platform::host_linux().architecture), created: String::new(), pulled_at: 0, config: Default::default(),
        }
    }

    #[test]
    fn restart_policies_are_refused_like_docker() {
        let retry_only =
            "invalid restart policy: maximum retry count can only be used with 'on-failure'";
        let negative = "invalid restart policy: maximum retry count cannot be negative";
        let with_retries = |name, count| json!({"Name": name, "MaximumRetryCount": count});
        for (policy, expected) in [
            (
                json!({"Name": "bogus"}),
                Err("invalid restart policy bogus"),
            ),
            (with_retries("always", 3), Err(retry_only)),
            (with_retries("on-failure", -1), Err(negative)),
            (with_retries("always", -1), Err(negative)),
            (with_retries("no", 1), Err(retry_only)),
            (with_retries("", 2), Err(retry_only)),
            (with_retries("", -1), Err(negative)),
            (with_retries("unless-stopped", 1), Err(retry_only)),
            (json!({"Name": "always"}), Ok(("always", 0))),
            (json!({"Name": "unless-stopped"}), Ok(("unless-stopped", 0))),
            (json!({"Name": "no"}), Ok(("no", 0))),
            (with_retries("on-failure", 0), Ok(("on-failure", 0))),
            (with_retries("on-failure", 5), Ok(("on-failure", 5))),
            (Value::Null, Ok(("no", 0))),
            (json!({"Name": ""}), Ok(("no", 0))),
        ] {
            let result = restart_policy(&policy, true);
            let actual = match &result {
                Ok(p) => Ok((p.name.as_str(), p.max_retries)),
                Err(Error::BadRequest(message)) => Err(message.as_str()),
                other => panic!("{other:?}"),
            };
            assert_eq!(actual, expected, "{policy}");
        }
    }

    #[test]
    fn create_restart_policy_is_validated_before_container_creation() {
        let (root, engine) = engine_in("create-restart", false);
        let mut image = test_image("restart-create:1");
        image.platform = format!("linux/{}", go_arch());
        engine.store.put_image(image).unwrap();
        let make = |name: &str, auto_remove: bool, policy: Value| {
            let body = json!({
                "Image": "restart-create:1", "Cmd": ["true"],
                "HostConfig": {
                    "AutoRemove": auto_remove,
                    "NetworkMode": "none",
                    "RestartPolicy": policy,
                }
            });
            let req = Request::internal(
                "POST",
                "/containers/create",
                &[("name", name)],
                serde_json::to_vec(&body).unwrap(),
            );
            create(&req, &engine)
        };
        for (name, auto_remove, policy, expected_msg) in [
            (
                "bad-name",
                false,
                json!({"Name": "bogus"}),
                "invalid restart policy bogus",
            ),
            (
                "invalid-restart",
                false,
                json!({"Name": "always", "MaximumRetryCount": 3}),
                "maximum retry count can only be used with 'on-failure'",
            ),
            (
                "negative-restart",
                false,
                json!({"Name": "on-failure", "MaximumRetryCount": -1}),
                "maximum retry count cannot be negative",
            ),
            (
                "autoremove-always",
                true,
                json!({"Name": "always"}),
                "can't create 'AutoRemove' container with restart policy",
            ),
            (
                "autoremove-unless-stopped",
                true,
                json!({"Name": "unless-stopped"}),
                "can't create 'AutoRemove' container with restart policy",
            ),
            (
                "autoremove-on-failure",
                true,
                json!({"Name": "on-failure", "MaximumRetryCount": 2}),
                "can't create 'AutoRemove' container with restart policy",
            ),
        ] {
            let result = make(name, auto_remove, policy);
            match &result {
                Err(Error::BadRequest(msg)) => assert!(msg.contains(expected_msg), "{name}: {msg}"),
                other => panic!("{name}: {other:?}"),
            }
            assert!(engine.with(name, |_| ()).is_err(), "{name} should not exist");
        }
        for (name, auto_remove, policy, want) in [
            (
                "valid-restart",
                false,
                json!({"Name": "on-failure", "MaximumRetryCount": 3}),
                ("on-failure", 3),
            ),
            (
                "autoremove-no",
                true,
                json!({"Name": "no"}),
                ("no", 0),
            ),
            (
                "autoremove-empty",
                true,
                json!({"Name": ""}),
                ("no", 0),
            ),
        ] {
            make(name, auto_remove, policy).unwrap();
            let stored = engine
                .with(name, |c| (c.spec.auto_remove, c.spec.restart.clone()))
                .unwrap();
            assert_eq!(
                (stored.0, stored.1.name.as_str(), stored.1.max_retries),
                (auto_remove, want.0, want.1)
            );
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn update_restart_policy_is_validated_before_it_is_stored() {
        let (root, engine) = engine_in("update-restart", false);
        let mut image = test_image("restart-test:1");
        image.platform = format!("linux/{}", go_arch());
        engine.store.put_image(image).unwrap();
        for (name, auto_remove) in [("ordinary", false), ("auto-remove", true)] {
            let body = json!({
                "Image": "restart-test:1", "Cmd": ["true"], "HostConfig": {"AutoRemove": auto_remove, "NetworkMode": "none"}
            });
            let req = Request::internal(
                "POST",
                "/containers/create",
                &[("name", name)],
                serde_json::to_vec(&body).unwrap(),
            );
            create(&req, &engine).unwrap();
            assert_eq!(
                engine
                    .with(name, |c| (c.spec.auto_remove, c.spec.restart.name.clone()))
                    .unwrap(),
                (auto_remove, "no".to_owned())
            );
        }
        let update = |key: &str, body: Value| {
            use std::io::Read;
            let req = Request::internal(
                "POST",
                &format!("/containers/{key}/update"),
                &[],
                serde_json::to_vec(&body).unwrap(),
            );
            let (mut client, mut server) = UnixStream::pair().unwrap();
            super::super::ops::route(&req, &engine, &Caller::Host, &mut server)
                .unwrap()
                .unwrap();
            drop(server);
            let mut result = String::new();
            client.read_to_string(&mut result).unwrap();
            result
        };
        let stored = |key| engine.with(key, |c| (c.spec.restart.clone(), c.spec.limits.memory_max)).unwrap();
        let auto_remove =
            "Restart policy cannot be updated because AutoRemove is enabled for the container";
        let unknown = "invalid restart policy: unknown policy 'bogus'; use one of 'no', 'always', 'on-failure', or 'unless-stopped'";
        let retry_only = "maximum retry count can only be used with 'on-failure'";
        let negative = "maximum retry count cannot be negative";
        // Give `ordinary` an active policy first so refused updates verify that
        // neither an existing active policy nor container limits are overwritten.
        let response = update("ordinary", json!({"RestartPolicy": {"Name": "always"}}));
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert_eq!(
            stored("ordinary"),
            (RestartPolicy { name: "always".into(), max_retries: 0 }, 0)
        );
        for (key, policy, status, message) in [
            ("auto-remove", json!({"Name": "always"}), 409, auto_remove),
            ("auto-remove", json!({"Name": "unless-stopped"}), 409, auto_remove),
            ("auto-remove", json!({"Name": "on-failure", "MaximumRetryCount": 2}), 409, auto_remove),
            ("ordinary", json!({"Name": "bogus"}), 400, unknown),
            (
                "ordinary",
                json!({"Name": "always", "MaximumRetryCount": 3}),
                400,
                retry_only,
            ),
            (
                "ordinary",
                json!({"Name": "no", "MaximumRetryCount": 1}),
                400,
                retry_only,
            ),
            (
                "ordinary",
                json!({"Name": "", "MaximumRetryCount": 2}),
                400,
                retry_only,
            ),
            (
                "ordinary",
                json!({"Name": "", "MaximumRetryCount": -1}),
                400,
                negative,
            ),
            (
                "ordinary",
                json!({"Name": "on-failure", "MaximumRetryCount": -1}),
                400,
                negative,
            ),
        ] {
            let before = stored(key);
            let response = update(key, json!({"Memory": 134_217_728, "RestartPolicy": policy}));
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")) && response.contains(message),
                "{policy}: {response}"
            );
            assert_eq!(stored(key), before, "{policy}");
        }
        let response = update("auto-remove", json!({"RestartPolicy": {"Name": "no"}}));
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert_eq!(stored("auto-remove").0.name, "no");
        let response = update(
            "ordinary",
            json!({"RestartPolicy": {"Name": "on-failure", "MaximumRetryCount": 3}}),
        );
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        let expected = RestartPolicy {
            name: "on-failure".into(),
            max_retries: 3,
        };
        assert_eq!(stored("ordinary"), (expected.clone(), 0));
        // Partial updates (e.g. `docker update --memory 256m`) omit RestartPolicy
        // or send `{"Name": "", "MaximumRetryCount": 0}` and must keep the
        // container's existing restart policy intact.
        for (body, want_mem) in [
            (json!({}), 0),
            (json!({"RestartPolicy": {"Name": ""}}), 0),
            (json!({"Memory": 268_435_456, "RestartPolicy": {"Name": "", "MaximumRetryCount": 0}}), 268_435_456),
            (json!({"Memory": 536_870_912}), 536_870_912),
        ] {
            let response = update("ordinary", body);
            assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
            assert_eq!(stored("ordinary"), (expected.clone(), want_mem));
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// A container using `volume` and `image`, in the list.
    fn listed_user(engine: &Engine, volume: &str, image: &kiri_image::Image) {
        let spec: super::super::engine::Spec = serde_json::from_value(json!({
            "image": image.name, "image_id": image.config_digest, "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}, "volumes": [volume]
        })).unwrap();
        engine.create(Some("user".into()), spec, image).unwrap();
    }

    /// On a good list removal by name is as before: one a listed container
    /// uses is refused, one none uses goes.
    #[test]
    fn removal_by_name_on_a_good_list_is_unchanged() {
        let (root, engine) = engine_in("good", false);
        let image = test_image("used:1");
        engine.store.put_image(image.clone()).unwrap();
        engine.volume_ensure_with("used", json!({}), Default::default()).unwrap();
        engine.volume_ensure_with("free", json!({}), Default::default()).unwrap();
        listed_user(&engine, "used", &image);
        assert!(matches!(engine.volume_remove("used", false), Err(Error::Conflict(m)) if m.contains("volume is in use")));
        // Force doesn't remove a volume in use either, as in Docker (#773).
        assert!(matches!(engine.volume_remove("used", true), Err(Error::Conflict(m)) if m.contains("volume is in use")));
        assert!(engine.volume_get("used").is_some(), "the volume in use is kept");
        engine.volume_remove("free", false).unwrap();
        assert!(engine.volume_get("free").is_none());
        assert!(matches!(image_remove(&engine, "used:1", false), Err(Error::Conflict(m)) if m.contains("is using its referenced image")));
        engine.store.put_image(test_image("free:1")).unwrap();
        engine.store.put_image(kiri_image::Image { config_digest: "sha256:4567".into(), ..test_image("other:1") }).unwrap();
        image_remove(&engine, "other:1", false).unwrap();
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// On a damaged list a volume or image no listed container uses may be
    /// a lost container's (the window's Delete sends exactly this request):
    /// refused unless forced, and still there. Forced, it goes.
    #[test]
    fn removal_by_name_on_a_damaged_list_needs_force() {
        let (root, engine) = engine_in("damaged", true);
        engine.volume_ensure_with("lost-data", json!({}), Default::default()).unwrap();
        match engine.volume_remove("lost-data", false) {
            Err(Error::Conflict(why)) => assert!(why.starts_with("Volume lost-data was not removed") && why.contains("containers.json.corrupt-1-0"), "{why}"),
            other => panic!("volume rm: {other:?}"),
        }
        assert!(engine.volume_get("lost-data").is_some(), "the volume is kept");
        engine.volume_remove("lost-data", true).unwrap();
        assert!(engine.volume_get("lost-data").is_none(), "forced, it goes");
        engine.store.put_image(test_image("lost:1")).unwrap();
        match image_remove(&engine, "lost:1", false) {
            Err(Error::Conflict(why)) => assert!(why.starts_with("Image lost:1 was not removed") && why.contains("containers.json.corrupt-1-0"), "{why}"),
            other => panic!("rmi: {other:?}"),
        }
        assert_eq!(engine.store.images().unwrap().len(), 1, "the image is kept");
        // Untagging, with another tag left, deletes nothing: allowed.
        engine.store.put_image(test_image("lost:2")).unwrap();
        image_remove(&engine, "lost:2", false).unwrap();
        image_remove(&engine, "lost:1", true).unwrap();
        assert!(engine.store.images().unwrap().is_empty(), "forced, it goes");
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    fn delete_volume_http(engine: &Arc<Engine>, target: &str) -> (u16, String) {
        use std::io::{Read, Write};
        let (mut client, server) = UnixStream::pair().unwrap();
        let served = std::thread::spawn({
            let engine = engine.clone();
            move || serve(server, engine, Caller::Host)
        });
        client.write_all(format!("DELETE /volumes/{target} HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        let mut raw = String::new();
        client.read_to_string(&mut raw).unwrap();
        served.join().unwrap().unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        let code = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).unwrap_or(0);
        (code, body.to_owned())
    }

    fn create_mounted(engine: &Engine, name: &str, image: &kiri_image::Image, body: Value) -> String {
        let m = mounts(&body, engine, image).unwrap();
        let volumes_from = strings(&body["HostConfig"]["VolumesFrom"]).unwrap_or_default();
        let spec: super::super::engine::Spec = serde_json::from_value(json!({
            "image": image.name, "image_id": image.config_digest, "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}, "volumes": m.volumes, "anon_volumes": m.anon,
            "mounts": m.guest, "mount_info": m.info, "volumes_from": volumes_from,
        })).unwrap();
        engine.create(Some(name.into()), spec, image).unwrap()
    }

    /// `DELETE /volumes/{name}` matches Docker's exact status codes and errors:
    /// 404/204 for missing volumes (without/with `force`), and 409 Conflict for
    /// volumes in use via `-v`, `--mount type=volume`, or `--volumes-from`
    /// across created/running/stopped containers regardless of `force` (#773).
    #[test]
    fn delete_volume_http_status_and_in_use_match_docker() {
        let (root, engine) = engine_in("vol-http", false);
        let image = test_image("vol:1");
        engine.store.put_image(image.clone()).unwrap();

        // Missing volume: 404 without force (or force=0/false), 204 with force=1/true.
        for path in ["missing", "missing?force=0", "missing?force=false"] {
            let (code, body) = delete_volume_http(&engine, path);
            assert_eq!(code, 404, "{path}: {body}");
            assert!(body.contains("get missing: no such volume"), "{path}: {body}");
        }
        for path in ["missing?force=1", "missing?force=true"] {
            let (code, body) = delete_volume_http(&engine, path);
            assert_eq!(code, 204, "{path}: {body}");
            assert!(body.is_empty(), "{path}: {body}");
        }

        // `-v` bind-style named volume on created and exited container.
        let c_bind = create_mounted(&engine, "c-bind", &image, json!({"HostConfig": {"Binds": ["v-bind:/d"]}}));
        for target in ["v-bind", "v-bind?force=1", "v-bind?force=true"] {
            let (code, body) = delete_volume_http(&engine, target);
            assert_eq!(code, 409, "{target}: {body}");
            assert!(body.contains("remove v-bind: volume is in use - [c-bind]"), "{target}: {body}");
            assert!(engine.volume_get("v-bind").is_some());
        }
        engine.set_status(&c_bind, super::super::engine::Status::Exited);
        assert_eq!(delete_volume_http(&engine, "v-bind?force=1").0, 409);

        // `--mount type=volume` on running container.
        let c_mount = create_mounted(
            &engine,
            "c-mount",
            &image,
            json!({"HostConfig": {"Mounts": [{"Type": "volume", "Source": "v-mount", "Target": "/d"}]}}),
        );
        engine.set_status(&c_mount, super::super::engine::Status::Running);
        let (code, body) = delete_volume_http(&engine, "v-mount?force=1");
        assert_eq!(code, 409, "{body}");
        assert!(body.contains("remove v-mount: volume is in use - [c-mount]"), "{body}");

        // `--volumes-from` retains the volume even after the source container is removed.
        let c_vfrom = create_mounted(&engine, "c-vfrom", &image, json!({"HostConfig": {"VolumesFrom": ["c-bind"]}}));
        engine.remove(&c_bind, false, false).unwrap();
        let (code, body) = delete_volume_http(&engine, "v-bind?force=1");
        assert_eq!(code, 409, "{body}");
        assert!(body.contains("remove v-bind: volume is in use - [c-vfrom]"), "{body}");
        assert!(engine.volume_get("v-bind").is_some());

        // Removing holders frees the volumes for removal.
        engine.remove(&c_vfrom, false, false).unwrap();
        engine.set_status(&c_mount, super::super::engine::Status::Exited);
        engine.remove(&c_mount, false, false).unwrap();
        assert_eq!(delete_volume_http(&engine, "v-bind?force=1").0, 204);
        assert_eq!(delete_volume_http(&engine, "v-mount").0, 204);
        assert!(engine.volume_get("v-bind").is_none());
        assert!(engine.volume_get("v-mount").is_none());

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// `--volumes-from` entries: the container and its mode, as Docker parses them.
    #[test]
    fn volumes_from_takes_a_container_and_a_mode() {
        assert_eq!(parse_volumes_from("db").unwrap(), ("db", false));
        assert_eq!(parse_volumes_from("db:ro").unwrap(), ("db", true));
        assert_eq!(parse_volumes_from("db:rw").unwrap(), ("db", false));
        assert_eq!(parse_volumes_from("db:").unwrap(), ("db", false), "an empty mode is rw, as in Docker");
        assert_eq!(parse_volumes_from("db:ro,z").unwrap(), ("db", true));
        for bad in ["", "db:rx", "db:ro,rw", ":ro", "db:,"] {
            assert!(matches!(parse_volumes_from(bad), Err(Error::BadRequest(_))), "{bad:?}");
        }
        assert!(matches!(parse_volumes_from("db:rx"), Err(Error::BadRequest(m)) if m == "invalid mode: rx"));
    }

    /// The other container's volumes and binds come at their paths, tmpfs
    /// mounts do not; `ro` makes each read-only, and without it a read-only
    /// mount stays read-only.
    #[test]
    fn volumes_from_copies_volumes_and_binds() {
        let guest = vec![
            "/var/lib/kiri/volumes/named\t/vol\tcreate,copyup".to_owned(),
            "/host/dir\t/data\tro".to_owned(),
            "tmpfs\t/scratch\ttmpfs,noexec".to_owned(),
            "/var/lib/kiri/volumes/x\t/nfs\tcreate\tnfs\t:/export\t0\taddr=1".to_owned(),
        ];
        let info = vec![
            json!({"Type": "volume", "Name": "named", "Destination": "/vol", "RW": true}),
            json!({"Type": "bind", "Source": "/host/dir", "Destination": "/data", "RW": false}),
            json!({"Type": "tmpfs", "Destination": "/scratch", "RW": true}),
            json!({"Type": "volume", "Name": "x", "Destination": "/nfs", "RW": true}),
        ];
        let rw = volumes_from_mounts(&guest, &info, false);
        assert_eq!(rw.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>(), [guest[0].as_str(), guest[1].as_str(), guest[3].as_str()]);
        assert_eq!(rw[1].1["RW"], false, "a read-only mount stays so");
        let ro = volumes_from_mounts(&guest, &info, true);
        assert_eq!(ro[0].0, "/var/lib/kiri/volumes/named\t/vol\tcreate,copyup,ro");
        assert_eq!(ro[1].0, "/host/dir\t/data\tro", "not twice");
        assert_eq!(ro[2].0, "/var/lib/kiri/volumes/x\t/nfs\tcreate,ro\tnfs\t:/export\t0\taddr=1", "the volume's own fields stay");
        assert!(ro.iter().all(|(_, i)| i["RW"] == false));
    }

    #[test]
    fn volume_subpath_validates_encodes_and_prevents_orphan_volumes() {
        let (root, engine) = engine_in("volume-subpath", false);
        let image = test_image("volume-subpath:1");

        // Reject invalid subpaths before creating or ensuring any volumes.
        for bad in [
            "/abs",
            "../escape",
            "a/../../escape",
            "..",
            "sub\\escape",
            "sub\0x",
            "sub\tx",
            "sub\nx",
            "sub\rx",
        ] {
            let body = json!({"HostConfig": {"Mounts": [
                {"Type": "volume", "Source": "ordinary", "Target": "/ordinary"},
                {"Type": "volume", "Source": "selected", "Target": "/data", "VolumeOptions": {"Subpath": bad}},
            ]}});
            assert!(
                matches!(mounts(&body, &engine, &image), Err(Error::BadRequest(m)) if m.contains("invalid subpath")),
                "{bad:?}"
            );
            assert!(engine.volume_get("ordinary").is_none(), "{bad:?}");
            assert!(engine.volume_get("selected").is_none(), "{bad:?}");
        }

        // Anonymous volume with Subpath and non-volume mount with Subpath are rejected upfront.
        let anon_bad = json!({"HostConfig": {"Mounts": [
            {"Type": "volume", "Source": "ordinary", "Target": "/ordinary"},
            {"Type": "volume", "Source": "", "Target": "/anon", "VolumeOptions": {"Subpath": "sub"}},
        ]}});
        assert!(matches!(mounts(&anon_bad, &engine, &image), Err(Error::BadRequest(m)) if m.contains("anonymous")));
        assert!(engine.volume_get("ordinary").is_none());

        let bind_bad = json!({"HostConfig": {"Mounts": [
            {"Type": "volume", "Source": "ordinary", "Target": "/ordinary"},
            {"Type": "bind", "Source": "/tmp", "Target": "/mnt", "VolumeOptions": {"Subpath": "sub"}},
        ]}});
        assert!(matches!(mounts(&bind_bad, &engine, &image), Err(Error::BadRequest(m)) if m.contains("VolumeOptions.Subpath")));
        assert!(engine.volume_get("ordinary").is_none());

        // Valid subpaths (including nested, commas/equals, leading dots in filenames, and non-escaping `a/../b`).
        let ok_body = json!({"HostConfig": {"Mounts": [
            {"Type": "volume", "Source": "spt", "Target": "/d"},
            {"Type": "volume", "Source": "spt", "Target": "/d/mounted_sub", "VolumeOptions": {"Subpath": "sub"}},
            {"Type": "volume", "Source": "cfgvol", "Target": "/etc/sub.conf", "ReadOnly": true, "VolumeOptions": {"Subpath": "dir,a=b/..sub.conf"}},
        ]}});
        let m = mounts(&ok_body, &engine, &image).unwrap();
        assert_eq!(m.volumes, ["spt", "cfgvol"]);
        assert_eq!(
            m.guest,
            [
                "/var/lib/kiri/volumes/spt/_data\t/d\tcreate,copyup",
                "/var/lib/kiri/volumes/spt/_data\t/d/mounted_sub\tcreate\tsubpath=sub",
                "/var/lib/kiri/volumes/cfgvol/_data\t/etc/sub.conf\tcreate,ro\tsubpath=dir,a=b/..sub.conf",
            ]
        );
        assert!(m.info[0].get("Subpath").is_none());
        assert_eq!(m.info[1]["Subpath"], "sub");
        assert_eq!(m.info[2]["Subpath"], "dir,a=b/..sub.conf");
        assert_eq!(m.info[2]["RW"], false);

        // Revalidation accepts paired and unpaired volume subpath lines and rejects mismatches or forged bind lines.
        let reval = revalidate_mounts_for(&engine, &m.guest, &m.info, |_| None, true).unwrap();
        assert_eq!(reval, m.guest);
        assert_eq!(revalidate_mounts_for(&engine, &m.guest, &[], |_| None, true).unwrap(), m.guest);

        let mut bad_info = m.info.clone();
        bad_info[1]["Subpath"] = json!("other");
        assert!(revalidate_mounts_for(&engine, &m.guest, &bad_info, |_| None, true).is_err());
        assert!(revalidate_mounts_for(
            &engine,
            &["/Users/alice/app\t/app\tro\tsubpath=sub".to_owned()],
            &[json!({"Type": "bind", "Source": "/Users/alice/app", "Destination": "/app", "RW": false})],
            |_| None,
            false,
        ).is_err());

        // `--volumes-from` preserves `\tsubpath=…` across rw and `:ro` inheritance.
        let vf_ro = volumes_from_mounts(&m.guest, &m.info, true);
        assert_eq!(vf_ro[1].0, "/var/lib/kiri/volumes/spt/_data\t/d/mounted_sub\tcreate,ro\tsubpath=sub");
        assert_eq!(vf_ro[1].1["Subpath"], "sub");
        assert_eq!(vf_ro[1].1["RW"], false);

        // Legacy `inspect_mounts` fallback reconstructs `VolumeOptions.Subpath` instead of dropping it into `Binds`.
        let legacy_spec: super::super::engine::Spec = serde_json::from_value(json!({
            "image": "volume-subpath:1", "image_id": &image.config_digest, "entrypoint": [], "cmd": ["true"], "env": [], "cwd": "/", "user": "",
            "hostname": "vs", "tty": false, "open_stdin": false, "privileged": false, "auto_remove": false,
            "labels": null, "mounts": m.guest, "mount_info": m.info, "volumes": m.volumes, "ports": [],
            "network_mode": "bridge", "aliases": [], "extra_hosts": [], "links": [],
            "restart": {"name": "no", "max_retries": 0},
        }))
        .unwrap();
        let reconstructed = inspect_mounts(&legacy_spec, |_| false);
        assert_eq!(reconstructed["Binds"], json!(["spt:/d"]));
        assert_eq!(
            reconstructed["Mounts"],
            json!([
                {"Type": "volume", "Source": "spt", "Target": "/d/mounted_sub", "ReadOnly": false, "VolumeOptions": {"Subpath": "sub"}},
                {"Type": "volume", "Source": "cfgvol", "Target": "/etc/sub.conf", "ReadOnly": true, "VolumeOptions": {"Subpath": "dir,a=b/..sub.conf"}},
            ])
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Through `mounts`: an unknown container is Docker's error; a known one
    /// (never started) lends its volumes, and a mount given at the same path
    /// wins. Its anonymous volume outlives it while the new one uses it.
    #[test]
    fn volumes_from_mounts_another_containers_volumes() {
        let (root, engine) = engine_in("volumes-from", false);
        let image = test_image("vf:1");
        engine.store.put_image(image.clone()).unwrap();
        engine.volume_ensure("named", json!({}), false).unwrap();
        engine.volume_ensure("anon1", json!({}), true).unwrap();
        let spec: super::super::engine::Spec = serde_json::from_value(json!({
            "image": image.name, "image_id": image.config_digest, "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}, "volumes": ["named"], "anon_volumes": ["anon1"],
            "mounts": [
                "/var/lib/kiri/volumes/named/_data\t/vol\tcreate,copyup",
                "/var/lib/kiri/volumes/anon1/_data\t/anon\tcreate,copyup",
                "/var/lib/kiri/volumes/named/_data\t/other\tcreate",
            ],
            "mount_info": [
                {"Type": "volume", "Name": "named", "Destination": "/vol", "RW": true},
                {"Type": "volume", "Name": "anon1", "Destination": "/anon", "RW": true},
                {"Type": "volume", "Name": "named", "Destination": "/other", "RW": true},
            ],
        })).unwrap();
        engine.create(Some("src".into()), spec, &image).unwrap();

        let body = json!({"HostConfig": {"VolumesFrom": ["nosuch"]}});
        assert!(matches!(mounts(&body, &engine, &image), Err(Error::BadRequest(m)) if m == "No such container: nosuch"));

        let body = json!({"HostConfig": {"VolumesFrom": ["src:ro"], "Tmpfs": {"/other": ""}}});
        let m = mounts(&body, &engine, &image).unwrap();
        let dsts: Vec<&str> = m.info.iter().filter_map(|i| i["Destination"].as_str()).collect();
        assert_eq!(dsts, ["/other", "/vol", "/anon"]);
        assert_eq!(m.info[0]["Type"], "tmpfs", "the mount given here wins");
        assert_eq!(m.guest[1], "/var/lib/kiri/volumes/named/_data\t/vol\tcreate,copyup,ro");
        assert_eq!(m.volumes, ["named", "anon1"]);
        assert!(m.anon.is_empty(), "nothing of the other's is removed with this one");

        let user: super::super::engine::Spec = serde_json::from_value(json!({
            "image": image.name, "image_id": image.config_digest, "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}, "volumes": m.volumes, "mounts": m.guest, "mount_info": m.info,
            "volumes_from": ["src:ro"],
        })).unwrap();
        engine.create(Some("dst".into()), user, &image).unwrap();
        engine.remove("src", true, true).unwrap();
        assert!(engine.volume_get("anon1").is_some(), "dst still uses it");
        engine.remove("dst", true, true).unwrap();
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Both `-v /run/host-services/ssh-auth.sock:...` and `--mount type=bind,source=/run/host-services/ssh-auth.sock,...`
    /// resolve to `ssh_agent_source()` for the guest while keeping `/run/host-services/ssh-auth.sock`
    /// in inspect, without needing `/run/host-services` to exist on the host (#420).
    #[test]
    fn ssh_agent_mounts_resolve_without_touching_host_run_host_services() {
        let (root, engine) = engine_in("ssh-agent-mounts", false);
        let image = test_image("ssh:1");
        let body = json!({
            "HostConfig": {
                "Binds": ["/run/host-services/ssh-auth.sock:/run/host-services/ssh-auth.sock"],
                "Mounts": [{"Type": "bind", "Source": "/run/host-services/ssh-auth.sock", "Target": "/agent.sock", "ReadOnly": true}],
            }
        });
        let m = mounts(&body, &engine, &image).unwrap();
        let src = ssh_agent_source();
        assert_eq!(m.guest, [format!("{src}\t/run/host-services/ssh-auth.sock\t"), format!("{src}\t/agent.sock\tro")]);
        assert_eq!(m.info[0]["Source"], "/run/host-services/ssh-auth.sock");
        assert_eq!(m.info[0]["RW"], true);
        assert_eq!(m.info[1]["Source"], "/run/host-services/ssh-auth.sock");
        assert_eq!(m.info[1]["Destination"], "/agent.sock");
        assert_eq!(m.info[1]["RW"], false);

        // From an integrated WSL distro, `/run/host-services/ssh-auth.sock` stays
        // the SSH relay socket and local `o=bind` volumes translate `device` into
        // `/mnt/wsl/kiri/roots/<distro>/...` for the guest while keeping `Options.device`
        // unchanged in `volume inspect`.
        let wsl_caller = Caller::Wsl("Ubuntu".into());
        let mw = mounts_for(&body, &engine, Some(&image), &wsl_caller).unwrap();
        assert_eq!(mw.guest, [format!("{src}\t/run/host-services/ssh-auth.sock\t"), format!("{src}\t/agent.sock\tro")]);
        assert_eq!(mw.info[0]["Source"], "/run/host-services/ssh-auth.sock");
        assert_eq!(mw.info[1]["Source"], "/run/host-services/ssh-auth.sock");

        let vreq = Request::internal(
            "POST",
            "/volumes/create",
            &[],
            serde_json::to_vec(&json!({
                "Name": "wsl-shared",
                "Driver": "local",
                "DriverOpts": {"type": "none", "o": "bind", "device": "/tmp/shared"},
            }))
            .unwrap(),
        );
        let vj = volume_create(&vreq, &engine, &wsl_caller).unwrap();
        assert_eq!(vj["Options"]["device"], "/tmp/shared");
        let vbody = json!({"HostConfig": {"Binds": ["wsl-shared:/shared"]}});
        let mv = mounts_for(&vbody, &engine, Some(&image), &Caller::Host).unwrap();
        assert_eq!(
            mv.guest,
            ["/var/lib/kiri/volumes/wsl-shared/_data\t/shared\tcreate,copyup\tnone\t/mnt/wsl/kiri/roots/Ubuntu/tmp/shared\t1000\t"]
        );

        let bad_vreq = Request::internal(
            "POST",
            "/volumes/create",
            &[],
            serde_json::to_vec(&json!({
                "Name": "wsl-evil",
                "Driver": "local",
                "DriverOpts": {"type": "none", "o": "bind", "device": "/mnt/wsl/kiri/roots/Debian/etc"},
            }))
            .unwrap(),
        );
        assert!(volume_create(&bad_vreq, &engine, &wsl_caller).is_err());

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// On macOS, direct bind mounts of host SSH agent sockets (GnuPG's
    /// `S.gpg-agent.ssh`, 1Password's `agent.sock`, launchd's `Listeners`) map
    /// the guest source to `/run/host-services/ssh-auth.sock` while keeping
    /// inspect's `Source` intact, and never treat Kiri's `docker.sock` or
    /// symlinks to it as an SSH agent socket (#763).
    #[test]
    fn mac_host_ssh_agent_bind_mounts_translate_and_never_match_kiri_socket() {
        use std::os::unix::net::UnixListener;

        // Well-known Mac SSH agent socket paths match only when mac == true.
        for path in [
            "/Users/alice/.gnupg/S.gpg-agent.ssh",
            "/Users/alice/.1password/agent.sock",
            "/Users/alice/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock",
            "/private/tmp/com.apple.launchd.abc123/Listeners",
            "/var/run/com.apple.launchd.abc123/Listeners",
        ] {
            assert!(super::ssh_agent_bind_for(path, true).is_some(), "mac should recognize {path}");
            assert!(super::ssh_agent_bind_for(path, false).is_none(), "linux must leave {path} alone");
        }

        // Security: Kiri's socket (synthetic or real) is never recognized as an SSH agent socket.
        assert!(super::ssh_agent_bind_for("/Users/alice/.kiri/run/docker.sock", true).is_none());
        assert!(super::ssh_agent_bind_for("/var/run/docker.sock", true).is_none());
        if let Ok(own) = super::super::socket_path() {
            assert!(super::ssh_agent_bind_for(&own.to_string_lossy(), true).is_none());
        }

        // Real filesystem checks: live socket vs regular file vs symlink to docker.sock.
        let dir = std::env::temp_dir().join(format!("kiri-api-ssh-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::create_dir_all(dir.join("fake")).unwrap();
        std::fs::create_dir_all(dir.join("link")).unwrap();

        let live_gpg = dir.join("real/S.gpg-agent.ssh");
        let _gpg_listener = UnixListener::bind(&live_gpg).unwrap();
        let live_gpg_str = live_gpg.to_str().unwrap();
        assert_eq!(
            super::ssh_agent_bind_for(live_gpg_str, true),
            Some(super::SshAgentBind::MacHost(Some(std::fs::canonicalize(&live_gpg).unwrap())))
        );
        assert_eq!(super::ssh_agent_bind_for(live_gpg_str, false), None);

        // Regular file with the same name is not intercepted.
        let regular_file = dir.join("fake/S.gpg-agent.ssh");
        std::fs::write(&regular_file, b"plain file").unwrap();
        assert_eq!(super::ssh_agent_bind_for(regular_file.to_str().unwrap(), true), None);

        // Symlink named S.gpg-agent.ssh pointing to docker.sock is rejected after canonicalize.
        let docker_sock = dir.join("docker.sock");
        let _docker_listener = UnixListener::bind(&docker_sock).unwrap();
        let evil_link = dir.join("link/S.gpg-agent.ssh");
        std::os::unix::fs::symlink(&docker_sock, &evil_link).unwrap();
        assert_eq!(super::ssh_agent_bind_for(evil_link.to_str().unwrap(), true), None);

        // fresh_bind_sources_with on macOS preserves /run/host-services/ssh-auth.sock on
        // restart and upgrades legacy /mnt/mac/.../S.gpg-agent.ssh mounts while keeping
        // engine socket binds untouched.
        let gpg_info = vec![
            json!({"Type": "bind", "Source": "/Users/alice/.gnupg/S.gpg-agent.ssh"}),
            json!({"Type": "bind", "Source": "/Users/alice/.kiri/run/docker.sock"}),
        ];
        let restarted = vec![
            "/run/host-services/ssh-auth.sock\t/ssh-agent\t".to_owned(),
            "/run/host-services/docker.sock\t/var/run/docker.sock\t".to_owned(),
        ];
        let legacy = vec![
            "/mnt/mac/Users/alice/.gnupg/S.gpg-agent.ssh\t/ssh-agent\tro".to_owned(),
            "/run/host-services/docker.sock\t/var/run/docker.sock\t".to_owned(),
        ];
        let sock = |s: &str| (s == "/Users/alice/.kiri/run/docker.sock").then(|| "/run/host-services/docker.sock".to_owned());
        assert_eq!(super::fresh_bind_sources_with(&restarted, &gpg_info, sock, true), restarted);
        assert_eq!(
            super::fresh_bind_sources_with(&legacy, &gpg_info, sock, true),
            [
                "/run/host-services/ssh-auth.sock\t/ssh-agent\tro",
                "/run/host-services/docker.sock\t/var/run/docker.sock\t",
            ]
        );

        #[cfg(target_os = "macos")]
        {
            let _guard = super::super::ports::PREFERRED_SSH_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            super::super::ports::clear_preferred_ssh_auth_sock();

            let (root, engine) = engine_in("mac-gpg-ssh-mounts", false);
            let image = test_image("ssh:1");
            let own_sock = super::super::socket_path().unwrap().to_string_lossy().into_owned();
            let body = json!({
                "HostConfig": {
                    "Binds": [
                        "/Users/alice/.gnupg/S.gpg-agent.ssh:/ssh-agent",
                        format!("{live_gpg_str}:/live-gpg.sock:ro"),
                        format!("{own_sock}:/not-ssh"),
                    ],
                    "Mounts": [
                        {"Type": "bind", "Source": "/Users/alice/.1password/agent.sock", "Target": "/op.sock", "ReadOnly": true},
                    ],
                }
            });
            // Container caller must never mutate the daemon's preferred SSH agent socket.
            let m_container = super::mounts_for(&body, &engine, Some(&image), &super::super::caller::Caller::Container).unwrap();
            assert!(super::super::ports::current_preferred_ssh_auth_sock().is_none(), "Caller::Container must not set preferred SSH socket");
            assert_eq!(
                m_container.guest,
                [
                    "/run/host-services/ssh-auth.sock\t/ssh-agent\t",
                    "/run/host-services/ssh-auth.sock\t/live-gpg.sock\tro",
                    "/run/host-services/docker.sock\t/not-ssh\t",
                    "/run/host-services/ssh-auth.sock\t/op.sock\tro",
                ]
            );
            assert_eq!(m_container.info[0]["Source"], "/Users/alice/.gnupg/S.gpg-agent.ssh");
            assert_eq!(m_container.info[1]["Source"], live_gpg_str);
            assert_eq!(m_container.info[2]["Source"], own_sock);
            assert_eq!(m_container.info[3]["Source"], "/Users/alice/.1password/agent.sock");

            // Host caller records the live GPG socket as preferred while keeping inspect intact.
            let m_host = super::mounts_for(&body, &engine, Some(&image), &super::super::caller::Caller::Host).unwrap();
            assert_eq!(m_host.guest, m_container.guest);
            assert_eq!(
                super::super::ports::current_preferred_ssh_auth_sock(),
                Some(std::fs::canonicalize(&live_gpg).unwrap())
            );

            super::super::ports::clear_preferred_ssh_auth_sock();
            drop(engine);
            let _ = std::fs::remove_dir_all(root);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--pid`: empty and `host` as given, `container:<name>` kept with the
    /// full id; anything else, or an unknown container, refused.
    #[test]
    fn pid_mode_is_kept_or_refused() {
        let (root, engine) = engine_in("pid-mode", false);
        let image = test_image("pid:1");
        engine.store.put_image(image.clone()).unwrap();
        listed_user(&engine, "v", &image);
        let id = engine.resolve("user").unwrap();
        assert_eq!(pid_mode("", &engine).unwrap(), "");
        assert_eq!(pid_mode("host", &engine).unwrap(), "host");
        assert_eq!(pid_mode("container:user", &engine).unwrap(), format!("container:{id}"));
        assert_eq!(pid_mode(&format!("container:{}", &id[..12]), &engine).unwrap(), format!("container:{id}"));
        assert!(matches!(pid_mode("container:nosuch", &engine), Err(Error::BadRequest(m)) if m == "No such container: nosuch"));
        for bad in ["private", "container:", "container", "hostx", "ns:/proc/1/ns/pid"] {
            assert!(matches!(pid_mode(bad, &engine), Err(Error::BadRequest(m)) if m == format!("invalid PID mode: {bad}")), "{bad}");
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn kernel_release_is_trimmed_and_empty_is_none() {
        assert_eq!(parse_release("7.0.0-38-generic\n").as_deref(), Some("7.0.0-38-generic"));
        assert_eq!(parse_release(" \n"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_reports_the_host_kernel() {
        let host = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
        assert_eq!(version()["KernelVersion"], host.trim());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn vm_platforms_report_the_guest_kernel() {
        assert_eq!(version()["KernelVersion"], GUEST_KERNEL);
    }

    /// Testcontainers gates on the engine version as a Docker version.
    #[test]
    fn version_is_a_docker_engine_version_and_kiri_is_beside_it() {
        let v = version();
        let major: u32 = v["Version"].as_str().unwrap().split('.').next().unwrap().parse().unwrap();
        assert!(major >= 25, "{v}");
        assert_eq!(v["Version"], ENGINE_VERSION);
        assert_eq!(v["Components"][0]["Name"], "Engine");
        assert_eq!(v["Components"][0]["Version"], ENGINE_VERSION);
        assert_eq!(v["KiriVersion"], env!("CARGO_PKG_VERSION"));
        assert!(v["Components"].as_array().unwrap().iter().any(|c| c["Name"] == "Kiri" && c["Version"] == env!("CARGO_PKG_VERSION")));
        // The docker CLI reads every component's Details as strings.
        for c in v["Components"].as_array().unwrap() {
            assert!(c["Details"].as_object().unwrap().values().all(Value::is_string), "{c}");
        }
        assert_eq!(crate::client::kiri_version(&v), Some(env!("CARGO_PKG_VERSION")));
        // An engine from before KiriVersion: its Version was Kiri's.
        assert_eq!(crate::client::kiri_version(&json!({"Version": "0.2.0"})), Some("0.2.0"));
    }

    /// Docker's merge of a create's Entrypoint and Cmd with the image's.
    #[test]
    fn create_command_follows_docker() {
        let s = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let (ie, ic) = (s(&["/entry"]), s(&["/bin/ryuk"]));
        // Testcontainers (Java, .NET): "Cmd": [] means the image's Cmd.
        assert_eq!(command(None, Some(vec![]), &ie, &ic).ok(), Some((ie.clone(), ic.clone())));
        assert_eq!(command(None, None, &ie, &ic).ok(), Some((ie.clone(), ic.clone())));
        assert_eq!(command(None, Some(s(&["x"])), &ie, &ic).ok(), Some((ie.clone(), s(&["x"]))));
        // A non-empty Entrypoint drops the image's Cmd.
        assert_eq!(command(Some(s(&["sh"])), None, &ie, &ic).ok(), Some((s(&["sh"]), vec![])));
        assert_eq!(command(Some(s(&["sh"])), Some(vec![]), &ie, &ic).ok(), Some((s(&["sh"]), vec![])));
        assert_eq!(command(Some(s(&["sh"])), Some(s(&["-c", "x"])), &ie, &ic).ok(), Some((s(&["sh"]), s(&["-c", "x"]))));
        // "Entrypoint": [] clears the image's and keeps its Cmd.
        assert_eq!(command(Some(vec![]), None, &ie, &ic).ok(), Some((vec![], ic.clone())));
        // `--entrypoint=` sends [""]: no entrypoint, and the image's Cmd is dropped too.
        assert_eq!(command(Some(s(&[""])), Some(s(&["/bin/sh", "-c", "echo ok"])), &ie, &ic).ok(), Some((vec![], s(&["/bin/sh", "-c", "echo ok"]))));
        assert!(matches!(command(Some(s(&[""])), None, &ie, &ic), Err(Error::BadRequest(m)) if m == "no command specified"));
        assert!(matches!(command(Some(s(&[""])), Some(vec![]), &ie, &ic), Err(Error::BadRequest(_))));
        // An image built or committed with ENTRYPOINT [""] has no entrypoint either (#1091):
        // its Cmd, or the request's, runs alone, and --entrypoint overrides it cleanly.
        let empty = s(&[""]);
        assert_eq!(command(None, None, &empty, &ic).ok(), Some((vec![], ic.clone())));
        assert_eq!(command(None, Some(vec![]), &empty, &ic).ok(), Some((vec![], ic.clone())));
        assert_eq!(command(None, Some(s(&["x", "y"])), &empty, &ic).ok(), Some((vec![], s(&["x", "y"]))));
        assert_eq!(command(Some(vec![]), None, &empty, &ic).ok(), Some((vec![], ic.clone())));
        assert_eq!(command(Some(s(&["/bin/echo"])), None, &empty, &ic).ok(), Some((s(&["/bin/echo"]), vec![])));
        assert_eq!(command(Some(s(&["/bin/echo"])), Some(s(&["hi"])), &empty, &ic).ok(), Some((s(&["/bin/echo"]), s(&["hi"]))));
        assert!(matches!(command(None, None, &empty, &[]), Err(Error::BadRequest(m)) if m == "no command specified"));
        assert!(matches!(command(None, Some(vec![]), &empty, &[]), Err(Error::BadRequest(m)) if m == "no command specified"));
    }

    // #461: the CLI sends `docker import - my/rootfs:1` as `repo=my/rootfs:1`.
    #[test]
    fn import_names_take_the_tag_from_repo_or_tag() {
        let name = |repo, tag| import_name(repo, tag).ok().flatten();
        assert_eq!(name("my/rootfs:1", ""), Some("my/rootfs:1".into()));
        assert_eq!(name("my/rootfs", "1"), Some("my/rootfs:1".into()));
        assert_eq!(name("rootfs", ""), Some("rootfs:latest".into()));
        assert_eq!(name("", ""), None);
        for bad in ["My/Rootfs", "my/rootfs@sha256:0000000000000000000000000000000000000000000000000000000000000000", "a b"] {
            assert!(matches!(import_name(bad, ""), Err(Error::BadRequest(_))), "{bad}");
        }
    }

    #[test]
    fn import_takes_only_tar_archives() {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_path("etc/hostname").unwrap();
        h.set_size(4);
        h.set_cksum();
        b.append(&h, &b"kiri"[..]).unwrap();
        let archive = b.into_inner().unwrap();
        assert!(tar_header(&archive[..512]));
        // An empty archive is its end blocks.
        assert!(tar_header(&[0; 512]));
        let mut broken = archive[..512].to_vec();
        broken[0] ^= 1;
        assert!(!tar_header(&broken));
        assert!(!tar_header(b"not a tar archive"));
        assert!(!tar_header(&[b'x'; 512]));
    }

    #[test]
    fn endpoints_alone_choose_the_primary_network() {
        let asked = std::cell::RefCell::new(Vec::new());
        let resolve = |key: &str| {
            asked.borrow_mut().push(key.to_owned());
            match key {
                "a" | "b" | "n" | "bridge" => Some((key.to_owned(), false)),
                // Internal networks (`network create --internal`).
                "back" | "inner" => Some((key.to_owned(), true)),
                "0123abc" => Some(("n".to_owned(), false)),
                "4567def" => Some(("bridge".to_owned(), false)),
                _ => None,
            }
        };
        let cases: &[(&[&str], Option<&str>)] = &[
            (&[], None),
            (&["n"], Some("n")),
            (&["0123abc"], Some("n")),
            (&["a", "b"], Some("a")),
            (&["bridge"], None),
            (&["n", "bridge"], None),
            (&["bridge", "n"], None),
            (&["4567def"], None),
            (&["n", "4567def"], None),
            (&["container:x"], None),
            (&["container:x", "n"], Some("n")),
            (&["n", "container:x"], Some("n")),
            (&["missing"], None),
            (&["missing", "n"], Some("n")),
            // An internal network sorted first doesn't take the default
            // route from one that reaches outside.
            (&["back", "n"], Some("n")),
            (&["back", "inner", "n"], Some("n")),
            (&["back"], Some("back")),
            (&["back", "inner"], Some("back")),
            (&["back", "bridge"], None),
        ];
        for (keys, expected) in cases {
            assert_eq!(endpoints_primary(keys.iter().copied(), resolve).as_deref(), *expected, "{keys:?}");
        }
        assert!(asked.borrow().iter().all(|k| !k.starts_with("container:")), "a container: key was looked up as a network");
    }

    /// `POST /containers/create` network selection across `HostConfig.NetworkMode`
    /// and `NetworkingConfig.EndpointsConfig` (#407, #727).
    #[test]
    fn create_network_mode_with_endpoints_config() {
        let (root, engine) = engine_in("create-net-endpoints", false);
        let image = test_image("net-ep:1");
        engine.store.put_image(image.clone()).unwrap();
        let k3d = engine.lock_net().create("k3d-net", Default::default()).unwrap();
        engine.lock_net().create("custom-a", Default::default()).unwrap();
        engine.lock_net().create("custom-b", Default::default()).unwrap();
        engine.lock_net().create("back-net", super::super::network::Settings { internal: true, ..Default::default() }).unwrap();

        let make = |name: &str, body: Value| -> Result<(String, Value), Error> {
            let req = Request::internal("POST", "/containers/create", &[("name", name)], serde_json::to_vec(&body).unwrap());
            let created = create(&req, &engine)?;
            let id = created["Id"].as_str().unwrap().to_owned();
            let inspected = container_inspect(&engine, &id)?;
            Ok((id, inspected))
        };
        let net_names = |inspected: &Value| -> Vec<String> {
            let mut names: Vec<String> = inspected["NetworkSettings"]["Networks"].as_object().unwrap().keys().cloned().collect();
            names.sort();
            names
        };

        // 1. NetworkMode "bridge" + non-empty EndpointsConfig without bridge -> joins ONLY k3d-net.
        let (id1, ins1) = make("bridge-k3d", json!({
            "Image": "net-ep:1", "Cmd": ["true"],
            "HostConfig": {"NetworkMode": "bridge"},
            "NetworkingConfig": {"EndpointsConfig": {"k3d-net": {"Aliases": ["node-0"]}}},
        })).unwrap();
        assert_eq!(net_names(&ins1), ["k3d-net"]);
        assert_eq!(ins1["NetworkSettings"]["Networks"]["k3d-net"]["Aliases"], json!(["node-0"]));
        engine.with(&id1, |c| {
            assert_eq!(c.spec.network_mode, "k3d-net");
            assert!(c.spec.extra_networks.is_empty());
        }).unwrap();

        // Same when EndpointsConfig names the network by ID, and with internal + outside networks.
        let (_, ins1_id) = make("bridge-k3d-id", json!({
            "Image": "net-ep:1", "Cmd": ["true"],
            "HostConfig": {"NetworkMode": "bridge"},
            "NetworkingConfig": {"EndpointsConfig": {k3d.id.as_str(): {}, "back-net": {}}},
        })).unwrap();
        assert_eq!(net_names(&ins1_id), ["back-net", "k3d-net"]);
        assert_eq!(ins1_id["HostConfig"]["NetworkMode"], "k3d-net", "outside network beats internal");

        // 2. NetworkMode "bridge" + EndpointsConfig including both bridge and k3d-net -> joins BOTH.
        let (id2, ins2) = make("bridge-and-k3d", json!({
            "Image": "net-ep:1", "Cmd": ["true"],
            "HostConfig": {"NetworkMode": "bridge"},
            "NetworkingConfig": {"EndpointsConfig": {"bridge": {}, "k3d-net": {"Aliases": ["both"]}}},
        })).unwrap();
        assert_eq!(net_names(&ins2), ["bridge", "k3d-net"]);
        assert_eq!(ins2["NetworkSettings"]["Networks"]["k3d-net"]["Aliases"], json!(["both"]));
        engine.with(&id2, |c| {
            assert_eq!(c.spec.network_mode, "bridge");
            assert_eq!(c.spec.extra_networks.len(), 1);
            assert_eq!(c.spec.extra_networks[0].name, "k3d-net");
        }).unwrap();

        // 3. NetworkMode "bridge" + empty or absent EndpointsConfig -> joins bridge as usual.
        for (name, body) in [
            ("bridge-empty-eps", json!({"Image": "net-ep:1", "Cmd": ["true"], "HostConfig": {"NetworkMode": "bridge"}, "NetworkingConfig": {"EndpointsConfig": {}}})),
            ("bridge-no-eps", json!({"Image": "net-ep:1", "Cmd": ["true"], "HostConfig": {"NetworkMode": "bridge"}})),
        ] {
            let (id, ins) = make(name, body).unwrap();
            assert_eq!(net_names(&ins), ["bridge"], "{name}");
            engine.with(&id, |c| {
                assert_eq!(c.spec.network_mode, "bridge", "{name}");
                assert!(c.spec.extra_networks.is_empty(), "{name}");
            }).unwrap();
        }

        // 4. Named user network in NetworkMode + another in EndpointsConfig -> keeps NetworkMode primary + extra.
        let (id4, ins4) = make("custom-a-and-b", json!({
            "Image": "net-ep:1", "Cmd": ["true"],
            "HostConfig": {"NetworkMode": "custom-a"},
            "NetworkingConfig": {"EndpointsConfig": {"custom-b": {"Aliases": ["b-alias"]}}},
        })).unwrap();
        assert_eq!(net_names(&ins4), ["custom-a", "custom-b"]);
        assert_eq!(ins4["NetworkSettings"]["Networks"]["custom-b"]["Aliases"], json!(["b-alias"]));
        engine.with(&id4, |c| {
            assert_eq!(c.spec.network_mode, "custom-a");
            assert_eq!(c.spec.extra_networks.len(), 1);
            assert_eq!(c.spec.extra_networks[0].name, "custom-b");
        }).unwrap();

        // 5. Special NetworkModes ("host", "none", "container:<id>") with EndpointsConfig stay unaffected / rejected.
        let (id_host, _) = make("host-with-ep", json!({
            "Image": "net-ep:1", "Cmd": ["true"],
            "HostConfig": {"NetworkMode": "host"},
            "NetworkingConfig": {"EndpointsConfig": {"k3d-net": {}}},
        })).unwrap();
        engine.with(&id_host, |c| assert_eq!(c.spec.network_mode, "host")).unwrap();

        let (id_none, _) = make("none-with-ep", json!({
            "Image": "net-ep:1", "Cmd": ["true"],
            "HostConfig": {"NetworkMode": "none"},
            "NetworkingConfig": {"EndpointsConfig": {"k3d-net": {}}},
        })).unwrap();
        engine.with(&id_none, |c| assert_eq!(c.spec.network_mode, "none")).unwrap();

        let err_ctr = make("ctr-with-ep", json!({
            "Image": "net-ep:1", "Cmd": ["true"],
            "HostConfig": {"NetworkMode": format!("container:{id1}")},
            "NetworkingConfig": {"EndpointsConfig": {"k3d-net": {}}},
        }));
        assert!(matches!(err_ctr, Err(Error::BadRequest(ref m)) if m.contains("sharing network namespace")), "{err_ctr:?}");

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn archive_uploads_are_sniffed() {
        assert_eq!(upload_compression(&[0x1f, 0x8b, 8, 0, 0, 0]), Upload::Gzip);
        assert_eq!(upload_compression(b"BZh91A"), Upload::Unsupported("bzip2"));
        assert_eq!(upload_compression(&[0xfd, b'7', b'z', b'X', b'Z', 0]), Upload::Unsupported("xz"));
        assert_eq!(upload_compression(&[0x28, 0xb5, 0x2f, 0xfd, 0, 0]), Upload::Zstd);
        assert_eq!(upload_compression(b"etc/ho"), Upload::Tar);
        assert_eq!(upload_compression(b""), Upload::Tar);
    }

    /// A zstd upload comes out as the tar it holds: one frame, several
    /// frames one after the other (`pzstd`), wherever the bytes already
    /// read (enough to know it by) end and the rest begins.
    #[test]
    fn zstd_uploads_are_decompressed_frame_after_frame() {
        use std::io::Read;
        let zstd = |data: &[u8]| ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest);
        let first: Vec<u8> = (0..200_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let second = b"the second frame".to_vec();
        let one = zstd(&first);
        let two = [one.clone(), zstd(&second)].concat();
        for (what, sent, want) in [("one frame", &one, first.clone()), ("two frames", &two, [first.clone(), second].concat())] {
            for split in [4, 6, sent.len()] {
                let mut got = Vec::new();
                upload_reader(sent[..split].to_vec(), &sent[split..]).unwrap().read_to_end(&mut got).unwrap();
                assert!(got == want, "{what}, split at {split}");
            }
        }
        // Cut short, and not zstd after its first four bytes: the client's
        // input, a 400 that says so.
        for (what, sent) in [("cut short", &one[..one.len() / 2]), ("damaged", &[&one[..4], &[0xffu8; 64][..]].concat()[..])] {
            let mut got = Vec::new();
            let e = upload_reader(sent[..6].to_vec(), &sent[6..]).unwrap().read_to_end(&mut got).expect_err(what);
            assert!(matches!(upload_error(false, e), Error::BadRequest(m) if m.starts_with("the zstd archive is damaged")), "{what}");
        }
    }

    /// DDEV's CopyIntoVolume sends a gzipped tar: the guest gets the tar.
    #[test]
    fn gzip_uploads_reach_the_guest_as_tar() {
        use std::io::{Read, Write};
        let mut t = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_size(5);
        h.set_mode(0o644);
        h.set_entry_type(tar::EntryType::Regular);
        t.append_data(&mut h, "traefik/static_config.yaml", &b"hello"[..]).unwrap();
        let plain = t.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&plain).unwrap();
        let gz = gz.finish().unwrap();
        for upload in [&gz, &plain] {
            let (head, rest) = upload.split_at(6);
            let mut got = Vec::new();
            upload_reader(head.to_vec(), rest).ok().unwrap().read_to_end(&mut got).unwrap();
            assert_eq!(got, plain);
        }
        assert!(matches!(upload_reader(b"BZh91A".to_vec(), &b""[..]), Err(Error::BadRequest(m)) if m.contains("bzip2")));
    }

    /// A request that asks for the close (`Connection: close`, or HTTP/1.0
    /// without keep-alive) is answered and then the client reads the end of
    /// the stream, as Docker.DotNet waits to; one that does not keeps the
    /// connection for the next request.
    #[test]
    fn the_connection_closes_when_the_request_asks() {
        use std::io::{Read, Write};
        let (root, engine) = engine_in("conn-close", false);
        // What the client reads within two seconds, and whether that ended
        // with the stream's end.
        let exchange = |requests: &str| {
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            // Before the request: a Mac refuses it once the other end has closed.
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            client.write_all(requests.as_bytes()).unwrap();
            let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
            let ended = loop {
                match client.read(&mut buf) {
                    Ok(0) => break true,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(_) => break false,
                }
            };
            drop(client);
            served.join().unwrap().unwrap();
            (String::from_utf8_lossy(&got).into_owned(), ended)
        };
        let (got, ended) = exchange("GET /v1.44/_ping HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n");
        assert!(ended && got.starts_with("HTTP/1.1 200 ") && got.contains("Connection: close\r\n") && got.ends_with("OK"), "{got}");
        let (got, ended) = exchange("GET /_ping HTTP/1.0\r\n\r\n");
        assert!(ended && got.starts_with("HTTP/1.1 200 ") && got.contains("Connection: close\r\n"), "{got}");
        // An error answer (with a body) closes the same way.
        let (got, ended) = exchange("POST /v1.44/containers/nothing-here/start HTTP/1.1\r\nHost: d\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        assert!(ended && got.starts_with("HTTP/1.1 404 ") && got.contains("Connection: close\r\n"), "{got}");
        // Kept alive: both answered, neither says close, and the connection waits for a third.
        let (got, ended) = exchange("GET /_ping HTTP/1.1\r\nHost: d\r\n\r\nGET /_ping HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
        assert!(!ended && got.matches("HTTP/1.1 200 ").count() == 2 && !got.contains("Connection:"), "{got}");
        // A close asked for on the second request ends it after that one.
        let (got, ended) = exchange("GET /_ping HTTP/1.1\r\nHost: d\r\n\r\nGET /_ping HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n");
        assert!(ended && got.matches("HTTP/1.1 200 ").count() == 2 && got.matches("Connection: close\r\n").count() == 1, "{got}");
        // Absolute-form targets route as origin-form (#757), while malformed
        // targets or request lines answer 400 Bad Request and close cleanly.
        let (got, ended) = exchange("GET http://127.0.0.1:2376/_ping HTTP/1.1\r\nHost: 127.0.0.1:2376\r\nConnection: close\r\n\r\n");
        assert!(ended && got.starts_with("HTTP/1.1 200 OK\r\n") && got.ends_with("OK"), "{got}");
        for bad in [
            "GET http:///containers/json HTTP/1.1\r\nHost: 127.0.0.1:2376\r\n\r\n",
            "GET ftp://127.0.0.1:2376/_ping HTTP/1.1\r\nHost: 127.0.0.1:2376\r\n\r\n",
            "GET  http://127.0.0.1:2376/_ping HTTP/1.1\r\nHost: 127.0.0.1:2376\r\n\r\n",
            "GET\t/_ping HTTP/1.1\r\nHost: d\r\n\r\n",
        ] {
            let (got, ended) = exchange(bad);
            assert!(
                ended && got.starts_with("HTTP/1.1 400 Bad Request\r\n") && got.contains("Connection: close\r\n") && got.contains("\"message\":\"bad request "),
                "{bad:?}: {got}"
            );
        }
        let (got, ended) = exchange("GET /_ping HTTP/1.1\r\nHost: d\r\n\r\nGET http:///bad HTTP/1.1\r\nHost: d\r\n\r\nGET /_ping HTTP/1.1\r\nHost: d\r\n\r\n");
        assert!(
            ended && got.matches("HTTP/1.1 200 OK\r\n").count() == 1 && got.matches("HTTP/1.1 400 Bad Request\r\n").count() == 1 && got.matches("Connection: close\r\n").count() == 1,
            "{got}"
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// The `(method, path)` routes a `route` function's body matches, read
    /// from its source: single or `|`-separated methods, a literal
    /// `/kiri…` path or a `p.strip_prefix("/kiri/…")` guard (with an
    /// optional `strip_suffix`). Any other line naming a `/kiri` path (an
    /// arm split over lines, a method in a variable) fails the test rather
    /// than going unseen; a handler repeating its arm's `strip_prefix` is
    /// fine.
    fn kiri_routes(body: &str) -> Vec<(String, String)> {
        let mut routes: Vec<(String, String)> = Vec::new();
        let mut prefixes: Vec<String> = Vec::new();
        for line in body.lines().map(str::trim).filter(|l| !l.starts_with("//")) {
            let names_kiri = line.contains("\"/kiri");
            let arm = line.strip_prefix('(').filter(|r| r.starts_with('"')).and_then(|r| {
                let (methods, rest) = r.split_once(", ")?;
                let methods: Option<Vec<&str>> = methods.split('|').map(|m| m.trim().strip_prefix('"')?.strip_suffix('"')).collect();
                Some((methods?, rest))
            });
            let path = arm.as_ref().and_then(|(_, rest)| {
                if let Some(lit) = rest.strip_prefix("\"/kiri") {
                    Some(format!("/kiri{}", lit.split('"').next()?))
                } else if let Some(i) = rest.find("strip_prefix(\"/kiri/") {
                    let prefix = rest[i + "strip_prefix(\"".len()..].split('"').next()?;
                    let suffix = rest.split("strip_suffix(\"").nth(1).map_or("", |s| s.split('"').next().unwrap_or_default());
                    Some(format!("{prefix}1{suffix}"))
                } else {
                    None
                }
            });
            match (arm, path) {
                (Some((methods, _)), Some(path)) => {
                    if let Some(i) = line.find("strip_prefix(\"/kiri/") {
                        prefixes.push(line[i..].split('"').nth(1).unwrap_or_default().to_owned());
                    }
                    routes.extend(methods.iter().map(|m| ((*m).to_owned(), path.clone())));
                }
                _ if names_kiri => {
                    let repeats = line.find("strip_prefix(\"/kiri/").is_some_and(|i| prefixes.iter().any(|p| line[i..].split('"').nth(1) == Some(p.as_str())));
                    assert!(repeats, "a /kiri path the route reader cannot read: {line}");
                }
                _ => {}
            }
        }
        routes
    }

    /// Every one of Kiri's own endpoints that changes something is refused
    /// on a container's connection, unless listed in `CONTAINER_MAY`; GETs
    /// and HEADs stay open. The routes are read from `route` itself and
    /// from `ops::route` (which it asks first), so one added later is
    /// covered too.
    #[test]
    fn a_container_changes_nothing_through_kiris_own_endpoints() {
        let body_of = |src: &'static str, start: &str| {
            let body = &src[src.find(start).unwrap()..];
            &body[..body.find("\n}\n").unwrap()]
        };
        let mut routes = kiri_routes(body_of(include_str!("api.rs"), "\nfn route("));
        routes.extend(kiri_routes(body_of(include_str!("ops.rs"), "\npub fn route(")));
        for known in [("POST", "/kiri/stop"), ("POST", "/kiri/sleep"), ("POST", "/kiri/registries"), ("PUT", "/kiri/proxy/system"), ("PUT", "/kiri/roots/host"), ("POST", "/kiri/builder"), ("POST", "/kiri/containers/1/ports"), ("POST", "/kiri/containers/1/upper"), ("DELETE", "/kiri/k8s/forward/1"), ("GET", "/kiri/watch-roots"), ("POST", "/kiri/fs-events")] {
            assert!(routes.iter().any(|(m, p)| (m.as_str(), p.as_str()) == known), "{known:?} not found in route(): {routes:?}");
        }
        for (m, p) in &routes {
            let host_only = p == "/kiri/plugins" || p.starts_with("/kiri/plugins/") || p.starts_with("/kiri/machines/");
            let open = !host_only && (matches!(m.as_str(), "GET" | "HEAD") || CONTAINER_MAY.contains(&(m.as_str(), p.as_str())));
            assert_eq!(container_may(m, p), open, "{m} {p}");
        }
        assert!(!container_may("PATCH", "/kiri/anything/new"));
        assert!(!container_may("POST", "/kiri"));
        assert!(container_may("POST", "/containers/create") && container_may("GET", "/kiri/registries") && container_may("HEAD", "/kiri/registries"));
        // The reader itself: arms of several methods are read as each, and
        // a /kiri path it cannot read stops the test.
        let read = kiri_routes("        (\"POST\" | \"DELETE\", \"/kiri/x\") => {}\n        (\"GET\" | \"HEAD\", p) if p.strip_prefix(\"/kiri/y/\").is_some() => {\n            go(p.strip_prefix(\"/kiri/y/\"));\n        }");
        assert_eq!(read, [("POST".to_owned(), "/kiri/x".to_owned()), ("DELETE".into(), "/kiri/x".into()), ("GET".into(), "/kiri/y/1".into()), ("HEAD".into(), "/kiri/y/1".into())]);
        for unreadable in ["        (m, \"/kiri/z\") => {}", "        (\"POST\",\n            \"/kiri/z\") => {}"] {
            assert!(std::panic::catch_unwind(|| kiri_routes(unreadable)).is_err(), "{unreadable}");
        }
    }

    #[test]
    fn fs_events_parsing_validates_paths_and_rejects_traversal() {
        let json_body = br#"{"events":["M\t/mnt/c/Users/me/app.js","D\t/etc/passwd","C\t/mnt/c/../etc/shadow","X\t/mnt/c/a","C\t/mnt/d/new.ts"]}"#;
        assert_eq!(parse_fs_events(json_body, "/mnt/").unwrap(), vec!["M\t/mnt/c/Users/me/app.js", "C\t/mnt/d/new.ts"]);
        let text_body = b"M\t/mnt/c/test/app.js\nD\t/mnt/mac/Users/a\nP\t/mnt/c/test\nU\t/etc\n";
        assert_eq!(parse_fs_events(text_body, "/mnt/").unwrap(), vec!["M\t/mnt/c/test/app.js", "P\t/mnt/c/test"]);
        assert!(parse_fs_events(b"{not json", "/mnt/").is_err());
        let too_many = vec!["M\t/mnt/c/a"; 4097].join("\n");
        assert!(parse_fs_events(too_many.as_bytes(), "/mnt/").is_err());
    }

    #[test]
    fn watch_roots_and_fs_events_endpoints_work_without_waking_vm() {
        use std::io::{Read, Write};
        let (root, engine) = engine_in("watch-roots", false);
        // GET /kiri/watch-roots
        let (mut client, server) = UnixStream::pair().unwrap();
        let served = std::thread::spawn({
            let engine = engine.clone();
            move || serve(server, engine, Caller::Host)
        });
        client.write_all(b"GET /kiri/watch-roots HTTP/1.1\r\nHost: d\r\nX-Kiri-Background: 1\r\nConnection: close\r\n\r\n").unwrap();
        let mut got = String::new();
        client.read_to_string(&mut got).unwrap();
        served.join().unwrap().unwrap();
        assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
        assert!(got.contains("\"automount_root\":\"/mnt/\""), "{got}");
        assert!(got.contains("\"roots\":[]"), "{got}");

        // POST /kiri/fs-events from Host returns 204 and does not wake VM
        let (mut client, server) = UnixStream::pair().unwrap();
        let served = std::thread::spawn({
            let engine = engine.clone();
            move || serve(server, engine, Caller::Host)
        });
        let body = r#"{"events":["M\t/mnt/c/test/app.js"]}"#;
        client.write_all(format!("POST /kiri/fs-events HTTP/1.1\r\nHost: d\r\nX-Kiri-Background: 1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
        let mut got = String::new();
        client.read_to_string(&mut got).unwrap();
        served.join().unwrap().unwrap();
        assert!(got.starts_with("HTTP/1.1 204 "), "{got}");
        assert!(!engine.is_awake());

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Through the API itself: a container's Stop and settings are refused,
    /// and the engine stays as it was.
    #[test]
    fn a_containers_stop_and_settings_are_refused() {
        use std::io::{Read, Write};
        let (root, engine) = engine_in("container-gate", false);
        for req in ["POST /v1.47/kiri/stop", "POST /kiri/sleep", "POST /kiri/registries", "POST /kiri/proxy", "PUT /kiri/roots/host", "POST /kiri/resources", "POST /kiri/domains", "DELETE /kiri/domains", "POST /kiri/fs-events"] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Container)
            });
            client.write_all(format!("{req} HTTP/1.1\r\nHost: d\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}").as_bytes()).unwrap();
            let mut got = String::new();
            client.read_to_string(&mut got).unwrap();
            served.join().unwrap().unwrap();
            assert!(got.starts_with("HTTP/1.1 403 "), "{req}: {got}");
        }
        // Refused, the connection ends after the answer even when the
        // client asked to keep it: the body is not read as a request.
        let (mut client, server) = UnixStream::pair().unwrap();
        let served = std::thread::spawn({
            let engine = engine.clone();
            move || serve(server, engine, Caller::Container)
        });
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        client.write_all(b"POST /kiri/registries HTTP/1.1\r\nHost: d\r\nContent-Length: 2\r\n\r\n{}").unwrap();
        let mut got = String::new();
        client.read_to_string(&mut got).unwrap();
        served.join().unwrap().unwrap();
        assert!(got.starts_with("HTTP/1.1 403 "), "{got}");
        // What a container may do still answers: the registry lists are
        // readable from one.
        let (mut client, server) = UnixStream::pair().unwrap();
        let served = std::thread::spawn({
            let engine = engine.clone();
            move || serve(server, engine, Caller::Container)
        });
        client.write_all(b"GET /kiri/registries HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n").unwrap();
        let mut got = String::new();
        client.read_to_string(&mut got).unwrap();
        served.join().unwrap().unwrap();
        assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// `PUT /kiri/roots/host` accepts only `Caller::Host` (kiri-win): neither a
    /// container nor an integrated WSL distro may inject root CAs (#303).
    #[test]
    fn host_roots_endpoint_requires_host_caller() {
        let req = Request::internal("PUT", "/kiri/roots/host", &[], br#"{"certs":["3001"],"distrusted":[]}"#.to_vec());
        assert!(matches!(set_host_roots(&req, &Caller::Container), Err(Error::Forbidden(_))));
        assert!(matches!(set_host_roots(&req, &Caller::Wsl("Ubuntu".into())), Err(Error::Forbidden(_))));
        if !crate::daemon::hostroots::in_wsl() {
            assert!(matches!(set_host_roots(&req, &Caller::Host), Err(Error::BadRequest(_))));
        }

        // Over the live HTTP handler: a WSL distro receives 403 on Linux.
        #[cfg(target_os = "linux")]
        {
            use std::io::{Read, Write};
            let (root, engine) = engine_in("wsl-host-roots-gate", false);
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Wsl("Ubuntu".into()))
            });
            let body = r#"{"certs":["3001"],"distrusted":[]}"#;
            client
                .write_all(format!("PUT /kiri/roots/host HTTP/1.1\r\nHost: d\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes())
                .unwrap();
            let mut got = String::new();
            client.read_to_string(&mut got).unwrap();
            served.join().unwrap().unwrap();
            assert!(got.starts_with("HTTP/1.1 403 "), "{got}");
            drop(engine);
            let _ = std::fs::remove_dir_all(root);
        }
    }

    /// `POST /kiri/registries` refreshes synchronously on the request thread
    /// only when the save changed settings, never from a detached thread after
    /// answering.
    #[test]
    fn set_registries_refreshes_synchronously_without_a_detached_thread() {
        let req = Request::internal("POST", "/kiri/registries", &[], b"{}".to_vec());
        let caller = std::thread::current().id();
        let ran = std::sync::Arc::new(std::sync::Mutex::new(None));
        let ran2 = ran.clone();
        set_registries_with(&req, |_| Ok((json!({}), true)), move || {
            *ran2.lock().unwrap() = Some(std::thread::current().id());
        })
        .unwrap();
        assert_eq!(*ran.lock().unwrap(), Some(caller), "refresh must finish on the caller thread before answering");

        let ran = std::sync::Arc::new(std::sync::Mutex::new(false));
        let ran2 = ran.clone();
        set_registries_with(&req, |_| Ok((json!({}), false)), move || {
            *ran2.lock().unwrap() = true;
        })
        .unwrap();
        assert!(!*ran.lock().unwrap(), "unchanged save must not refresh");
    }

    /// A pull sent with a body, as docker-modem (so Testcontainers for Node)
    /// sends its options as JSON, doesn't leave that body to be read as the
    /// start of the next request on the connection: it used to answer
    /// `Kiri does not support {"fromImage":...}GET /containers/json yet`.
    /// A body too large to read out closes the connection after the answer.
    #[test]
    fn a_body_the_handler_leaves_unread_is_not_the_next_request() {
        use std::io::{Read, Write};
        let (root, engine) = engine_in("unread-body", false);
        let exchange = |requests: &[u8]| {
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            // Written from a thread: a body larger than the socket buffer
            // would otherwise stop the test before it reads anything.
            let sent = std::thread::spawn({
                let (mut client, requests) = (client.try_clone().unwrap(), requests.to_vec());
                move || client.write_all(&requests)
            });
            let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
            let ended = loop {
                match client.read(&mut buf) {
                    Ok(0) => break true,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(_) => break false,
                }
            };
            drop(client);
            let sent = sent.join().unwrap().is_ok();
            served.join().unwrap().unwrap();
            (String::from_utf8_lossy(&got).into_owned(), ended, sent)
        };
        // No image name, so the pull is refused before it reaches a registry.
        let json = r#"{"fromImage":"","tag":"1.36.1"}"#;
        let ping = "GET /_ping HTTP/1.1\r\nHost: d\r\n\r\n";
        let sized = format!("POST /v1.44/images/create?fromImage=&tag=1.36.1 HTTP/1.1\r\nHost: d\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{json}{ping}", json.len());
        let chunked = format!("POST /images/create?fromImage= HTTP/1.1\r\nHost: d\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{json}\r\n0\r\n\r\n{ping}", json.len());
        for requests in [sized, chunked] {
            let (got, ended, _) = exchange(requests.as_bytes());
            assert!(!ended && got.starts_with("HTTP/1.1 400 ") && got.contains("HTTP/1.1 200 OK") && !got.contains("does not support"), "{got}");
        }
        // Past what is read out (256 KB, as Go's server reads): answered, then
        // closed cleanly. The client's read ends, not "connection reset" (what
        // Linux gives when a socket closes with unread data in it), and a
        // client still sending its body is not cut off with a broken pipe.
        for size in [300 << 10, 8 << 20] {
            let mut requests = format!("POST /images/create?fromImage= HTTP/1.1\r\nHost: d\r\nContent-Length: {size}\r\n\r\n").into_bytes();
            requests.resize(requests.len() + size, b' ');
            requests.extend_from_slice(ping.as_bytes());
            let (got, ended, sent) = exchange(&requests);
            assert!(ended && sent && got.starts_with("HTTP/1.1 400 ") && got.matches("HTTP/1.1 ").count() == 1, "{size}: ended {ended}, sent {sent}: {got}");
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// A body past what a request read whole may send (8 MiB) gets a real
    /// answer, 413 in Docker's error shape, and a clean end: before, the
    /// connection was dropped unanswered and the client, still sending, got
    /// a broken pipe. Content-Length and chunked; a client that never stops
    /// sending is cut off after the drain's bounds.
    #[test]
    fn a_body_too_large_to_hold_is_answered_and_the_connection_ends() {
        use std::io::{Read, Write};
        let (root, engine) = engine_in("too-large-body", false);
        let ping = "GET /_ping HTTP/1.1\r\nHost: d\r\n\r\n";
        // What the client got, whether its read ended cleanly, whether its
        // write went through, and how long the server took to let go.
        type Writes = Box<dyn FnOnce(&mut UnixStream) -> std::io::Result<()> + Send>;
        let exchange = |send: Writes| {
            let (mut client, server) = UnixStream::pair().unwrap();
            let t = std::time::Instant::now();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || (serve(server, engine, Caller::Host), t.elapsed())
            });
            client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let sent = std::thread::spawn({
                let mut client = client.try_clone().unwrap();
                move || send(&mut client).is_ok()
            });
            let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
            let ended = loop {
                match client.read(&mut buf) {
                    Ok(0) => break true,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(_) => break false,
                }
            };
            drop(client);
            let sent = sent.join().unwrap();
            let (result, took) = served.join().unwrap();
            result.unwrap();
            (String::from_utf8_lossy(&got).into_owned(), ended, sent, took)
        };
        let answered = |got: &str| got.starts_with("HTTP/1.1 413 ") && got.contains("Connection: close\r\n") && got.contains("request body too large") && got.matches("HTTP/1.1 ").count() == 1;
        let size = 9usize << 20;
        let sized = Box::new(move |c: &mut UnixStream| {
            write!(c, "POST /v1.44/containers/no-such-container/kill HTTP/1.1\r\nHost: d\r\nContent-Length: {size}\r\n\r\n")?;
            c.write_all(&vec![b'x'; size])?;
            c.write_all(ping.as_bytes())
        });
        let chunked = Box::new(move |c: &mut UnixStream| {
            write!(c, "POST /no/such/endpoint HTTP/1.1\r\nHost: d\r\nTransfer-Encoding: chunked\r\n\r\n")?;
            let chunk = vec![b'x'; 1 << 20];
            for _ in 0..9 {
                write!(c, "{:x}\r\n", chunk.len())?;
                c.write_all(&chunk)?;
                c.write_all(b"\r\n")?;
            }
            write!(c, "0\r\n\r\n{ping}")
        });
        for (what, send) in [("sized", sized as Writes), ("chunked", chunked)] {
            let (got, ended, sent, _) = exchange(send);
            assert!(answered(&got) && ended && sent, "{what}: ended {ended}, sent {sent}: {got}");
        }
        // Never stops sending: answered all the same, and the connection is
        // closed once the drain's bounds (16 MiB, 1 s) are reached.
        let (got, _, sent, took) = exchange(Box::new(|c: &mut UnixStream| {
            write!(c, "POST /containers/x/kill HTTP/1.1\r\nHost: d\r\nContent-Length: {}\r\n\r\n", 1u64 << 40)?;
            let block = vec![b'x'; 64 << 10];
            loop {
                c.write_all(&block)?;
            }
        }));
        assert!(answered(&got) && !sent && took < Duration::from_secs(4), "endless: sent {sent}, took {took:?}: {got}");
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// End-to-end check through `serve`: TE+CL smuggling returns 400 and closes
    /// without running a smuggled request; chunked trailers leave keep-alive
    /// intact; `Expect: 100-continue` gets `100 Continue` before body upload.
    #[test]
    fn serve_handles_chunked_trailers_expect_continue_and_rejects_smuggling() {
        use std::io::{Read, Write};
        let (root, engine) = engine_in("http-framing", false);

        // 1. Conflicting framing, malformed header lines (obs-fold, space before ':'),
        //    and bare-LF chunk size lines -> 400 Bad Request, Connection: close, no second reply.
        for smuggle in [
            &b"POST /auth HTTP/1.1\r\nHost: d\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\nGET /_ping HTTP/1.1\r\nHost: d\r\n\r\n"[..],
            &b"POST /auth HTTP/1.1\r\nHost: d\r\n Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /_ping HTTP/1.1\r\nHost: d\r\n\r\n"[..],
            &b"POST /auth HTTP/1.1\r\nHost: d\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\nGET /_ping HTTP/1.1\r\nHost: d\r\n\r\n"[..],
            &b"POST /auth HTTP/1.1\r\nHost: d\r\nTransfer-Encoding: chunked\r\n\r\n2\n{}\r\n0\r\n\r\nGET /_ping HTTP/1.1\r\nHost: d\r\n\r\n"[..],
        ] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            client.write_all(smuggle).unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).unwrap();
            drop(client);
            served.join().unwrap().unwrap();
            let got = String::from_utf8_lossy(&got);
            assert!(got.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{got}");
            assert!(got.contains("Connection: close\r\n"), "{got}");
            assert_eq!(got.matches("HTTP/1.1 ").count(), 1, "{got}");
        }

        // 2. Chunked request with trailers followed by GET /_ping on the same connection.
        {
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            client
                .write_all(
                    b"POST /auth HTTP/1.1\r\nHost: d\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX-Checksum: 1\r\n\r\nGET /_ping HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).unwrap();
            drop(client);
            served.join().unwrap().unwrap();
            let got = String::from_utf8_lossy(&got);
            assert!(got.contains("HTTP/1.1 200 OK\r\n") && got.ends_with("OK"), "{got}");
            assert_eq!(got.matches("HTTP/1.1 ").count(), 2, "{got}");
        }

        // 3. Buffered Expect: 100-continue sends 100 Continue before reading body, then answers normally.
        {
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            client
                .write_all(b"POST /auth HTTP/1.1\r\nHost: d\r\nExpect: 100-continue\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut interim = [0u8; 25];
            client.read_exact(&mut interim).unwrap();
            assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
            client.write_all(b"{}").unwrap();
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).unwrap();
            drop(client);
            served.join().unwrap().unwrap();
            let rest = String::from_utf8_lossy(&rest);
            assert!(rest.starts_with("HTTP/1.1 400 ") || rest.starts_with("HTTP/1.1 200 "), "{rest}");
        }

        // 4. Streamed 404 (PUT /archive on missing container) and early 400 (bad import repo)
        //    with Expect: 100-continue must NOT emit 100 Continue and must close cleanly.
        for (req_head, want_status) in [
            ("PUT /containers/no-such-container/archive?path=/tmp HTTP/1.1\r\nHost: d\r\nExpect: 100-continue\r\nContent-Length: 1073741824\r\n\r\n", "HTTP/1.1 404 Not Found\r\n"),
            ("POST /images/create?fromSrc=-&repo=INVALID_UPPERCASE HTTP/1.1\r\nHost: d\r\nExpect: 100-continue\r\nContent-Length: 1073741824\r\n\r\n", "HTTP/1.1 400 Bad Request\r\n"),
        ] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            client.write_all(req_head.as_bytes()).unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).unwrap();
            drop(client);
            served.join().unwrap().unwrap();
            let got = String::from_utf8_lossy(&got);
            assert!(got.starts_with(want_status), "expected {want_status:?} for {req_head:?}, got: {got}");
            assert!(got.contains("Connection: close\r\n"), "{got}");
            assert!(!got.contains("100 Continue"), "{got}");
            assert_eq!(got.matches("HTTP/1.1 ").count(), 1, "{got}");
        }

        // 5. Valid streamed upload (POST /images/create?fromSrc=-) with Expect: 100-continue
        //    DOES emit 100 Continue before reading the body, then completes with 200 OK.
        {
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            client
                .write_all(b"POST /images/create?fromSrc=- HTTP/1.1\r\nHost: d\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n")
                .unwrap();
            let mut interim = [0u8; 25];
            client.read_exact(&mut interim).unwrap();
            assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
            // Two 512-byte zero blocks form a valid empty tar archive.
            let empty_tar = [0u8; 1024];
            write!(client, "{:x}\r\n", empty_tar.len()).unwrap();
            client.write_all(&empty_tar).unwrap();
            client.write_all(b"\r\n0\r\nX-Digest: ok\r\n\r\n").unwrap();
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).unwrap();
            drop(client);
            served.join().unwrap().unwrap();
            let rest = String::from_utf8_lossy(&rest);
            assert!(rest.starts_with("HTTP/1.1 200 OK\r\n"), "{rest}");
            assert!(rest.contains("sha256:"), "{rest}");
        }

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// `docker save | gzip | docker load` loads, as on Docker (issue 528):
    /// the body goes through the same detection as `docker cp` uploads.
    /// Each archive is sent to `POST /images/load` as the CLI sends it.
    /// `docker image inspect` lists the diff ids, as Docker does, for an
    /// image loaded from an archive with compressed layers (`docker load`,
    /// a fallback build's docker exporter) as for the same image made here
    /// with plain tar layers.
    #[test]
    fn inspect_lists_diff_ids_for_loaded_and_built_images_alike() {
        use std::io::Write;
        let (root, engine) = engine_in("inspect-rootfs", false);
        let put = |bytes: &[u8]| {
            let mut w = engine.store.ingest().unwrap();
            w.write_all(bytes).unwrap();
            w.finish().unwrap()
        };
        let tar_bytes = {
            let mut b = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_ustar();
            h.set_size(2);
            h.set_mode(0o644);
            b.append_data(&mut h, "f", &b"hi"[..]).unwrap();
            b.into_inner().unwrap()
        };
        let diff_id = kiri_image::store::sha256_digest(&tar_bytes);
        let config = json!({"os": "linux", "architecture": "amd64", "config": {}, "rootfs": {"type": "layers", "diff_ids": [diff_id]}});
        let (cfg, _) = put(&serde_json::to_vec(&config).unwrap());
        // Built here: the layer is its plain tar, its digest the diff id.
        let (plain, size) = put(&tar_bytes);
        let built = kiri_image::archive::from_config("built:1".into(), &cfg, &config, vec![kiri_image::Layer::new(plain, size, "application/vnd.oci.image.layer.v1.tar".into())]);
        // Loaded: the same image with its layer gzipped, as BuildKit sends it.
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        let (blob, size) = put(&gz.finish().unwrap());
        let src = kiri_image::archive::from_config("loaded:1".into(), &cfg, &config, vec![kiri_image::Layer::new(blob.clone(), size, "application/vnd.docker.image.rootfs.diff.tar.gzip".into())]);
        let mut archive = Vec::new();
        kiri_image::archive::save(&engine.store, &[src], &mut archive).unwrap();
        engine.store.put_image(built).unwrap();
        kiri_image::archive::load(&engine.store, archive.as_slice()).unwrap();
        let layers = |name: &str| image_inspect(&engine, name).unwrap()["RootFS"]["Layers"].clone();
        assert_eq!(layers("built:1"), json!([diff_id]));
        assert_eq!(layers("loaded:1"), json!([diff_id]), "not the blob {blob}");
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// #1478: a locally loaded image (e.g. Paketo Buildpacks / Spring Boot)
    /// has no registry source to re-fetch its compressed layer blobs from.
    /// Evicting those blobs on container create/run forced `docker save` to
    /// repack layers from the guest, changing `rootfs.diff_ids` and config ID.
    #[test]
    fn save_keeps_loaded_layer_diff_ids_after_eviction_check() {
        use std::io::{Read, Write};
        let (root, engine) = engine_in("save-keeps-loaded-diffid", false);
        let put = |bytes: &[u8]| {
            let mut w = engine.store.ingest().unwrap();
            w.write_all(bytes).unwrap();
            w.finish().unwrap()
        };
        // Non-canonical tar: entries out of sorted order (`b.txt` before `a.txt`),
        // explicit uname/mtime so a guest repack produces a different diff_id.
        let build_tar = |entries: &[(&str, &[u8], u64)]| {
            let mut b = tar::Builder::new(Vec::new());
            for (name, data, mtime) in entries {
                let mut h = tar::Header::new_ustar();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_mtime(*mtime);
                h.set_username("root").unwrap();
                h.set_cksum();
                b.append_data(&mut h, name, *data).unwrap();
            }
            b.into_inner().unwrap()
        };
        let original_tar = build_tar(&[("b.txt", b"two\n", 315_532_800), ("a.txt", b"one\n", 315_532_800)]);
        let repacked_tar = build_tar(&[("a.txt", b"one\n", 0), ("b.txt", b"two\n", 0)]);
        let original_diff_id = kiri_image::store::sha256_digest(&original_tar);
        let repacked_diff_id = kiri_image::store::sha256_digest(&repacked_tar);
        assert_ne!(original_diff_id, repacked_diff_id);

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&original_tar).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let config = json!({
            "os": "linux",
            "architecture": "amd64",
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": [original_diff_id]},
        });
        let (cfg_digest, _) = put(&serde_json::to_vec(&config).unwrap());
        let (blob_digest, blob_size) = put(&gz_bytes);
        let src = kiri_image::archive::from_config(
            "paketo-local:1".into(),
            &cfg_digest,
            &config,
            vec![kiri_image::Layer::new(blob_digest.clone(), blob_size, "application/vnd.docker.image.rootfs.diff.tar.gzip".into())],
        );
        let mut archive = Vec::new();
        kiri_image::archive::save(&engine.store, &[src], &mut archive).unwrap();
        let _ = engine.store.remove_image("paketo-local:1");
        kiri_image::archive::load(&engine.store, archive.as_slice()).unwrap();

        // Also store a pulled image with a distinct layer that DOES have a registry source.
        let pulled_tar = build_tar(&[("p.txt", b"pulled\n", 0)]);
        let pulled_diff_id = kiri_image::store::sha256_digest(&pulled_tar);
        let mut pulled_gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        pulled_gz.write_all(&pulled_tar).unwrap();
        let (pulled_blob, pulled_size) = put(&pulled_gz.finish().unwrap());
        let pulled_cfg = json!({
            "os": "linux", "architecture": "amd64", "config": {},
            "rootfs": {"type": "layers", "diff_ids": [pulled_diff_id]},
        });
        let (pulled_cfg_digest, _) = put(&serde_json::to_vec(&pulled_cfg).unwrap());
        let mut pulled_layer = kiri_image::Layer::new(pulled_blob.clone(), pulled_size, "application/vnd.docker.image.rootfs.diff.tar.gzip".into());
        pulled_layer.source = Some("library/alpine".into());
        let mut pulled_img = kiri_image::archive::from_config("alpine:pulled".into(), &pulled_cfg_digest, &pulled_cfg, vec![pulled_layer]);
        pulled_img.digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111".into();
        engine.store.put_image(pulled_img.clone()).unwrap();

        // Mark both layers durably unpacked in the guest, install a pack_layer fixture
        // returning a re-normalized tar, then run the container-create eviction path.
        engine
            .store
            .mark_layers_unpacked_matching(&[
                (blob_digest.clone(), original_diff_id.clone(), original_tar.len() as u64),
                (pulled_blob.clone(), pulled_diff_id.clone(), pulled_tar.len() as u64),
            ])
            .unwrap();
        let repacked_clone = repacked_tar.clone();
        let _ = engine.pack_layer_fixture.set(Box::new(move |_digest: &str, out: &mut dyn std::io::Write| {
            out.write_all(&repacked_clone)?;
            Ok(repacked_clone.len() as u64)
        }));

        let loaded = engine.store.find("paketo-local:1").unwrap().unwrap();
        engine.evict_image_blobs(&loaded);
        engine.evict_image_blobs(&pulled_img);

        // Pulled layer IS evicted (single copy on disk); locally loaded layer is preserved.
        assert!(!engine.store.blob_path(&pulled_blob).unwrap().is_file(), "pulled layer should still be evicted");
        assert!(engine.store.blob_path(&blob_digest).unwrap().is_file(), "locally loaded layer blob must not be evicted");

        // `docker save` must return the exact original config digest and diff_ids.
        let (mut client, server) = UnixStream::pair().unwrap();
        let served = std::thread::spawn({
            let engine = engine.clone();
            move || serve(server, engine, Caller::Host)
        });
        write!(client, "GET /v1.47/images/get?names=paketo-local%3A1 HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n").unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).unwrap();
        served.join().unwrap().unwrap();
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&raw[..split]);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let mut body = &raw[split + 4..];
        let mut tar_body = Vec::new();
        while let Some(crlf) = body.windows(2).position(|w| w == b"\r\n") {
            let size = usize::from_str_radix(std::str::from_utf8(&body[..crlf]).unwrap().trim(), 16).unwrap();
            body = &body[crlf + 2..];
            if size == 0 {
                break;
            }
            tar_body.extend_from_slice(&body[..size]);
            body = &body[size + 2..];
        }
        let mut entries = std::collections::HashMap::new();
        let mut ar = tar::Archive::new(tar_body.as_slice());
        for e in ar.entries().unwrap() {
            let mut e = e.unwrap();
            let p = e.path().unwrap().to_string_lossy().into_owned();
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            entries.insert(p, buf);
        }
        let manifest: Value = serde_json::from_slice(entries.get("manifest.json").expect("manifest.json")).unwrap();
        let cfg_path = manifest[0]["Config"].as_str().expect("Config");
        let saved_cfg_bytes = entries.get(cfg_path).expect("config blob");
        let saved_cfg_digest = kiri_image::store::sha256_digest(saved_cfg_bytes);
        let saved_cfg: Value = serde_json::from_slice(saved_cfg_bytes).unwrap();
        assert_eq!(saved_cfg["rootfs"]["diff_ids"], json!([original_diff_id]));
        assert_eq!(saved_cfg_digest, loaded.config_digest);

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn image_load_takes_gzip_archives() {
        use std::io::{Read, Write};
        let (src, engine) = engine_in("load-gzip-src", false);
        let put = |bytes: &[u8]| {
            let mut w = engine.store.ingest().unwrap();
            w.write_all(bytes).unwrap();
            w.finish().unwrap()
        };
        let mut raw_tar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_size(3);
        h.set_mode(0o644);
        h.set_entry_type(tar::EntryType::Regular);
        raw_tar.append_data(&mut h, "etc/hi", &b"hi\n"[..]).unwrap();
        let raw_tar = raw_tar.into_inner().unwrap();
        let mut layer_gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        layer_gz.write_all(&raw_tar).unwrap();
        let layer_gz = layer_gz.finish().unwrap();
        let config = json!({
            "os": "linux", "architecture": "amd64", "created": "2026-01-01T00:00:00Z",
            "config": {"Cmd": ["echo", "hi"]},
            "rootfs": {"type": "layers", "diff_ids": [kiri_image::store::sha256_digest(&raw_tar)]},
        });
        let (cfg, _) = put(&serde_json::to_vec(&config).unwrap());
        let (layer, size) = put(&layer_gz);
        let layers = vec![kiri_image::Layer::new(layer, size, "application/vnd.docker.image.rootfs.diff.tar.gzip".into())];
        let image = kiri_image::archive::from_config("demo:gz".into(), &cfg, &config, layers);
        let mut plain = Vec::new();
        kiri_image::archive::save(&engine.store, &[image], &mut plain).unwrap();
        drop(engine);
        let _ = std::fs::remove_dir_all(src);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&plain).unwrap();
        let gz = gz.finish().unwrap();

        let load = |name: &str, body: &[u8]| {
            let (root, engine) = engine_in(name, false);
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            write!(client, "POST /images/load?quiet=0 HTTP/1.1\r\nHost: docker\r\nConnection: close\r\nContent-Type: application/x-tar\r\nContent-Length: {}\r\n\r\n", body.len()).unwrap();
            client.write_all(body).unwrap();
            let mut answer = String::new();
            client.read_to_string(&mut answer).unwrap();
            served.join().unwrap().unwrap();
            let found = engine.store.find("demo:gz").unwrap().map(|i| i.config_digest);
            drop(engine);
            let _ = std::fs::remove_dir_all(root);
            (answer, found)
        };
        for (name, body) in [("load-gzip", &gz), ("load-plain", &plain)] {
            let (answer, found) = load(name, body);
            assert!(answer.starts_with("HTTP/1.1 200"), "{name}: {answer}");
            assert!(answer.contains("Loaded image: demo:gz"), "{name}: {answer}");
            assert_eq!(found.as_deref(), Some(cfg.as_str()), "{name}");
        }
        // Keep-alive after POST /images/load with trailing tar padding (#1478):
        // both Content-Length and chunked uploads drain unread padding and keep
        // the connection open for a subsequent GET /_ping.
        let mut padded = plain.clone();
        padded.extend_from_slice(&[0u8; 4096]);
        for chunked in [false, true] {
            let (root, engine) = engine_in(if chunked { "load-keepalive-chunked" } else { "load-keepalive-cl" }, false);
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            if chunked {
                client
                    .write_all(b"POST /images/load?quiet=0 HTTP/1.1\r\nHost: docker\r\nContent-Type: application/x-tar\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .unwrap();
                write!(client, "{:x}\r\n", padded.len()).unwrap();
                client.write_all(&padded).unwrap();
                client.write_all(b"\r\n0\r\n\r\n").unwrap();
            } else {
                write!(
                    client,
                    "POST /images/load?quiet=0 HTTP/1.1\r\nHost: docker\r\nContent-Type: application/x-tar\r\nContent-Length: {}\r\n\r\n",
                    padded.len()
                )
                .unwrap();
                client.write_all(&padded).unwrap();
            }
            client.write_all(b"GET /_ping HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n").unwrap();
            let mut answer = String::new();
            client.read_to_string(&mut answer).unwrap();
            served.join().unwrap().unwrap();
            assert_eq!(answer.matches("HTTP/1.1 200").count(), 2, "chunked={chunked}: {answer}");
            assert!(answer.contains("Loaded image: demo:gz"), "chunked={chunked}: {answer}");
            assert!(answer.ends_with("OK"), "chunked={chunked}: {answer}");
            drop(engine);
            let _ = std::fs::remove_dir_all(root);
        }
        // Formats Docker takes that Kiri doesn't yet say so, not "cksum",
        // and the client gets that answer after sending all of a big body.
        let mut bzip2 = b"BZh91AY&SY".to_vec();
        bzip2.resize(4 << 20, 0x5a);
        let (answer, found) = load("load-bzip2", &bzip2);
        assert!(answer.starts_with("HTTP/1.1 400") && answer.contains("bzip2-compressed archive isn't supported yet"), "{answer}");
        assert_eq!(found, None);
    }

    /// `POST /images/load` accepts OCI image-layout archives (plain, gzipped,
    /// untagged, and with `?platform=...` as plain string or Docker API v1.48 JSON).
    #[test]
    fn image_load_takes_oci_archives_and_platform_queries() {
        use std::io::{Read, Write};
        let (src, src_engine) = engine_in("load-oci-src", false);
        let put = |bytes: &[u8]| {
            let mut w = src_engine.store.ingest().unwrap();
            w.write_all(bytes).unwrap();
            w.finish().unwrap()
        };
        let make_manifest = |arch: &str| {
            let mut lb = tar::Builder::new(Vec::new());
            let payload = format!("layer-{arch}").into_bytes();
            let mut h = tar::Header::new_ustar();
            h.set_size(payload.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            lb.append_data(&mut h, "etc/arch", payload.as_slice()).unwrap();
            let layer_bytes = lb.into_inner().unwrap();
            let (layer, layer_sz) = put(&layer_bytes);
            let cfg_bytes = serde_json::to_vec(&json!({
                "os": "linux", "architecture": arch, "created": "2026-01-01T00:00:00Z",
                "config": {"Cmd": [arch]},
                "rootfs": {"type": "layers", "diff_ids": [&layer]},
            }))
            .unwrap();
            let (cfg, cfg_sz) = put(&cfg_bytes);
            let man_bytes = serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg, "size": cfg_sz},
                "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer, "size": layer_sz}],
            }))
            .unwrap();
            let (man, man_sz) = put(&man_bytes);
            (cfg, cfg_bytes, layer, layer_bytes, man, man_bytes, man_sz)
        };
        let amd = make_manifest("amd64");
        let arm = make_manifest("arm64");
        let nested_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "manifests": [
                {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": amd.4, "size": amd.6, "platform": {"os": "linux", "architecture": "amd64"}},
                {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": arm.4, "size": arm.6, "platform": {"os": "linux", "architecture": "arm64"}},
            ]
        }))
        .unwrap();
        let (nested, nested_sz) = put(&nested_bytes);
        drop(src_engine);
        let _ = std::fs::remove_dir_all(src);

        let build_oci = |tag: Option<&str>| {
            let mut b = tar::Builder::new(Vec::new());
            let mut add = |name: &str, data: &[u8]| {
                let mut h = tar::Header::new_ustar();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_entry_type(tar::EntryType::Regular);
                b.append_data(&mut h, name, data).unwrap();
            };
            for (cfg, cfg_b, layer, layer_b, man, man_b, _) in [&amd, &arm] {
                add(&format!("blobs/sha256/{}", cfg.strip_prefix("sha256:").unwrap()), cfg_b);
                add(&format!("blobs/sha256/{}", layer.strip_prefix("sha256:").unwrap()), layer_b);
                add(&format!("blobs/sha256/{}", man.strip_prefix("sha256:").unwrap()), man_b);
            }
            add(&format!("blobs/sha256/{}", nested.strip_prefix("sha256:").unwrap()), &nested_bytes);
            add("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#);
            let mut desc = json!({"mediaType": "application/vnd.oci.image.index.v1+json", "digest": nested, "size": nested_sz});
            if let Some(t) = tag {
                desc["annotations"] = json!({"io.containerd.image.name": format!("docker.io/{t}"), "org.opencontainers.image.ref.name": "1"});
            }
            add("index.json", &serde_json::to_vec(&json!({"schemaVersion": 2, "manifests": [desc]})).unwrap());
            b.into_inner().unwrap()
        };

        let tagged_tar = build_oci(Some("demo/oci:1"));
        let untagged_tar = build_oci(None);
        let mut gz_tar = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz_tar.write_all(&tagged_tar).unwrap();
        let gz_tar = gz_tar.finish().unwrap();

        let post = |name: &str, query: &str, body: &[u8]| {
            let (root, engine) = engine_in(name, false);
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            write!(client, "POST /v1.48/images/load{query} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\nContent-Type: application/x-tar\r\nContent-Length: {}\r\n\r\n", body.len()).unwrap();
            client.write_all(body).unwrap();
            let mut answer = String::new();
            client.read_to_string(&mut answer).unwrap();
            served.join().unwrap().unwrap();
            let images = engine.store.images().unwrap();
            drop(engine);
            let _ = std::fs::remove_dir_all(root);
            (answer, images)
        };

        let (ans, imgs) = post("oci-gz-amd", "?platform=linux%2Famd64", &gz_tar);
        assert!(ans.starts_with("HTTP/1.1 200") && ans.contains("Loaded image: demo/oci:1"), "{ans}");
        assert_eq!(imgs[0].platform, "linux/amd64");

        // Docker API v1.48 sends platform as JSON-encoded ocispec.Platform.
        let (ans, imgs) = post("oci-json-arm", "?platform=%7B%22architecture%22%3A%22arm64%22%2C%22os%22%3A%22linux%22%7D", &tagged_tar);
        assert!(ans.starts_with("HTTP/1.1 200") && ans.contains("Loaded image: demo/oci:1"), "{ans}");
        assert_eq!(imgs[0].platform, "linux/arm64");

        // Untagged OCI archive loads by ID.
        let (ans, imgs) = post("oci-untagged", "", &untagged_tar);
        assert!(ans.starts_with("HTTP/1.1 200") && ans.contains("Loaded image ID: sha256:"), "{ans}");
        assert!(imgs[0].name.starts_with("sha256:"));

        // Invalid platform returns 400 after draining body.
        let (ans, imgs) = post("oci-bad-plat", "?platform=%2F", &tagged_tar);
        assert!(ans.starts_with("HTTP/1.1 400") && ans.contains("invalid platform"), "{ans}");
        assert!(imgs.is_empty());
    }

    #[test]
    fn save_filters_by_platform_and_reports_api_1_48() {
        use std::io::{Read, Write};
        use crate::dockerctx::sha256_hex;

        let mut ver_client = {
            let (root, engine) = engine_in("save-ver", false);
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            write!(client, "GET /version HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n").unwrap();
            let mut answer = String::new();
            client.read_to_string(&mut answer).unwrap();
            served.join().unwrap().unwrap();
            drop(engine);
            let _ = std::fs::remove_dir_all(root);
            answer
        };
        assert!(ver_client.contains("\"ApiVersion\":\"1.48\""), "{ver_client}");
        ver_client.clear();

        let (root, engine) = engine_in("save-platform", false);
        let make_oci = |tag: &str, arch: &str, variant: Option<&str>| {
            let mut b = tar::Builder::new(Vec::new());
            let mut add = |path: &str, bytes: &[u8]| {
                let mut h = tar::Header::new_gnu();
                h.set_size(bytes.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, path, bytes).unwrap();
            };
            let mut cfg_obj = json!({
                "architecture": arch,
                "os": "linux",
                "config": {},
                "rootfs": {"type": "layers", "diff_ids": []}
            });
            let mut plat_obj = json!({"architecture": arch, "os": "linux"});
            if let Some(v) = variant {
                cfg_obj["variant"] = json!(v);
                plat_obj["variant"] = json!(v);
            }
            let config = serde_json::to_vec(&cfg_obj).unwrap();
            let cfg_digest = format!("sha256:{}", sha256_hex(&config));
            let manifest = serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "size": config.len(), "digest": cfg_digest},
                "layers": []
            }))
            .unwrap();
            let man_digest = format!("sha256:{}", sha256_hex(&manifest));
            add(&format!("blobs/sha256/{}", cfg_digest.strip_prefix("sha256:").unwrap()), &config);
            add(&format!("blobs/sha256/{}", man_digest.strip_prefix("sha256:").unwrap()), &manifest);
            add(
                "index.json",
                &serde_json::to_vec(&json!({
                    "schemaVersion": 2,
                    "manifests": [{
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "size": manifest.len(),
                        "digest": man_digest,
                        "platform": plat_obj,
                        "annotations": {"org.opencontainers.image.ref.name": tag}
                    }]
                }))
                .unwrap(),
            );
            b.into_inner().unwrap()
        };

        let load_tar = |query: &str, tar_bytes: &[u8]| {
            let (mut c_load, s_load) = UnixStream::pair().unwrap();
            let t_load = std::thread::spawn({
                let engine = engine.clone();
                move || serve(s_load, engine, Caller::Host)
            });
            write!(
                c_load,
                "POST /v1.48/images/load?{query} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\nContent-Type: application/x-tar\r\nContent-Length: {}\r\n\r\n",
                tar_bytes.len()
            )
            .unwrap();
            c_load.write_all(tar_bytes).unwrap();
            let mut load_ans = String::new();
            c_load.read_to_string(&mut load_ans).unwrap();
            t_load.join().unwrap().unwrap();
            assert!(load_ans.starts_with("HTTP/1.1 200"), "{load_ans}");
        };

        let amd64_tar = make_oci("demo/save:1", "amd64", None);
        let armv7_tar = make_oci("demo/save-arm:1", "arm", Some("v7"));
        load_tar("platform=linux%2Famd64", &amd64_tar);
        load_tar("platform=linux%2Farm", &armv7_tar);

        let get_save_raw = |path: &str| -> (String, Vec<u8>) {
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            write!(client, "GET {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n").unwrap();
            let mut raw = Vec::new();
            client.read_to_end(&mut raw).unwrap();
            served.join().unwrap().unwrap();
            let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let head = String::from_utf8_lossy(&raw[..split]).into_owned();
            let mut body = &raw[split + 4..];
            let decoded = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
                let mut out = Vec::new();
                while let Some(crlf) = body.windows(2).position(|w| w == b"\r\n") {
                    let size = usize::from_str_radix(std::str::from_utf8(&body[..crlf]).unwrap().trim(), 16).unwrap();
                    body = &body[crlf + 2..];
                    if size == 0 {
                        break;
                    }
                    out.extend_from_slice(&body[..size]);
                    body = &body[size + 2..];
                }
                out
            } else {
                body.to_vec()
            };
            (head, decoded)
        };

        let exported_config = |tar_body: &[u8]| -> Value {
            let mut entries = std::collections::HashMap::new();
            let mut ar = tar::Archive::new(tar_body);
            for e in ar.entries().unwrap() {
                let mut e = e.unwrap();
                let p = e.path().unwrap().to_string_lossy().into_owned();
                let mut buf = Vec::new();
                e.read_to_end(&mut buf).unwrap();
                entries.insert(p, buf);
            }
            let manifest: Value = serde_json::from_slice(entries.get("manifest.json").expect("manifest.json")).unwrap();
            let cfg_path = manifest[0]["Config"].as_str().expect("Config path");
            serde_json::from_slice(entries.get(cfg_path).expect("config blob")).unwrap()
        };

        let (ok_str_head, ok_str_tar) = get_save_raw("/v1.48/images/get?names=demo%2Fsave%3A1&platform=linux%2Famd64");
        assert!(ok_str_head.starts_with("HTTP/1.1 200"), "{ok_str_head}");
        let cfg = exported_config(&ok_str_tar);
        assert_eq!(cfg["os"], "linux");
        assert_eq!(cfg["architecture"], "amd64");

        let (ok_json_head, ok_json_tar) = get_save_raw("/v1.48/images/get?names=demo%2Fsave%3A1&platform=%7B%22architecture%22%3A%22amd64%22%2C%22os%22%3A%22linux%22%7D");
        assert!(ok_json_head.starts_with("HTTP/1.1 200"), "{ok_json_head}");
        assert_eq!(exported_config(&ok_json_tar)["architecture"], "amd64");

        // Variant matching: arm/v7 matches linux/arm/v7 and rejects linux/arm/v6.
        let (ok_v7_head, ok_v7_tar) = get_save_raw("/v1.48/images/get?names=demo%2Fsave-arm%3A1&platform=linux%2Farm%2Fv7");
        assert!(ok_v7_head.starts_with("HTTP/1.1 200"), "{ok_v7_head}");
        let arm_cfg = exported_config(&ok_v7_tar);
        assert_eq!(arm_cfg["architecture"], "arm");
        assert_eq!(arm_cfg["variant"], "v7");

        let (miss_v6_head, _) = get_save_raw("/v1.48/images/get?names=demo%2Fsave-arm%3A1&platform=linux%2Farm%2Fv6");
        assert!(miss_v6_head.starts_with("HTTP/1.1 404"), "{miss_v6_head}");

        let (miss_head, _) = get_save_raw("/v1.48/images/get?names=demo%2Fsave%3A1&platform=linux%2Fs390x");
        assert!(miss_head.starts_with("HTTP/1.1 404"), "{miss_head}");

        let (bad_head, _) = get_save_raw("/v1.48/images/get?names=demo%2Fsave%3A1&platform=%2F");
        assert!(bad_head.starts_with("HTTP/1.1 400"), "{bad_head}");

        let (empty_arr_head, _) = get_save_raw("/v1.48/images/get?names=demo%2Fsave%3A1&platform=%5B%5D");
        assert!(empty_arr_head.starts_with("HTTP/1.1 400"), "{empty_arr_head}");

        // Repeated platform query parameters are rejected with 400.
        let (multi_param_head, _) = get_save_raw("/v1.48/images/get?names=demo%2Fsave%3A1&platform=linux%2Famd64&platform=linux%2Farm64");
        assert!(multi_param_head.starts_with("HTTP/1.1 400"), "{multi_param_head}");

        let (multi_arr_head, _) = get_save_raw("/v1.48/images/get?names=demo%2Fsave%3A1&platform=%5B%22linux%2Famd64%22%2C%22linux%2Farm64%22%5D");
        assert!(multi_arr_head.starts_with("HTTP/1.1 400"), "{multi_arr_head}");

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Every damaged gzip is a 400, including the ones Docker 29 accepts
    /// with 200 because it never reads the trailer: a wrong CRC or length,
    /// no trailer at all, and a byte flipped mid-stream (Docker writes that
    /// file corrupted). Truncated is a 400 here too (500 on Docker).
    #[test]
    fn damaged_gzip_uploads_are_bad_requests() {
        use std::io::Write;
        // Half incompressible, so a flipped byte lands in literal data and
        // the stream still decodes, to the wrong bytes.
        let mut data: Vec<u8> = (0..1u32 << 20).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        data.extend(std::iter::repeat_n(b'x', 1 << 20));
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&data).unwrap();
        let good = gz.finish().unwrap();
        let n = good.len();
        let flip = |at: usize| {
            let mut d = good.clone();
            d[at] ^= 0xff;
            d
        };
        let cases = [
            ("truncated", good[..n / 2].to_vec()),
            ("wrong CRC", flip(n - 8)),
            ("wrong length", flip(n - 1)),
            ("no trailer", good[..n - 8].to_vec()),
            ("flipped mid-stream", flip(n / 4)),
        ];
        for (what, upload) in cases {
            let (head, rest) = upload.split_at(6);
            let mut archive = upload_reader(head.to_vec(), rest).ok().unwrap();
            let e = send_chunks(&mut archive, &mut io::sink()).expect_err(what);
            assert!(matches!(upload_error(true, e), Error::BadRequest(m) if m.starts_with("the gzip archive is damaged")), "{what}");
        }
        // The undamaged one reads through.
        let (head, rest) = good.split_at(6);
        send_chunks(&mut upload_reader(head.to_vec(), rest).ok().unwrap(), &mut io::sink()).unwrap();
        // A plain body that breaks off stays the server-side error it was.
        assert!(matches!(upload_error(false, io::Error::other("cut")), Error::Io(_)));
    }

    #[test]
    fn copy_in_archives_go_as_chunks_with_an_empty_one_last() {
        let archive = vec![7u8; 300 << 10];
        let mut wire = Vec::new();
        send_chunks(&mut &archive[..], &mut wire).unwrap();
        let (mut at, mut got) = (0, Vec::new());
        loop {
            let len = u32::from_le_bytes(wire[at..at + 4].try_into().unwrap()) as usize;
            at += 4;
            if len == 0 {
                break;
            }
            got.extend_from_slice(&wire[at..at + len]);
            at += len;
        }
        assert_eq!((got, at), (archive, wire.len()));
    }

    #[test]
    fn copy_error_maps_readonly_refusals_to_forbidden_403() {
        for msg in ["mounted volume is marked read-only", "container rootfs is marked read-only"] {
            let err = copy_error(&format!("forbidden: {msg}"));
            assert_eq!(status_of(err), (403, msg.to_owned()));
        }
        assert_eq!(status_of(copy_error("notfound: Could not find the file /x in container c1")), (404, "Could not find the file /x in container c1".to_owned()));
        assert_eq!(status_of(copy_error("notdir: extraction point is not a directory: /x")), (400, "extraction point is not a directory: /x".to_owned()));
    }

    #[test]
    fn intel_macs_refuse_images_without_amd64() {
        let p = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(amd64_only_refusal("alpine", &p(&["linux/amd64"])), None);
        assert_eq!(amd64_only_refusal("x", &p(&["linux/arm64", "linux/amd64/v3"])), None);
        let why = amd64_only_refusal("arm-only:1", &p(&["linux/arm64", "linux/arm/v7"])).unwrap();
        assert!(why.starts_with("arm-only:1 is built for linux/arm64, linux/arm/v7, and this Intel Mac runs linux/amd64"), "{why}");
        // Everywhere but an Intel Mac this never refuses.
        if !cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            assert_eq!(intel_mac_refusal("arm-only", &p(&["linux/arm64"])), None);
        }
    }

    #[test]
    fn mac_shares_and_vm_paths() {
        for p in [
            "/Users",
            "/Users/me/src",
            "/Volumes/ext",
            "/private/tmp/x",
            "/private/etc/hosts",
            "/tmp",
            "/tmp/kind",
            "/var/folders/ab/T",
            "/opt",
            "/opt/my-code",
            "/usr/local",
            "/usr/local/share/app",
        ] {
            assert!(mac_shared(p), "{p} should come from the Mac");
        }
        for p in [
            "/lib/modules",
            "/etc/hostname",
            "/var/lib/x",
            "/var",
            "/run/foo",
            "/Users2",
            "/tmpx",
            "/privatefoo",
            "/var/folders2",
            "/opt2",
            "/usr",
            "/usr/bin",
            "/usr/local2",
            "/",
            "/Users/..",
            "/tmp/..",
            "/opt/..",
            "/usr/local/..",
            "/Users/me/../..",
        ] {
            assert!(!mac_shared(p), "{p} should be the VM's");
        }
    }

    /// Bind sources are followed through the Mac's links before the guest
    /// gets them, and the Mac's /etc files are the Mac's (issue 170).
    #[cfg(target_os = "macos")]
    #[test]
    fn mac_sources_follow_links_and_etc_is_the_macs() {
        // /etc -> private/etc: -v /etc/hosts:/etc/hosts is the Mac's hosts file.
        assert_eq!(mac_source("/etc/hosts").unwrap().as_deref(), Some("/private/etc/hosts"));
        assert_eq!(guest_bind_source("/etc/hosts").unwrap(), "/mnt/mac/private/etc/hosts");
        // /etc/localtime links to an absolute path, which the guest could not follow.
        let tz = mac_source("/etc/localtime").unwrap().expect("the Mac has a time zone");
        assert!(tz.starts_with("/private/var/db/timezone/"), "{tz}");
        assert_eq!(mac_source("/private/etc/localtime").unwrap().as_deref(), Some(tz.as_str()));
        // What the Mac lacks, and paths outside the shares, stay the VM's.
        for p in ["/etc/fstab", "/etc/kiri-no-such-file", "/lib/modules", "/var/lib/docker", "/var/run/dbus", "/etcetera"] {
            assert_eq!(mac_source(p).unwrap(), None, "{p} should be the VM's");
            assert_eq!(guest_bind_source(p).unwrap(), p);
        }
        // `/var/run` is outside Mac shares (VM-side) and refused by guest_bind_source as an ancestor of `/run/kiri-gpu`.
        assert_eq!(mac_source("/var/run").unwrap(), None);
        assert!(guest_bind_source("/var/run").is_err());
        // A link inside a share to another place in the shares is followed;
        // a missing path under /tmp resolves /tmp -> /private/tmp;
        // a symlink escaping MAC_SHARES returns Err(BadRequest).
        let dir = std::env::temp_dir().join(format!("kiri-mac-source-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        std::os::unix::fs::symlink("../../../../../../..", dir.join("escape_root")).unwrap();
        std::os::unix::fs::symlink("/System/Library", dir.join("escape_sys")).unwrap();
        std::os::unix::fs::symlink("../../../../../../../nonexistent_outside_share", dir.join("escape_dangling")).unwrap();
        let real = std::fs::canonicalize(dir.join("real")).unwrap();
        assert_eq!(mac_source(dir.join("link").to_str().unwrap()).unwrap().as_deref(), real.to_str());
        assert_eq!(mac_source("/tmp/kiri-no-such-path").unwrap().as_deref(), Some("/private/tmp/kiri-no-such-path"));
        assert_eq!(guest_bind_source("/opt/kiri-no-such-path").unwrap(), "/mnt/mac/opt/kiri-no-such-path");
        assert_eq!(guest_bind_source("/usr/local/kiri-no-such-path").unwrap(), "/mnt/mac/usr-local/kiri-no-such-path");
        assert_eq!(guest_bind_source("/usr/bin/env").unwrap(), "/usr/bin/env");
        // Poison / traversal paths out of /opt and /usr/local never map into /mnt/mac.
        for poison in [
            "/opt/../etc/passwd",
            "/usr/local/../bin/sh",
            "/usr/local/../../System/Library",
            "/opt/./../var/run",
            "/usr",
            "/usr/bin",
            "/opt2/proj",
            "/usr/local2/proj",
        ] {
            assert!(!mac_shared(poison), "{poison} must not match MAC_SHARES");
        }
        // Symlink inside a shared folder escaping to /usr/bin (outside /usr/local) is refused.
        std::os::unix::fs::symlink("/usr/bin", dir.join("escape_usr_bin")).unwrap();
        assert!(matches!(mac_source(dir.join("escape_usr_bin").to_str().unwrap()), Err(Error::BadRequest(_))));
        assert!(matches!(guest_bind_source(dir.join("escape_usr_bin").to_str().unwrap()), Err(Error::BadRequest(_))));
        // Direct /mnt/mac/opt and /mnt/mac/usr-local host-supplied paths remain rejected.
        assert!(super::guest_share_path("/mnt/mac/opt/proj", "/mnt/mac"));
        assert!(super::guest_share_path("/mnt/mac/usr-local/share", "/mnt/mac"));
        assert!(super::guest_share_path("/proc/self/root/mnt/mac/opt", "/mnt/mac"));
        assert!(matches!(mac_source(dir.join("escape_root").to_str().unwrap()), Err(Error::BadRequest(_))));
        assert!(matches!(mac_source(dir.join("escape_sys").to_str().unwrap()), Err(Error::BadRequest(_))));
        assert!(matches!(mac_source(dir.join("escape_dangling").to_str().unwrap()), Err(Error::BadRequest(_))));
        assert!(matches!(guest_bind_source(dir.join("escape_root").to_str().unwrap()), Err(Error::BadRequest(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// On a Linux host a bind of the engine's socket made before Kiri gave
    /// containers a socket of their own gets it at the next start; other
    /// binds are mounted as they were made.
    #[test]
    fn a_socket_bind_made_earlier_is_given_the_container_socket_at_start() {
        let guest = vec!["/run/kiri/docker.sock\t/var/run/docker.sock\t".to_owned(), "/srv/app\t/x\tro".to_owned(), "tmpfs\t/t\ttmpfs".to_owned()];
        let info = vec![json!({"Type": "bind", "Source": "/var/run/docker.sock"}), json!({"Type": "bind", "Source": "/srv/app"}), json!({"Type": "tmpfs", "Source": ""})];
        let sock = |s: &str| matches!(s, "/var/run/docker.sock" | "/run/kiri/docker.sock").then(|| "/run/kiri/docker.container.sock".to_owned());
        let given = ["/run/kiri/docker.container.sock\t/var/run/docker.sock\t", "/srv/app\t/x\tro", "tmpfs\t/t\ttmpfs"];
        assert_eq!(fresh_bind_sources_with(&guest, &info, sock, false), given);
        // The path the person gave no longer leads to the socket (a link
        // removed or re-pointed): the path mounted when it was made does.
        let moved = vec![json!({"Type": "bind", "Source": "/home/me/sock-link"}), info[1].clone(), info[2].clone()];
        assert_eq!(fresh_bind_sources_with(&guest, &moved, sock, false), given);
        // Records that don't pair one to one with the mount lines: each
        // line is still looked at by the path it mounts.
        assert_eq!(fresh_bind_sources_with(&guest, &info[1..], sock, false), given);
        assert_eq!(fresh_bind_sources_with(&guest, &[], sock, false), given);
        // A Mac follows binds from the records only, so it leaves unpaired
        // lines as they are.
        assert_eq!(fresh_bind_sources_with(&guest, &info[1..], sock, true), guest);
    }

    /// A linked bind source is followed again at each start: re-pointing the
    /// link (a `current` release link) mounts the new target.
    #[cfg(target_os = "macos")]
    #[test]
    fn bind_links_are_followed_again_at_start() {
        let dir = std::env::temp_dir().join(format!("kiri-fresh-binds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for r in ["r1", "r2"] {
            std::fs::create_dir_all(dir.join(r)).unwrap();
        }
        let link = dir.join("current");
        std::os::unix::fs::symlink("r1", &link).unwrap();
        let src = link.to_str().unwrap().to_owned();
        let at = |r: &str| format!("/mnt/mac{}\t/app\t", std::fs::canonicalize(dir.join(r)).unwrap().display());
        let made = format!("{}\t/app\t", guest_bind_source(&src).unwrap());
        assert_eq!(made, at("r1"));
        let guest = vec![made, "tmpfs\t/t\tnoexec".to_owned()];
        let info = vec![json!({"Type": "bind", "Source": src}), json!({"Type": "tmpfs", "Source": ""})];
        // Unchanged link: the same lines.
        assert_eq!(fresh_bind_sources(&guest, &info), guest);
        // Re-pointed: the new target; other mounts as they were.
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("r2", &link).unwrap();
        assert_eq!(fresh_bind_sources(&guest, &info), [at("r2"), guest[1].clone()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A `-v` source gone since the container was created (a folder under
    /// /run, after a reboot) is made again at the next start, as Docker does;
    /// a `--mount` one's is not, so its start still fails.
    #[test]
    fn a_bind_source_gone_since_create_is_made_again_at_start() {
        let (root, engine) = engine_in("bind-source-gone", false);
        let at = |name: &str| root.join(name).to_str().unwrap().to_owned();
        let (v, mount, ro) = (at("run/v"), at("run/mount"), at("run/ro"));
        std::fs::create_dir_all(&mount).unwrap();
        let body = json!({"HostConfig": {
            "Binds": [format!("{v}:/v"), format!("{ro}:/ro:ro")],
            "Mounts": [{"Type": "bind", "Source": mount, "Target": "/m"}],
        }});
        let made = mounts(&body, &engine, &test_image("bind-source-gone:1")).unwrap();
        assert!(std::path::Path::new(&v).is_dir(), "made at create");
        std::fs::remove_dir_all(root.join("run")).unwrap();
        revalidate_and_refresh_mounts(&engine, &made.guest, &made.info, false, false).unwrap();
        for (path, there) in [(&v, true), (&ro, true), (&mount, false)] {
            assert_eq!(std::path::Path::new(path).is_dir(), there, "{path}");
        }
        // On macOS, a pre-upgrade container with a VM-local `/opt` or `/usr/local`
        // bind line (no `/mnt/mac/` prefix) must not try to `mkdir` on the Mac.
        if cfg!(target_os = "macos") {
            let vm_local_guest = vec!["/opt/kiri-preupgrade-vm-only-nonexistent\t/vm-opt\tcreate".to_owned()];
            let vm_local_info = vec![json!({
                "Type": "bind",
                "Source": "/opt/kiri-preupgrade-vm-only-nonexistent",
                "Destination": "/vm-opt",
            })];
            revalidate_and_refresh_mounts(&engine, &vm_local_guest, &vm_local_info, false, false)
                .expect("pre-upgrade VM-local /opt bind must not fail on macOS");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn signals_like_docker() {
        for (raw, n) in [
            ("KILL", 9), ("SIGKILL", 9), ("term", 15), ("SigTerm", 15), ("ALRM", 14), ("PWR", 30), ("SIGPWR", 30), ("TSTP", 20),
            ("PIPE", 13), ("CHLD", 17), ("CLD", 17), ("IOT", 6), ("WINCH", 28), ("9", 9), ("15", 15), ("64", 64),
            ("RTMIN", 34), ("SIGRTMIN+3", 37), ("RTMIN+15", 49), ("RTMAX", 64), ("RTMAX-14", 50), ("rtmax-1", 63),
        ] {
            assert_eq!(parse_signal(raw).ok(), Some(n), "{raw}");
        }
        for raw in ["FOO", "SIG", "", "RTMIN+16", "RTMAX-15", "RTMIN-1", "SIGSIGKILL"] {
            assert!(matches!(parse_signal(raw), Err(Error::BadRequest(m)) if m == format!("Invalid signal: {raw}")), "{raw}");
        }
        assert!(matches!(parse_signal("0"), Err(Error::BadRequest(m)) if m == "Invalid signal: 0"));
        for raw in ["32", "65", "-9"] {
            assert!(matches!(parse_signal(raw), Err(Error::BadRequest(m)) if m.starts_with("the linux daemon does not support signal")), "{raw}");
        }
        // A stop signal Docker would not parse stops with SIGTERM.
        assert_eq!(signal("BOGUS"), 15);
    }

    /// The image list's filters as Docker's: an untagged image is listed
    /// with no names (`<none>:<none>` in the CLI), `dangling` picks it or
    /// leaves it out, and `before`, `since` and `until` work by creation time.
    #[test]
    fn image_list_filters_follow_docker() {
        let root = std::env::temp_dir().join(format!("kiri-image-list-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = super::super::engine::boot_without_vm(&root);
        let mut untagged = String::new();
        for (tag, created, labels) in [(Some("demo:new"), "2026-11-16T00:00:00Z", json!({"keep": "1"})), (None, "2020-01-01T00:00:00Z", json!({"keep": "1"})), (Some("demo:old"), "2019-01-01T00:00:00Z", Value::Null)] {
            let cfg = json!({"created": created, "architecture": "arm64", "os": "linux", "config": {"Labels": labels}});
            let mut w = engine.store.ingest().unwrap();
            std::io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
            let (digest, _) = w.finish().unwrap();
            if tag.is_none() {
                untagged = digest.clone();
            }
            engine.store.put_image(kiri_image::archive::from_config(tag.map_or(digest.clone(), str::to_owned), &digest, &cfg, Vec::new())).unwrap();
        }
        let list = |f: &str, v: Option<(u32, u32)>| {
            let mut r = Request::internal("GET", "/images/json", &[("filters", f)], Vec::new());
            r.api_version = v;
            super::images(&r, &engine)
        };
        // Rows by name, the untagged one as its ID.
        let rows = |f: &str| -> Vec<String> {
            list(f, None).unwrap().as_array().unwrap().iter().map(|r| r["RepoTags"][0].as_str().map_or_else(|| r["Id"].as_str().unwrap().to_owned(), str::to_owned)).collect()
        };
        let u = untagged.as_str();
        assert_eq!(rows(""), ["demo:new", u, "demo:old"]);
        let all = list("", None).unwrap();
        let row = all.as_array().unwrap().iter().find(|r| r["Id"] == u).unwrap();
        assert_eq!((row["RepoTags"].clone(), row["RepoDigests"].clone()), (json!([]), json!([])));
        let old = list("", Some((1, 41))).unwrap();
        let row = old.as_array().unwrap().iter().find(|r| r["Id"] == u).unwrap();
        assert_eq!((row["RepoTags"].clone(), row["RepoDigests"].clone()), (json!(["<none>:<none>"]), json!(["<none>@<none>"])));
        assert_eq!(rows(r#"{"dangling":["true"]}"#), [u]);
        assert_eq!(rows(r#"{"dangling":{"1":true}}"#), [u]);
        assert_eq!(rows(r#"{"dangling":["false"]}"#), ["demo:new", "demo:old"]);
        assert_eq!(rows(r#"{"dangling":["true"],"label":["keep=1"]}"#), [u]);
        assert!(matches!(list(r#"{"dangling":["yes"]}"#, None), Err(Error::BadRequest(m)) if m == "invalid filter 'dangling=[yes]'"));
        assert!(matches!(list(r#"{"dangling":["true","false"]}"#, None), Err(Error::BadRequest(_))));
        assert_eq!(rows(r#"{"reference":["demo*"]}"#), ["demo:new", "demo:old"]);
        let legacy_rows: Vec<String> = super::images(&Request::internal("GET", "/images/json", &[("filter", "demo:n?w")], Vec::new()), &engine)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["RepoTags"][0].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(legacy_rows, ["demo:new"]);
        assert_eq!(rows(r#"{"label":["keep=1"]}"#), ["demo:new", u]);
        assert_eq!(rows(r#"{"before":["demo:new"]}"#), [u, "demo:old"]);
        assert_eq!(rows(r#"{"since":["demo:old"]}"#), ["demo:new", u]);
        assert_eq!(rows(r#"{"since":["demo:old"],"before":["demo:new"]}"#), [u]);
        assert!(matches!(list(r#"{"before":["nope:1"]}"#, None), Err(Error::NotFound(_))));
        assert_eq!(rows(r#"{"until":["2021-01-01T00:00:00Z"]}"#), [u, "demo:old"]);
        assert!(matches!(list(r#"{"until":["someday"]}"#, None), Err(Error::BadRequest(_))));
        let inspected = super::image_inspect(&engine, u).unwrap();
        assert_eq!((inspected["RepoTags"].clone(), inspected["RepoDigests"].clone()), (json!([]), json!([])));
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Issues #1335 and #1507: `/images/json` merges records by image `Id`,
    /// keeps `@sha256:` references out of `RepoTags` when an image has tags,
    /// and exposes digest references in `RepoTags` for digest-only pulls on
    /// modern APIs so `docker images` lists them.
    #[test]
    fn images_json_merges_by_id_and_keeps_digests_out_of_repo_tags() {
        let root = std::env::temp_dir().join(format!("kiri-images-dedup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = super::super::engine::boot_without_vm(&root);

        let put_cfg = |created: &str| {
            let cfg = json!({"created": created, "architecture": "arm64", "os": "linux", "config": {}});
            let mut w = engine.store.ingest().unwrap();
            std::io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
            let (digest, _) = w.finish().unwrap();
            (digest, cfg)
        };

        // 1. Same image stored both by tag and by digest (the Arcane / Compose case).
        let (dozzle_id, dozzle_cfg) = put_cfg("2026-04-01T00:00:00Z");
        let dozzle_digest = format!("sha256:{}", "9a".repeat(32));
        let mut by_tag = kiri_image::archive::from_config("amir20/dozzle:latest".into(), &dozzle_id, &dozzle_cfg, Vec::new());
        by_tag.index_digest = Some(dozzle_digest.clone());
        let mut by_digest = kiri_image::archive::from_config(format!("amir20/dozzle@{dozzle_digest}"), &dozzle_id, &dozzle_cfg, Vec::new());
        by_digest.digest = dozzle_digest.clone();
        engine.store.put_image(by_tag).unwrap();
        engine.store.put_image(by_digest).unwrap();

        // 2. Same image with two tags.
        let (multi_id, multi_cfg) = put_cfg("2026-04-02T00:00:00Z");
        engine.store.put_image(kiri_image::archive::from_config("app:v1".into(), &multi_id, &multi_cfg, Vec::new())).unwrap();
        engine.store.put_image(kiri_image::archive::from_config("app:v2".into(), &multi_id, &multi_cfg, Vec::new())).unwrap();

        // 3. Digest-only image (no tag).
        let (pin_id, pin_cfg) = put_cfg("2026-04-03T00:00:00Z");
        let pin_digest = format!("sha256:{}", "1b".repeat(32));
        let mut pin = kiri_image::archive::from_config(format!("busybox@{pin_digest}"), &pin_id, &pin_cfg, Vec::new());
        pin.digest = pin_digest.clone();
        engine.store.put_image(pin).unwrap();

        let all = super::images(&Request::internal("GET", "/images/json", &[], Vec::new()), &engine).unwrap();
        let arr = all.as_array().unwrap();
        assert_eq!(arr.len(), 3, "expected one entry per unique Id, got: {all}");

        let dozzle = arr.iter().find(|r| r["Id"] == dozzle_id).unwrap();
        assert_eq!(dozzle["RepoTags"], json!(["amir20/dozzle:latest"]));
        assert_eq!(dozzle["RepoDigests"], json!([format!("amir20/dozzle@{dozzle_digest}")]));

        let multi = arr.iter().find(|r| r["Id"] == multi_id).unwrap();
        assert_eq!(multi["RepoTags"], json!(["app:v1", "app:v2"]));

        let pin_row = arr.iter().find(|r| r["Id"] == pin_id).unwrap();
        assert_eq!(pin_row["RepoTags"], json!([format!("busybox@{pin_digest}")]));
        assert_eq!(pin_row["RepoDigests"], json!([format!("busybox@{pin_digest}")]));

        // API < 1.43 uses `<none>:<none>` for empty RepoTags while keeping RepoDigests.
        let mut old_req = Request::internal("GET", "/images/json", &[], Vec::new());
        old_req.api_version = Some((1, 41));
        let old_all = super::images(&old_req, &engine).unwrap();
        let old_pin = old_all.as_array().unwrap().iter().find(|r| r["Id"] == pin_id).unwrap();
        assert_eq!(old_pin["RepoTags"], json!(["<none>:<none>"]));
        assert_eq!(old_pin["RepoDigests"], json!([format!("busybox@{pin_digest}")]));

        // Reference filter narrows both RepoTags and RepoDigests so unrelated
        // repo digests do not cause `docker images` to print extra `<none>` rows.
        let filtered = super::images(&Request::internal("GET", "/images/json", &[("filters", r#"{"reference":["app:v2"]}"#)], Vec::new()), &engine).unwrap();
        let farr = filtered.as_array().unwrap();
        assert_eq!(farr.len(), 1);
        assert_eq!(farr[0]["RepoTags"], json!(["app:v2"]));
        assert_eq!(farr[0]["RepoDigests"], json!([]));

        // Tagging a digest-bearing image into another repo and filtering by the
        // new repo must omit the original repo's digest from RepoDigests.
        let mut aliased = kiri_image::archive::from_config("kiri-ref-org/dozzle:v1".into(), &dozzle_id, &dozzle_cfg, Vec::new());
        aliased.digest = dozzle_id.clone();
        engine.store.put_image(aliased).unwrap();
        let filtered_alias = super::images(&Request::internal("GET", "/images/json", &[("filters", r#"{"reference":["kiri-ref-org/*"]}"#)], Vec::new()), &engine).unwrap();
        let fa = filtered_alias.as_array().unwrap();
        assert_eq!(fa.len(), 1);
        assert_eq!(fa[0]["RepoTags"], json!(["kiri-ref-org/dozzle:v1"]));
        assert_eq!(fa[0]["RepoDigests"], json!([]));

        // `image_inspect` keeps `@sha256:` digest pins out of `RepoTags`.
        let inspected_dozzle = super::image_inspect(&engine, &format!("amir20/dozzle@{dozzle_digest}")).unwrap();
        assert_eq!(inspected_dozzle["RepoTags"], json!(["amir20/dozzle:latest"]));
        assert_eq!(inspected_dozzle["RepoDigests"], json!([format!("amir20/dozzle@{dozzle_digest}")]));

        let inspected_pin = super::image_inspect(&engine, &format!("busybox@{pin_digest}")).unwrap();
        assert_eq!(inspected_pin["RepoTags"], json!([]));
        assert_eq!(inspected_pin["RepoDigests"], json!([format!("busybox@{pin_digest}")]));

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Issue #1507: `docker images` hides images whose `RepoTags` is empty, so
    /// an image pulled only by digest (`repo@sha256:...`) must carry its digest
    /// reference in `RepoTags` on modern APIs while keeping `image_inspect`'s
    /// `RepoTags` empty and tagged images unchanged.
    #[test]
    fn images_json_lists_digest_pulled_image_in_repo_tags() {
        let root = std::env::temp_dir().join(format!("kiri-images-digest-list-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = super::super::engine::boot_without_vm(&root);

        let cfg = json!({"created": "2026-04-03T00:00:00Z", "architecture": "amd64", "os": "linux", "config": {}});
        let mut w = engine.store.ingest().unwrap();
        std::io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (pin_id, _, _) = w.finish_pinned().unwrap();
        let pin_digest = format!("sha256:{}", "de".repeat(32));
        let mut pin = kiri_image::archive::from_config(format!("alpine@{pin_digest}"), &pin_id, &cfg, Vec::new());
        pin.digest = pin_digest.clone();
        engine.store.put_image(pin).unwrap();

        let all = super::images(&Request::internal("GET", "/images/json", &[], Vec::new()), &engine).unwrap();
        let row = all.as_array().unwrap().iter().find(|r| r["Id"] == pin_id).unwrap();
        assert_eq!(row["RepoTags"], json!([format!("alpine@{pin_digest}")]));
        assert_eq!(row["RepoDigests"], json!([format!("alpine@{pin_digest}")]));

        let dangling = super::images(&Request::internal("GET", "/images/json", &[("filters", r#"{"dangling":["true"]}"#)], Vec::new()), &engine).unwrap();
        assert!(dangling.as_array().unwrap().is_empty(), "digest-pulled image must not be dangling: {dangling}");

        let by_repo = super::images(&Request::internal("GET", "/images/json", &[("filters", r#"{"reference":["alpine"]}"#)], Vec::new()), &engine).unwrap();
        assert_eq!(by_repo.as_array().unwrap().len(), 1);
        assert_eq!(by_repo[0]["RepoTags"], json!([format!("alpine@{pin_digest}")]));

        let inspected = super::image_inspect(&engine, &format!("alpine@{pin_digest}")).unwrap();
        assert_eq!(inspected["RepoTags"], json!([]));
        assert_eq!(inspected["RepoDigests"], json!([format!("alpine@{pin_digest}")]));

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    /// `docker images REPO` sends `{"reference":{"REPO":true}}`; a registry
    /// with a port must not have its port read as a tag.
    #[test]
    fn reference_filter_keeps_a_registry_port() {
        let listed = |pattern: &str| -> Vec<String> {
            let filters = json!({"reference": {pattern: true}}).to_string();
            let req = Request::internal("GET", "/images/json", &[("filters", &filters)], Vec::new());
            let f = super::filters(&req, &["reference", "dangling", "label"]).unwrap();
            ["alpine", "bitnami/redis:7", "localhost:5000/app", "registry.example.com:5000/team/app:1"]
                .iter()
                .map(|n| Reference::parse(n).unwrap().short())
                .filter(|n| f.any("reference", |p| reference_matches(p, n)))
                .collect()
        };
        assert_eq!(listed("alpine"), ["alpine:latest"]);
        assert_eq!(listed("bitnami/redis:7"), ["bitnami/redis:7"]);
        assert_eq!(listed("localhost:5000/app:latest"), ["localhost:5000/app:latest"]);
        assert_eq!(listed("localhost:5000/app"), ["localhost:5000/app:latest"]);
        assert_eq!(listed("localhost:5000/*"), ["localhost:5000/app:latest"]);
        assert_eq!(listed("registry.example.com:5000/team/app"), ["registry.example.com:5000/team/app:1"]);
        assert!(listed("localhost:5000/other").is_empty());
        // `docker ps --filter ancestor=`: the image as it was typed at create.
        assert!(reference_matches("localhost:5000/app:latest", "localhost:5000/app"));
        assert!(reference_matches("localhost:5000/app", "localhost:5000/app"));
        assert!(!reference_matches("localhost:5000/app:2", "localhost:5000/app"));
    }

    /// Docker matches a `reference` value with Go's `path.Match`, against the
    /// name and against its repository: any number of `*` and `?`, neither
    /// going past a `/`, and classes (`docker images --filter reference='*/*'`).
    #[test]
    fn reference_filter_is_a_path_pattern_like_docker() {
        let names = ["alpine:3.20", "alpine:latest", "bitnami/redis:7", "bitnami/redis:latest", "ghcr.io/o/app:v1", "localhost:5000/team/app:1"];
        let listed = |pattern: &str| -> Vec<&str> { names.iter().copied().filter(|n| reference_matches(pattern, n)).collect() };
        assert_eq!(listed("*/*"), ["bitnami/redis:7", "bitnami/redis:latest"]);
        assert_eq!(listed("*/r*"), ["bitnami/redis:7", "bitnami/redis:latest"]);
        assert_eq!(listed("*/*:7"), ["bitnami/redis:7"]);
        assert_eq!(listed("*/*/*"), ["ghcr.io/o/app:v1", "localhost:5000/team/app:1"]);
        assert_eq!(listed("ghcr.io/*/*"), ["ghcr.io/o/app:v1"]);
        assert_eq!(listed("localhost:5000/*/app"), ["localhost:5000/team/app:1"]);
        assert_eq!(listed("*:latest"), ["alpine:latest"]);
        assert_eq!(listed("alpine:3.2?"), ["alpine:3.20"]);
        assert_eq!(listed("[ab]*"), ["alpine:3.20", "alpine:latest"]);
        // Canonical Docker Hub and official library prefixes match familiar names
        // without bleeding into non-Hub registries.
        assert_eq!(listed("docker.io/library/alpine"), ["alpine:3.20", "alpine:latest"]);
        assert_eq!(listed("docker.io/library/alpine:3.20"), ["alpine:3.20"]);
        assert_eq!(listed("index.docker.io/library/alpine:latest"), ["alpine:latest"]);
        assert_eq!(listed("docker.io/alpine:3.20"), ["alpine:3.20"]);
        assert_eq!(listed("index.docker.io/alpine"), ["alpine:3.20", "alpine:latest"]);
        assert_eq!(listed("library/alpine"), ["alpine:3.20", "alpine:latest"]);
        assert_eq!(listed("library/*"), ["alpine:3.20", "alpine:latest"]);
        assert_eq!(listed("docker.io/bitnami/redis:7"), ["bitnami/redis:7"]);
        assert_eq!(listed("docker.io/*/*"), ["alpine:3.20", "alpine:latest", "bitnami/redis:7", "bitnami/redis:latest"]);
        assert!(listed("docker.io/team/*").is_empty());
        // Images with digest or both tag and digest are matched by repository and tag.
        let d = format!("sha256:{}", "a".repeat(64));
        assert!(reference_matches("alpine", &format!("alpine@{d}")));
        assert!(!reference_matches("alpine:latest", &format!("alpine@{d}")));
        assert!(reference_matches("alpine", &format!("alpine:3.20@{d}")));
        assert!(reference_matches("alpine:3.20", &format!("alpine:3.20@{d}")));
        assert!(reference_matches("docker.io/library/alpine:3.20", &format!("alpine:3.20@{d}")));
        assert!(!reference_matches("alpine:3.21", &format!("alpine:3.20@{d}")));
        assert!(reference_matches("localhost:5000/app", &format!("localhost:5000/app:1@{d}")));
        assert!(reference_matches("localhost:5000/app:1", &format!("localhost:5000/app:1@{d}")));
    }

    /// Go's own cases (path/match_test.go), plus multi-`*` non-backtracking bounds;
    /// a malformed pattern matches nothing.
    #[test]
    fn path_match_is_gos() {
        for (pattern, name, want) in [
            ("a*/b", "abc/b", true),
            ("a*/b", "a/c/b", false),
            ("a*b*c*d*e*/f", "axbxcxdxexxx/f", true),
            ("a*b*c*d*e*/f", "axbxcxdxe/xxx/f", false),
            ("a*b?c*x", "abxbbxdbxebxczzx", true),
            ("a*b?c*x", "abxbbxdbxebxczzy", false),
            ("a*a*a*b", "aaaaaab", true),
            ("*a*b*c*", "xaxbxcx", true),
            ("a*b/c*d", "axxb/cyyd", true),
            ("*ab", "xaxab", true),
            ("*a*bc", "xayazbc", true),
            ("ab[b-d]", "abc", true),
            ("ab[^b-d]", "abc", false),
            ("[!a]", "!", true),
            ("[!a]", "b", false),
            ("a\\*b", "a*b", true),
            ("a\\*b", "ab", false),
            ("a?b", "a/b", false),
            ("[\\]a]", "]", true),
            ("[x\\-]", "-", true),
            ("*x", "xxx", true),
            ("[]a]", "]", false),
            ("[x-]", "x", false),
            ("[a-b-c]", "a", false),
            ("a[", "a", false),
            ("\\", "a", false),
        ] {
            assert_eq!(super::path_match(pattern, name), want, "{pattern:?} {name:?}");
        }
        // Pathological repeated wildcards remain linear/quadratic without backtracking blowup.
        let many_a = "a".repeat(1000);
        assert!(!super::path_match("*a*a*a*a*a*a*a*a*a*a*b", &many_a));
        assert!(super::path_match("*a*a*a*a*a*a*a*a*a*a*", &many_a));
    }

    /// Reads a socket as `forward_stdin` does, reporting each read's length.
    fn read_to_the_end(mut server: UnixStream) -> std::sync::mpsc::Receiver<usize> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 8];
            loop {
                wait_readable(&server);
                let n = io::Read::read(&mut server, &mut buf).unwrap();
                tx.send(n).unwrap();
                if n == 0 {
                    break;
                }
            }
        });
        rx
    }

    // This pins what wait_readable must do. The lost wake-up itself is too rare
    // for a unit test: the SLOW check in tests/e2e.sh is what catches that.
    #[test]
    fn wait_readable_wakes_for_input_and_its_end_and_not_while_idle() {
        let (idle, limit) = (Duration::from_millis(200), Duration::from_secs(10));
        let (mut client, server) = UnixStream::pair().unwrap();
        let rx = read_to_the_end(server);
        assert!(rx.recv_timeout(idle).is_err());
        io::Write::write_all(&mut client, b"in").unwrap();
        assert_eq!(rx.recv_timeout(limit), Ok(2));
        assert!(rx.recv_timeout(idle).is_err());
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(rx.recv_timeout(limit), Ok(0));

        // A client that dies, with no half-close, ends it too.
        let (client, server) = UnixStream::pair().unwrap();
        let rx = read_to_the_end(server);
        drop(client);
        assert_eq!(rx.recv_timeout(limit), Ok(0));
    }

    // Falling through to the read on a signal would bring the lost wake-up back.
    #[test]
    fn wait_readable_keeps_waiting_through_a_signal() {
        use std::os::unix::thread::JoinHandleExt;
        extern "C" fn nothing(_: libc::c_int) {}
        // SAFETY: the handler does nothing, and with no SA_RESTART poll sees EINTR.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = nothing as *const () as libc::sighandler_t;
            libc::sigaction(libc::SIGUSR2, &action, std::ptr::null_mut());
        }
        let (mut client, server) = UnixStream::pair().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            wait_readable(&server);
            tx.send(()).unwrap();
        });
        std::thread::sleep(Duration::from_millis(100));
        // SAFETY: the thread is running, as nothing has woken it yet.
        assert_eq!(unsafe { libc::pthread_kill(waiter.as_pthread_t() as libc::pthread_t, libc::SIGUSR2) }, 0);
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        io::Write::write_all(&mut client, b"in").unwrap();
        assert!(rx.recv_timeout(Duration::from_secs(10)).is_ok());
    }

    /// Docker's `RootFS.Layers` are the image config's uncompressed `diff_ids`,
    /// not the manifest's compressed layer digests (scanners like Trivy look
    /// up layers by `DiffID` against the tar from `docker save`).
    #[test]
    fn image_inspect_reports_uncompressed_diff_ids_in_rootfs() {
        use std::io::Write;
        let (root, engine) = engine_in("inspect-diff-ids", false);
        let cfg = json!({
            "architecture": "amd64",
            "os": "linux",
            "created": "2026-11-18T00:00:00Z",
            "config": {
                "Env": ["PATH=/usr/local/bin:/usr/bin"],
                "Healthcheck": {"Test": ["CMD-SHELL", "true"]}
            },
            "rootfs": {
                "type": "layers",
                "diff_ids": [
                    "sha256:9bd858237f92a7b58be7f21bc17a45578f2ba486be6968fe4bd975a312142db1",
                    "sha256:af695414f7353af49c3ce40f3084457fe507c665b297ecfa2fe791eeac451dbb"
                ]
            }
        });
        let mut w = engine.store.ingest().unwrap();
        w.write_all(&serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (cfg_digest, _) = w.finish().unwrap();

        let layers = vec![
            kiri_image::Layer::new(
                "sha256:7a48b8f0c8f6814ce77ef58a6d6e23c948fd30a793ce9d03c2a8b136c1317a49".into(),
                1024,
                "application/vnd.oci.image.layer.v1.tar+gzip".into(),
            ),
            kiri_image::Layer::new(
                "sha256:aa57db58390911503d469fd9510d6f16ab424c25a8322d669a030e44ef73d421".into(),
                2048,
                "application/vnd.oci.image.layer.v1.tar+gzip".into(),
            ),
        ];
        let image = kiri_image::archive::from_config("demo:diffids".into(), &cfg_digest, &cfg, layers.clone());
        engine.store.put_image(image).unwrap();

        let inspected = image_inspect(&engine, "demo:diffids").unwrap();
        assert_eq!(
            inspected["RootFS"],
            json!({
                "Type": "layers",
                "Layers": [
                    "sha256:9bd858237f92a7b58be7f21bc17a45578f2ba486be6968fe4bd975a312142db1",
                    "sha256:af695414f7353af49c3ce40f3084457fe507c665b297ecfa2fe791eeac451dbb"
                ]
            })
        );
        assert_eq!(inspected["Config"]["Healthcheck"]["Test"], json!(["CMD-SHELL", "true"]));

        // Legacy uppercase RootFS without type (#1064) also inspects as Type="layers" with its diff_ids.
        let legacy_cfg = json!({
            "architecture": "amd64",
            "os": "linux",
            "config": {},
            "RootFS": {
                "diff_ids": [
                    "sha256:9bd858237f92a7b58be7f21bc17a45578f2ba486be6968fe4bd975a312142db1"
                ]
            }
        });
        let mut w_leg = engine.store.ingest().unwrap();
        w_leg.write_all(&serde_json::to_vec(&legacy_cfg).unwrap()).unwrap();
        let (leg_digest, _) = w_leg.finish().unwrap();
        let leg_img = kiri_image::archive::from_config("demo:legacy-rootfs".into(), &leg_digest, &legacy_cfg, vec![layers[0].clone()]);
        engine.store.put_image(leg_img).unwrap();
        assert_eq!(
            image_inspect(&engine, "demo:legacy-rootfs").unwrap()["RootFS"],
            json!({
                "Type": "layers",
                "Layers": ["sha256:9bd858237f92a7b58be7f21bc17a45578f2ba486be6968fe4bd975a312142db1"]
            })
        );

        // When the config blob is absent, fall back to the manifest's layer digests.
        let mut fallback = test_image("demo:no-cfg");
        fallback.layers = layers;
        engine.store.put_image(fallback).unwrap();
        let fallback_inspected = image_inspect(&engine, "demo:no-cfg").unwrap();
        assert_eq!(
            fallback_inspected["RootFS"]["Layers"],
            json!([
                "sha256:7a48b8f0c8f6814ce77ef58a6d6e23c948fd30a793ce9d03c2a8b136c1317a49",
                "sha256:aa57db58390911503d469fd9510d6f16ab424c25a8322d669a030e44ef73d421"
            ])
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn network_create_ignores_ipv6_ipam_when_ipv6_disabled() {
        let root = std::env::temp_dir().join(format!("kiri-net-ipv6-off-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = super::super::engine::boot_without_vm(&root);
        let post = |body: Value| network_create(&Request::internal("POST", "/networks/create", &[], serde_json::to_vec(&body).unwrap()), &engine);

        // 1a. Explicit EnableIPv6: false + IPv4 & IPv6 subnets (mailcow-dockerized).
        post(json!({
            "Name": "mailcow",
            "EnableIPv6": false,
            "IPAM": {
                "Driver": "default",
                "Config": [
                    {"Subnet": "172.22.1.0/24"},
                    {"Subnet": "fd4d:6169:6c63:6f77::/64"}
                ]
            }
        }))
        .unwrap();
        let ins = network_inspect(&engine, "mailcow").unwrap();
        assert_eq!(ins["EnableIPv4"], json!(true));
        assert_eq!(ins["EnableIPv6"], json!(false));
        assert_eq!(ins["IPAM"]["Config"], json!([{"Subnet": "172.22.1.0/24", "Gateway": "172.22.1.1"}]));

        // 1b. EnableIPv6 omitted + IPv4 & IPv6 subnets.
        post(json!({
            "Name": "mailcow-omitted",
            "IPAM": {
                "Config": [
                    {"Subnet": "172.22.2.0/24"},
                    {"Subnet": "fd4d:6169:6c63:6f77::/64"}
                ]
            }
        }))
        .unwrap();
        let ins = network_inspect(&engine, "mailcow-omitted").unwrap();
        assert_eq!(ins["EnableIPv6"], json!(false));
        assert_eq!(ins["IPAM"]["Config"], json!([{"Subnet": "172.22.2.0/24", "Gateway": "172.22.2.1"}]));

        // 2. EnableIPv6: false + ONLY an IPv6 subnet: auto-allocates IPv4 subnet.
        post(json!({
            "Name": "v6-only-cfg",
            "EnableIPv6": false,
            "IPAM": {"Config": [{"Subnet": "fd4d:6169:6c63:6f77::/64"}]}
        }))
        .unwrap();
        let ins = network_inspect(&engine, "v6-only-cfg").unwrap();
        assert_eq!(ins["EnableIPv4"], json!(true));
        assert_eq!(ins["EnableIPv6"], json!(false));
        let cfg = ins["IPAM"]["Config"].as_array().unwrap();
        assert_eq!(cfg.len(), 1);
        let sub = cfg[0]["Subnet"].as_str().unwrap();
        assert!(sub.contains('.') && !sub.contains(':'), "expected auto IPv4 subnet, got {sub}");

        // 3. Malformed subnet strings with EnableIPv6: false are still 400 BadRequest.
        for bad in [
            json!([{"Subnet": "fd4d::not-a-cidr"}]),
            json!([{"Subnet": "172.22.3.0/24"}, {"Subnet": "fd4d::not-a-cidr"}]),
            json!([{"Subnet": "not-an-ip/64"}]),
            json!([{"Subnet": "172.22.3.0/24"}, {"Subnet": "not-an-ip/64"}]),
        ] {
            let res = post(json!({"Name": "bad-cidr", "EnableIPv6": false, "IPAM": {"Config": bad}}));
            assert!(matches!(res, Err(Error::BadRequest(ref m)) if m.contains("invalid CIDR block notation")), "{bad} -> {res:?}");
        }

        // 4. EnableIPv6: true + valid IPv6 subnet still works identically.
        post(json!({
            "Name": "mailcow-on",
            "EnableIPv6": true,
            "IPAM": {
                "Config": [
                    {"Subnet": "172.22.4.0/24"},
                    {"Subnet": "fd4d:6169:6c63:6f77::/64"}
                ]
            }
        }))
        .unwrap();
        let ins = network_inspect(&engine, "mailcow-on").unwrap();
        assert_eq!(ins["EnableIPv6"], json!(true));
        assert_eq!(
            ins["IPAM"]["Config"],
            json!([
                {"Subnet": "172.22.4.0/24", "Gateway": "172.22.4.1"},
                {"Subnet": "fd4d:6169:6c63:6f77::/64", "Gateway": "fd4d:6169:6c63:6f77::1"}
            ])
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn loopback_registry_detection() {
        for loopback in [
            "localhost",
            "localhost:5000",
            "LOCALHOST:5000",
            "localhost.:5000",
            "reg.localhost",
            "reg.kiri.localhost:5000",
            "127.0.0.1",
            "127.0.0.1:15078",
            "127.255.255.254:5000",
            "::1",
            "[::1]",
            "[::1]:5000",
            "[::ffff:127.0.0.1]:5000",
        ] {
            assert!(super::is_loopback_registry(loopback), "{loopback} should be loopback");
        }
        for remote in [
            "ghcr.io",
            "mirror.gcr.io",
            "docker.io",
            "192.168.1.50:5000",
            "10.0.0.5:5000",
            "[2001:db8::1]:5000",
            ".localhost",
            "notlocalhost.com:5000",
            "[::1]:notaport",
        ] {
            assert!(!super::is_loopback_registry(remote), "{remote} should not be loopback");
        }
    }
}

#[cfg(test)]
mod network_option_tests {
    use super::*;

    fn refused(body: Value) -> String {
        match container_mode_allowed(&body, "web") {
            Err(Error::BadRequest(m)) => m,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_enabled_x86_64_binfmt_rule_means_amd64_runs() {
        let qemu = "enabled\ninterpreter /usr/libexec/qemu-binfmt/x86_64-binfmt-P\nflags: POCF\noffset 0\nmagic 7f454c4602010100000000000000000002003e00\nmask fffffffffffefefcfffffffffffffffffeffffff\n";
        assert!(super::binfmt_runs_amd64(qemu));
        assert!(!super::binfmt_runs_amd64(&qemu.replace("enabled", "disabled")));
        // aarch64 (machine b7) and 32-bit x86 (class 01, machine 03) are not it.
        assert!(!super::binfmt_runs_amd64(&qemu.replace("02003e00", "0200b700")));
        assert!(!super::binfmt_runs_amd64("enabled\nmagic 7f454c4601010100000000000000000002000300\n"));
        assert!(!super::binfmt_runs_amd64("enabled\nextension .exe\n"));
    }

    #[test]
    fn a_cpu_quota_can_be_removed_and_set_again() {
        let set = limits_from(&json!({"CpuPeriod": 60_000, "CpuQuota": 30_000}), Default::default()).unwrap();
        assert_eq!(set.nano_cpus(), 0);
        for update in [json!({}), json!({"CpuQuota": 0})] {
            assert_eq!(limits_from(&update, set).unwrap(), set);
        }
        let unlimited = limits_from(&json!({"CpuQuota": -1}), set).unwrap();
        assert_eq!((unlimited.cpu_quota, unlimited.cpu_period, unlimited.nano_cpus()), (-1, 60_000, 0));
        assert_eq!(unlimited.wire().cpu_quota, 0);
        assert_eq!(unlimited.wire().cpu_period, 60_000);

        let restored = limits_from(&json!({"CpuQuota": 15_000}), unlimited).unwrap();
        assert_eq!((restored.wire().cpu_quota, restored.cpu_period, restored.nano_cpus()), (15_000, 60_000, 0));

        // Period-only update preserves an active CpuQuota.
        let new_period = limits_from(&json!({"CpuPeriod": 50_000}), restored).unwrap();
        assert_eq!((new_period.cpu_quota, new_period.cpu_period, new_period.nano_cpus()), (15_000, 50_000, 0));

        // When CpuPeriod is still set (60_000), Docker 29 refuses switching to NanoCpus;
        // when only CpuQuota or NanoCpus was set (CpuPeriod == 0), `--cpu-quota=-1`
        // followed by `--cpus 1.5` succeeds.
        assert!(matches!(
            limits_from(&json!({"NanoCpus": 1_500_000_000u64}), unlimited),
            Err(Error::Conflict(_))
        ));
        let quota_only = limits_from(&json!({"CpuQuota": 30_000}), Default::default()).unwrap();
        let cleared_quota_only = limits_from(&json!({"CpuQuota": -1}), quota_only).unwrap();
        let by_cpus = limits_from(&json!({"NanoCpus": 1_500_000_000u64}), cleared_quota_only).unwrap();
        assert_eq!((by_cpus.cpu_quota, by_cpus.cpu_period, by_cpus.nano_cpus()), (0, 0, 1_500_000_000));
        assert_eq!((by_cpus.wire().cpu_quota, by_cpus.wire().cpu_period), (150_000, 100_000));

        // Initial container creation (`api::create`) with `--cpu-quota=-1` and inspect round-trip.
        let initial_unlimited = limits_from(&json!({"CpuQuota": -1}), Default::default()).unwrap();
        assert_eq!((initial_unlimited.cpu_quota, initial_unlimited.cpu_period, initial_unlimited.nano_cpus()), (-1, 0, 0));
        assert_eq!((initial_unlimited.wire().cpu_quota, initial_unlimited.wire().cpu_period), (0, 0));

        let root = std::env::temp_dir().join(format!(
            "kiri-cpu-quota-create-{}-{}",
            std::process::id(),
            super::super::engine::random_hex(6)
        ));
        let engine = super::super::engine::boot_without_vm(&root);
        let cfg = json!({
            "architecture": kiri_image::Platform::host_linux().architecture,
            "os": "linux",
            "config": {"Cmd": ["sleep", "10"]},
            "rootfs": {"type": "layers", "diff_ids": []}
        });
        let mut w = engine.store.ingest().unwrap();
        std::io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (cfg_digest, _) = w.finish().unwrap();
        engine
            .store
            .put_image(kiri_image::archive::from_config("empty:local".into(), &cfg_digest, &cfg, Vec::new()))
            .unwrap();
        let create_body = json!({
            "Image": "empty:local",
            "HostConfig": {"NetworkMode": "none", "CpuQuota": -1}
        });
        let create_req = super::super::http::Request::internal(
            "POST",
            "/containers/create",
            &[],
            serde_json::to_vec(&create_body).unwrap(),
        );
        let cid = super::create(&create_req, &engine).unwrap()["Id"].as_str().unwrap().to_owned();
        let inspected = engine
            .with(&cid, |c| super::inspect(c, &[], &[]))
            .unwrap();
        assert_eq!(inspected["HostConfig"]["CpuQuota"], -1);
        assert_eq!(inspected["HostConfig"]["CpuPeriod"], 0);
        assert_eq!(inspected["HostConfig"]["NanoCpus"], 0);
        drop(engine);
        let _ = std::fs::remove_dir_all(&root);

        // Backwards-compatible serde deserialisation of persisted 0.3.0 unsigned `cpu_quota` JSON
        // and round-trip of negative `cpu_quota`.
        let saved_v030: super::super::engine::Limits = serde_json::from_str(
            r#"{"memory_max":0,"cpu_quota":50000,"cpu_period":100000,"cpu_weight":0,"pids_max":0}"#,
        )
        .unwrap();
        assert_eq!((saved_v030.cpu_quota, saved_v030.cpu_period, saved_v030.nano_cpus()), (50_000, 100_000, 0));
        assert_eq!((saved_v030.wire().cpu_quota, saved_v030.wire().cpu_period), (50_000, 100_000));

        let persisted = serde_json::to_string(&unlimited).unwrap();
        let reloaded: super::super::engine::Limits = serde_json::from_str(&persisted).unwrap();
        assert_eq!(reloaded, unlimited);
    }

    #[test]
    fn cpu_limits_validate_bounds_reject_conflicts_and_match_docker_inspect() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;

        let root = std::env::temp_dir().join(format!(
            "kiri-cpu-bounds-{}-{}",
            std::process::id(),
            super::super::engine::random_hex(6)
        ));
        let engine = super::super::engine::boot_without_vm(&root);
        let cfg = json!({
            "architecture": kiri_image::Platform::host_linux().architecture,
            "os": "linux",
            "config": {"Cmd": ["sleep", "10"]},
            "rootfs": {"type": "layers", "diff_ids": []}
        });
        let mut w = engine.store.ingest().unwrap();
        std::io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (cfg_digest, _) = w.finish().unwrap();
        engine
            .store
            .put_image(kiri_image::archive::from_config("empty:local".into(), &cfg_digest, &cfg, Vec::new()))
            .unwrap();

        let create_hc = |hc: Value| {
            let body = json!({"Image": "empty:local", "HostConfig": hc});
            let req = Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&body).unwrap());
            super::create(&req, &engine)
        };
        let update_http = |id: &str, body: Value| -> (u16, Value) {
            let req = Request::internal(
                "POST",
                &format!("/containers/{id}/update"),
                &[],
                serde_json::to_vec(&body).unwrap(),
            );
            let (mut client, mut server) = UnixStream::pair().unwrap();
            super::super::ops::route(&req, &engine, &Caller::Host, &mut server)
                .unwrap()
                .unwrap();
            drop(server);
            let mut raw = String::new();
            client.read_to_string(&mut raw).unwrap();
            let (head, payload) = raw.split_once("\r\n\r\n").unwrap();
            let code: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
            (code, serde_json::from_str(payload).unwrap_or(Value::Null))
        };

        // 1. Out-of-range CpuPeriod, CpuQuota, and sub-0.01 / negative NanoCpus fail with 400
        // before creating any container (never truncating NanoCpus 1..=9999 to 0 = unlimited).
        for bad_period in [json!(-1), json!(1), json!(500), json!(999), json!(1_000_001), json!(2_000_000), json!(u64::MAX)] {
            let (code, msg) = super::status_of(create_hc(json!({"CpuPeriod": bad_period})).unwrap_err());
            assert_eq!(code, 400, "{bad_period}");
            assert_eq!(msg, "CPU cfs period can not be less than 1ms (i.e. 1000) or larger than 1s (i.e. 1000000)");
        }
        for bad_quota in [json!(-5), json!(-2), json!(1), json!(500), json!(999), json!(u64::MAX)] {
            let (code, msg) = super::status_of(create_hc(json!({"CpuQuota": bad_quota})).unwrap_err());
            assert_eq!(code, 400, "{bad_quota}");
            assert_eq!(msg, "CPU cfs quota can not be less than 1ms (i.e. 1000)");
        }
        for bad_nanos in [json!(-1), json!(1), json!(5_000), json!(9_999), json!(9_999_999), json!(u64::MAX)] {
            let (code, msg) = super::status_of(create_hc(json!({"NanoCpus": bad_nanos})).unwrap_err());
            assert_eq!(code, 400, "{bad_nanos}");
            assert!(msg.contains("0.01"));
        }
        assert_eq!(
            super::status_of(create_hc(json!({"NanoCpus": 500_000_000, "CpuQuota": 20_000})).unwrap_err()),
            (400, "Conflicting options: Nano CPUs and CPU Quota cannot both be set".into()),
        );
        assert_eq!(
            super::status_of(create_hc(json!({"NanoCpus": 500_000_000, "CpuPeriod": 50_000})).unwrap_err()),
            (400, "Conflicting options: Nano CPUs and CPU Period cannot both be set".into()),
        );
        assert!(
            super::list(&Request::internal("GET", "/containers/json", &[("all", "1")], Vec::new()), &engine)
                .unwrap()
                .as_array()
                .unwrap()
                .is_empty(),
            "rejected creates must leave zero containers"
        );

        // 2. Minimum valid NanoCpus (0.01 CPU = 10_000_000) and Docker inspect parity.
        let min_id = create_hc(json!({"NanoCpus": 10_000_000})).unwrap()["Id"].as_str().unwrap().to_owned();
        let min_wire = engine.with(&min_id, |c| c.spec.limits.wire()).unwrap();
        assert_eq!((min_wire.cpu_quota, min_wire.cpu_period), (1_000, 100_000));

        let cpus_id = create_hc(json!({"NanoCpus": 500_000_000})).unwrap()["Id"].as_str().unwrap().to_owned();
        let hc_cpus = &super::container_inspect(&engine, &cpus_id).unwrap()["HostConfig"];
        assert_eq!(
            (hc_cpus["NanoCpus"].as_i64(), hc_cpus["CpuQuota"].as_i64(), hc_cpus["CpuPeriod"].as_u64()),
            (Some(500_000_000), Some(0), Some(0)),
        );

        let quota_id = create_hc(json!({"CpuQuota": 30_000})).unwrap()["Id"].as_str().unwrap().to_owned();
        let hc_quota = &super::container_inspect(&engine, &quota_id).unwrap()["HostConfig"];
        assert_eq!(
            (hc_quota["NanoCpus"].as_i64(), hc_quota["CpuQuota"].as_i64(), hc_quota["CpuPeriod"].as_u64()),
            (Some(0), Some(30_000), Some(0)),
        );

        // 3. `docker update` validation, conflicts (400 vs 409), and `--cpu-quota -1` -> `--cpus 1.0`.
        for bad in [
            json!({"CpuPeriod": 500}),
            json!({"CpuQuota": 500}),
            json!({"CpuQuota": -5}),
            json!({"NanoCpus": 5_000}),
            json!({"NanoCpus": -1}),
            json!({"NanoCpus": 500_000_000, "CpuQuota": 20_000}),
        ] {
            let (code, _) = update_http(&cpus_id, bad.clone());
            assert_eq!(code, 400, "expected 400 for {bad}");
        }
        assert_eq!(update_http(&cpus_id, json!({"CpuQuota": 20_000})).0, 409);
        assert_eq!(update_http(&cpus_id, json!({"CpuPeriod": 50_000})).0, 409);
        assert_eq!(update_http(&quota_id, json!({"NanoCpus": 500_000_000})).0, 409);

        // Clearing quota with `--cpu-quota -1` works on BOTH `--cpus` and `--cpu-quota` containers,
        // and subsequent `--cpus 1.0` works when CpuPeriod was not pinned.
        assert_eq!(update_http(&cpus_id, json!({"CpuQuota": -1})).0, 200);
        assert_eq!(engine.with(&cpus_id, |c| c.spec.limits.wire().cpu_quota).unwrap(), 0);
        assert_eq!(update_http(&cpus_id, json!({"NanoCpus": 1_000_000_000})).0, 200);
        let hc_after = &super::container_inspect(&engine, &cpus_id).unwrap()["HostConfig"];
        assert_eq!(
            (hc_after["NanoCpus"].as_i64(), hc_after["CpuQuota"].as_i64(), hc_after["CpuPeriod"].as_u64()),
            (Some(1_000_000_000), Some(0), Some(0)),
        );
        assert_eq!(engine.with(&cpus_id, |c| (c.spec.limits.wire().cpu_quota, c.spec.limits.wire().cpu_period)).unwrap(), (100_000, 100_000));

        assert_eq!(update_http(&quota_id, json!({"CpuQuota": -1})).0, 200);
        assert_eq!(engine.with(&quota_id, |c| c.spec.limits.wire().cpu_quota).unwrap(), 0);
        assert_eq!(update_http(&quota_id, json!({"NanoCpus": 1_000_000_000})).0, 200);
        assert_eq!(engine.with(&quota_id, |c| (c.spec.limits.wire().cpu_quota, c.spec.limits.wire().cpu_period)).unwrap(), (100_000, 100_000));

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pid_limit_updates_preserve_missing_values_and_clear_nonpositive_values() {
        use super::super::engine::Limits;
        let capped = limits_from(&json!({"PidsLimit": 64}), Default::default()).unwrap();
        assert_eq!(capped.pids_limit(), Some(64));
        for update in [json!({}), json!({"PidsLimit": null})] {
            assert_eq!(limits_from(&update, capped).unwrap(), capped);
        }
        for value in [-1, 0, -7] {
            let cleared = limits_from(&json!({"PidsLimit": value}), capped).unwrap();
            assert_eq!(cleared.wire().pids_max, 0, "PidsLimit={value}");
            let saved = serde_json::to_vec(&cleared).unwrap();
            let reloaded: Limits = serde_json::from_slice(&saved).unwrap();
            assert_eq!(reloaded.pids_limit(), Some(0));
            assert_eq!(limits_from(&json!({}), reloaded).unwrap(), cleared);
            let capped_again = limits_from(&json!({"PidsLimit": 64}), cleared).unwrap();
            assert_eq!(capped_again, capped);
        }
        // Old containers stored only pids_max. Zero meant the default.
        let mut legacy = json!({"memory_max": 0, "cpu_quota": 0, "cpu_period": 0, "cpu_weight": 0, "pids_max": 0});
        for (stored, inspected) in [(0, None), (64, Some(64))] {
            legacy["pids_max"] = json!(stored);
            let limits: Limits = serde_json::from_value(legacy.clone()).unwrap();
            assert_eq!(limits.pids_limit(), inspected);
        }
    }

    #[test]
    fn inspect_treats_nonpositive_pid_limits_as_unset_at_create() {
        for (label, value, expected) in [
            ("null", Value::Null, Value::Null),
            ("zero", json!(0), Value::Null),
            ("negative", json!(-1), Value::Null),
            ("positive", json!(64), json!(64)),
        ] {
            let info = inspect_after_create(label, json!({"HostConfig": {"NetworkMode": "none", "PidsLimit": value}}));
            assert_eq!(info["HostConfig"]["PidsLimit"], expected);
        }
    }

    #[test]
    fn cpu_shares_become_the_weight_runc_gives() {
        // Docker 29 / runc 1.3.2: 1024 is the kernel's default weight.
        for (shares, weight) in [(2, 1), (512, 59), (1024, 100), (4096, 303), (262_144, 10_000), (1, 1), (999_999, 10_000)] {
            assert_eq!(super::cpu_weight(shares), weight, "{shares}");
        }
        let l = super::limits_from(&json!({"CpuShares": 1024}), Default::default()).unwrap();
        assert_eq!((l.cpu_shares, l.cpu_weight), (1024, 100));
        // Limits above `u32::MAX` were silently truncated (`as u32`); they are
        // a 400 now, while legal values and `0`/`-1` sentinels stay intact.
        let big = (u32::MAX as u64) + 1;
        assert!(matches!(limits_from(&json!({"CpuQuota": 100_000, "CpuPeriod": big}), Default::default()), Err(Error::BadRequest(_))));
        assert!(matches!(limits_from(&json!({"CpuQuota": 100_000, "CpuPeriod": u64::MAX}), Default::default()), Err(Error::BadRequest(_))));
        assert_eq!(limits_from(&json!({"CpuQuota": 100_000, "CpuPeriod": 50_000}), Default::default()).unwrap().cpu_period, 50_000);
        assert_eq!(limits_from(&json!({"CpuQuota": 100_000, "CpuPeriod": 0}), Default::default()).unwrap().cpu_period, 0);
        assert!(matches!(limits_from(&json!({"CpuQuota": 100_000, "CpuPeriod": -1}), Default::default()), Err(Error::BadRequest(_))));
        assert!(matches!(limits_from(&json!({"PidsLimit": big}), Default::default()), Err(Error::BadRequest(_))));
        assert!(matches!(limits_from(&json!({"PidsLimit": u64::MAX}), Default::default()), Err(Error::BadRequest(_))));
        assert!(matches!(restart_policy(&json!({"Name": "on-failure", "MaximumRetryCount": big}), true), Err(Error::BadRequest(_))));
        assert!(matches!(restart_policy(&json!({"Name": "on-failure", "MaximumRetryCount": u64::MAX}), false), Err(Error::BadRequest(_))));
        assert_eq!(restart_policy(&json!({"Name": "on-failure", "MaximumRetryCount": 5}), true).unwrap().max_retries, 5);
        // Rises with the shares, never backwards.
        let mut last = 0;
        for s in 2..5000 {
            let w = super::cpu_weight(s);
            assert!(w >= last, "{s}");
            last = w;
        }
    }

    #[test]
    fn inspect_keeps_exposed_protocols_from_the_image_and_create() {
        let dir = std::env::temp_dir().join(format!("kiri-exposed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = super::super::engine::boot_without_vm(&dir);
        let cfg = json!({
            "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux",
            "config": {"Cmd": ["true"], "ExposedPorts": {"53/udp": {}, "132/SCTP": {}, "0/tcp": {}, "bad/udp": {}}}
        });
        let mut w = engine.store.ingest().unwrap();
        io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (digest, _) = w.finish().unwrap();
        engine.store.put_image(kiri_image::archive::from_config("demo:dns".into(), &digest, &cfg, Vec::new())).unwrap();

        let udp = json!({"53/udp": [{"HostIp": "127.0.0.1", "HostPort": "5353"}]});
        for bindings in [json!({}), udp.clone()] {
            let body = json!({
                "Image": "demo:dns",
                "ExposedPorts": {
                    "53": {}, "53/TCP": {}, "5353/UDP": {},
                    "0": {}, "0/udp": {}, "70000/tcp": {}, "+53/tcp": {}, "53/": {}, "53/udp/extra": {}, "53/u dp": {}
                },
                "HostConfig": {"PortBindings": bindings}
            });
            let created = create(&Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&body).unwrap()), &engine).unwrap();
            let id = created["Id"].as_str().unwrap();
            let inspected = container_inspect(&engine, id).unwrap();
            assert_eq!(inspected["Config"]["ExposedPorts"], json!({"132/sctp": {}, "53/tcp": {}, "53/udp": {}, "5353/udp": {}}));
            assert_eq!(inspected["HostConfig"]["PortBindings"], bindings);
            engine
                .with(id, |c| {
                    // Deterministic normalized order in stored Spec.exposed.
                    assert_eq!(c.spec.exposed, ["132/sctp", "53/tcp", "53/udp", "5353/udp"]);
                    let bound: Vec<_> = c.spec.ports.iter().map(|b| (b.clone(), b.host_ip.clone(), b.host_port)).collect();
                    assert_eq!(
                        ports_map_of(&bound, Some((&c.spec.ports, &c.spec.exposed))),
                        json!({"132/sctp": null, "53/tcp": null, "53/udp": bindings["53/udp"], "5353/udp": null})
                    );
                })
                .unwrap();
        }

        // PublishAllPorts (-P) publishes exposed TCP and UDP ports (normalizing case),
        // skips non-TCP/UDP protocols like SCTP without failing, and keeps explicit bindings.
        let body = json!({
            "Image": "demo:dns",
            "ExposedPorts": {"53": {}, "5353/UDP": {}},
            "HostConfig": {"PublishAllPorts": true, "PortBindings": udp}
        });
        let created = create(&Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&body).unwrap()), &engine).unwrap();
        let id = created["Id"].as_str().unwrap();
        engine
            .with(id, |c| {
                let mut got: Vec<_> = c.spec.ports.iter().map(|b| (b.container_port, b.proto.as_str(), b.host_port)).collect();
                got.sort_unstable();
                assert_eq!(got, [(53, "tcp", 0), (53, "udp", 5353), (5353, "udp", 0)]);
            })
            .unwrap();

        // Domain routing picks only TCP exposed ports, ignoring UDP and SCTP.
        let dom_body = json!({"Image": "demo:dns", "ExposedPorts": {"53": {}, "5353/UDP": {}}});
        let created = create(&Request::internal("POST", "/containers/create", &[("name", "dnsdom")], serde_json::to_vec(&dom_body).unwrap()), &engine).unwrap();
        let dom_id = created["Id"].as_str().unwrap();
        engine.mark_running_for_test(dom_id, [10, 88, 0, 2]);
        let target = engine.route("dnsdom.kiri.localhost").expect("running container domain target");
        assert_eq!(target.exposed, [53]);

        // With NetworkMode: "host" and PortBindings (#764), HostConfig.PortBindings
        // and Config.ExposedPorts are preserved in inspect, while NetworkSettings.Ports
        // is {} and ps Ports is [] when no host-side port forwarder is bound.
        let host_bindings = json!({"18081/tcp": [{"HostIp": "", "HostPort": "18081"}]});
        let host_body = json!({
            "Image": "demo:dns",
            "HostConfig": {
                "NetworkMode": "host",
                "PortBindings": host_bindings
            }
        });
        let created = create(&Request::internal("POST", "/containers/create", &[("name", "hostweb")], serde_json::to_vec(&host_body).unwrap()), &engine).unwrap();
        let host_id = created["Id"].as_str().unwrap();
        let inspected_created = container_inspect(&engine, host_id).unwrap();
        assert_eq!(inspected_created["HostConfig"]["NetworkMode"], "host");
        assert_eq!(inspected_created["HostConfig"]["PortBindings"], host_bindings);
        assert_eq!(inspected_created["NetworkSettings"]["Ports"], json!({}));

        engine.mark_running_for_test(host_id, [0; 4]);
        let inspected_running = container_inspect(&engine, host_id).unwrap();
        assert_eq!(inspected_running["HostConfig"]["NetworkMode"], "host");
        assert_eq!(inspected_running["HostConfig"]["PortBindings"], host_bindings);
        assert_eq!(inspected_running["Config"]["ExposedPorts"]["18081/tcp"], json!({}));
        assert_eq!(inspected_running["NetworkSettings"]["Ports"], json!({}));
        let listed = list(&Request::internal("GET", "/containers/json", &[], Vec::new()), &engine).unwrap();
        let row = listed.as_array().unwrap().iter().find(|r| r["Id"] == host_id).expect("hostweb listed");
        assert_eq!(row["Ports"], json!([]));
        let host_route = engine.route("hostweb.kiri.localhost").expect("host network domain target");
        assert_eq!(host_route.ip, [127, 0, 0, 1]);
        assert_eq!(host_route.published, [18081]);

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn exposed_ports_in_old_and_new_specs_round_trip() {
        let mut record = json!({
            "image": "demo:dns", "image_id": "sha256:0123", "entrypoint": [], "cmd": ["true"], "env": [],
            "cwd": "/", "user": "", "auto_remove": false, "network_mode": "bridge", "labels": {}, "exposed": [53, 8080]
        });
        let old: Spec = serde_json::from_value(record.clone()).unwrap();
        assert_eq!(inspect_exposed(&old.ports, &old.exposed), json!({"53/tcp": {}, "8080/tcp": {}}));
        assert_eq!(ports_map_of(&[], Some((&old.ports, &old.exposed))), json!({"53/tcp": null, "8080/tcp": null}));
        assert_eq!(serde_json::to_value(&old).unwrap()["exposed"], json!(["53/tcp", "8080/tcp"]));

        record["exposed"] = json!(["132/sctp", "53/tcp", "53/udp"]);
        let new: Spec = serde_json::from_value(record.clone()).unwrap();
        let saved = serde_json::to_vec(&new).unwrap();
        let loaded: Spec = serde_json::from_slice(&saved).unwrap();
        assert_eq!(serde_json::to_value(&loaded).unwrap()["exposed"], record["exposed"]);
        assert_eq!(inspect_exposed(&loaded.ports, &loaded.exposed), json!({"132/sctp": {}, "53/tcp": {}, "53/udp": {}}));

        // Mixed legacy/new/uppercase/duplicate/invalid entries normalize cleanly, and null is empty.
        record["exposed"] = json!([53, "53", "53/TCP", "53/UDP", 0, "0/udp", "bad"]);
        let mixed: Spec = serde_json::from_value(record.clone()).unwrap();
        assert_eq!(mixed.exposed, ["53/tcp", "53/udp"]);

        record["exposed"] = Value::Null;
        let null_spec: Spec = serde_json::from_value(record).unwrap();
        assert!(null_spec.exposed.is_empty());
    }

    #[test]
    fn container_network_mode_refuses_what_docker_refuses() {
        assert!(container_mode_allowed(&json!({"HostConfig": {"NetworkMode": "container:web"}}), "web").is_ok());
        // inspect reports the bindings asked for, as Docker does.
        let b = |container_port, proto: &str, host_ip: &str, host_port| super::super::ports::Binding { container_port, proto: proto.into(), host_ip: host_ip.into(), host_port };
        let ports = [b(80, "tcp", "", 8080), b(80, "tcp", "127.0.0.1", 0), b(53, "udp", "", 5353)];
        assert_eq!(inspect_bindings(&ports), json!({"80/tcp": [{"HostIp": "", "HostPort": "8080"}, {"HostIp": "127.0.0.1", "HostPort": ""}], "53/udp": [{"HostIp": "", "HostPort": "5353"}]}));
        assert_eq!(inspect_bindings(&[]), json!({}));
        assert_eq!(inspect_exposed(&[], &[]), Value::Null);
        assert_eq!(inspect_exposed(&ports, &["80/tcp".into(), "9000/tcp".into()]), json!({"80/tcp": {}, "53/udp": {}, "9000/tcp": {}}));
        // NetworkSettings.Ports: published ports with their addresses, exposed
        // ones without as null keys (#492); none at all while not running.
        let bound = [(b(80, "tcp", "", 8080), "0.0.0.0".to_string(), 8080)];
        assert_eq!(ports_map_of(&[], Some((&[], &["80/tcp".into()]))), json!({"80/tcp": null}));
        assert_eq!(
            ports_map_of(&bound, Some((&ports, &["80/tcp".into(), "9000/tcp".into()]))),
            json!({"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}], "53/udp": null, "9000/tcp": null})
        );
        assert_eq!(ports_map_of(&[], None), json!({}));
        // Compose sends empty lists and maps for what a service leaves out.
        assert!(container_mode_allowed(&json!({"Hostname": "", "ExposedPorts": {}, "HostConfig": {"PortBindings": {}, "Dns": [], "Links": null}}), "web").is_ok());
        assert!(container_mode_allowed(&json!({}), "").is_err());
        assert_eq!(refused(json!({"HostConfig": {"PortBindings": {"80/tcp": [{"HostPort": "8080"}]}}})), "conflicting options: port publishing and the container type network mode");
        assert_eq!(refused(json!({"HostConfig": {"PublishAllPorts": true}})), "conflicting options: port publishing and the container type network mode");
        assert_eq!(refused(json!({"Hostname": "x"})), "conflicting options: hostname and the network mode");
        assert_eq!(refused(json!({"HostConfig": {"Dns": ["1.1.1.1"]}})), "conflicting options: dns and the network mode");
        assert_eq!(refused(json!({"HostConfig": {"ExtraHosts": ["a:1.2.3.4"]}})), "conflicting options: custom host-to-IP mapping and the network mode");
        assert_eq!(refused(json!({"ExposedPorts": {"80/tcp": {}}})), "conflicting options: port exposing and the container type network mode");
        assert!(refused(json!({"HostConfig": {"Links": ["db:db"]}})).contains("links"));
    }

    #[test]
    fn endpoint_addresses_are_checked_for_form() {
        let ok = endpoint_address(&json!({"IPAMConfig": {"IPv4Address": "10.5.0.9"}, "MacAddress": "02:42:0a:05:00:09"})).unwrap();
        let v6 = endpoint_address(&json!({"IPAMConfig": {"IPv6Address": "fd00::9"}})).unwrap();
        assert_eq!(v6.1, "fd00::9");
        assert!(endpoint_address(&json!({"IPAMConfig": {"IPv6Address": "fd00::zz"}})).is_err());
        assert_eq!(ok, ("10.5.0.9".to_owned(), String::new(), "02:42:0a:05:00:09".to_owned()));
        assert_eq!(endpoint_address(&json!({})).unwrap(), (String::new(), String::new(), String::new()));
        assert!(endpoint_address(&json!({"IPAMConfig": {"IPv4Address": "10.5.0.300"}})).is_err());
        assert!(endpoint_address(&json!({"MacAddress": "02:42:0a"})).is_err());
    }

    #[test]
    fn links_parse_in_every_form() {
        assert_eq!(parse_link("db:database"), Some(("db", "database")));
        assert_eq!(parse_link("db"), Some(("db", "db")));
        assert_eq!(parse_link("/db:/web/database"), Some(("db", "database")));
        assert_eq!(parse_link(":x"), None);
    }

    #[test]
    fn failed_pulls_say_what_to_fix() {
        use kiri_image::registry::Error;
        let http = |m: &str| Error::Http(m.into());
        let p = Some("http://127.0.0.1:7892");
        assert_eq!(super::pull_hint(&http("io: Connection refused (os error 111)"), "docker.io", p).unwrap(), "the proxy http://127.0.0.1:7892 refused the connection or closed it: is it running?");
        assert_eq!(super::pull_hint(&http("timeout: connect"), "docker.io", p).unwrap(), "no answer from the proxy http://127.0.0.1:7892");
        assert_eq!(
            super::pull_hint(&http("io: SOCKS5 proxy authentication required"), "docker.io", Some("socks5h://127.0.0.1:1080")).unwrap(),
            "the proxy socks5h://127.0.0.1:1080 asked for a login: put it in the proxy address, socks5h://user:password@host:port"
        );
        assert_eq!(
            super::pull_hint(&http("timeout: connect"), "docker.io", None).unwrap(),
            "couldn't reach Docker Hub: check the network, set a mirror in Settings → Registries (registry-mirrors), or set an HTTP or SOCKS5 proxy in Settings → Network (kiri proxy)"
        );
        assert_eq!(
            super::pull_hint_with(&http("timeout: connect"), "docker.io", None, false, true).unwrap(),
            "couldn't reach Docker Hub: check the network, or set a proxy in Settings → Network (kiri proxy)"
        );
        for tls_err in [
            "io: tls handshake eof",
            "io: Connection reset by peer (os error 54)",
            "io: Connection aborted (os error 53)",
            "rustls: peer closed connection without sending TLS close_notify",
            "tls: handshake failed",
        ] {
            assert_eq!(
                super::pull_hint_with(&http(tls_err), "docker.io", None, false, false).unwrap(),
                "Docker Hub's TLS handshake was reset or blocked: set a mirror in Settings → Registries (registry-mirrors) or an HTTP or SOCKS5 proxy in Settings → Network (kiri proxy)",
                "{tls_err}"
            );
            assert_eq!(
                super::pull_hint_with(&http(tls_err), "auth.docker.io", None, false, false).unwrap(),
                "Docker Hub's TLS handshake was reset or blocked: set a mirror in Settings → Registries (registry-mirrors) or an HTTP or SOCKS5 proxy in Settings → Network (kiri proxy)",
                "{tls_err}"
            );
        }
        assert_eq!(
            super::pull_hint_with(&http("io: tls handshake eof"), "docker.io", None, true, false).unwrap(),
            "couldn't reach Docker Hub: automatic proxy configuration (PAC) scripts are not evaluated; set an HTTP or SOCKS5 proxy in Settings → Network (kiri proxy) or a mirror in Settings → Registries"
        );
        assert_eq!(
            super::pull_hint_with(&http("timeout: connect"), "ghcr.io", None, true, false).unwrap(),
            "couldn't reach ghcr.io: automatic proxy configuration (PAC) scripts are not evaluated; set an HTTP or SOCKS5 proxy in Settings → Network (kiri proxy)"
        );
        // UnknownIssuer on a private/local registry is a certificate trust issue, not a Docker Hub TLS reset.
        assert_eq!(
            super::pull_hint_with(&http("rustls: invalid peer certificate: UnknownIssuer"), "127.0.0.1:5444", None, false, false),
            None
        );
        assert!(super::pull_hint(&http("io: failed to lookup address information"), "ghcr.io", None).unwrap().starts_with("couldn't look up ghcr.io"));
        let status = |status| Error::Status { url: "u".into(), status, body: String::new() };
        assert!(super::pull_hint(&status(429), "docker.io", None).unwrap().starts_with("Docker Hub limits"));
        assert_eq!(super::pull_hint(&status(401), "ghcr.io", None).unwrap(), "ghcr.io asked for a login: docker login ghcr.io");
        assert_eq!(super::pull_hint(&status(401), "docker.io", None).unwrap(), "Docker Hub asked for a login: docker login");
        assert_eq!(super::pull_hint(&status(500), "docker.io", None), None);
        assert_eq!(super::pull_hint(&Error::NotFound("no such image".into()), "docker.io", p), None);

        // Custom proxy validation accepts HTTP/HTTPS/SOCKS5/SOCKS5h and rejects SOCKS4.
        for valid in [
            "127.0.0.1:7890",
            "http://127.0.0.1:7890",
            "https://proxy.corp:8443",
            "socks5://127.0.0.1:1080",
            "socks5h://alice:pw@127.0.0.1:10808",
            "socks://127.0.0.1:1080",
        ] {
            super::validate_custom_proxy("https", valid).expect(valid);
        }
        for invalid in ["socks4://127.0.0.1:1080", "socks4a://127.0.0.1:1080", "ftp://127.0.0.1:21"] {
            assert!(super::validate_custom_proxy("https", invalid).is_err(), "{invalid}");
        }
    }

    /// macOS's "No route to host" from a registry on the local network says
    /// where Local Network is allowed; nothing for anything else.
    #[test]
    fn no_route_to_a_registry_on_the_local_network_points_at_local_network() {
        use kiri_image::registry::Error;
        let e65 = Error::Http("io: No route to host (os error 65)".into());
        let hint = |e: &Error, reg: &str, proxied: bool| super::local_network_hint(e, reg, proxied, "Kiri Repro");
        let want = |reg: &str| format!("{reg} is on the local network: Kiri Repro not allowed under Local Network in Privacy & Security (System Settings) usually causes this");
        for reg in ["192.168.1.20", "10.1.2.3:5000", "172.20.0.9", "169.254.10.1", "fd12::1", "[fe80::1]:5000"] {
            assert_eq!(hint(&e65, reg, false), cfg!(target_os = "macos").then(|| want(reg)), "{reg}");
        }
        // A public registry, another error, a pull through a proxy: as before.
        assert_eq!(hint(&e65, "8.8.8.8", false), None);
        assert_eq!(hint(&e65, "[2001:4860::8888]:443", false), None);
        assert_eq!(hint(&Error::Http("io: Connection refused (os error 61)".into()), "192.168.1.20", false), None);
        assert_eq!(hint(&Error::NotFound("no such image".into()), "192.168.1.20", false), None);
        assert_eq!(hint(&e65, "192.168.1.20", true), None);
        assert!(super::private_addr("::ffff:192.168.1.1".parse().unwrap()));
        assert!(!super::private_addr("172.32.0.1".parse().unwrap()));
    }

    /// A container named in create's options that does not exist is a 400
    /// with Docker's words, so the docker CLI does not take it for a missing
    /// image (a 404) and pull. A missing image is still a 404.
    #[test]
    fn a_missing_container_at_create_is_a_400_and_a_missing_image_a_404() {
        let dir = std::env::temp_dir().join(format!("kiri-missing-ctr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = super::super::engine::boot_without_vm(&dir);
        let cfg = json!({"created": "2026-11-16T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux", "config": {"Cmd": ["true"]}});
        let mut w = engine.store.ingest().unwrap();
        io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (digest, _) = w.finish().unwrap();
        engine.store.put_image(kiri_image::archive::from_config("demo:local".into(), &digest, &cfg, Vec::new())).unwrap();
        let create = |host: Value, image: &str| {
            let body = json!({"Image": image, "HostConfig": host});
            match super::create(&Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&body).unwrap()), &engine) {
                Ok(_) => panic!("the create was not refused"),
                Err(e) => super::status_of(e),
            }
        };
        assert_eq!(create(json!({"VolumesFrom": ["nope"]}), "demo:local"), (400, "No such container: nope".to_owned()));
        assert_eq!(create(json!({"PidMode": "container:nope"}), "demo:local"), (400, "No such container: nope".to_owned()));
        assert_eq!(create(json!({"IpcMode": "container:nope"}), "demo:local"), (400, "No such container: nope".to_owned()));
        assert_eq!(create(json!({"Links": ["nope:db"]}), "demo:local"), (400, "could not get container for nope: No such container: nope".to_owned()));
        assert_eq!(
            create(json!({"NetworkMode": "container:nope"}), "demo:local"),
            (400, "joining network namespace of container: No such container: nope".to_owned())
        );
        let (status, message) = create(json!({}), "demo:nosuch");
        assert_eq!(status, 404);
        assert!(message.starts_with("No such image: demo:nosuch"));
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cgroupns_mode_is_kept_in_inspect_and_bad_modes_are_refused() {
        let dir = std::env::temp_dir().join(format!("kiri-cgroupns-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = super::super::engine::boot_without_vm(&dir);
        let cfg = json!({"created": "2026-11-23T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux", "config": {"Cmd": ["true"]}});
        let mut w = engine.store.ingest().unwrap();
        io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (digest, _) = w.finish().unwrap();
        engine.store.put_image(kiri_image::archive::from_config("demo:local".into(), &digest, &cfg, Vec::new())).unwrap();

        let make = |host: Value| {
            let body = json!({"Image": "demo:local", "HostConfig": host});
            super::create(&Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&body).unwrap()), &engine)
        };
        let default_id = make(json!({})).unwrap()["Id"].as_str().unwrap().to_owned();
        assert_eq!(super::container_inspect(&engine, &default_id).unwrap()["HostConfig"]["CgroupnsMode"], "private");
        let null_id = make(json!({"CgroupnsMode": Value::Null})).unwrap()["Id"].as_str().unwrap().to_owned();
        assert_eq!(super::container_inspect(&engine, &null_id).unwrap()["HostConfig"]["CgroupnsMode"], "private");
        let empty_id = make(json!({"CgroupnsMode": ""})).unwrap()["Id"].as_str().unwrap().to_owned();
        assert_eq!(super::container_inspect(&engine, &empty_id).unwrap()["HostConfig"]["CgroupnsMode"], "private");
        let priv_id = make(json!({"CgroupnsMode": "private"})).unwrap()["Id"].as_str().unwrap().to_owned();
        assert_eq!(super::container_inspect(&engine, &priv_id).unwrap()["HostConfig"]["CgroupnsMode"], "private");
        let host_id = make(json!({"CgroupnsMode": "host"})).unwrap()["Id"].as_str().unwrap().to_owned();
        let host_inspected = super::container_inspect(&engine, &host_id).unwrap();
        assert_eq!(host_inspected["HostConfig"]["CgroupnsMode"], "host");
        // Recreating from inspect keeps CgroupnsMode persisted.
        let mut recreate = host_inspected["Config"].clone();
        recreate["HostConfig"] = host_inspected["HostConfig"].clone();
        let host_id2 = super::create(&Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&recreate).unwrap()), &engine).unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(super::container_inspect(&engine, &host_id2).unwrap()["HostConfig"]["CgroupnsMode"], "host");
        for bad in [json!("bogus"), json!("container:abc"), json!(123)] {
            let want = match &bad {
                Value::String(s) => format!("invalid cgroup namespace mode: {s}"),
                other => format!("invalid cgroup namespace mode: {other}"),
            };
            assert_eq!(super::status_of(make(json!({"CgroupnsMode": bad})).unwrap_err()), (400, want));
        }
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipc_and_uts_modes_default_persist_and_reject_invalid_values() {
        let dir = std::env::temp_dir().join(format!("kiri-ipc-uts-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let make_in = |engine: &Engine, name: Option<&str>, host: Value| {
            let body = json!({"Image": "demo:local", "HostConfig": host});
            let q: Vec<(&str, &str)> = name.into_iter().map(|n| ("name", n)).collect();
            super::create(&Request::internal("POST", "/containers/create", &q, serde_json::to_vec(&body).unwrap()), engine)
        };
        let (default_id, share_id, host_id, none_id, join_id, uts_id) = {
            let engine = super::super::engine::boot_without_vm(&dir);
            let cfg = json!({"created": "2026-11-29T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux", "config": {"Cmd": ["true"]}});
            let mut w = engine.store.ingest().unwrap();
            io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
            let (digest, _) = w.finish().unwrap();
            engine.store.put_image(kiri_image::archive::from_config("demo:local".into(), &digest, &cfg, Vec::new())).unwrap();

            let default_id = make_in(&engine, None, json!({})).unwrap()["Id"].as_str().unwrap().to_owned();
            let null_id = make_in(&engine, None, json!({"IpcMode": Value::Null, "UTSMode": Value::Null})).unwrap()["Id"].as_str().unwrap().to_owned();
            let empty_id = make_in(&engine, None, json!({"IpcMode": "", "UTSMode": ""})).unwrap()["Id"].as_str().unwrap().to_owned();
            let priv_id = make_in(&engine, None, json!({"IpcMode": "private"})).unwrap()["Id"].as_str().unwrap().to_owned();
            for id in [&default_id, &null_id, &empty_id, &priv_id] {
                let hc = &super::container_inspect(&engine, id).unwrap()["HostConfig"];
                assert_eq!((hc["IpcMode"].as_str(), hc["UTSMode"].as_str()), (Some("private"), Some("")), "{id}");
            }

            let share_id = make_in(&engine, Some("ipc-donor"), json!({"IpcMode": "shareable"})).unwrap()["Id"].as_str().unwrap().to_owned();
            assert_eq!(super::container_inspect(&engine, &share_id).unwrap()["HostConfig"]["IpcMode"], "shareable");
            let host_id = make_in(&engine, None, json!({"IpcMode": "host"})).unwrap()["Id"].as_str().unwrap().to_owned();
            assert_eq!(super::container_inspect(&engine, &host_id).unwrap()["HostConfig"]["IpcMode"], "host");
            let none_id = make_in(&engine, None, json!({"IpcMode": "none"})).unwrap()["Id"].as_str().unwrap().to_owned();
            assert_eq!(super::container_inspect(&engine, &none_id).unwrap()["HostConfig"]["IpcMode"], "none");
            // `container:<name>` resolves to `container:<full id>` at create, matching Docker.
            let join_id = make_in(&engine, None, json!({"IpcMode": "container:ipc-donor"})).unwrap()["Id"].as_str().unwrap().to_owned();
            assert_eq!(super::container_inspect(&engine, &join_id).unwrap()["HostConfig"]["IpcMode"], format!("container:{share_id}"));
            let uts_id = make_in(&engine, None, json!({"UTSMode": "host"})).unwrap()["Id"].as_str().unwrap().to_owned();
            assert_eq!(super::container_inspect(&engine, &uts_id).unwrap()["HostConfig"]["UTSMode"], "host");

            for bad in [json!("bogus"), json!("container:"), json!(123)] {
                let want = match &bad {
                    Value::String(s) => format!("invalid IPC mode: {s}"),
                    other => format!("invalid IPC mode: {other}"),
                };
                assert_eq!(super::status_of(make_in(&engine, None, json!({"IpcMode": bad})).unwrap_err()), (400, want));
            }
            for bad in [json!("private"), json!("bogus"), json!(true)] {
                let want = match &bad {
                    Value::String(s) => format!("invalid UTS mode: {s}"),
                    other => format!("invalid UTS mode: {other}"),
                };
                assert_eq!(super::status_of(make_in(&engine, None, json!({"UTSMode": bad})).unwrap_err()), (400, want));
            }
            (default_id, share_id, host_id, none_id, join_id, uts_id)
        };

        // Reload from disk (`containers.json`) to verify persistence across daemon restart.
        let reloaded = super::super::engine::boot_without_vm(&dir);
        assert_eq!(super::container_inspect(&reloaded, &default_id).unwrap()["HostConfig"]["IpcMode"], "private");
        assert_eq!(super::container_inspect(&reloaded, &default_id).unwrap()["HostConfig"]["UTSMode"], "");
        assert_eq!(super::container_inspect(&reloaded, &share_id).unwrap()["HostConfig"]["IpcMode"], "shareable");
        assert_eq!(super::container_inspect(&reloaded, &host_id).unwrap()["HostConfig"]["IpcMode"], "host");
        assert_eq!(super::container_inspect(&reloaded, &none_id).unwrap()["HostConfig"]["IpcMode"], "none");
        assert_eq!(super::container_inspect(&reloaded, &join_id).unwrap()["HostConfig"]["IpcMode"], format!("container:{share_id}"));
        assert_eq!(super::container_inspect(&reloaded, &uts_id).unwrap()["HostConfig"]["UTSMode"], "host");
        drop(reloaded);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uts_host_rejects_hostname_and_domainname_while_allowing_empty() {
        let dir = std::env::temp_dir().join(format!(
            "kiri-uts-host-hostname-{}-{}",
            std::process::id(),
            super::super::engine::random_hex(6)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = super::super::engine::boot_without_vm(&dir);
        let cfg = json!({"created": "2026-11-29T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux", "config": {"Cmd": ["true"]}});
        let mut w = engine.store.ingest().unwrap();
        io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (digest, _) = w.finish().unwrap();
        engine.store.put_image(kiri_image::archive::from_config("demo:local".into(), &digest, &cfg, Vec::new())).unwrap();

        let create_body = |body: Value| {
            super::create(&Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&body).unwrap()), &engine)
        };

        // Explicit Hostname or Domainname with UTSMode=host is refused with Docker's 400 conflict,
        // including before image lookup.
        for bad in [
            json!({"Image": "demo:local", "Hostname": "customhost", "HostConfig": {"UTSMode": "host"}}),
            json!({"Image": "demo:local", "Domainname": "example.com", "HostConfig": {"UTSMode": "host"}}),
            json!({"Image": "demo:local", "Hostname": "customhost", "Domainname": "example.com", "HostConfig": {"UTSMode": "host"}}),
            json!({"Image": "missing:image", "Hostname": "customhost", "HostConfig": {"UTSMode": "host"}}),
        ] {
            assert_eq!(
                super::status_of(create_body(bad.clone()).unwrap_err()),
                (400, "conflicting options: hostname and the UTS mode".into()),
                "{bad}"
            );
        }

        // Omitted, null, or empty Hostname/Domainname with UTSMode=host continues to succeed.
        for ok in [
            json!({"Image": "demo:local", "HostConfig": {"UTSMode": "host"}}),
            json!({"Image": "demo:local", "Hostname": "", "Domainname": "", "HostConfig": {"UTSMode": "host"}}),
            json!({"Image": "demo:local", "Hostname": Value::Null, "Domainname": Value::Null, "HostConfig": {"UTSMode": "host"}}),
        ] {
            let id = create_body(ok.clone()).unwrap()["Id"].as_str().unwrap().to_owned();
            let ins = super::container_inspect(&engine, &id).unwrap();
            assert_eq!(ins["HostConfig"]["UTSMode"], "host");
            assert_eq!(ins["Config"]["Hostname"], &id[..12]);
            assert_eq!(ins["Config"]["Domainname"], "");
        }

        // Default UTS namespace still accepts explicit Hostname and Domainname.
        let id = create_body(json!({
            "Image": "demo:local",
            "Hostname": "customhost",
            "Domainname": "example.com",
            "HostConfig": {"UTSMode": ""}
        }))
        .unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();
        let ins = super::container_inspect(&engine, &id).unwrap();
        assert_eq!(ins["Config"]["Hostname"], "customhost");
        assert_eq!(ins["Config"]["Domainname"], "example.com");

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--security-opt seccomp=unconfined` (and `seccomp:unconfined`) warns in
    /// `POST /containers/create`'s `Warnings` that Kiri's host boundary stays
    /// in place; default containers, `--privileged` alone, and options where a
    /// later `seccomp=` entry overrides `unconfined` produce no warning (#516).
    #[test]
    fn seccomp_unconfined_warns_that_the_host_boundary_stays() {
        let dir = std::env::temp_dir().join(format!("kiri-seccomp-warn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = super::super::engine::boot_without_vm(&dir);
        let cfg = json!({"created": "2026-11-23T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux", "config": {"Cmd": ["true"]}});
        let mut w = engine.store.ingest().unwrap();
        io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (digest, _) = w.finish().unwrap();
        engine.store.put_image(kiri_image::archive::from_config("demo:local".into(), &digest, &cfg, Vec::new())).unwrap();
        let warnings_for = |host: Value| {
            let body = json!({"Image": "demo:local", "HostConfig": host});
            let res = super::create(&Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&body).unwrap()), &engine).unwrap();
            res["Warnings"].clone()
        };
        let expected = json!([super::SECCOMP_UNCONFINED_WARNING]);
        assert_eq!(warnings_for(json!({})), json!([]));
        assert_eq!(warnings_for(json!({"SecurityOpt": ["seccomp=builtin"]})), json!([]));
        assert_eq!(warnings_for(json!({"SecurityOpt": ["seccomp=unconfined"]})), expected);
        assert_eq!(warnings_for(json!({"SecurityOpt": ["seccomp:unconfined"]})), expected);
        assert_eq!(warnings_for(json!({"SecurityOpt": ["seccomp=builtin", "seccomp=unconfined"]})), expected);
        assert_eq!(warnings_for(json!({"SecurityOpt": ["seccomp=unconfined", "seccomp=builtin"]})), json!([]));
        assert_eq!(warnings_for(json!({"SecurityOpt": ["seccomp=unconfined", r#"seccomp={"defaultAction":"SCMP_ACT_ALLOW"}"#]})), json!([]));
        assert_eq!(warnings_for(json!({"Privileged": true})), json!([]));
        assert_eq!(warnings_for(json!({"Privileged": true, "SecurityOpt": ["seccomp=unconfined"]})), expected);
        // Explicit io_uring opt-in: no warning with default seccomp; tailored warnings with seccomp=unconfined or a custom profile.
        assert_eq!(warnings_for(json!({"SecurityOpt": ["io_uring=allow"]})), json!([]));
        assert_eq!(warnings_for(json!({"SecurityOpt": ["seccomp=unconfined", "io_uring=allow"]})), json!([super::SECCOMP_UNCONFINED_IO_URING_WARNING]));
        assert_eq!(
            warnings_for(json!({"SecurityOpt": [r#"seccomp={"defaultAction":"SCMP_ACT_ALLOW"}"#, "io_uring=allow"]})),
            json!([super::SECCOMP_CUSTOM_IO_URING_WARNING])
        );
        let labeled_unconfined = super::create(
            &Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&json!({
                "Image": "demo:local",
                "Labels": {"kiri.io_uring": "true"},
                "HostConfig": {"SecurityOpt": ["seccomp=unconfined"]}
            })).unwrap()),
            &engine,
        )
        .unwrap();
        assert_eq!(labeled_unconfined["Warnings"], json!([super::SECCOMP_UNCONFINED_IO_URING_WARNING]));
        // Invalid io_uring options/labels (including non-string JSON values) fail create with 400 Bad Request.
        let bad_opt = super::create(
            &Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&json!({
                "Image": "demo:local",
                "HostConfig": {"SecurityOpt": ["io_uring=bogus"]}
            })).unwrap()),
            &engine,
        );
        assert!(matches!(bad_opt, Err(Error::BadRequest(_))));
        let bad_label = super::create(
            &Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&json!({
                "Image": "demo:local",
                "Labels": {"kiri.io_uring": "maybe"}
            })).unwrap()),
            &engine,
        );
        assert!(matches!(bad_label, Err(Error::BadRequest(_))));
        let non_string_label = super::create(
            &Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&json!({
                "Image": "demo:local",
                "Labels": {"kiri.io_uring": true}
            })).unwrap()),
            &engine,
        );
        assert!(matches!(non_string_label, Err(Error::BadRequest(_))));
        // Untrusted image LABEL kiri.io_uring=true is stripped by merge_labels and cannot opt in.
        let img_cfg = json!({"created": "2026-11-23T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux", "config": {"Cmd": ["true"], "Labels": {"kiri.io_uring": "true", "app": "ok"}}});
        let mut w2 = engine.store.ingest().unwrap();
        io::Write::write_all(&mut w2, &serde_json::to_vec(&img_cfg).unwrap()).unwrap();
        let (digest2, _) = w2.finish().unwrap();
        engine.store.put_image(kiri_image::archive::from_config("demo:smuggle".into(), &digest2, &img_cfg, Vec::new())).unwrap();
        let smuggled_id = super::create(
            &Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&json!({"Image": "demo:smuggle"})).unwrap()),
            &engine,
        )
        .unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();
        let smuggled_inspect = container_inspect(&engine, &smuggled_id).unwrap();
        assert!(smuggled_inspect["Config"]["Labels"].get("kiri.io_uring").is_none());
        assert_eq!(smuggled_inspect["Config"]["Labels"]["app"], "ok");

        // A legacy persisted container whose labels still carry an image's
        // `kiri.io_uring=true` (while `allow_io_uring == false`) must not
        // expose that label in inspect or gain io_uring on inspect-and-recreate.
        let mut legacy_spec = super::super::engine::Spec::default();
        legacy_spec.image = "demo:local".into();
        legacy_spec.cmd = vec!["true".into()];
        legacy_spec.labels = json!({"kiri.io_uring": "true", "app": "legacy"});
        legacy_spec.allow_io_uring = false;
        let legacy_img = engine.store.find("demo:local").unwrap().unwrap();
        let legacy_id = engine.create(None, legacy_spec, &legacy_img).unwrap();
        let legacy_inspect = container_inspect(&engine, &legacy_id).unwrap();
        assert!(legacy_inspect["Config"]["Labels"].get("kiri.io_uring").is_none());
        assert_eq!(legacy_inspect["Config"]["Labels"]["app"], "legacy");
        let mut recreate = legacy_inspect["Config"].clone();
        recreate["HostConfig"] = legacy_inspect["HostConfig"].clone();
        let recreated_id = super::create(
            &Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&recreate).unwrap()),
            &engine,
        )
        .unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(!engine.with(&recreated_id, |c| c.spec.allow_io_uring).unwrap());
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Creates a container from `body` (on an image with a VOLUME line) and
    /// returns its inspect, as `docker inspect` shows it.
    fn inspect_after_create(name: &str, body: Value) -> Value {
        let dir = std::env::temp_dir().join(format!("kiri-inspect-mounts-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = super::super::engine::boot_without_vm(&dir);
        let cfg = json!({"created": "2026-11-20T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux", "config": {"Cmd": ["true"], "Volumes": {"/var/lib/img": {}}}});
        let mut w = engine.store.ingest().unwrap();
        io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (digest, _) = w.finish().unwrap();
        engine.store.put_image(kiri_image::archive::from_config("demo:local".into(), &digest, &cfg, Vec::new())).unwrap();
        let mut body = body;
        body["Image"] = json!("demo:local");
        let id = super::create(&Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&body).unwrap()), &engine).unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();
        let v = container_inspect(&engine, &id).unwrap();
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
        v
    }

    /// `-v` and Compose's short syntax arrive as Binds, `--mount` and the
    /// long syntax as Mounts, `--tmpfs` as Tmpfs. Docker gives each back as
    /// it came, and tools that recreate a container (Watchtower, Portainer,
    /// Arcane) copy HostConfig: without them the new container has no volumes (#610).
    #[test]
    fn inspect_gives_back_binds_mounts_and_tmpfs_as_created() {
        let src = std::env::temp_dir().join(format!("kiri-inspect-src-{}", std::process::id()));
        std::fs::create_dir_all(&src).unwrap();
        let src = src.to_str().unwrap().to_owned();
        let binds = json!([
            format!("{src}:/b:ro"),
            "k610vol:/data:rw",
            "/var/run/docker.sock:/var/run/docker.sock",
            "/run/host-services/ssh-auth.sock:/run/host-services/ssh-auth.sock",
        ]);
        let mounts = json!([
            {"Type": "bind", "Source": src, "Target": "/b2", "ReadOnly": true},
            {"Type": "bind", "Source": "/run/host-services/ssh-auth.sock", "Target": "/ssh2.sock", "ReadOnly": true},
            {"Type": "volume", "Source": "k610other", "Target": "/data2", "ReadOnly": true, "VolumeOptions": {"NoCopy": true}},
            {"Type": "volume", "Target": "/anon2", "VolumeOptions": {}},
            {"Type": "tmpfs", "Target": "/t", "TmpfsOptions": {"SizeBytes": 1048576}},
        ]);
        let tmpfs = json!({"/t2": "size=2m"});
        let v = inspect_after_create("given", json!({"HostConfig": {"Binds": binds, "Mounts": mounts, "Tmpfs": tmpfs}}));
        assert_eq!(v["HostConfig"]["Binds"], binds);
        assert_eq!(v["HostConfig"]["Mounts"], mounts);
        assert_eq!(v["HostConfig"]["Tmpfs"], tmpfs);
        assert_eq!(v["Config"]["Volumes"], json!({"/var/lib/img": {}}));
        // HostConfig must never leak internal volume or relay socket paths.
        let hc_text = v["HostConfig"].to_string();
        assert!(!hc_text.contains("/var/lib/kiri/volumes/"), "HostConfig leaked volume path: {hc_text}");
        assert!(!hc_text.contains("/run/kiri/host-services/ssh-auth.sock"), "HostConfig leaked host ssh relay path: {hc_text}");
        assert!(!hc_text.contains("/run/host-services/docker.sock"), "HostConfig leaked vm docker relay path: {hc_text}");
        assert!(!hc_text.contains("docker.container.sock"), "HostConfig leaked container socket path: {hc_text}");
        let _ = std::fs::remove_dir_all(&src);
    }

    /// With no mounts asked for, Docker shows none.
    #[test]
    fn inspect_without_mounts_shows_none() {
        let v = inspect_after_create("none", json!({"HostConfig": {}}));
        assert_eq!(v["HostConfig"]["Binds"], Value::Null);
        assert_eq!(v["HostConfig"]["Mounts"], Value::Null);
        assert_eq!(v["HostConfig"]["Tmpfs"], Value::Null);
        assert_eq!(v["Config"]["Volumes"], json!({"/var/lib/img": {}}));
    }

    /// `-v /path` arrives in Config.Volumes; Docker's inspect lists it there
    /// with the image's VOLUME lines, never in HostConfig.Binds under its
    /// generated 64-hex volume ID, so a recreate makes fresh anonymous volumes.
    #[test]
    fn inspect_lists_anonymous_volumes_in_config_volumes() {
        let v = inspect_after_create("anon", json!({"Volumes": {"/anon": {}}, "HostConfig": {}}));
        assert_eq!(v["Config"]["Volumes"], json!({"/anon": {}, "/var/lib/img": {}}));
        assert_eq!(v["HostConfig"]["Binds"], Value::Null);
        assert_eq!(v["HostConfig"]["Mounts"], Value::Null);
        assert_eq!(v["HostConfig"]["Tmpfs"], Value::Null);
    }

    /// Recreating a container directly from its inspect `Config` + `HostConfig`
    /// verbatim (as Watchtower, Portainer and Arcane do) succeeds with no
    /// duplicate mount points and keeps named volumes, `:ro`, `ReadOnly: true`,
    /// tmpfs, and socket paths while giving anonymous volumes fresh IDs (#610).
    #[test]
    fn inspect_recreate_round_trip_keeps_mounts_without_duplicates() {
        let dir = std::env::temp_dir().join(format!("kiri-inspect-recreate-{}", std::process::id()));
        let src = std::env::temp_dir().join(format!("kiri-inspect-recreate-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&src);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&src).unwrap();
        let src_s = src.to_str().unwrap().to_owned();
        let engine = super::super::engine::boot_without_vm(&dir);
        let cfg = json!({"created": "2026-11-20T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux", "config": {"Cmd": ["true"], "Volumes": {"/var/lib/img": {}, "/img-overridden": {}}}});
        let mut w = engine.store.ingest().unwrap();
        io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (digest, _) = w.finish().unwrap();
        engine.store.put_image(kiri_image::archive::from_config("demo:local".into(), &digest, &cfg, Vec::new())).unwrap();

        let body = json!({
            "Image": "demo:local",
            "Volumes": {"/anon": {}},
            "HostConfig": {
                "Binds": [
                    format!("{src_s}:/b:ro"),
                    "k610vol:/data",
                    "k610img:/img-overridden",
                    "/var/run/docker.sock:/var/run/docker.sock",
                    "/run/host-services/ssh-auth.sock:/run/host-services/ssh-auth.sock",
                ],
                "Mounts": [
                    {"Type": "bind", "Source": src_s, "Target": "/b2", "ReadOnly": true},
                    {"Type": "volume", "Source": "k610rovol", "Target": "/rovol", "ReadOnly": true},
                    {"Type": "tmpfs", "Target": "/t", "TmpfsOptions": {"SizeBytes": 1048576}},
                ],
                "Tmpfs": {"/t2": "size=2m"},
            }
        });
        let id1 = super::create(&Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&body).unwrap()), &engine).unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();
        let v1 = container_inspect(&engine, &id1).unwrap();

        let mut recreate = v1["Config"].clone();
        recreate["HostConfig"] = v1["HostConfig"].clone();
        let id2 = super::create(&Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&recreate).unwrap()), &engine).unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();
        let v2 = container_inspect(&engine, &id2).unwrap();

        assert_eq!(v2["HostConfig"]["Binds"], v1["HostConfig"]["Binds"]);
        assert_eq!(v2["HostConfig"]["Mounts"], v1["HostConfig"]["Mounts"]);
        assert_eq!(v2["HostConfig"]["Tmpfs"], v1["HostConfig"]["Tmpfs"]);
        assert_eq!(v2["Config"]["Volumes"], json!({"/anon": {}, "/var/lib/img": {}, "/img-overridden": {}}));

        // Top-level Mounts has every expected destination exactly once.
        let mounts2 = v2["Mounts"].as_array().unwrap();
        let dsts: Vec<&str> = mounts2.iter().map(|m| m["Destination"].as_str().unwrap()).collect();
        let unique: std::collections::HashSet<&str> = dsts.iter().copied().collect();
        assert_eq!(dsts.len(), unique.len(), "duplicate mount targets after recreate: {dsts:?}");
        let find = |dst: &str| mounts2.iter().find(|m| m["Destination"] == dst).unwrap_or_else(|| panic!("missing {dst}"));
        assert_eq!(find("/b")["RW"], false);
        assert_eq!(find("/b2")["RW"], false);
        assert_eq!(find("/data")["Name"], "k610vol");
        assert_eq!(find("/img-overridden")["Name"], "k610img");
        assert_eq!(find("/rovol")["Name"], "k610rovol");
        assert_eq!(find("/rovol")["RW"], false);
        assert_eq!(find("/var/run/docker.sock")["Source"], "/var/run/docker.sock");
        assert_eq!(find("/run/host-services/ssh-auth.sock")["Source"], "/run/host-services/ssh-auth.sock");
        assert_eq!(find("/t")["Type"], "tmpfs");
        assert_eq!(find("/t2")["Type"], "tmpfs");
        // Anonymous volumes get fresh IDs on recreate instead of being pinned in Binds.
        let anon1 = v1["Mounts"].as_array().unwrap().iter().find(|m| m["Destination"] == "/anon").unwrap()["Name"].as_str().unwrap();
        let anon2 = find("/anon")["Name"].as_str().unwrap();
        assert_ne!(anon1, anon2, "recreated container must get a fresh anonymous volume");
        assert!(!v1["HostConfig"]["Binds"].to_string().contains(anon1));

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&src);
    }

    /// A container saved before `mount_request` was kept has only Docker's
    /// `Mounts` entries: its Binds, Mounts, Tmpfs and anonymous volumes are
    /// made from those without leaking `/var/lib/kiri/volumes/...`, internal
    /// socket paths, or anonymous 64-hex IDs, and recreating from inspect works.
    #[test]
    fn inspect_of_an_older_container_derives_its_mounts() {
        let root = std::env::temp_dir().join(format!("kiri-inspect-older-{}", std::process::id()));
        let src = std::env::temp_dir().join(format!("kiri-inspect-older-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&src);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&src).unwrap();
        let src_s = src.to_str().unwrap().to_owned();
        let engine = super::super::engine::boot_without_vm(&root);
        let cfg = json!({"created": "2026-11-20T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux", "config": {"Cmd": ["true"]}});
        let mut w = engine.store.ingest().unwrap();
        io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (digest, _) = w.finish().unwrap();
        let image = kiri_image::archive::from_config("older:1".into(), &digest, &cfg, Vec::new());
        engine.store.put_image(image.clone()).unwrap();
        // An anonymous volume borrowed via --volumes-from lives in volumes.json
        // as anonymous even when not listed on this container's anon_volumes.
        let borrowed_anon = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        engine.volume_ensure(borrowed_anon, json!({}), true).unwrap();
        let spec: super::super::engine::Spec = serde_json::from_value(json!({
            "image": image.name, "image_id": image.config_digest, "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}, "volumes": ["named", "namedro", borrowed_anon], "anon_volumes": ["0123abcd", "deadbeef"],
            "mount_info": [
                {"Type": "bind", "Source": src_s, "Destination": "/src", "Mode": "", "RW": false, "Propagation": "rprivate"},
                {"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "Mode": "", "RW": true, "Propagation": "rprivate"},
                {"Type": "bind", "Source": "/run/host-services/ssh-auth.sock", "Destination": "/run/host-services/ssh-auth.sock", "Mode": "", "RW": true, "Propagation": "rprivate"},
                {"Type": "volume", "Name": "named", "Source": "/var/lib/kiri/volumes/named/_data", "Destination": "/data", "Driver": "local", "Mode": "z", "RW": true, "Propagation": ""},
                {"Type": "volume", "Name": "namedro", "Source": "/var/lib/kiri/volumes/namedro/_data", "Destination": "/dataro", "Driver": "local", "Mode": "z", "RW": false, "Propagation": ""},
                {"Type": "volume", "Name": "0123abcd", "Source": "/var/lib/kiri/volumes/0123abcd/_data", "Destination": "/anon", "Driver": "local", "Mode": "z", "RW": true, "Propagation": ""},
                {"Type": "volume", "Name": "deadbeef", "Source": "/var/lib/kiri/volumes/deadbeef/_data", "Destination": "/anonro", "Driver": "local", "Mode": "z", "RW": false, "Propagation": ""},
                {"Type": "volume", "Name": borrowed_anon, "Source": format!("/var/lib/kiri/volumes/{borrowed_anon}/_data"), "Destination": "/borrowed", "Driver": "local", "Mode": "z", "RW": true, "Propagation": ""},
                {"Type": "tmpfs", "Source": "", "Destination": "/t", "Mode": "", "RW": true, "Propagation": ""},
                {"Type": "tmpfs", "Source": "", "Destination": "/tro", "Mode": "", "RW": false, "Propagation": ""},
            ],
        })).unwrap();
        let id = engine.create(Some("older".into()), spec, &image).unwrap();
        let v = container_inspect(&engine, &id).unwrap();
        assert_eq!(
            v["HostConfig"]["Binds"],
            json!([
                format!("{src_s}:/src:ro"),
                "/var/run/docker.sock:/var/run/docker.sock",
                "/run/host-services/ssh-auth.sock:/run/host-services/ssh-auth.sock",
                "named:/data",
                "namedro:/dataro:ro",
            ])
        );
        assert_eq!(
            v["HostConfig"]["Mounts"],
            json!([
                {"Type": "volume", "Target": "/anonro", "ReadOnly": true},
                {"Type": "tmpfs", "Target": "/tro", "ReadOnly": true},
            ])
        );
        assert_eq!(v["HostConfig"]["Tmpfs"], json!({"/t": ""}));
        assert_eq!(v["Config"]["Volumes"], json!({"/anon": {}, "/borrowed": {}}));
        let hc_text = v["HostConfig"].to_string();
        assert!(!hc_text.contains("/var/lib/kiri/volumes/"));
        assert!(!hc_text.contains("0123abcd"));
        assert!(!hc_text.contains("deadbeef"));
        assert!(!hc_text.contains(borrowed_anon));

        // Recreating from the legacy container's inspect succeeds with no duplicates.
        let mut recreate = v["Config"].clone();
        recreate["HostConfig"] = v["HostConfig"].clone();
        let id2 = super::create(&Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&recreate).unwrap()), &engine).unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();
        let v2 = container_inspect(&engine, &id2).unwrap();
        let dsts: Vec<&str> = v2["Mounts"].as_array().unwrap().iter().map(|m| m["Destination"].as_str().unwrap()).collect();
        let unique: std::collections::HashSet<&str> = dsts.iter().copied().collect();
        assert_eq!(dsts.len(), unique.len(), "duplicate mount targets after legacy recreate: {dsts:?}");
        assert_eq!(dsts.len(), 10);

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&src);
    }

    #[test]
    fn docker_info_reports_memory_while_the_vm_sleeps() {
        let dir = std::env::temp_dir().join(format!("kiri-info-mem-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = Engine::boot(kiri_image::Store::open(&dir).unwrap()).unwrap();
        assert!(!engine.is_awake());
        let expected = if cfg!(target_os = "macos") {
            crate::daemon::engine::memory_ceiling()
        } else {
            engine.memory().0
        };
        let info = super::info(&engine);
        assert_eq!(info["MemTotal"], json!(expected));
        assert!(info["MemTotal"].as_u64().unwrap() > 0);
        #[cfg(target_os = "macos")]
        assert_eq!(info["KiriFastCores"], json!(false));
        // Zero-valued guest stats fall back, while non-zero live guest memory wins.
        assert_eq!(super::info_mem_total(None, 8 << 30), 8 << 30);
        assert_eq!(super::info_mem_total(Some((0, 0)), 8 << 30), 8 << 30);
        assert_eq!(super::info_mem_total(Some((4 << 30, 2 << 30)), 8 << 30), 4 << 30);
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_and_container_labels_follow_docker() {
        let dir = std::env::temp_dir().join(format!("kiri-labels-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = kiri_image::Store::open(&dir).unwrap();
        let put = |name: &str, cfg: Value| {
            let bytes = serde_json::to_vec(&cfg).unwrap();
            let mut w = store.ingest().unwrap();
            io::Write::write_all(&mut w, &bytes).unwrap();
            let (digest, _) = w.finish().unwrap();
            let img = kiri_image::archive::from_config(name.into(), &digest, &cfg, Vec::new());
            store.put_image(img).unwrap();
        };
        put(
            "demo:labeled",
            json!({
                "created": "2026-11-16T00:00:00Z",
                "architecture": kiri_image::Platform::host_linux().architecture,
                "os": "linux",
                "config": {
                    "Labels": {
                        "cn.shopcider.safeguards.revision": "0a5b41cadacdafe94742fc8401d682347a392739",
                        "keep": "image"
                    }
                }
            }),
        );
        put(
            "demo:plain",
            json!({"created": "2026-11-16T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux", "config": {}}),
        );

        let engine = Engine::boot(store).unwrap();
        let labeled = super::image_inspect(&engine, "demo:labeled").unwrap();
        assert_eq!(
            labeled["Config"]["Labels"],
            json!({"cn.shopcider.safeguards.revision": "0a5b41cadacdafe94742fc8401d682347a392739", "keep": "image"})
        );
        let plain = super::image_inspect(&engine, "demo:plain").unwrap();
        assert!(plain["Config"].as_object().unwrap().contains_key("Labels"));
        assert!(plain["Config"]["Labels"].is_null());

        // The list shows `{}` for an image without labels, where inspect
        // shows `null`, as Docker does.
        let all = super::images(&Request::internal("GET", "/images/json", &[], Vec::new()), &engine).unwrap();
        let row = |name: &str| all.as_array().unwrap().iter().find(|r| r["RepoTags"][0] == name).unwrap()["Labels"].clone();
        assert_eq!(row("demo:plain"), json!({}));
        assert_eq!(row("demo:labeled")["keep"], "image");

        let filtered = super::images(
            &Request::internal("GET", "/images/json", &[("filters", r#"{"label":["keep=image"]}"#)], Vec::new()),
            &engine,
        )
        .unwrap();
        let rows = filtered.as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["RepoTags"], json!(["demo:labeled"]));
        assert_eq!(rows[0]["Labels"]["keep"], "image");

        let negated = super::images(
            &Request::internal("GET", "/images/json", &[("filters", r#"{"label!":["keep=image"]}"#)], Vec::new()),
            &engine,
        )
        .unwrap();
        assert_eq!(negated.as_array().unwrap().len(), 1);
        assert_eq!(negated[0]["RepoTags"], json!(["demo:plain"]));

        let body = json!({
            "Image": "demo:labeled",
            "Labels": {"keep": "container", "extra": "1"},
            "HostConfig": {"NetworkMode": "none"}
        });
        let created = super::create(
            &Request::internal("POST", "/containers/create", &[("name", "c1")], serde_json::to_vec(&body).unwrap()),
            &engine,
        )
        .unwrap();
        let id = created["Id"].as_str().unwrap();
        let ctr = super::container_inspect(&engine, id).unwrap();
        assert_eq!(
            ctr["Config"]["Labels"],
            json!({
                "cn.shopcider.safeguards.revision": "0a5b41cadacdafe94742fc8401d682347a392739",
                "keep": "container",
                "extra": "1"
            })
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn index_docker_io_resolves_stored_docker_hub_images() {
        let dir = std::env::temp_dir().join(format!("kiri-index-docker-io-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = kiri_image::Store::open(&dir).unwrap();
        let cfg = json!({"created": "2026-11-29T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux", "config": {"Cmd": ["sh"]}});
        let bytes = serde_json::to_vec(&cfg).unwrap();
        let mut w = store.ingest().unwrap();
        io::Write::write_all(&mut w, &bytes).unwrap();
        let (digest, _) = w.finish().unwrap();
        store.put_image(kiri_image::archive::from_config("alpine:latest".into(), &digest, &cfg, Vec::new())).unwrap();

        let engine = Engine::boot(store).unwrap();
        for name in ["index.docker.io/library/alpine", "index.docker.io/library/alpine:latest", "index.docker.io/alpine", "index.docker.io/alpine:latest"] {
            assert_eq!(super::image_inspect(&engine, name).unwrap()["Id"], digest, "{name}");
        }
        for other in ["registry.hub.docker.com/library/alpine", "index.docker.io.evil.com/library/alpine", "localhost:5000/library/alpine"] {
            assert!(matches!(super::image_inspect(&engine, other), Err(Error::NotFound(_))), "{other}");
        }

        let tag_req = Request::internal("POST", "/images/index.docker.io/library/alpine/tag", &[("repo", "index.docker.io/kiri-test/app"), ("tag", "1")], Vec::new());
        super::image_tag(&tag_req, &engine, "index.docker.io/library/alpine").unwrap();
        assert_eq!(super::image_inspect(&engine, "kiri-test/app:1").unwrap()["RepoTags"], json!(["kiri-test/app:1"]));
        assert_eq!(super::image_inspect(&engine, "index.docker.io/kiri-test/app:1").unwrap()["Id"], digest);

        let body = json!({"Image": "index.docker.io/library/alpine", "Cmd": ["true"], "HostConfig": {"NetworkMode": "none"}});
        let created = super::create(&Request::internal("POST", "/containers/create", &[("name", "idx-c")], serde_json::to_vec(&body).unwrap()), &engine).unwrap();
        let cid = created["Id"].as_str().unwrap();
        assert_eq!(super::container_inspect(&engine, cid).unwrap()["Image"], digest);
        engine.remove(cid, true, false).unwrap();

        let removed = super::image_remove(&engine, "index.docker.io/kiri-test/app:1", false).unwrap();
        assert_eq!(removed, json!([{"Untagged": "kiri-test/app:1"}]));
        assert!(super::image_inspect(&engine, "alpine:latest").is_ok());

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `docker images` with 200 labelled images, 50 times: prints the median.
    /// A measure, not a check (cargo test -p kiri images_listing_speed --
    /// --ignored --nocapture).
    #[test]
    #[ignore]
    fn images_listing_speed() {
        let dir = std::env::temp_dir().join(format!("kiri-images-speed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = kiri_image::Store::open(&dir).unwrap();
        for n in 0..200 {
            let cfg = json!({
                "created": "2026-11-16T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux",
                "config": {"Env": ["PATH=/usr/bin"], "Cmd": ["sh"], "Labels": {"maintainer": "someone", "n": n.to_string(), "org.opencontainers.image.source": "https://example.com/r"}}
            });
            let bytes = serde_json::to_vec(&cfg).unwrap();
            let mut w = store.ingest().unwrap();
            io::Write::write_all(&mut w, &bytes).unwrap();
            let (digest, _) = w.finish().unwrap();
            store.put_image(kiri_image::archive::from_config(format!("speed/img{n}:latest"), &digest, &cfg, Vec::new())).unwrap();
        }
        let engine = Engine::boot(store).unwrap();
        let req = Request::internal("GET", "/images/json", &[], Vec::new());
        assert_eq!(super::images(&req, &engine).unwrap().as_array().unwrap().len(), 200);
        let mut times: Vec<_> = (0..50)
            .map(|_| {
                let t = std::time::Instant::now();
                std::hint::black_box(super::images(&req, &engine).unwrap());
                t.elapsed()
            })
            .collect();
        times.sort();
        eprintln!("images() with 200 images: median {:?}, min {:?}, max {:?}", times[25], times[0], times[49]);
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A mount target reaches the guest in a tab-separated line; a tab inside
    /// it would be read as the start of the volume's driver options, and the
    /// fields after it as a mount type, device and flags.
    #[test]
    fn mount_fields_cannot_carry_a_separator() {
        assert!(super::wire_text("mount target", "/app").is_ok());
        for bad in ["/app\tx", "/app\nx", "/app\rx", "/app\0x"] {
            let e = super::wire_text("mount target", bad).expect_err("refused");
            assert!(matches!(e, super::Error::BadRequest(m) if m.contains("is not allowed")), "{bad:?}");
        }
    }

    /// `/mnt/mac` is the guest's own name for the Mac's folders, not a path
    /// on the Mac; a bind of it would be a bind of the share.
    #[test]
    fn the_guest_share_cannot_be_named_as_a_bind_source() {
        assert!(super::guest_share_path("/mnt/mac", "/mnt/mac"));
        assert!(super::guest_share_path("/mnt/mac/Users/me", "/mnt/mac"));
        assert!(!super::guest_share_path("/mnt/macintosh/x", "/mnt/mac"));
        assert!(!super::guest_share_path("/Users/me", "/mnt/mac"));
        assert!(!super::guest_share_path("/mnt/mac", ""), "a Linux host has no share");
        assert!(!super::guest_share_path("/mnt", ""), "Linux /mnt stays open");
        // Other spellings of the same path, ancestors (/ and /mnt), and /proc/<pid>/root traversals.
        for p in [
            "/mnt//mac",
            "/mnt/./mac",
            "/mnt/x/../mac/Users",
            "//mnt/mac/",
            "/mnt/mac/.",
            "/",
            "/mnt",
            "/mnt/",
            "/Users/..",
            "/mnt/mac/..",
            "/mnt/mac/Users/x/../../../../",
            "/proc",
            "/proc/self",
            "/proc/thread-self",
            "/proc/1",
            "/proc/self/root/mnt/mac",
            "/proc/1/root",
            "/proc/self/cwd/mnt/mac",
            "/proc/123/fd/3",
            "/proc/self/fdinfo/0",
            "/proc/self/map_files",
            "/proc/1/task/1/root/mnt/mac",
        ] {
            assert!(super::guest_share_path(p, "/mnt/mac"), "{p}");
        }
        assert!(!super::guest_share_path("/mnt/mac/../macintosh", "/mnt/mac"));
        assert!(!super::guest_share_path("/proc/meminfo", "/mnt/mac"));
        assert!(!super::guest_share_path("/proc/sys/kernel/osrelease", "/mnt/mac"));
    }

    /// A volume's device is mounted by the guest as root, so it must pass the
    /// strict filesystem and device allowlist and never reach the share.
    #[test]
    fn a_volume_cannot_mount_the_share() {
        let opts = |kv: &[(&str, &str)]| kv.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect::<std::collections::BTreeMap<_, _>>();
        for bad in [
            vec![("type", "virtiofs"), ("device", "kiri-mac")],
            vec![("type", "VirtioFS"), ("device", "rosetta")],
            vec![("type", "ext4"), ("device", "/dev/vda")],
            vec![("type", "xfs"), ("device", "/dev/vda1")],
            vec![("type", "btrfs"), ("device", "/dev/sda")],
            vec![("type", "vfat"), ("device", "/dev/sdb1")],
            vec![("type", "9p"), ("device", "share")],
            vec![("type", "drvfs"), ("device", "C:")],
            vec![("type", "proc"), ("device", "proc")],
            vec![("type", "sysfs"), ("device", "sysfs")],
            vec![("type", "cgroup2"), ("device", "cgroup2")],
            vec![("type", "devtmpfs"), ("device", "udev")],
            vec![("type", "overlay"), ("device", "overlay")],
            vec![("type", ""), ("device", "/tmp/x")],
            vec![("type", "tmpfs"), ("device", "")],
            vec![("type", "tmpfs"), ("device", "/dev/vda")],
            vec![("type", "tmpfs"), ("device", "/tmp/../dev/vda")],
            vec![("type", "tmpfs"), ("device", "tmpfs"), ("o", "remount")],
            vec![("type", "nfs"), ("device", "/export")],
            vec![("type", "nfs"), ("device", "/dev/vda:/export")],
            vec![("type", "cifs"), ("device", ":/share")],
            vec![("type", "none"), ("o", "bind"), ("device", "relative/path")],
            vec![("type", "none"), ("o", "bind,remount"), ("device", "/Users/me/data")],
        ] {
            assert!(super::check_volume_device(&opts(&bad)).is_err(), "{bad:?}");
        }
        assert!(super::check_volume_device_for(&opts(&[("type", "none"), ("o", "bind"), ("device", "/mnt/mac")]), "/mnt/mac").is_err());
        assert!(super::check_volume_device_for(&opts(&[("type", "none"), ("o", "bind"), ("device", "/mnt//mac/Users")]), "/mnt/mac").is_err());
        assert!(super::check_volume_device_for(&opts(&[("type", "none"), ("o", "bind"), ("device", "/")]), "/mnt/mac").is_err());
        assert!(super::check_volume_device_for(&opts(&[("type", "none"), ("o", "bind"), ("device", "/proc/self/root/mnt/mac")]), "/mnt/mac").is_err());
        // Ordinary volumes are untouched.
        assert!(super::check_volume_device(&opts(&[("type", "none"), ("o", "bind"), ("device", "/Users/me/data")])).is_ok());
        assert!(super::check_volume_device(&opts(&[("type", "nfs"), ("o", "addr=10.0.0.1"), ("device", ":/export")])).is_ok());
        assert!(super::check_volume_device(&opts(&[("type", "nfs4"), ("device", "10.0.0.1:/export")])).is_ok());
        assert!(super::check_volume_device(&opts(&[("type", "cifs"), ("device", "//10.0.0.1/share")])).is_ok());
        assert!(super::check_volume_device(&opts(&[("type", "smb3"), ("device", "//10.0.0.1/share")])).is_ok());
        assert!(super::check_volume_device(&opts(&[("type", "tmpfs"), ("device", "tmpfs")])).is_ok());
        assert!(super::check_volume_device(&opts(&[])).is_ok());
    }

    #[test]
    fn ssh_agent_bind_uses_the_agent_host_path_on_linux() {
        // The guest is told where the agent listens: the VM's path, or
        // Kiri's own /run/kiri on a Linux host (#420).
        assert_eq!(super::ssh_agent_source_for(false), "/run/host-services/ssh-auth.sock");
        assert_eq!(super::ssh_agent_source_for(true), "/run/kiri/host-services/ssh-auth.sock");
        assert_eq!(
            super::ssh_agent_source(),
            if cfg!(target_os = "linux") { "/run/kiri/host-services/ssh-auth.sock" } else { "/run/host-services/ssh-auth.sock" }
        );
        assert!(super::is_ssh_agent_sock("/run/host-services/ssh-auth.sock"));
        assert!(super::is_ssh_agent_sock("/run/host-services//ssh-auth.sock"));
        assert!(super::is_ssh_agent_sock("/run/./host-services/ssh-auth.sock"));
        assert!(!super::is_ssh_agent_sock("run/host-services/ssh-auth.sock"));
        // A container made before #420 with /run/host-services/ssh-auth.sock
        // in its saved guest mount line gets /run/kiri/host-services/ssh-auth.sock
        // when started on Linux, while inspect keeps the path asked for.
        let guest = vec!["/run/host-services/ssh-auth.sock\t/run/host-services/ssh-auth.sock\tro".to_owned()];
        let info = vec![serde_json::json!({"Type": "bind", "Source": "/run/host-services/ssh-auth.sock"})];
        assert_eq!(
            super::fresh_bind_sources_with(&guest, &info, |_| None, false),
            ["/run/kiri/host-services/ssh-auth.sock\t/run/host-services/ssh-auth.sock\tro"]
        );
        assert_eq!(super::fresh_bind_sources_with(&guest, &[], |_| None, false), ["/run/kiri/host-services/ssh-auth.sock\t/run/host-services/ssh-auth.sock\tro"]);
        let slash_guest = vec!["/run/host-services//ssh-auth.sock\t/run/host-services/ssh-auth.sock\tro".to_owned()];
        assert_eq!(
            super::fresh_bind_sources_with(&slash_guest, &[], |_| None, false),
            ["/run/kiri/host-services/ssh-auth.sock\t/run/host-services/ssh-auth.sock\tro"]
        );
        assert_eq!(super::fresh_bind_sources_with(&guest, &info, |_| None, true), guest);
    }

    /// `--add-host name:ip` and `--hostname` are written into the container's
    /// /etc/hosts by the guest, so neither may add a line of its own.
    #[test]
    fn host_names_are_checked_before_they_are_written() {
        assert!(super::valid_hostname("db"));
        assert!(super::valid_hostname("host.docker.internal"));
        // What Docker takes, Kiri takes: Compose files name hosts like these.
        for ok in ["my_app", "My.Host_1", "-db", "db-", "a..b", "db."] {
            assert!(super::valid_hostname(ok), "{ok}");
        }
        for bad in ["db\n1.2.3.4 evil", "db\r", "db\tx", "db\0", ""] {
            assert!(!super::valid_hostname(bad), "{bad:?}");
        }
        // A hosts name is as free as Docker leaves it, short of a control character.
        assert!(super::valid_hosts_name("my_app.local"));
        assert!(super::valid_hosts_name("a b"), "Docker takes it: two names for one address");
        for bad in ["db\t1.2.3.4 evil", "db\n", "db\r", "db\0", ""] {
            assert!(!super::valid_hosts_name(bad), "{bad:?}");
        }
    }

    /// `--memory-swap` as Docker Engine takes it (#523): memory plus swap,
    /// twice the memory when not given, -1 for unlimited swap.
    #[test]
    fn memory_swap_is_memory_plus_swap_as_in_docker() {
        let create = |h: Value| limits_from(&h, super::super::engine::Limits::default());
        let swap = |l: super::super::engine::Limits| l.wire().swap_max;
        const G: u64 = 1 << 30;

        let l = create(json!({"Memory": 4 * G})).unwrap();
        assert_eq!((l.memory_swap, swap(l)), (8 * G as i64, 4 * G));
        let l = create(json!({"Memory": 4 * G, "MemorySwap": 6 * G})).unwrap();
        assert_eq!((l.memory_swap, swap(l)), (6 * G as i64, 2 * G));
        let l = create(json!({"Memory": 4 * G, "MemorySwap": 4 * G})).unwrap();
        assert_eq!(swap(l), 0, "--memory-swap equal to --memory: no swap");
        let l = create(json!({"Memory": 4 * G, "MemorySwap": -1})).unwrap();
        assert_eq!((l.memory_swap, swap(l)), (-1, kiri_proto::NO_LIMIT));
        let l = create(json!({"MemorySwap": -1})).unwrap();
        assert_eq!((l.memory_swap, swap(l)), (-1, kiri_proto::NO_LIMIT));
        let l = create(json!({})).unwrap();
        assert_eq!((l.memory_swap, swap(l)), (0, kiri_proto::NO_LIMIT), "no memory limit, no swap limit");
        assert_eq!(l.wire(), kiri_proto::Limits::default(), "unlimited container matches wire default");

        // Overflow near i64::MAX: 2 * Memory saturates at i64::MAX without wrapping or panicking.
        let five_eb: u64 = 5 << 60;
        let l = create(json!({"Memory": five_eb})).unwrap();
        assert_eq!(l.memory_swap, i64::MAX);
        assert_eq!(swap(l), (i64::MAX as u64) - five_eb);
        let l = create(json!({"Memory": i64::MAX as u64})).unwrap();
        assert_eq!((l.memory_swap, swap(l)), (i64::MAX, 0));
        let l = create(json!({"Memory": u64::MAX})).unwrap();
        assert_eq!((l.memory_swap, swap(l)), (i64::MAX, 0));

        let bad = |h: Value| match create(h) {
            Err(Error::BadRequest(m)) => m,
            other => panic!("{other:?}"),
        };
        assert!(bad(json!({"MemorySwap": G})).starts_with("You should always set the Memory limit"));
        assert!(bad(json!({"Memory": 2 * G, "MemorySwap": G})).starts_with("Minimum memoryswap limit"));

        // docker update keeps what it isn't given, and refuses a memory
        // limit above the memory plus swap already set.
        let base = create(json!({"Memory": 4 * G, "MemorySwap": 6 * G})).unwrap();
        let l = limits_from(&json!({"Memory": 0, "MemorySwap": 0, "NanoCpus": 2_000_000_000u64}), base).unwrap();
        assert_eq!((l.memory_max, l.memory_swap, swap(l)), (4 * G, 6 * G as i64, 2 * G), "updating --cpus keeps custom MemorySwap");
        let l = limits_from(&json!({"Memory": 5 * G}), base).unwrap();
        assert_eq!((l.memory_max, l.memory_swap, swap(l)), (5 * G, 6 * G as i64, G));
        let l = limits_from(&json!({"Memory": 4 * G, "MemorySwap": 8 * G}), base).unwrap();
        assert_eq!(swap(l), 4 * G);
        let l = limits_from(&json!({"MemorySwap": -1}), base).unwrap();
        assert_eq!((l.memory_swap, swap(l)), (-1, kiri_proto::NO_LIMIT));
        match limits_from(&json!({"Memory": 7 * G}), base) {
            Err(Error::BadRequest(m)) => assert!(m.starts_with("Memory limit should be smaller than already set memoryswap limit"), "{m}"),
            other => panic!("{other:?}"),
        }
        match limits_from(&json!({"MemorySwap": 2 * G}), base) {
            Err(Error::BadRequest(m)) => assert!(m.starts_with("Minimum memoryswap limit"), "{m}"),
            other => panic!("{other:?}"),
        }
        match limits_from(&json!({"Memory": 8 * G, "MemorySwap": 6 * G}), base) {
            Err(Error::BadRequest(m)) => assert!(m.starts_with("Minimum memoryswap limit"), "{m}"),
            other => panic!("{other:?}"),
        }
        let no_mem = create(json!({})).unwrap();
        match limits_from(&json!({"MemorySwap": G}), no_mem) {
            Err(Error::BadRequest(m)) => assert!(m.starts_with("You should always set the Memory limit"), "{m}"),
            other => panic!("{other:?}"),
        }

        // Updating --memory or --cpus when base.memory_swap == -1 keeps -1 (unlimited swap).
        let unlim = create(json!({"Memory": 4 * G, "MemorySwap": -1})).unwrap();
        let l = limits_from(&json!({"Memory": 512 << 20}), unlim).unwrap();
        assert_eq!((l.memory_max, l.memory_swap, swap(l)), (512 << 20, -1, kiri_proto::NO_LIMIT));
        let l = limits_from(&json!({"Memory": 8 * G}), unlim).unwrap();
        assert_eq!((l.memory_max, l.memory_swap, swap(l)), (8 * G, -1, kiri_proto::NO_LIMIT));
        let l = limits_from(&json!({"NanoCpus": 2_000_000_000u64}), unlim).unwrap();
        assert_eq!((l.memory_max, l.memory_swap, swap(l)), (4 * G, -1, kiri_proto::NO_LIMIT));

        // Updating Memory above i64::MAX against an i64::MAX MemorySwap is refused.
        let huge = create(json!({"Memory": five_eb})).unwrap();
        match limits_from(&json!({"Memory": u64::MAX}), huge) {
            Err(Error::BadRequest(m)) => assert!(m.starts_with("Memory limit should be smaller than already set memoryswap limit"), "{m}"),
            other => panic!("{other:?}"),
        }

        // Saved before `memory_swap`: Docker's default, not no swap, and updates honour it.
        let old: super::super::engine::Limits = serde_json::from_value(json!({"memory_max": G, "cpu_quota": 0, "cpu_period": 0, "cpu_weight": 0, "pids_max": 0})).unwrap();
        assert_eq!((old.memory_swap(), swap(old)), (2 * G as i64, G));
        let l = limits_from(&json!({"Memory": 3 * G / 2}), old).unwrap();
        assert_eq!((l.memory_max, l.memory_swap, swap(l)), (3 * G / 2, 2 * G as i64, G / 2));
        match limits_from(&json!({"Memory": 3 * G}), old) {
            Err(Error::BadRequest(m)) => assert!(m.starts_with("Memory limit should be smaller than already set memoryswap limit"), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn api_inspect_reports_exec_ids_drops_execs_on_stop_and_cleans_k8s_anon_volumes() {
        use std::io::{Read, Write};
        let root = std::env::temp_dir().join(format!("kiri-exec-k8s-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = super::super::engine::boot_without_vm(&root);
        let cfg = json!({
            "created": "2026-11-20T00:00:00Z",
            "architecture": kiri_image::Platform::host_linux().architecture,
            "os": "linux",
            "config": {
                "Cmd": ["server"],
                "Volumes": {
                    "/var/lib/cni": {},
                    "/var/lib/kubelet": {},
                    "/var/lib/rancher/k3s": {},
                    "/var/log": {}
                }
            }
        });
        let mut w = engine.store.ingest().unwrap();
        w.write_all(&serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (digest, _) = w.finish().unwrap();
        engine.store.put_image(kiri_image::archive::from_config("rancher/k3s:v1.37.1-k3s1".into(), &digest, &cfg, Vec::new())).unwrap();

        let call = |method: &str, path: &str, body: Option<Value>| -> (u16, Value) {
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            let payload = body.map(|b| b.to_string()).unwrap_or_default();
            client
                .write_all(
                    format!(
                        "{method} {path} HTTP/1.1\r\nHost: d\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                        payload.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
            let mut raw = String::new();
            client.read_to_string(&mut raw).unwrap();
            served.join().unwrap().unwrap();
            let (head, rest) = raw.split_once("\r\n\r\n").unwrap();
            let status: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
            let val = serde_json::from_str(rest).unwrap_or(Value::Null);
            (status, val)
        };

        // 1) #1103: creating `kiri-k8s` with `kiri-k8s:/var/lib/rancher/k3s` creates 3 anonymous volumes;
        //    `DELETE_NODE_PATH` (`?force=1&v=1`) deletes the 3 anonymous volumes while keeping `kiri-k8s`.
        engine.volume_ensure("kiri-k8s", json!({"dev.kiri.k8s": "1"}), false).unwrap();
        let (st, created) = call(
            "POST",
            "/v1.47/containers/create?name=kiri-k8s",
            Some(json!({
                "Image": "rancher/k3s:v1.37.1-k3s1",
                "Cmd": ["server"],
                "HostConfig": {"Binds": ["kiri-k8s:/var/lib/rancher/k3s"]},
            })),
        );
        assert_eq!(st, 201, "{created}");
        assert_eq!(engine.volume_list().len(), 4, "1 named + 3 anonymous volumes");
        assert_eq!(engine.volume_list().iter().filter(|v| v.anonymous).count(), 3);

        // 2) #1104: `ExecIDs` is null with no execs, lists created exec while running, and returns 404 after stop + restart.
        let cid = created["Id"].as_str().unwrap().to_owned();
        engine.set_status(&cid, Status::Running);
        let (st, info0) = call("GET", "/v1.47/containers/kiri-k8s/json", None);
        assert_eq!(st, 200);
        assert!(info0.get("ExecIDs").is_some() && info0["ExecIDs"].is_null(), "{info0}");

        let (st, ex) = call(
            "POST",
            "/v1.47/containers/kiri-k8s/exec",
            Some(json!({"Cmd": ["true"], "AttachStdout": true})),
        );
        assert_eq!(st, 201, "{ex}");
        let exec_id = ex["Id"].as_str().unwrap().to_owned();
        let (_, info1) = call("GET", "/v1.47/containers/kiri-k8s/json", None);
        assert_eq!(info1["ExecIDs"], json!([exec_id]));

        engine.exit_for_test(&cid, 0);
        let (_, info2) = call("GET", "/v1.47/containers/kiri-k8s/json", None);
        assert!(info2["ExecIDs"].is_null(), "{info2}");
        let (st_start_stopped, body_stopped) = call("POST", &format!("/v1.47/exec/{exec_id}/start"), Some(json!({"Detach": false})));
        assert_eq!(st_start_stopped, 404, "{body_stopped}");
        assert_eq!(body_stopped["message"], format!("No such exec instance: {exec_id}"));

        engine.set_status(&cid, Status::Running);
        let (st_start_restarted, body_restarted) = call("POST", &format!("/v1.47/exec/{exec_id}/start"), Some(json!({"Detach": false})));
        assert_eq!(st_start_restarted, 404, "{body_restarted}");
        let (st_inspect, body_inspect) = call("GET", &format!("/v1.47/exec/{exec_id}/json"), None);
        assert_eq!(st_inspect, 404, "{body_inspect}");
        assert_eq!(body_inspect["message"], format!("No such exec instance: {exec_id}"));
        engine.exit_for_test(&cid, 0);

        // Remove `kiri-k8s` using `k8s::DELETE_NODE_PATH`: 3 anonymous volumes go, named `kiri-k8s` stays.
        let (st_del, _) = call("DELETE", &format!("/v1.47{}", crate::k8s::DELETE_NODE_PATH), None);
        assert_eq!(st_del, 204);
        let remaining: Vec<String> = engine.volume_list().into_iter().map(|v| v.name).collect();
        assert_eq!(remaining, vec!["kiri-k8s".to_owned()]);
        let (st_vol, _) = call("DELETE", "/v1.47/volumes/kiri-k8s?force=1", None);
        assert_eq!(st_vol, 204);
        assert!(engine.volume_list().is_empty());

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod leave_first_network_tests {
    use super::*;

    /// After the .NET Aspire sequence (created on bridge, connected to a
    /// session network, disconnected from bridge) inspect and the list show
    /// only the session network; after leaving that too, no network at all,
    /// as Docker shows it, not the `none` Kiri keeps it on.
    #[test]
    fn inspect_shows_only_the_networks_it_still_has() {
        let root = std::env::temp_dir().join(format!("kiri-leave-first-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = super::super::engine::boot_without_vm(&root);
        engine.lock_net().create("probe-net", Default::default()).unwrap();
        let image = kiri_image::Image { mirror: None,
            name: "test:1".into(), digest: "sha256:0123".into(), index_digest: None, config_digest: "sha256:0123".into(),
            layers: Vec::new(), size: 0, platform: "linux/arm64".into(), created: String::new(), pulled_at: 0, config: Default::default(),
        };
        let spec: super::super::engine::Spec = serde_json::from_value(json!({
            "image": "test:1", "image_id": "sha256:0123", "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "bridge", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        })).unwrap();
        let id = engine.create(Some("probe".into()), spec, &image).unwrap();
        engine.connect("probe-net", &id, Vec::new(), String::new(), String::new(), String::new()).unwrap();
        engine.disconnect("bridge", &id).unwrap();
        let names = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        let networks: Vec<super::super::network::Network> = engine.lock_net().all().to_vec();
        assert_eq!(names(&container_inspect(&engine, &id).unwrap()["NetworkSettings"]["Networks"]), ["probe-net"]);
        assert_eq!(names(&engine.with(&id, |c| network_settings(c, &networks)).unwrap()["Networks"]), ["probe-net"]);
        let filter_has = |net: &str| {
            let filters = format!(r#"{{"network":["{net}"]}}"#);
            let req = Request::internal("GET", "/containers/json", &[("all", "1"), ("filters", &filters)], Vec::new());
            list(&req, &engine).unwrap().as_array().unwrap().iter().any(|r| r["Id"] == id)
        };
        assert!(filter_has("probe-net"));
        assert!(!filter_has("bridge"));
        engine.disconnect("probe-net", &id).unwrap();
        assert!(names(&container_inspect(&engine, &id).unwrap()["NetworkSettings"]["Networks"]).is_empty());
        assert!(names(&engine.with(&id, |c| network_settings(c, &networks)).unwrap()["Networks"]).is_empty());
        assert!(!filter_has("probe-net"));
        assert!(!filter_has("none"));
        assert!(engine.network_members("none").is_empty());

        // `#1084`: a container created with `--network none` shows `none` until
        // disconnected from `none`, and can then join `probe-net` or `bridge`.
        let none_spec: super::super::engine::Spec = serde_json::from_value(json!({
            "image": "test:1", "image_id": "sha256:0123", "entrypoint": [], "cmd": ["true"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        })).unwrap();
        let nid = engine.create(Some("from-none".into()), none_spec, &image).unwrap();
        assert_eq!(names(&container_inspect(&engine, &nid).unwrap()["NetworkSettings"]["Networks"]), ["none"]);
        assert_eq!(engine.network_members("none").len(), 1);
        assert!(matches!(engine.connect("probe-net", &nid, Vec::new(), String::new(), String::new(), String::new()), Err(Error::BadRequest(_))));

        engine.disconnect("none", &nid).unwrap();
        assert!(names(&container_inspect(&engine, &nid).unwrap()["NetworkSettings"]["Networks"]).is_empty());
        assert!(engine.network_members("none").is_empty());
        assert!(matches!(engine.disconnect("none", &nid), Err(Error::NotFound(_))));

        engine.connect("probe-net", &nid, vec!["joined".into()], String::new(), String::new(), String::new()).unwrap();
        let inspected = container_inspect(&engine, &nid).unwrap();
        assert_eq!(inspected["HostConfig"]["NetworkMode"], "probe-net");
        assert_eq!(names(&inspected["NetworkSettings"]["Networks"]), ["probe-net"]);
        assert_eq!(inspected["NetworkSettings"]["Networks"]["probe-net"]["Aliases"], json!(["joined"]));

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod resources_disk_tests {
    use super::*;

    #[test]
    fn resources_payload_round_trip_and_disk_bounds() {
        let dir = std::env::temp_dir().join(format!(
            "kiri-res-disk-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let path = dir.join("vm.json");

        // Save CPUs, memory and disk_gb; verify vm.json contents.
        let body = json!({"cpus": 4, "memory_mib": 8192, "disk_gb": 128}).to_string();
        save_resources(body.as_bytes(), &path, 12, 32768, Some(64), None, None, Some(true)).unwrap();
        let saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved, json!({"cpus": 4, "memory_mib": 8192, "disk_gb": 128}));

        // Omitting disk_gb preserves the existing disk_gb in vm.json, and omitting
        // shared_nat preserves an existing shared_nat flag in vm.json.
        let body2 = json!({"cpus": 6, "memory_mib": 4096}).to_string();
        save_resources(body2.as_bytes(), &path, 12, 32768, Some(64), saved["disk_gb"].as_u64(), Some(false), Some(true)).unwrap();
        let saved2: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved2, json!({"cpus": 6, "memory_mib": 4096, "disk_gb": 128, "shared_nat": false}));

        // Explicitly updating shared_nat works and non-boolean values are rejected with 400.
        let body3 = json!({"cpus": 6, "memory_mib": 4096, "shared_nat": true}).to_string();
        save_resources(body3.as_bytes(), &path, 12, 32768, Some(64), Some(128), Some(false), Some(true)).unwrap();
        let saved3: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved3, json!({"cpus": 6, "memory_mib": 4096, "disk_gb": 128, "shared_nat": true}));

        // Existing balloon / memory_min_mib fields in vm.json survive save_resources updates.
        std::fs::write(
            &path,
            json!({"cpus": 6, "memory_mib": 4096, "disk_gb": 128, "shared_nat": true, "balloon": false, "memory_min_mib": 2048}).to_string(),
        )
        .unwrap();
        let body4 = json!({"cpus": 8, "memory_mib": 8192}).to_string();
        save_resources(body4.as_bytes(), &path, 12, 32768, Some(64), Some(128), Some(true), Some(true)).unwrap();
        let saved4: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            saved4,
            json!({"cpus": 8, "memory_mib": 8192, "disk_gb": 128, "shared_nat": true, "balloon": false, "memory_min_mib": 2048})
        );

        let bad_nat = json!({"cpus": 4, "memory_mib": 8192, "shared_nat": "off"}).to_string();
        match save_resources(bad_nat.as_bytes(), &path, 12, 32768, Some(64), None, None, Some(true)) {
            Err(Error::BadRequest(msg)) => assert!(msg.contains("shared_nat must be a boolean"), "{msg}"),
            other => panic!("expected BadRequest for non-bool shared_nat, got {other:?}"),
        }

        // Nested virtualization (#1437): rejected when unsupported on macOS,
        // rejected on non-boolean, persisted and preserved when supported.
        let bad_nested = json!({"cpus": 4, "memory_mib": 8192, "nested_virtualization": "on"}).to_string();
        match save_resources(bad_nested.as_bytes(), &path, 12, 32768, Some(64), None, None, Some(true)) {
            Err(Error::BadRequest(msg)) => assert!(msg.contains("nested_virtualization must be a boolean"), "{msg}"),
            other => panic!("expected BadRequest for non-bool nested_virtualization, got {other:?}"),
        }
        let enable_nested = json!({"cpus": 4, "memory_mib": 8192, "nested_virtualization": true}).to_string();
        match save_resources(enable_nested.as_bytes(), &path, 12, 32768, Some(64), None, None, Some(false)) {
            Err(Error::BadRequest(msg)) => assert!(msg.contains("not supported on this Mac"), "{msg}"),
            other => panic!("expected BadRequest for unsupported Mac, got {other:?}"),
        }
        let disable_nested = json!({"cpus": 4, "memory_mib": 8192, "nested_virtualization": false}).to_string();
        save_resources(disable_nested.as_bytes(), &path, 12, 32768, Some(64), None, None, Some(false)).unwrap();
        save_resources(enable_nested.as_bytes(), &path, 12, 32768, Some(64), None, None, Some(true)).unwrap();
        let saved_nested: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved_nested["nested_virtualization"], true);
        // Omitting nested_virtualization keeps the saved value in vm.json.
        save_resources(body4.as_bytes(), &path, 12, 32768, Some(64), None, None, Some(true)).unwrap();
        let saved_nested2: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved_nested2["nested_virtualization"], true);

        // Shrinking below current data.img size (128 GiB) is rejected with 400.
        let shrink = json!({"cpus": 4, "memory_mib": 8192, "disk_gb": 96}).to_string();
        match save_resources(shrink.as_bytes(), &path, 12, 32768, Some(128), Some(128), None, Some(true)) {
            Err(Error::BadRequest(msg)) => assert!(msg.contains("disk_gb must be 128 to 1024"), "{msg}"),
            other => panic!("expected BadRequest for shrink, got {other:?}"),
        }

        // Below 64 GiB template floor, zero, negative, and oversized values are rejected.
        for bad in [json!(0), json!(32), json!(-1), json!(2048), json!("128")] {
            let raw = json!({"cpus": 4, "memory_mib": 8192, "disk_gb": bad}).to_string();
            match save_resources(raw.as_bytes(), &path, 12, 32768, Some(64), None, None, Some(true)) {
                Err(Error::BadRequest(msg)) => assert!(msg.contains("disk_gb must be"), "{msg}"),
                other => panic!("expected BadRequest for {bad}, got {other:?}"),
            }
        }

        // Payload includes disk fields on macOS and omits them when None (Linux).
        let mut mac = resources_payload(4, 8192, 4, 8192, true, 12, 32768, false, Some((128, 256, 128)));
        assert_eq!(mac["disk_gb"], 256);
        assert_eq!(mac["running_disk_gb"], 128);
        assert_eq!(mac["min_disk_gb"], 128);
        assert_eq!(mac["max_disk_gb"], 1024);
        nested_virtualization_payload(&mut mac, true, false, true, "unused", true, false);
        assert_eq!(mac["nested_virtualization"], true);
        assert_eq!(mac["running_nested_virtualization"], false);
        assert_eq!(mac["nested_virtualization_supported"], true);
        assert_eq!(mac["nested_virtualization_env"], true);
        assert!(mac.get("nested_virtualization_reason").is_none());
        assert!(mac.get("nested_virtualization_readonly").is_none());

        let mut mac_unsupported = resources_payload(4, 8192, 4, 8192, true, 12, 32768, false, Some((128, 128, 128)));
        nested_virtualization_payload(&mut mac_unsupported, false, false, false, "requires Apple M3 or newer and macOS 15 or newer", false, false);
        assert_eq!(mac_unsupported["nested_virtualization_supported"], false);
        assert_eq!(mac_unsupported["nested_virtualization_reason"], "requires Apple M3 or newer and macOS 15 or newer");
        assert!(mac_unsupported.get("nested_virtualization_env").is_none());

        let mut linux = resources_payload(4, 8192, 4, 8192, true, 12, 32768, false, None);
        assert!(linux.get("disk_gb").is_none());
        assert!(linux.get("min_disk_gb").is_none());
        nested_virtualization_payload(&mut linux, true, true, true, "/dev/kvm not found on this host", false, true);
        assert_eq!(linux["nested_virtualization"], true);
        assert_eq!(linux["nested_virtualization_readonly"], true);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn host_gateway_extra_host_stores_placeholder_not_wsl_addr() {
        let raw = vec!["myhost:host-gateway".to_owned(), "db:10.0.0.2".to_owned()];
        assert_eq!(
            extra_hosts_from(&raw).unwrap(),
            vec![format!("{}\tmyhost", super::super::ports::HOST_ADDR), "10.0.0.2\tdb".to_owned()]
        );
        assert!(extra_hosts_from(&["bad:not-an-ip".to_owned()]).is_err());
    }

    #[test]
    fn wsl_distro_is_recorded_from_caller_and_inferred_from_legacy_mounts() {
        let empty = json!({});
        assert_eq!(created_wsl_distro(&Caller::Wsl("Debian".into()), Some("kiri"), &empty), Some("Debian".into()));
        assert_eq!(created_wsl_distro(&Caller::Host, Some("Ubuntu"), &empty), Some("Ubuntu".into()));
        assert_eq!(
            created_wsl_distro(
                &Caller::Host,
                Some("kiri"),
                &json!({"com.docker.compose.project.config_files": r"\\wsl.localhost\Ubuntu-24.04\home\simone\services\docker-compose.yml"})
            ),
            Some("Ubuntu-24.04".into())
        );
        assert_eq!(
            created_wsl_distro(
                &Caller::Host,
                Some("kiri"),
                &json!({"com.docker.compose.project.working_dir": r"C:\Users\me\shop"})
            ),
            None
        );
        assert_eq!(created_wsl_distro(&Caller::Host, None, &empty), None);
        assert_eq!(created_wsl_distro(&Caller::Container, Some("Ubuntu"), &empty), None);
        assert_eq!(created_wsl_distro(&Caller::Wsl("../evil".into()), Some("kiri"), &empty), None);
        assert!(is_windows_compose(&Caller::Host, &json!({"com.docker.compose.project.working_dir": r"I:\src\docker\apache1"})));
        assert!(is_windows_compose(&Caller::Host, &json!({"com.docker.compose.project.config_files": r"I:\src\docker\apache1\compose.yaml"})));
        assert!(is_windows_compose(&Caller::Host, &json!({"com.docker.compose.project.environment_file": "C:/proj/.env"})));
        assert!(!is_windows_compose(&Caller::Host, &json!({"com.docker.compose.project.config_files": r"\\wsl.localhost\Ubuntu-24.04\home\me\compose.yaml"})));
        assert!(!is_windows_compose(&Caller::Wsl("Ubuntu".into()), &json!({"com.docker.compose.project.working_dir": r"I:\src\docker\apache1"})));
        assert!(!is_windows_compose(&Caller::Host, &empty));

        let base_spec = || -> super::super::engine::Spec {
            serde_json::from_value(json!({
                "image": "alpine:1", "image_id": "sha256:0123", "entrypoint": [], "cmd": ["true"], "env": [],
                "cwd": "/", "user": "", "auto_remove": false, "labels": {}, "network_mode": "bridge",
                "restart": {"name": "no", "max_retries": 0},
            }))
            .unwrap()
        };
        assert!(serde_json::to_value(base_spec()).unwrap().get("wsl_distro").is_none(), "omitted when None");

        let mut recorded = base_spec();
        recorded.wsl_distro = Some("Debian".into());
        assert_eq!(spec_wsl_distro(&recorded), Some("Debian".into()));
        assert_eq!(serde_json::to_value(&recorded).unwrap()["wsl_distro"], "Debian");

        let mut legacy = base_spec();
        legacy.mount_info = vec![json!({"Type": "bind", "Source": "/mnt/wsl/kiri/roots/Ubuntu-24.04/home/simone/services/data", "Destination": "/data"})];
        assert_eq!(spec_wsl_distro(&legacy), Some("Ubuntu-24.04".into()));
        assert_eq!(spec_wsl_distro(&base_spec()), None);

        // End-to-end through Engine and GET /containers/json?all=1.
        let root = std::env::temp_dir().join(format!("kiri-wsl-distro-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = super::super::engine::boot_without_vm(&root);
        let image = kiri_image::Image {
            mirror: None,
            name: "alpine:1".into(),
            digest: "sha256:0123".into(),
            index_digest: None,
            config_digest: "sha256:0123".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/amd64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        engine.store.put_image(image.clone()).unwrap();
        let create_req = Request::internal(
            "POST",
            "/containers/create",
            &[("name", "from-debian")],
            serde_json::to_vec(&json!({"Image": "alpine:1", "Cmd": ["true"]})).unwrap(),
        );
        create_by(&create_req, &engine, &Caller::Wsl("Debian".into())).unwrap();
        engine.create(Some("legacy-ubuntu".into()), legacy, &image).unwrap();
        engine.create(Some("plain-host".into()), base_spec(), &image).unwrap();

        let rows = list(&Request::internal("GET", "/containers/json", &[("all", "1")], Vec::new()), &engine).unwrap();
        let by_name = |name: &str| {
            rows.as_array()
                .unwrap()
                .iter()
                .find(|r| r["Names"][0] == format!("/{name}"))
                .cloned()
                .unwrap()
        };
        assert_eq!(by_name("from-debian")["KiriWslDistro"], "Debian");
        assert_eq!(by_name("legacy-ubuntu")["KiriWslDistro"], "Ubuntu-24.04");
        assert!(by_name("plain-host").get("KiriWslDistro").is_none());
        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn stream_copy_out_paces_chunks_and_rejects_oversized_frames() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let (mut host_copy, mut guest_copy) = UnixStream::pair().unwrap();
        let (mut api_client, mut api_server) = UnixStream::pair().unwrap();
        let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let guest = std::thread::spawn(move || {
            for chunk in payload.chunks(COPY_OUT_CHUNK) {
                let mut ack = [0u8; 1];
                guest_copy.read_exact(&mut ack).unwrap();
                assert_eq!(ack[0], 1);
                guest_copy.write_all(&(chunk.len() as u32).to_le_bytes()).unwrap();
                guest_copy.write_all(chunk).unwrap();
            }
            let mut ack = [0u8; 1];
            guest_copy.read_exact(&mut ack).unwrap();
            guest_copy.write_all(&0u32.to_le_bytes()).unwrap();
        });

        let server = std::thread::spawn(move || {
            super::stream_copy_out(&mut host_copy, &mut api_server, true).unwrap();
            http::end(&mut api_server).unwrap();
        });

        let mut raw = Vec::new();
        api_client.read_to_end(&mut raw).unwrap();
        guest.join().unwrap();
        server.join().unwrap();

        // Decode HTTP chunked response body and verify exact payload.
        let mut decoded = Vec::new();
        let mut pos = 0;
        loop {
            let line_end = raw[pos..].windows(2).position(|w| w == b"\r\n").unwrap() + pos;
            let len_str = std::str::from_utf8(&raw[pos..line_end]).unwrap();
            let len = usize::from_str_radix(len_str, 16).unwrap();
            pos = line_end + 2;
            if len == 0 {
                assert_eq!(&raw[pos..], b"\r\n");
                break;
            }
            assert!(len <= COPY_OUT_CHUNK);
            decoded.extend_from_slice(&raw[pos..pos + len]);
            pos += len;
            assert_eq!(&raw[pos..pos + 2], b"\r\n");
            pos += 2;
        }
        assert_eq!(decoded, expected);

        // Oversized paced chunk header (or BE Msg::Error frame) is rejected cleanly.
        let (mut host_bad, mut guest_bad) = UnixStream::pair().unwrap();
        let mut sink = Vec::new();
        let bad_guest = std::thread::spawn(move || {
            let mut ack = [0u8; 1];
            guest_bad.read_exact(&mut ack).unwrap();
            guest_bad.write_all(&((COPY_OUT_CHUNK as u32) + 1).to_le_bytes()).unwrap();
        });
        let err = super::stream_copy_out(&mut host_bad, &mut sink, true).unwrap_err();
        bad_guest.join().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn bind_mount_preparation_never_creates_localtime_or_timezone_directory() {
        let root = std::env::temp_dir().join(format!("kiri-api-localtime-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();

        // `--mount type=bind` (`create_missing = false`) refuses missing /etc/localtime without creating a directory.
        let err = super::prepare_bind_source_at(&root, "/etc/localtime", "/etc/localtime", false, true, None).unwrap_err();
        assert!(matches!(err, super::Error::BadRequest(ref m) if m.contains("bind source path does not exist")), "{err:?}");
        assert!(std::fs::symlink_metadata(root.join("etc/localtime")).is_err());

        // `-v /etc/localtime:/etc/localtime:ro` (`create_missing = true`) creates a valid TZif2 file, never a directory.
        super::prepare_bind_source_at(&root, "/etc/localtime", "/etc//localtime", true, true, None).unwrap();
        let lt = root.join("etc/localtime");
        assert!(std::fs::symlink_metadata(&lt).unwrap().file_type().is_file());
        let bytes = std::fs::read(&lt).unwrap();
        assert!(bytes.starts_with(b"TZif2") && bytes.ends_with(b"\nUTC0\n"));

        // Existing empty directory at /etc/localtime is repaired into a file for both `-v` and `--mount`.
        std::fs::remove_file(&lt).unwrap();
        std::fs::create_dir(&lt).unwrap();
        super::prepare_bind_source_at(&root, "/etc/localtime", "/etc/./localtime", false, true, None).unwrap();
        assert!(std::fs::symlink_metadata(&lt).unwrap().file_type().is_file());

        // Non-empty directory at /etc/localtime is refused without deleting its contents.
        std::fs::remove_file(&lt).unwrap();
        std::fs::create_dir(&lt).unwrap();
        std::fs::write(lt.join("keep"), b"keep").unwrap();
        assert!(super::prepare_bind_source_at(&root, "/etc/localtime", "/etc/localtime", true, true, None).is_err());
        assert_eq!(std::fs::read(lt.join("keep")).unwrap(), b"keep");
        std::fs::remove_dir_all(&lt).unwrap();

        // `-v /etc/timezone:/etc/timezone:ro` creates/repairs a regular file, never a directory.
        let tz = root.join("etc/timezone");
        let _ = std::fs::remove_file(&tz);
        super::prepare_bind_source_at(&root, "/etc/timezone", "/etc/timezone", true, true, Some("Asia/Shanghai")).unwrap();
        assert!(std::fs::symlink_metadata(&tz).unwrap().file_type().is_file());
        assert_eq!(std::fs::read_to_string(&tz).unwrap(), "Asia/Shanghai\n");

        // Regular missing bind paths still become directories under `-v`.
        super::prepare_bind_source_at(&root, "/srv/app", "/srv/app", true, true, None).unwrap();
        assert!(root.join("srv/app").is_dir());

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Settings → Resources keeps the VM's swap (#326): 0 to 16 GiB, kept
    /// when a save leaves it out.
    #[test]
    fn swap_is_saved_checked_and_kept() {
        let dir = std::env::temp_dir().join(format!("kiri-res-swap-{}", std::process::id()));
        let path = dir.join("vm.json");
        let _ = std::fs::remove_dir_all(&dir);
        let save = |body: Value| save_resources(body.to_string().as_bytes(), &path, 12, 32768, Some(64), None, None, Some(true));
        let saved = || serde_json::from_slice::<Value>(&std::fs::read(&path).unwrap()).unwrap();

        save(json!({"cpus": 4, "memory_mib": 8192, "swap_mib": 2048})).unwrap();
        assert_eq!(saved()["swap_mib"], 2048);
        save(json!({"cpus": 4, "memory_mib": 4096})).unwrap();
        assert_eq!(saved()["swap_mib"], 2048, "left out, the swap stays");
        save(json!({"cpus": 4, "memory_mib": 4096, "swap_mib": 0})).unwrap();
        assert_eq!(saved()["swap_mib"], 0, "0 is no swap");
        for bad in [json!(-1), json!(16 * 1024 + 1), json!("1024"), json!(1.5)] {
            match save(json!({"cpus": 4, "memory_mib": 4096, "swap_mib": bad})) {
                Err(Error::BadRequest(msg)) => assert!(msg.contains("swap_mib must be 0 to 16384"), "{msg}"),
                other => panic!("expected BadRequest for {bad}, got {other:?}"),
            }
        }
        assert_eq!(saved()["swap_mib"], 0, "a refused save changes nothing");

        let mut v = json!({});
        swap_payload(&mut v, 2048, 1024);
        assert_eq!(v, json!({"swap_mib": 2048, "running_swap_mib": 1024, "max_swap_mib": 16384}));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn security_revalidation_labels_dns_links_and_wsl_admin_gate() {
        use std::io::{Read, Write};
        let root = std::env::temp_dir().join(format!("kiri-sec-t2-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = super::super::engine::boot_without_vm(&root);

        // 1. Image labels cannot smuggle dev.kiri.* or com.docker.compose.*, while
        // image_labels_from preserves raw labels for `docker image inspect`.
        let cfg = json!({
            "created": "2026-11-16T00:00:00Z",
            "architecture": go_arch(),
            "os": "linux",
            "config": {
                "Cmd": ["sh"],
                "Labels": {
                    "dev.kiri.k8s": "1",
                    "DEV.KIRI.DOMAIN": "hijack",
                    "dev.kiri.machine": "vm",
                    "dev.kiri.builder": "1",
                    "com.docker.compose.service": "web",
                    "COM.DOCKER.COMPOSE.project": "shop",
                    "org.opencontainers.image.title": "clean"
                }
            }
        });
        let cfg_bytes = serde_json::to_vec(&cfg).unwrap();
        let mut w = engine.store.ingest().unwrap();
        io::Write::write_all(&mut w, &cfg_bytes).unwrap();
        let (digest, _) = w.finish().unwrap();
        let mut img = kiri_image::archive::from_config("sec:1".into(), &digest, &cfg, Vec::new());
        img.platform = format!("linux/{}", go_arch());
        engine.store.put_image(img).unwrap();

        let img_json = image_inspect(&engine, "sec:1").unwrap();
        assert_eq!(img_json["Config"]["Labels"]["dev.kiri.k8s"], "1");
        assert_eq!(img_json["Config"]["Labels"]["com.docker.compose.service"], "web");

        // Host caller can set explicit control labels, while image's reserved labels are stripped.
        let host_req = Request::internal(
            "POST",
            "/containers/create",
            &[("name", "host-c")],
            serde_json::to_vec(&json!({
                "Image": "sec:1",
                "Labels": {"dev.kiri.k8s": "1", "custom": "ok"},
                "HostConfig": {"NetworkMode": "none"}
            }))
            .unwrap(),
        );
        create_by(&host_req, &engine, &Caller::Host).unwrap();
        let host_labels = container_inspect(&engine, "host-c").unwrap()["Config"]["Labels"].clone();
        assert_eq!(host_labels, json!({"org.opencontainers.image.title": "clean", "dev.kiri.k8s": "1", "custom": "ok"}));

        // Container and WSL callers have dev.kiri.{k8s,k8s.*,machine,builder} stripped from request body too.
        for (i, caller) in [(1, Caller::Container), (2, Caller::Wsl("Ubuntu".into()))] {
            let cname = format!("untrusted-{i}");
            let req = Request::internal(
                "POST",
                "/containers/create",
                &[("name", &cname)],
                serde_json::to_vec(&json!({
                    "Image": "sec:1",
                    "Labels": {
                        "dev.kiri.k8s": "1",
                        "dev.kiri.k8s.role": "node",
                        "DEV.KIRI.MACHINE": "ubuntu",
                        "dev.kiri.builder": "1",
                        "dev.kiri.domain": "myapp",
                        "app": "1"
                    },
                    "HostConfig": {"NetworkMode": "none"}
                }))
                .unwrap(),
            );
            create_by(&req, &engine, &caller).unwrap();
            let labels = container_inspect(&engine, &cname).unwrap()["Config"]["Labels"].clone();
            assert_eq!(labels, json!({"org.opencontainers.image.title": "clean", "dev.kiri.domain": "myapp", "app": "1"}));
        }

        // 2. Domainname, Dns, DnsSearch, DnsOptions, and parse_link validations.
        for bad_body in [
            json!({"Image": "sec:1", "Domainname": "corp.local\n1.2.3.4 evil"}),
            json!({"Image": "sec:1", "Domainname": "corp\tlocal"}),
            json!({"Image": "sec:1", "HostConfig": {"Dns": ["8.8.8.8\noptions debug"]}}),
            json!({"Image": "sec:1", "HostConfig": {"Dns": ["not-an-ip"]}}),
            json!({"Image": "sec:1", "HostConfig": {"DnsSearch": [""]}}),
            json!({"Image": "sec:1", "HostConfig": {"DnsSearch": ["corp.local\nnameserver 1.2.3.4"]}}),
            json!({"Image": "sec:1", "HostConfig": {"DnsOptions": [""]}}),
            json!({"Image": "sec:1", "HostConfig": {"DnsOptions": ["ndots:2\rnameserver 1.2.3.4"]}}),
        ] {
            let req = Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&bad_body).unwrap());
            assert!(matches!(create(&req, &engine), Err(Error::BadRequest(_))), "{bad_body}");
        }
        assert_eq!(parse_link("db:my-alias_1"), Some(("db", "my-alias_1")));
        for bad_link in ["db:a\nb", "db:a b", "db\nx:alias", "db\tx:alias", "db:alias\0"] {
            assert_eq!(parse_link(bad_link), None, "{bad_link:?}");
        }

        // 3. Stale mount revalidation catches tab-smuggled Destination, /mnt/mac shares, and bad volume drivers.
        let forged_guest = vec!["/var/lib/kiri/volumes/anon/_data\t/app\tcreate,copyup\tnone\t/mnt/mac\t1000\t".to_owned()];
        let forged_info = vec![json!({"Type": "volume", "Name": "anon", "Source": "/var/lib/kiri/volumes/anon/_data", "Destination": "/app\tnone\t/mnt/mac\t1000\t"})];
        assert!(revalidate_mounts_for(&engine, &forged_guest, &forged_info, |_| None, true).is_err());

        let mismatch_info = vec![json!({"Type": "volume", "Name": "anon", "Source": "/var/lib/kiri/volumes/anon/_data", "Destination": "/other"})];
        assert!(revalidate_mounts_for(&engine, &forged_guest, &mismatch_info, |_| None, true).is_err());

        // Plain volume in engine store with empty options cannot have 7 fields in guest line.
        engine.volume_ensure("plain-vol", json!({}), false).unwrap();
        let injected_vol_guest = vec!["/var/lib/kiri/volumes/plain-vol/_data\t/data\tcreate,copyup\text4\t/dev/vda\t0\t".to_owned()];
        let injected_vol_info = vec![json!({"Type": "volume", "Name": "plain-vol", "Source": "/var/lib/kiri/volumes/plain-vol/_data", "Destination": "/data"})];
        assert!(revalidate_mounts_for(&engine, &injected_vol_guest, &injected_vol_info, |_| None, false).is_err());

        // Stale Mac share bind is refused on start/cp revalidation.
        for bad_src in ["/mnt/mac", "/mnt/mac/Users", "/", "/mnt", "/proc/self/root/mnt/mac"] {
            let g = vec![format!("{bad_src}\t/host\t")];
            let inf = vec![json!({"Type": "bind", "Source": bad_src, "Destination": "/host"})];
            assert!(revalidate_mounts_for(&engine, &g, &inf, |_| None, true).is_err(), "{bad_src}");
            assert!(revalidate_mounts_for(&engine, &g, &[], |_| None, true).is_err(), "unpaired {bad_src}");
        }

        // Unpaired 7-field bind on macOS is refused, while valid unpaired tmpfs volume passes.
        let unpaired_bind = vec!["/var/lib/kiri/volumes/v/_data\t/data\tcreate\tnone\t/Users/me\t1000\t".to_owned()];
        assert!(revalidate_mounts_for(&engine, &unpaired_bind, &[], |_| None, true).is_err());
        let unpaired_tmpfs = vec!["/var/lib/kiri/volumes/v/_data\t/data\tcreate\ttmpfs\ttmpfs\t0\tsize=16m".to_owned()];
        assert!(revalidate_mounts_for(&engine, &unpaired_tmpfs, &[], |_| None, true).is_ok());

        // 4. Caller::Wsl admin gate returns 403 Forbidden on host admin & storage-move endpoints.
        for req_line in [
            "POST /kiri/storage",
            "POST /kiri/storage/check",
            "POST /kiri/storage/reset",
            "DELETE /kiri/storage/old",
            "POST /kiri/proxy",
            "PUT /kiri/proxy/system",
            "POST /kiri/registries",
            "POST /kiri/domains",
            "DELETE /kiri/domains",
            "POST /kiri/resources",
            "POST /kiri/builder",
            "POST /kiri/builder/update",
            "POST /kiri/fs-events",
            "POST /kiri/win-ports",
            "PUT /kiri/roots/host",
            "PUT /kiri/addresses",
            "POST /kiri/wsl",
        ] {
            let (m, p) = req_line.split_once(' ').unwrap();
            assert!(!wsl_may(m, p), "{req_line} must be denied for Caller::Wsl");
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Wsl("Ubuntu".into()))
            });
            client
                .write_all(format!("{req_line} HTTP/1.1\r\nHost: d\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}").as_bytes())
                .unwrap();
            let mut got = String::new();
            client.read_to_string(&mut got).unwrap();
            served.join().unwrap().unwrap();
            assert!(got.starts_with("HTTP/1.1 403 "), "{req_line}: {got}");
        }

        // GET /kiri/proxy from Caller::Wsl and Caller::Container redacts credentials.
        {
            let _proxy_guard = crate::forge_mgr::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            super::super::proxy::set_host(super::super::proxy::Effective {
                http: Some("http://user:topsecret@127.0.0.1:8080".into()),
                https: Some("http://user:topsecret@127.0.0.1:8443".into()),
                no_proxy: vec![],
                pac: false,
            });
            let wsl_rep = super::super::proxy::report_for(&Caller::Wsl("Ubuntu".into())).to_string();
            let ctr_rep = super::super::proxy::report_for(&Caller::Container).to_string();
            super::super::proxy::reset_for_test();
            assert!(!wsl_rep.contains("topsecret"), "{wsl_rep}");
            assert!(!ctr_rep.contains("topsecret"), "{ctr_rep}");
        }

        drop(engine);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn exec_start_detached_returns_400_and_attached_streams_oci_refusal() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let (status, msg) = status_of(Error::BadRequest(
            "unable to start container process: exec: \"nope\": executable file not found in $PATH".into(),
        ));
        assert_eq!(status, 400);
        assert!(msg.contains("executable file not found in $PATH"), "{msg}");

        // Verify multiplexed vs TTY framing when an attached `exec_start` streams a pre-exec refusal.
        for (tty, upgrade) in [(false, true), (true, false)] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let m = "unable to start container process: exec: \"/etc/passwd\": permission denied";
            let hdr = if upgrade {
                "POST /v1.47/exec/e1/start HTTP/1.1\r\nHost: d\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 16\r\n\r\n{\"Detach\":false}"
            } else {
                "POST /v1.47/exec/e1/start HTTP/1.1\r\nHost: d\r\nContent-Length: 16\r\n\r\n{\"Detach\":false}"
            };
            client.write_all(hdr.as_bytes()).unwrap();
            let mut br = std::io::BufReader::new(server.try_clone().unwrap());
            let req = http::read_request(&mut br, |_, _| false).unwrap().unwrap();
            stream_start_failure(&req, tty, m, &mut server).unwrap();
            drop((server, br));
            let mut raw = Vec::new();
            client.read_to_end(&mut raw).unwrap();
            let text = String::from_utf8_lossy(&raw);
            if upgrade {
                assert!(text.starts_with("HTTP/1.1 101 UPGRADED\r\n"), "{text}");
            } else {
                assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
            }
            assert!(text.contains("exec: \"/etc/passwd\": permission denied"), "{text}");
        }
    }

    /// An attached exec the engine could not start says why on its stream:
    /// as a 500 the docker CLI printed only "unable to upgrade to tcp,
    /// received 500" (#1556). A request at fault keeps its HTTP status.
    #[test]
    fn an_attached_exec_that_cannot_start_says_why_on_its_stream() {
        let io = |m: &str| Error::Io(std::io::Error::other(m.to_owned()));
        let denied = "exec in c1: open the container's pid namespace: Permission denied (os error 13)";
        assert_eq!(attached_start_failure(&io(denied)).as_deref(), Some(denied));
        let missing = "unable to start container process: exec: \"nope\": executable file not found in $PATH";
        assert_eq!(attached_start_failure(&Error::BadRequest(missing.into())).as_deref(), Some(missing));
        for e in [
            Error::NotFound("No such exec instance: e1".into()),
            Error::Conflict("Container c1 is paused, unpause the container before exec".into()),
            Error::BadRequest("unable to find user nosuchuser: no matching entries in passwd file".into()),
        ] {
            assert_eq!(attached_start_failure(&e), None, "{e:?}");
        }
    }

    #[test]
    fn selinux_binds_relabel_modes_inspect_labels_and_security_opt_validation() {
        let root = std::env::temp_dir().join(format!("kiri-selinux-api-{}", std::process::id()));
        let dir = std::env::temp_dir().join(format!("kiri-selinux-binds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&root).unwrap();
        let sub_a = dir.join("a");
        let sub_b = dir.join("b");
        std::fs::create_dir_all(&sub_a).unwrap();
        std::fs::create_dir_all(&sub_b).unwrap();
        let (sa, sb) = (sub_a.to_str().unwrap(), sub_b.to_str().unwrap());

        let engine = super::super::engine::boot_without_vm(&root);
        let cfg = json!({"created": "2026-11-20T00:00:00Z", "architecture": kiri_image::Platform::host_linux().architecture, "os": "linux", "config": {"Cmd": ["true"]}});
        let mut w = engine.store.ingest().unwrap();
        std::io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (cfg_digest, _) = w.finish().unwrap();
        let image = kiri_image::archive::from_config("selinux-api:1".into(), &cfg_digest, &cfg, Vec::new());
        engine.store.put_image(image.clone()).unwrap();

        // 1. `:z`, `:Z`, `:ro,Z`, `:Z,ro`, and `:rw,z` preserve Mode in inspect and encode `relabel=` for kiri-init.
        let m = mounts(
            &json!({"HostConfig": {"Binds": [
                format!("{sa}:/shared:z"),
                format!("{sb}:/priv:ro,Z"),
            ]}}),
            &engine,
            &image,
        )
        .unwrap();
        assert_eq!(m.info[0]["Mode"], "z");
        assert_eq!(m.info[0]["RW"], true);
        assert!(m.guest[0].ends_with("\t/shared\tcreate,relabel=z"), "{:?}", m.guest[0]);
        assert_eq!(m.info[1]["Mode"], "ro,Z");
        assert_eq!(m.info[1]["RW"], false);
        assert!(m.guest[1].ends_with("\t/priv\tcreate,relabel=Z,ro"), "{:?}", m.guest[1]);

        // `--volumes-from` keeps shared `relabel=z` while stripping private `relabel=Z`.
        let borrowed = volumes_from_mounts(&m.guest, &m.info, false);
        assert!(borrowed[0].0.ends_with("\t/shared\tcreate,relabel=z"), "{:?}", borrowed[0].0);
        assert!(borrowed[1].0.ends_with("\t/priv\tcreate,ro"), "private relabel=Z stripped: {:?}", borrowed[1].0);

        // 2. Conflicting `:z,Z` / `:Z,z` fails with Docker's `invalid mode: ...` error.
        for bad_mode in ["z,Z", "Z,z"] {
            let Err(err) = mounts(
                &json!({"HostConfig": {"Binds": [format!("{sa}:/mnt:{bad_mode}")]}}),
                &engine,
                &image,
            ) else {
                panic!("expected {bad_mode} to fail");
            };
            assert!(matches!(err, Error::BadRequest(ref msg) if msg == &format!("invalid mode: {bad_mode}")), "{err:?}");
            assert!(matches!(parse_volumes_from(&format!("db:{bad_mode}")), Err(Error::BadRequest(_))));
        }

        // 3. When SELinux relabelling is active, dangerous host roots (`/`, `/etc`, `/etc/passwd`, `/usr`, `/var`, `/tmp`)
        //    are refused; when SELinux relabelling is inactive (macOS, Windows, Ubuntu, `--privileged`, or `label=disable`),
        //    `:z` and `:Z` remain a non-breaking no-op matching Docker 29 / `opencontainers/selinux`.
        for bad_root in ["/", "/etc", "/etc/passwd", "/usr", "/var", "/bin", "/tmp"] {
            let Err(err) = mounts_with_selinux(
                &json!({"HostConfig": {"Binds": [format!("{bad_root}:/mnt:Z")]}}),
                &engine,
                &image,
                true,
            ) else {
                panic!("expected {bad_root} relabel to fail when SELinux relabelling is active");
            };
            let Error::BadRequest(msg) = err else { panic!("{bad_root}: {err:?}") };
            if bad_root != "/" {
                assert!(msg.contains("SELinux relabelling"), "{bad_root}: {msg}");
            }
        }
        assert!(
            mounts_with_selinux(
                &json!({"HostConfig": {"Binds": ["/tmp:/mnt:z"]}}),
                &engine,
                &image,
                false,
            )
            .is_ok(),
            "non-SELinux hosts and label=disable must allow -v /tmp:/mnt:z as a no-op"
        );

        // Revalidation at start/cp blocks dangerous sources when `selinux_relabels` is true and always blocks tampered relabel options.
        assert!(
            revalidate_mounts_for_selinux(
                &engine,
                &["/etc\t/mnt\trelabel=Z".to_owned()],
                &[json!({"Type": "bind", "Source": "/etc", "Destination": "/mnt", "Mode": "Z", "RW": true})],
                |_| None,
                false,
                true,
            )
            .is_err()
        );
        assert!(
            revalidate_mounts_for_selinux(
                &engine,
                &["/tmp\t/mnt\trelabel=z".to_owned()],
                &[json!({"Type": "bind", "Source": "/tmp", "Destination": "/mnt", "Mode": "z", "RW": true})],
                |_| None,
                false,
                false,
            )
            .is_ok()
        );
        assert!(
            revalidate_mounts_for(
                &engine,
                &[format!("{sa}\t/mnt\trelabel=evil")],
                &[json!({"Type": "bind", "Source": sa, "Destination": "/mnt", "Mode": "Z", "RW": true})],
                |_| None,
                false,
            )
            .is_err()
        );

        // 4. `POST /containers/create` validates `--security-opt label=...` upfront and exposes ProcessLabel/MountLabel in inspect.
        let bad_create = Request::internal(
            "POST",
            "/containers/create",
            &[],
            serde_json::to_vec(&json!({
                "Image": "selinux-api:1",
                "Cmd": ["true"],
                "HostConfig": {"SecurityOpt": ["label=bogus:val"]},
            }))
            .unwrap(),
        );
        assert!(matches!(create_inner(&bad_create, &engine, &Caller::Host, None), Err(Error::BadRequest(_))));

        let ok_create = Request::internal(
            "POST",
            "/containers/create",
            &[("name", "se-ok")],
            serde_json::to_vec(&json!({
                "Image": "selinux-api:1",
                "Cmd": ["true"],
                "HostConfig": {
                    "Binds": [format!("{sa}:/shared:z")],
                    "SecurityOpt": ["label=type:spc_t", "label=level:s0:c5,c9"],
                },
            }))
            .unwrap(),
        );
        let created = create_inner(&ok_create, &engine, &Caller::Host, None).unwrap();
        let cid = created["Id"].as_str().unwrap().to_owned();
        let inspected = container_inspect(&engine, &cid).unwrap();
        assert!(inspected.get("ProcessLabel").is_some());
        assert!(inspected.get("MountLabel").is_some());
        assert_eq!(inspected["Mounts"][0]["Mode"], "z");

        // Verify Spec::start_opts and Spec::exec_opts carry SELinux labels across start and exec,
        // and omit `selinux-mount` / `selinux-shared` when `mount_label` is empty (`label=disable` or `--privileged`).
        let mut unlabeled_spec = engine.with(&cid, |c| c.spec.clone()).unwrap();
        unlabeled_spec.process_label.clear();
        unlabeled_spec.mount_label.clear();
        let u_opts = unlabeled_spec.start_opts(false).unwrap();
        assert!(!u_opts.iter().any(|l| l.starts_with("selinux")), "{u_opts:?}");

        let mut labeled_spec = unlabeled_spec;
        labeled_spec.process_label = "system_u:system_r:container_t:s0:c5,c9".into();
        labeled_spec.mount_label = "system_u:object_r:container_file_t:s0:c5,c9".into();
        let s_opts = labeled_spec.start_opts(false).unwrap();
        assert!(s_opts.contains(&"selinux\tsystem_u:system_r:container_t:s0:c5,c9".to_owned()), "{s_opts:?}");
        assert!(s_opts.contains(&"selinux-mount\tsystem_u:object_r:container_file_t:s0:c5,c9".to_owned()), "{s_opts:?}");
        assert!(s_opts.contains(&"selinux-shared\tsystem_u:object_r:container_file_t:s0".to_owned()), "{s_opts:?}");
        let e_opts = labeled_spec.exec_opts();
        assert!(e_opts.contains(&"selinux\tsystem_u:system_r:container_t:s0:c5,c9".to_owned()), "{e_opts:?}");

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod ps_port_filter_tests {
    use super::*;
    use std::io::{Read, Write};

    fn put_image_with_ports(engine: &Engine, name: &str, exposed: Value) {
        let cfg = json!({
            "architecture": kiri_image::Platform::host_linux().architecture,
            "os": "linux",
            "config": {"Cmd": ["true"], "ExposedPorts": exposed}
        });
        let mut w = engine.store.ingest().unwrap();
        io::Write::write_all(&mut w, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (digest, _) = w.finish().unwrap();
        engine
            .store
            .put_image(kiri_image::archive::from_config(name.to_owned(), &digest, &cfg, Vec::new()))
            .unwrap();
    }

    fn create_ctr(engine: &Engine, name: &str, body: Value) -> String {
        let req = Request::internal(
            "POST",
            "/containers/create",
            &[("name", name)],
            serde_json::to_vec(&body).unwrap(),
        );
        create(&req, engine).unwrap()["Id"].as_str().unwrap().to_owned()
    }

    fn binding(container_port: u16, proto: &str, host_port: u16) -> super::super::ports::Binding {
        super::super::ports::Binding {
            container_port,
            proto: proto.to_owned(),
            host_ip: String::new(),
            host_port,
        }
    }

    fn ps_names(engine: &Engine, all: bool, filters_json: &str) -> Vec<String> {
        let mut query = vec![("filters", filters_json)];
        if all {
            query.push(("all", "1"));
        }
        let req = Request::internal("GET", "/containers/json", &query, Vec::new());
        let mut names: Vec<String> = list(&req, engine)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["Names"][0].as_str().unwrap().trim_start_matches('/').to_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn ps_publish_and_expose_filters_match_like_docker() {
        let dir = std::env::temp_dir().join(format!("kiri-ps-port-filter-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = super::super::engine::boot_without_vm(&dir);
        put_image_with_ports(&engine, "plain:1", json!({}));
        put_image_with_ports(&engine, "demo:web", json!({"80/tcp": {}, "53/udp": {}, "132/SCTP": {}}));

        // 1. Running container with explicit TCP + UDP host bindings and `--expose`.
        let explicit_id = create_ctr(
            &engine,
            "c_explicit",
            json!({
                "Image": "plain:1",
                "ExposedPorts": {"8443/tcp": {}},
                "HostConfig": {
                    "PortBindings": {
                        "80/tcp": [{"HostIp": "", "HostPort": "8080"}],
                        "53/udp": [{"HostIp": "", "HostPort": "15353"}]
                    }
                }
            }),
        );
        engine.mark_running_with_ports_for_test(
            &explicit_id,
            [10, 88, 0, 2],
            vec![
                (binding(80, "tcp", 8080), "0.0.0.0".into(), 8080),
                (binding(53, "udp", 15353), "0.0.0.0".into(), 15353),
            ],
        );

        // 2. Running container with ephemeral `-p 0:8081` bound to host port 49152.
        let eph_id = create_ctr(
            &engine,
            "c_ephemeral",
            json!({
                "Image": "plain:1",
                "HostConfig": {"PortBindings": {"8081/tcp": [{"HostIp": "", "HostPort": "0"}]}}
            }),
        );
        engine.mark_running_with_ports_for_test(
            &eph_id,
            [10, 88, 0, 3],
            vec![(binding(8081, "tcp", 0), "0.0.0.0".into(), 49152)],
        );

        // 3. Running container with `-P` (`PublishAllPorts`) from image `EXPOSE`.
        let pall_id = create_ctr(
            &engine,
            "c_publish_all",
            json!({"Image": "demo:web", "HostConfig": {"PublishAllPorts": true}}),
        );
        engine.mark_running_with_ports_for_test(
            &pall_id,
            [10, 88, 0, 4],
            vec![
                (binding(80, "tcp", 0), "0.0.0.0".into(), 49200),
                (binding(53, "udp", 0), "0.0.0.0".into(), 49201),
            ],
        );

        // 4. Running container with image `EXPOSE` + `--expose 9000` only (nothing published).
        let exp_only_id = create_ctr(
            &engine,
            "c_expose_only",
            json!({"Image": "demo:web", "ExposedPorts": {"9000": {}}}),
        );
        engine.mark_running_for_test(&exp_only_id, [10, 88, 0, 5]);

        // 5. Running `--network host` container with `-p 18081:80`: no bound forwarders (#764).
        let host_id = create_ctr(
            &engine,
            "c_host",
            json!({
                "Image": "plain:1",
                "HostConfig": {
                    "NetworkMode": "host",
                    "PortBindings": {"18081/tcp": [{"HostIp": "", "HostPort": "18081"}]}
                }
            }),
        );
        engine.mark_running_for_test(&host_id, [0; 4]);

        // 6. Created (never started) container with `-p 8080:80` and `--expose 7070/udp`.
        let _created_id = create_ctr(
            &engine,
            "c_created",
            json!({
                "Image": "plain:1",
                "ExposedPorts": {"7070/udp": {}},
                "HostConfig": {"PortBindings": {"80/tcp": [{"HostIp": "", "HostPort": "8080"}]}}
            }),
        );

        // 7. Exited container that was previously running with `-p 8080:80` and `--expose 7071`.
        let exited_id = create_ctr(
            &engine,
            "c_exited",
            json!({
                "Image": "plain:1",
                "ExposedPorts": {"7071/tcp": {}},
                "HostConfig": {"PortBindings": {"80/tcp": [{"HostIp": "", "HostPort": "8080"}]}}
            }),
        );
        engine.mark_running_with_ports_for_test(
            &exited_id,
            [10, 88, 0, 6],
            vec![(binding(80, "tcp", 8080), "0.0.0.0".into(), 8080)],
        );
        engine.exit_for_test(&exited_id, 0);

        // `publish` checks bound host port + protocol (case-insensitive, default tcp).
        assert_eq!(ps_names(&engine, false, r#"{"publish":["8080"]}"#), ["c_explicit"]);
        assert_eq!(ps_names(&engine, false, r#"{"publish":["8080/tcp"]}"#), ["c_explicit"]);
        assert_eq!(ps_names(&engine, false, r#"{"publish":["8080/TCP"]}"#), ["c_explicit"]);
        assert!(ps_names(&engine, false, r#"{"publish":["8080/udp"]}"#).is_empty());
        assert!(ps_names(&engine, false, r#"{"publish":["8080/sctp"]}"#).is_empty());
        assert!(ps_names(&engine, false, r#"{"publish":["80"]}"#).is_empty(), "container port must not match publish");
        assert_eq!(ps_names(&engine, false, r#"{"publish":["15353/udp"]}"#), ["c_explicit"]);
        assert_eq!(ps_names(&engine, false, r#"{"publish":["15353/UDP"]}"#), ["c_explicit"]);
        assert!(ps_names(&engine, false, r#"{"publish":["15353"]}"#).is_empty(), "default tcp must not match udp");
        assert_eq!(ps_names(&engine, false, r#"{"publish":["8000-8100"]}"#), ["c_explicit"]);
        assert_eq!(ps_names(&engine, false, r#"{"publish":["8080-8080"]}"#), ["c_explicit"]);
        assert_eq!(ps_names(&engine, false, r#"{"publish":["15350-15360/udp"]}"#), ["c_explicit"]);

        // Ephemeral `-p 0:8081` and `-P` match by actual bound host port.
        assert_eq!(ps_names(&engine, false, r#"{"publish":["49152"]}"#), ["c_ephemeral"]);
        assert!(ps_names(&engine, false, r#"{"publish":["8081"]}"#).is_empty());
        assert_eq!(ps_names(&engine, false, r#"{"publish":["49200"]}"#), ["c_publish_all"]);
        assert_eq!(ps_names(&engine, false, r#"{"publish":["49201/udp"]}"#), ["c_publish_all"]);
        assert!(ps_names(&engine, false, r#"{"publish":["49201"]}"#).is_empty());

        // Host-network container and stopped containers have no active bindings (`Ports: []`).
        assert!(ps_names(&engine, false, r#"{"publish":["18081"]}"#).is_empty());
        assert_eq!(ps_names(&engine, true, r#"{"publish":["8080"]}"#), ["c_explicit"]);

        // Legacy map-style filter object and OR semantics within `publish`.
        assert_eq!(ps_names(&engine, false, r#"{"publish":{"8080":true}}"#), ["c_explicit"]);
        assert_eq!(
            ps_names(&engine, false, r#"{"publish":{"8080":false}}"#),
            ["c_ephemeral", "c_explicit", "c_expose_only", "c_host", "c_publish_all"]
        );
        assert_eq!(
            ps_names(&engine, false, r#"{"publish":["1-65535"]}"#),
            ["c_ephemeral", "c_explicit", "c_publish_all"]
        );
        assert_eq!(
            ps_names(&engine, false, r#"{"publish":["8080","49152","49201/udp"]}"#),
            ["c_ephemeral", "c_explicit", "c_publish_all"]
        );

        // `expose` checks image EXPOSE + `--expose` + `-p` container port, running and stopped (`--all`).
        assert_eq!(
            ps_names(&engine, false, r#"{"expose":["80"]}"#),
            ["c_explicit", "c_expose_only", "c_publish_all"]
        );
        assert_eq!(
            ps_names(&engine, false, r#"{"expose":["80/tcp"]}"#),
            ["c_explicit", "c_expose_only", "c_publish_all"]
        );
        assert_eq!(
            ps_names(&engine, false, r#"{"expose":["80/TCP"]}"#),
            ["c_explicit", "c_expose_only", "c_publish_all"]
        );
        assert!(ps_names(&engine, false, r#"{"expose":["80/udp"]}"#).is_empty());
        assert_eq!(
            ps_names(&engine, false, r#"{"expose":["53/udp"]}"#),
            ["c_explicit", "c_expose_only", "c_publish_all"]
        );
        assert!(ps_names(&engine, false, r#"{"expose":["53"]}"#).is_empty());
        assert_eq!(
            ps_names(&engine, false, r#"{"expose":["132/sctp"]}"#),
            ["c_expose_only", "c_publish_all"]
        );
        assert_eq!(
            ps_names(&engine, false, r#"{"expose":["132/SCTP"]}"#),
            ["c_expose_only", "c_publish_all"]
        );
        assert_eq!(
            ps_names(&engine, false, r#"{"expose":["70-90"]}"#),
            ["c_explicit", "c_expose_only", "c_publish_all"]
        );
        assert_eq!(ps_names(&engine, false, r#"{"expose":["8443"]}"#), ["c_explicit"]);
        assert_eq!(ps_names(&engine, false, r#"{"expose":["8081"]}"#), ["c_ephemeral"]);
        assert_eq!(ps_names(&engine, false, r#"{"expose":["9000"]}"#), ["c_expose_only"]);
        assert_eq!(ps_names(&engine, false, r#"{"expose":["18081"]}"#), ["c_host"]);
        assert_eq!(
            ps_names(&engine, false, r#"{"expose":["1-65535"]}"#),
            ["c_ephemeral", "c_explicit", "c_expose_only", "c_host", "c_publish_all"]
        );

        // Stopped containers appear under `expose` when `--all` is set.
        assert!(ps_names(&engine, false, r#"{"expose":["7070/udp"]}"#).is_empty());
        assert_eq!(ps_names(&engine, true, r#"{"expose":["7070/udp"]}"#), ["c_created"]);
        assert_eq!(ps_names(&engine, true, r#"{"expose":["7071"]}"#), ["c_exited"]);
        assert_eq!(
            ps_names(&engine, true, r#"{"expose":["80"]}"#),
            ["c_created", "c_exited", "c_explicit", "c_expose_only", "c_publish_all"]
        );
        assert_eq!(
            ps_names(&engine, false, r#"{"expose":["8443","8081"]}"#),
            ["c_ephemeral", "c_explicit"]
        );

        // Either port filter can match, and unrelated filters still narrow the list.
        assert_eq!(
            ps_names(&engine, false, r#"{"publish":["8080"],"expose":["8443"]}"#),
            ["c_explicit"]
        );
        assert_eq!(
            ps_names(&engine, false, r#"{"publish":["8080"],"expose":["9000"]}"#),
            ["c_explicit", "c_expose_only"]
        );
        assert!(ps_names(&engine, false, r#"{"publish":["65535"],"expose":["65535"]}"#).is_empty());
        assert_eq!(
            ps_names(&engine, false, r#"{"publish":["8080"],"expose":["9000"],"name":["c_expose_only"]}"#),
            ["c_expose_only"]
        );
        assert!(ps_names(&engine, false, r#"{"publish":["8080"],"expose":["9000"],"name":["c_host"]}"#).is_empty());
        assert_eq!(
            ps_names(&engine, false, r#"{"publish":["8080","49152"],"expose":["8081"]}"#),
            ["c_ephemeral", "c_explicit"]
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ps_publish_and_expose_invalid_filters_return_bad_request_400() {
        let dir = std::env::temp_dir().join(format!("kiri-ps-port-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = super::super::engine::boot_without_vm(&dir);

        let invalid = [
            "",
            "0",
            "0/tcp",
            "0-80",
            "80-0",
            "abc",
            "99999",
            "65536",
            "8000-70000",
            "8080-8000",
            "8080/icmp",
            "8080/",
            "/tcp",
            "-80",
            "80-",
            "+80",
            "8080/tcp/extra",
            "8080:80",
            "80-81-82",
        ];

        for key in ["publish", "expose"] {
            for bad in invalid {
                let filters_json = json!({key: [bad]}).to_string();
                let req = Request::internal("GET", "/containers/json", &[("filters", &filters_json)], Vec::new());
                assert!(
                    matches!(list(&req, &engine), Err(Error::BadRequest(_))),
                    "{key}={bad:?} must return Error::BadRequest"
                );
            }
            let mixed_json = json!({key: ["8080", "abc"]}).to_string();
            let req = Request::internal("GET", "/containers/json", &[("filters", &mixed_json)], Vec::new());
            assert!(
                matches!(list(&req, &engine), Err(Error::BadRequest(_))),
                "{key} with valid and invalid values must return Error::BadRequest"
            );
        }

        // Verify HTTP status 400 over the real request router (`serve`).
        for raw_filters in [r#"{"publish":["abc"]}"#, r#"{"expose":["8080/icmp"]}"#, r#"{"publish":["0"]}"#] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Host)
            });
            let encoded: String = raw_filters
                .bytes()
                .map(|b| match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
                    _ => format!("%{b:02X}"),
                })
                .collect();
            client
                .write_all(
                    format!("GET /v1.47/containers/json?filters={encoded} HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n").as_bytes(),
                )
                .unwrap();
            let mut raw = String::new();
            client.read_to_string(&mut raw).unwrap();
            served.join().unwrap().unwrap();
            let status_line = raw.lines().next().unwrap();
            assert!(status_line.starts_with("HTTP/1.1 400 "), "got {status_line:?} for {raw_filters}");
        }

        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn boundary1_and_5_caller_and_label_isolation_for_plugins() {
        // Containers with the Docker socket can NEVER read or mutate /kiri/plugins/*
        for method in ["GET", "HEAD", "POST", "PUT", "DELETE"] {
            for path in [
                "/kiri/plugins",
                "/kiri/plugins/install",
                "/kiri/plugins/prompt",
                "/kiri/plugins/acme/settings",
                "/kiri/plugins/acme/job",
            ] {
                assert!(!container_may(method, path), "container_may({method}, {path}) must be false");
            }
        }
        // Integrated WSL distros may read GET/HEAD but never mutate /kiri/plugins/*
        assert!(wsl_may("GET", "/kiri/plugins"));
        for method in ["POST", "PUT", "DELETE"] {
            for path in ["/kiri/plugins/install", "/kiri/plugins/acme/settings", "/kiri/plugins/acme"] {
                assert!(!wsl_may(method, path), "wsl_may({method}, {path}) must be false");
            }
        }
        // Container images and untrusted callers cannot spoof kiri.plugin* control labels
        for label in ["kiri.plugin", "kiri.plugin.id", "kiri.plugin.token"] {
            assert!(is_image_reserved_label(label), "{label} must be image-reserved");
            assert!(is_host_only_control_label(label), "{label} must be host-only control label");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn revalidate_preserves_usr_local_share_path_and_preupgrade_vm_opt() {
        let root = std::env::temp_dir().join(format!("kiri-reval-usr-local-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = super::super::engine::boot_without_vm(&root);

        // Register a bind-driver named volume pointing into /usr/local.
        let mut opts = std::collections::BTreeMap::new();
        opts.insert("type".into(), "none".into());
        opts.insert("o".into(), "bind".into());
        opts.insert("device".into(), "/usr/local/kiri-test-vol".into());
        engine.volume_ensure_with_distro("ulvol", Value::Null, opts, None).unwrap();

        let guest = vec![
            "/mnt/mac/usr-local/kiri-test-bind\t/bind\t".to_owned(),
            "/var/lib/kiri/volumes/ulvol/_data\t/vol\tcreate,copyup\tnone\t/mnt/mac/usr-local/kiri-test-vol\t1000\t".to_owned(),
            // Pre-upgrade VM-local /opt path (old_src was not under /mnt/mac, and does not exist on Mac).
            "/opt/kiri-preupgrade-vm-only-nonexistent\t/vmopt\t".to_owned(),
        ];
        let info = vec![
            json!({"Type": "bind", "Source": "/usr/local/kiri-test-bind", "Destination": "/bind"}),
            json!({"Type": "volume", "Name": "ulvol", "Source": "/var/lib/kiri/volumes/ulvol/_data", "Destination": "/vol"}),
            json!({"Type": "bind", "Source": "/opt/kiri-preupgrade-vm-only-nonexistent", "Destination": "/vmopt"}),
        ];
        let out = super::revalidate_mounts_for(&engine, &guest, &info, |_| None, true).unwrap();
        assert_eq!(out[0], "/mnt/mac/usr-local/kiri-test-bind\t/bind\t");
        assert_eq!(out[1], "/var/lib/kiri/volumes/ulvol/_data\t/vol\tcreate,copyup\tnone\t/mnt/mac/usr-local/kiri-test-vol\t1000\t");
        assert_eq!(out[2], "/opt/kiri-preupgrade-vm-only-nonexistent\t/vmopt\t");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn volumes_from_rejects_poisoned_donor_mounts_at_create() {
        let root = std::env::temp_dir().join(format!("kiri-vfrom-poison-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let engine = super::super::engine::boot_without_vm(&root);
        let img = super::tests::test_image("vfrom-poison:1");

        // Inject a poisoned donor container carrying an internal `gpu_bridge` flag
        // and a forged extra-tab bind line.
        let mut donor_spec = super::super::engine::Spec::default();
        donor_spec.image = img.name.clone();
        donor_spec.mounts = vec!["/run/kiri/gpu.sock\t/gpu\tgpu_bridge".to_owned()];
        donor_spec.mount_info = vec![json!({"Type": "bind", "Source": "/run/kiri/gpu.sock", "Destination": "/gpu"})];
        engine.create(Some("donor-gpu".into()), donor_spec, &img).unwrap();

        let body = json!({"HostConfig": {"VolumesFrom": ["donor-gpu"]}});
        let err = super::mounts(&body, &engine, &img).err().expect("gpu_bridge donor must fail at create");
        assert!(format!("{err:?}").contains("gpu_bridge"), "expected gpu_bridge rejection, got: {err:?}");

        // Also reject a poisoned donor with forged 7-field driver options on a bind mount.
        let mut donor2 = super::super::engine::Spec::default();
        donor2.image = img.name.clone();
        donor2.mounts = vec!["/tmp/a\t/a\t\tnone\t/mnt/mac\t1000\t".to_owned()];
        donor2.mount_info = vec![json!({"Type": "bind", "Source": "/tmp/a", "Destination": "/a"})];
        engine.create(Some("donor-forged".into()), donor2, &img).unwrap();

        let body2 = json!({"HostConfig": {"VolumesFrom": ["donor-forged"]}});
        assert!(super::mounts(&body2, &engine, &img).is_err(), "forged bind driver fields must fail at create");

        drop(engine);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_bounded_refuses_gzip_bomb_at_limit() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&vec![0u8; 256 * 1024]).unwrap();
        let compressed = gz.finish().unwrap();

        let mut sink = Vec::new();
        let err = super::copy_bounded(flate2::read::MultiGzDecoder::new(std::io::Cursor::new(&compressed)), &mut sink, 32 * 1024).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(sink.len() <= 32 * 1024, "must never write past the 32 KiB limit, wrote {}", sink.len());

        let mut exact = Vec::new();
        let n = super::copy_bounded(std::io::Cursor::new(vec![1u8; 32 * 1024]), &mut exact, 32 * 1024).unwrap();
        assert_eq!(n, 32 * 1024);
        assert_eq!(exact.len(), 32 * 1024);
    }

    #[test]
    fn image_inspect_splits_variant_and_normalizes_arm64_v8() {
        let dir = std::env::temp_dir().join(format!("kiri-inspect-variant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = super::super::engine::boot_without_vm(&dir);

        let arm64_cfg = json!({
            "os": "linux",
            "architecture": "arm64",
            "variant": "v8",
            "config": { "Cmd": ["/bin/sh"] },
            "rootfs": { "type": "layers", "diff_ids": [] }
        });
        let arm64_bytes = serde_json::to_vec(&arm64_cfg).unwrap();
        let arm64_digest = engine.store.put_blob(&arm64_bytes).unwrap();
        let arm64_img = kiri_image::archive::from_config("demo:arm64".into(), &arm64_digest, &arm64_cfg, Vec::new());
        assert_eq!(arm64_img.platform, "linux/arm64", "arm64/v8 must normalize to linux/arm64");
        engine.store.put_image(arm64_img).unwrap();

        let arm_cfg = json!({
            "os": "linux",
            "architecture": "arm",
            "variant": "v7",
            "config": { "Cmd": ["/bin/sh"] },
            "rootfs": { "type": "layers", "diff_ids": [] }
        });
        let arm_bytes = serde_json::to_vec(&arm_cfg).unwrap();
        let arm_digest = engine.store.put_blob(&arm_bytes).unwrap();
        let arm_img = kiri_image::archive::from_config("demo:armv7".into(), &arm_digest, &arm_cfg, Vec::new());
        assert_eq!(arm_img.platform, "linux/arm/v7");
        engine.store.put_image(arm_img).unwrap();

        let inspected_arm64 = super::image_inspect(&engine, "demo:arm64").unwrap();
        assert_eq!(inspected_arm64["Architecture"], "arm64");
        assert_eq!(inspected_arm64["Os"], "linux");
        assert!(inspected_arm64.get("Variant").is_none());

        let inspected_arm = super::image_inspect(&engine, "demo:armv7").unwrap();
        assert_eq!(inspected_arm["Architecture"], "arm", "Architecture must not become variant v7");
        assert_eq!(inspected_arm["Variant"], "v7");
        assert_eq!(inspected_arm["Os"], "linux");

        assert!(kiri_image::Platform::matches_spec("linux/arm64", &kiri_image::Platform::parse_with_variant("linux/arm64/v8").unwrap()));
        assert!(kiri_image::Platform::matches_spec("linux/arm/v7", &kiri_image::Platform::parse_with_variant("linux/arm").unwrap()));
        assert!(!kiri_image::Platform::matches_spec("linux/arm/v7", &kiri_image::Platform::parse_with_variant("linux/arm/v6").unwrap()));

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn logs_follow_over_cap_returns_409_conflict() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use super::super::engine::{Spec, boot_without_vm};
        use super::super::logfile::MAX_FOLLOWERS;

        let dir = std::env::temp_dir().join(format!("kiri-logs-cap-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
        let image = kiri_image::Image {
            mirror: None,
            name: "test:local".into(),
            digest: "sha256:test".into(),
            index_digest: None,
            config_digest: "sha256:test".into(),
            layers: Vec::new(),
            size: 0,
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            config: Default::default(),
        };
        let spec: Spec = serde_json::from_value(json!({
            "image": "test:local", "image_id": "sha256:test", "entrypoint": [], "cmd": ["sleep", "60"],
            "env": [], "cwd": "/", "user": "", "auto_remove": false, "network_mode": "none", "labels": {},
            "restart": {"name": "no", "max_retries": 0}
        }))
        .unwrap();
        let id = engine.create(Some("logs-cap".into()), spec, &image).unwrap();

        let mut held = Vec::with_capacity(MAX_FOLLOWERS);
        for _ in 0..MAX_FOLLOWERS {
            let l = engine.logs(&id, true).expect("under cap").expect("readable");
            assert!(l.live.is_some());
            held.push(l);
        }

        // The (MAX_FOLLOWERS + 1)-th follow request gets HTTP 409 Conflict.
        let (mut client, server) = UnixStream::pair().unwrap();
        let served = std::thread::spawn({
            let engine = engine.clone();
            move || serve(server, engine, Caller::Host)
        });
        client
            .write_all(
                format!("GET /v1.47/containers/{id}/logs?stdout=1&follow=1 HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n").as_bytes(),
            )
            .unwrap();
        let mut raw = String::new();
        client.read_to_string(&mut raw).unwrap();
        served.join().unwrap().unwrap();
        let status_line = raw.lines().next().unwrap();
        assert!(status_line.starts_with("HTTP/1.1 409 "), "expected 409 Conflict, got {status_line:?}");
        assert!(raw.contains("too many concurrent log followers"), "unexpected body: {raw:?}");

        // Dropping a follower frees a slot even with no log lines written.
        held.pop();

        // A live HTTP follow client that hangs up on a silent container must
        // exit its follow loop promptly and release its follower slot.
        let (mut live_client, live_server) = UnixStream::pair().unwrap();
        let live_served = std::thread::spawn({
            let engine = engine.clone();
            move || serve(live_server, engine, Caller::Host)
        });
        live_client
            .write_all(format!("GET /v1.47/containers/{id}/logs?stdout=1&follow=1 HTTP/1.1\r\nHost: d\r\n\r\n").as_bytes())
            .unwrap();
        // Exactly these bytes: one read may return less than the status line.
        let mut status = [0u8; 13];
        live_client.read_exact(&mut status).unwrap();
        assert_eq!(&status, b"HTTP/1.1 200 ");
        // All MAX_FOLLOWERS slots are occupied again while live_client is connected.
        assert!(engine.logs(&id, true).is_err(), "cap must be full while HTTP follower is connected");
        // Hang up the client socket without writing any container log lines.
        drop(live_client);
        live_served.join().unwrap().unwrap();
        // Now the slot must be free immediately.
        let replacement = engine.logs(&id, true).expect("slot freed after client hang-up").expect("readable");
        assert!(replacement.live.is_some());

        drop(replacement);
        drop(held);
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gpu_sock_reserved_bind_and_volume_rejected() {
        use super::super::engine::boot_without_vm;

        for bad in [
            "/run/kiri-gpu",
            "/run/kiri-gpu/gpu.sock",
            "/var/run/kiri-gpu/gpu.sock",
            "/run/kiri-gpu/../kiri-gpu/gpu.sock",
        ] {
            assert!(guest_bind_source(bad).is_err(), "expected bind rejection for {bad}");
            let mut opts = std::collections::BTreeMap::new();
            opts.insert("type".into(), "none".into());
            opts.insert("o".into(), "bind".into());
            opts.insert("device".into(), bad.into());
            assert!(check_volume_device_for(&opts, "/mnt/mac").is_err(), "expected volume rejection for {bad}");
        }
        // Ancestor VM runtime dirs are also blocked on macOS bind/volume checks.
        for anc in ["/run", "/var", "/var/run"] {
            let mut opts = std::collections::BTreeMap::new();
            opts.insert("type".into(), "none".into());
            opts.insert("o".into(), "bind".into());
            opts.insert("device".into(), anc.into());
            assert!(check_volume_device_for(&opts, "/mnt/mac").is_err(), "expected mac volume rejection for {anc}");
        }

        let dir = std::env::temp_dir().join(format!("kiri-gpu-reval-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = boot_without_vm(&dir);
        let guest = vec!["/run/kiri-gpu/gpu.sock\t/run/kiri/gpu.sock\t".to_owned()];
        let info = vec![json!({"Type": "bind", "Source": "/run/kiri-gpu/gpu.sock", "Destination": "/run/kiri/gpu.sock", "RW": true})];
        assert!(revalidate_mounts_for(&engine, &guest, &info, |_| None, true).is_err());
        assert!(revalidate_mounts_for(&engine, &guest, &[], |_| None, true).is_err());
        let forged_flag = vec!["/tmp/ok\t/app\tgpu_bridge".to_owned()];
        assert!(revalidate_mounts_for(&engine, &forged_flag, &[], |_| None, true).is_err());
        let tampered_info = vec![json!({"Type": "bind", "Source": "/run/kiri-gpu/gpu.sock", "Destination": "/app", "RW": true})];
        let clean_guest = vec!["/tmp/ok\t/app\t".to_owned()];
        assert!(revalidate_mounts_for(&engine, &clean_guest, &tampered_info, |_| None, false).is_err());

        // `POST /containers/create` rejects `/run/kiri-gpu/gpu.sock` and `/var/run/kiri-gpu/gpu.sock`
        // (and on macOS, `/run` / `/var/run`) at create time rather than waiting for start.
        let image = kiri_image::Image {
            mirror: None,
            name: "gpu-test:local".into(),
            digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
            index_digest: None,
            config_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
            platform: "linux/arm64".into(),
            created: String::new(),
            pulled_at: 0,
            size: 0,
            layers: Vec::new(),
            config: Default::default(),
        };
        engine.store.put_image(image).unwrap();
        let mut bad_binds = vec!["/run/kiri-gpu/gpu.sock:/tmp/g.sock", "/var/run/kiri-gpu/gpu.sock:/tmp/g.sock"];
        if cfg!(target_os = "macos") {
            bad_binds.extend(["/run:/tmp/r", "/var/run:/tmp/vr"]);
        }
        for bind in bad_binds {
            let body = json!({"Image": "gpu-test:local", "Cmd": ["/bin/sh"], "HostConfig": {"Binds": [bind]}});
            let req = Request::internal("POST", "/containers/create", &[], serde_json::to_vec(&body).unwrap());
            assert!(create(&req, &engine).is_err(), "POST /containers/create must reject bind {bind}");
        }

        // Normal create keeps `DeviceRequests: null` on inspect and omits `KiriGpu` on `/containers/json`.
        let ok_body = json!({"Image": "gpu-test:local", "Cmd": ["/bin/sh"]});
        let req = Request::internal("POST", "/containers/create", &[("name", "no-gpu")], serde_json::to_vec(&ok_body).unwrap());
        let created = create(&req, &engine).unwrap();
        let cid = created["Id"].as_str().unwrap();
        let inspected = container_inspect(&engine, cid).unwrap();
        assert!(inspected["HostConfig"]["DeviceRequests"].is_null());

        let list_req = Request::internal("GET", "/containers/json", &[("all", "1")], Vec::new());
        let listed = list(&list_req, &engine).unwrap();
        let row = listed
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["Id"].as_str() == Some(cid))
            .unwrap();
        assert!(row.get("KiriGpu").is_none(), "non-GPU container should omit KiriGpu: {row}");

        // Containers cannot mutate host GPU settings or trigger host CDI setup,
        // and GET /kiri/gpu redacts host paths/upstream/env/hardware for Caller::Container.
        {
            use std::io::{Read, Write};
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Container)
            });
            client
                .write_all(b"GET /kiri/gpu HTTP/1.1\r\nHost: d\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut got = String::new();
            client.read_to_string(&mut got).unwrap();
            served.join().unwrap().unwrap();
            assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
            let (_, body_txt) = got.split_once("\r\n\r\n").unwrap();
            let rep: Value = serde_json::from_str(body_txt).unwrap();
            assert!(rep.get("bridge_socket").is_none_or(Value::is_null), "{rep}");
            assert!(rep["inference"]["upstream"].is_null(), "{rep}");
            assert!(rep["inference"]["env"].is_null(), "{rep}");
            assert!(rep.get("cdi_dirs_env").is_none_or(Value::is_null), "{rep}");
            assert!(rep.get("cdi_dirs").and_then(Value::as_array).is_none_or(Vec::is_empty), "{rep}");
            assert!(rep.get("detected_hardware").and_then(Value::as_array).is_none_or(Vec::is_empty), "{rep}");
        }
        for path in ["/kiri/gpu", "/kiri/gpu/setup", "/kiri/gpu/detect", "/kiri/gpu/test"] {
            use std::io::{Read, Write};
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, Caller::Container)
            });
            let body = r#"{"enabled":false}"#;
            client
                .write_all(
                    format!(
                        "POST {path} HTTP/1.1\r\nHost: d\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
            let mut got = String::new();
            client.read_to_string(&mut got).unwrap();
            served.join().unwrap().unwrap();
            assert!(got.starts_with("HTTP/1.1 403 "), "{path} must reject Caller::Container: {got}");
        }

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #1589: repointing a tag (via `docker tag` or a re-pull of an
    /// updated tag) must keep the previously tagged image as an untagged
    /// (`<none>:<none>`) record while any container still references its
    /// `ImageID`, so `GET /images/<ImageID>/json` keeps answering and the
    /// container's blobs stay intact for `docker start`.
    #[test]
    fn retagging_preserves_image_used_by_container_as_untagged() {
        let dir = std::env::temp_dir().join(format!("kiri-retag-1589-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = super::super::engine::boot_without_vm(&dir);
        engine.skip_prepare_layers_for_test();

        let write_blob = |data: &[u8]| -> (String, u64) {
            let mut w = engine.store.ingest().unwrap();
            std::io::Write::write_all(&mut w, data).unwrap();
            w.finish().unwrap()
        };
        let put_img = |name: &str, created: &str, layer_bytes: &[u8]| -> (String, String, u64) {
            let (layer_digest, layer_size) = write_blob(layer_bytes);
            let cfg = json!({
                "created": created,
                "architecture": "amd64",
                "os": "linux",
                "config": {"Cmd": ["true"]},
                "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
            });
            let (cfg_digest, _) = write_blob(&serde_json::to_vec(&cfg).unwrap());
            let mut img = kiri_image::archive::from_config(
                name.to_owned(),
                &cfg_digest,
                &cfg,
                vec![kiri_image::Layer::new(layer_digest.clone(), layer_size, "application/vnd.oci.image.layer.v1.tar".into())],
            );
            // Simulate a pulled image with a distinct manifest digest.
            let (man_digest, _) = write_blob(format!("manifest-{name}").as_bytes());
            img.digest = man_digest;
            engine.store.put_image(img).unwrap();
            (cfg_digest, layer_digest, layer_size)
        };

        let (busybox_id, busybox_layer, busybox_layer_sz) = put_img("busybox:1.37", "2026-01-01T00:00:00Z", b"busybox-layer");
        let (alpine_id, _, _) = put_img("alpine:3.20", "2026-02-01T00:00:00Z", b"alpine-layer");
        let (unused_id, unused_layer, unused_layer_sz) = put_img("unused:1", "2026-01-02T00:00:00Z", b"unused-layer");

        // Create a container referencing `busybox:1.37`.
        let create_req = Request::internal(
            "POST",
            "/containers/create",
            &[("name", "c")],
            serde_json::to_vec(&json!({"Image": "busybox:1.37", "Cmd": ["true"]})).unwrap(),
        );
        let created = super::create(&create_req, &engine).unwrap();
        let cid = created["Id"].as_str().unwrap().to_owned();
        assert_eq!(engine.with(&cid, |c| c.spec.image_id.clone()).unwrap(), busybox_id);

        // Retag `alpine:3.20` onto `busybox:1.37` (same effect as re-pulling an updated tag).
        let tag_req = Request::internal("POST", "/images/alpine:3.20/tag", &[("repo", "busybox"), ("tag", "1.37")], Vec::new());
        super::image_tag(&tag_req, &engine, "alpine:3.20").unwrap();

        // 1. Old image is still inspectable by ImageID, untagged (`RepoTags: []`, `RepoDigests: []`).
        let inspected = super::image_inspect(&engine, &busybox_id).expect("used image must survive retag");
        assert_eq!(inspected["Id"], busybox_id);
        assert_eq!(inspected["RepoTags"], json!([]));
        assert_eq!(inspected["RepoDigests"], json!([]));
        assert!(engine.store.has_blob(&busybox_layer, busybox_layer_sz), "used image layer blob must stay");

        // 2. `/images/json` lists the preserved untagged image alongside the repointed tag.
        let list = super::images(&Request::internal("GET", "/images/json", &[], Vec::new()), &engine).unwrap();
        let ids: Vec<&str> = list.as_array().unwrap().iter().filter_map(|v| v["Id"].as_str()).collect();
        assert!(ids.contains(&busybox_id.as_str()), "missing old image id in {ids:?}");
        assert!(ids.contains(&alpine_id.as_str()), "missing new image id in {ids:?}");

        // 3. Removing the preserved untagged image is refused while container `c` uses it.
        assert!(matches!(super::image_remove(&engine, &busybox_id, false), Err(Error::Conflict(_))));

        // 4. Re-tagging the preserved untagged image supersedes the bare placeholder,
        //    and removing that tag is still refused while container `c` uses it.
        let retag_req = Request::internal("POST", &format!("/images/{busybox_id}/tag"), &[("repo", "busybox"), ("tag", "kept")], Vec::new());
        super::image_tag(&retag_req, &engine, &busybox_id).unwrap();
        assert!(matches!(super::image_remove(&engine, "busybox:kept", false), Err(Error::Conflict(_))));
        assert!(
            !engine.store.images().unwrap().iter().any(|i| i.name == busybox_id),
            "bare untagged placeholder should be superseded on tag"
        );

        // 5. Once container `c` is removed, the image can be removed cleanly.
        engine.remove(&cid, true, false).unwrap();
        super::image_remove(&engine, "busybox:kept", false).expect("image must be removable after container rm");
        assert!(super::image_inspect(&engine, &busybox_id).is_err());
        assert!(!engine.store.has_blob(&busybox_layer, busybox_layer_sz), "layer freed after image rm");

        // 6. Retagging an unused tag still evicts the old image and frees its blobs (#864).
        let tag_unused = Request::internal("POST", "/images/alpine:3.20/tag", &[("repo", "unused"), ("tag", "1")], Vec::new());
        super::image_tag(&tag_unused, &engine, "alpine:3.20").unwrap();
        assert!(super::image_inspect(&engine, &unused_id).is_err(), "unused replaced image should be evicted");
        assert!(!engine.store.has_blob(&unused_layer, unused_layer_sz), "unused replaced layer should be freed");

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn machine_routes_are_host_only_and_validate_autoports_body() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let dir = std::env::temp_dir().join(format!("kiri-machine-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = super::super::engine::boot_without_vm(&dir);

        let send = |caller: Caller, method: &str, path: &str, body: &str| -> String {
            let (mut client, server) = UnixStream::pair().unwrap();
            let served = std::thread::spawn({
                let engine = engine.clone();
                move || serve(server, engine, caller)
            });
            client
                .write_all(
                    format!(
                        "{method} {path} HTTP/1.1\r\nHost: d\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
            let mut got = String::new();
            client.read_to_string(&mut got).unwrap();
            served.join().unwrap().unwrap();
            got
        };

        let cases = [
            ("GET", "/kiri/machines/machine-dev/ports", ""),
            ("POST", "/kiri/machines/machine-dev/ports/sync", "{}"),
            ("POST", "/kiri/machines/machine-dev/autoports", r#"{"enabled":false}"#),
            ("POST", "/kiri/machines/machine-dev/settings", r#"{"cpus":2}"#),
        ];
        for (method, path, body) in cases {
            for caller in [Caller::Container, Caller::Wsl("Ubuntu".into())] {
                let got = send(caller.clone(), method, path, body);
                assert!(
                    got.starts_with("HTTP/1.1 403 "),
                    "{method} {path} must reject {caller:?}: {got}"
                );
            }
        }

        // Host caller reaches /autoports and gets 400 on missing or non-boolean `enabled`.
        for bad in ["{}", r#"{"enabled":"no"}"#, "not-json"] {
            let got = send(Caller::Host, "POST", "/kiri/machines/machine-dev/autoports", bad);
            assert!(
                got.starts_with("HTTP/1.1 400 "),
                "malformed autoports body {bad} must return 400: {got}"
            );
        }

        // Non-host callers cannot create or rename containers into the reserved `machine-*` namespace.
        for caller in [Caller::Container, Caller::Wsl("Ubuntu".into())] {
            let got = send(caller.clone(), "POST", "/containers/create?name=machine-spoof", r#"{"Image":"alpine"}"#);
            assert!(got.starts_with("HTTP/1.1 403 "), "create machine-* must reject {caller:?}: {got}");
            let got_ren = send(caller.clone(), "POST", "/containers/nonexistent/rename?name=machine-spoof", "");
            assert!(got_ren.starts_with("HTTP/1.1 403 "), "rename to machine-* must reject {caller:?}: {got_ren}");
        }

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extra_hosts_inspect_ryuk_and_hvf_amd64_hint() {
        let parsed = super::extra_hosts_from(&[
            "host.docker.internal:host-gateway".into(),
            "host.testcontainers.internal=198.19.248.254".into(),
            "v6.local:[2001:db8::1]".into(),
            "v6eq.local=2001:db8::2".into(),
        ])
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                format!("{}\thost.docker.internal", super::super::ports::HOST_ADDR),
                "198.19.248.254\thost.testcontainers.internal".to_owned(),
                "2001:db8::1\tv6.local".to_owned(),
                "2001:db8::2\tv6eq.local".to_owned(),
            ]
        );
        assert!(super::extra_hosts_from(&["missing-separator".into()]).is_err());
        assert!(super::extra_hosts_from(&["bad:not-an-ip".into()]).is_err());

        assert!(super::is_ryuk_container(&json!({"Image": "testcontainers/ryuk:0.14.0"})));
        assert!(super::is_ryuk_container(&json!({"Image": "quay.io/testcontainers/ryuk:0.11.0"})));
        assert!(super::is_ryuk_container(&json!({"Image": "registry.internal:5000/testcontainers/ryuk@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"})));
        assert!(super::is_ryuk_container(&json!({"Image": "mycorp.local/reaper:1", "Labels": {"org.testcontainers.ryuk": "true"}})));
        assert!(!super::is_ryuk_container(&json!({"Image": "registry.example/team/testcontainers/ryuk:0.14.0", "Labels": {}})));
        assert!(!super::is_ryuk_container(&json!({"Image": "testcontainers/ryuk-helper:1", "Labels": {}})));
        assert!(!super::is_ryuk_container(&json!({"Image": "nginx:alpine", "Labels": {}})));

        let arm64_want = kiri_image::Platform { os: "linux".into(), architecture: "arm64".into() };
        let amd64_want = kiri_image::Platform { os: "linux".into(), architecture: "amd64".into() };
        let amd64 = vec!["linux/amd64".to_owned()];
        let both = vec!["linux/amd64".to_owned(), "linux/arm64".to_owned()];
        let arm64 = vec!["linux/arm64".to_owned()];
        assert!(super::hvf_amd64_pull_hint_for("hvf", &arm64_want, &amd64).is_some_and(|m| m.contains("kiri vm set --vmm vz")));
        assert!(super::hvf_amd64_pull_hint_for("hvf", &arm64_want, &both).is_none());
        assert!(super::hvf_amd64_pull_hint_for("hvf", &amd64_want, &amd64).is_none());
        assert!(super::hvf_amd64_pull_hint_for("vz", &arm64_want, &amd64).is_none());
        assert!(super::hvf_amd64_pull_hint_for("hvf", &arm64_want, &arm64).is_none());

        // Inspect exposes PublishAllPorts and ExtraHosts (preserving host-gateway) in HostConfig.
        let dir = std::env::temp_dir().join(format!("kiri-tc-inspect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = super::super::engine::boot_without_vm(&dir);
        engine.skip_prepare_layers_for_test();
        let write_blob = |data: &[u8]| -> (String, u64) {
            let mut w = engine.store.ingest().unwrap();
            std::io::Write::write_all(&mut w, data).unwrap();
            w.finish().unwrap()
        };
        let (layer_digest, layer_size) = write_blob(b"tc-layer");
        let cfg = json!({
            "created": "2026-01-01T00:00:00Z",
            "architecture": "arm64",
            "os": "linux",
            "config": {"Cmd": ["true"]},
            "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
        });
        let (cfg_digest, _) = write_blob(&serde_json::to_vec(&cfg).unwrap());
        let img = kiri_image::archive::from_config(
            "tc-test:1".to_owned(),
            &cfg_digest,
            &cfg,
            vec![kiri_image::Layer::new(layer_digest, layer_size, "application/vnd.oci.image.layer.v1.tar".into())],
        );
        engine.store.put_image(img).unwrap();
        let req = Request::internal(
            "POST",
            "/containers/create",
            &[("name", "tc-inspect")],
            serde_json::to_vec(&json!({
                "Image": "tc-test:1",
                "ExposedPorts": {"80/tcp": {}},
                "HostConfig": {
                    "PublishAllPorts": true,
                    "ExtraHosts": [
                        "host.docker.internal:host-gateway",
                        "host.testcontainers.internal=198.19.248.254"
                    ]
                }
            }))
            .unwrap(),
        );
        let created = super::create(&req, &engine).unwrap();
        let cid = created["Id"].as_str().unwrap();
        let inspected = super::container_inspect(&engine, cid).unwrap();
        assert_eq!(inspected["HostConfig"]["PublishAllPorts"], json!(true));
        assert_eq!(
            inspected["HostConfig"]["ExtraHosts"],
            json!(["host.docker.internal:host-gateway", "host.testcontainers.internal:198.19.248.254"])
        );

        // macOS restart revalidation:
        // 1) A container already bound to VM_ENGINE_SOCK keeps the relay even if the
        //    original source path does not resolve to Kiri anymore.
        let kept = super::revalidate_mounts_for(
            &engine,
            &[format!("{}\t/var/run/docker.sock\t", super::super::binds::VM_ENGINE_SOCK)],
            &[json!({"Type": "bind", "Source": "/tmp/non-kiri.sock", "Destination": "/var/run/docker.sock"})],
            |_| None,
            true,
        )
        .unwrap();
        assert_eq!(kept, vec![format!("{}\t/var/run/docker.sock\t", super::super::binds::VM_ENGINE_SOCK)]);

        // 2) A container previously bound to a `/mnt/mac/...` socket path transitions
        //    cleanly to VM_ENGINE_SOCK when `engine_socket` now claims that path.
        let upgraded = super::revalidate_mounts_for(
            &engine,
            &["/mnt/mac/Users/me/.docker/run/docker.sock\t/var/run/docker.sock\t".to_owned()],
            &[json!({"Type": "bind", "Source": "/Users/me/.docker/run/docker.sock", "Destination": "/var/run/docker.sock"})],
            |s| (s == "/Users/me/.docker/run/docker.sock").then(|| super::super::binds::VM_ENGINE_SOCK.to_owned()),
            true,
        )
        .unwrap();
        assert_eq!(upgraded, vec![format!("{}\t/var/run/docker.sock\t", super::super::binds::VM_ENGINE_SOCK)]);

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_resources_syncs_and_ignores_temp_symlink() {
        let dir = std::env::temp_dir().join(format!("kiri-vmjson-atomic-{}-{}", std::process::id(), super::super::engine::random_hex(6)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vm.json");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&victim, path.with_extension("json.tmp")).unwrap();
            std::os::unix::fs::symlink(&victim, &path).unwrap();
        }

        let before = kiri_image::jsonfile::syncs_here();
        super::save_resources(br#"{"cpus":4,"memory_mib":4096}"#, &path, 8, 16384, None, None, None, None).unwrap();
        assert!(kiri_image::jsonfile::syncs_here() > before, "vm.json save must sync via jsonfile::replace");
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_file(), "destination symlink must be replaced");
        let saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved["cpus"], 4);
        assert_eq!(saved["memory_mib"], 4096);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn storage_opt_parses_valid_sizes_and_rejects_bad_inputs() {
        assert_eq!(super::parse_storage_opt(&Value::Null).unwrap(), 0);
        assert_eq!(super::parse_storage_opt(&json!({"size": "20G"})).unwrap(), 20u64 << 30);
        assert_eq!(super::parse_storage_opt(&json!({"size": "512m"})).unwrap(), 512u64 << 20);
        assert_eq!(super::parse_storage_opt(&json!({"size": "64MB"})).unwrap(), 64u64 << 20);
        assert_eq!(super::parse_storage_opt(&json!({"size": "1.5GiB"})).unwrap(), 1536u64 << 20);
        assert_eq!(super::format_storage_opt(20u64 << 30), "20G");
        assert_eq!(super::format_storage_opt(1536u64 << 20), "1536M");

        for bad in [
            json!("20G"),
            json!({"size": ""}),
            json!({"size": "0"}),
            json!({"size": "32M"}),
            json!({"size": "20T"}),
            json!({"size": "abc"}),
            json!({"unknown": "10G"}),
        ] {
            assert!(super::parse_storage_opt(&bad).is_err(), "{bad} must be rejected");
        }
    }
}
