//! Writes the prost/tonic code for the vendored protos into `src/gen`
//! (one file per proto package, plus `mod.rs` tying them together).
//! Pure Rust: protox parses the protos, so no `protoc` is needed.

use std::path::Path;

/// The protos compiled, relative to the include roots below. Their imports
/// (containerd's `types/…`, `google/rpc/status.proto`, the well-known
/// types) are found through the roots.
const PROTOS: &[&str] = &[
    "services/version/v1/version.proto",
    "services/introspection/v1/introspection.proto",
    "services/namespaces/v1/namespace.proto",
    "services/events/v1/events.proto",
    "services/content/v1/content.proto",
    "services/images/v1/images.proto",
    "services/leases/v1/leases.proto",
    "services/transfer/v1/transfer.proto",
    "services/streaming/v1/streaming.proto",
    "services/snapshots/v1/snapshots.proto",
    "services/diff/v1/diff.proto",
    "services/containers/v1/containers.proto",
    "services/tasks/v1/tasks.proto",
    "types/transfer/imagestore.proto",
    "types/transfer/importexport.proto",
    "types/transfer/progress.proto",
    "types/transfer/registry.proto",
    "types/transfer/streaming.proto",
    "events/container.proto",
    "events/content.proto",
    "events/image.proto",
    "events/namespace.proto",
    "events/snapshot.proto",
    "events/task.proto",
    "api.proto",
    "grpc/health/v1/health.proto",
    "dra/pluginregistration.proto",
    "dra/dra_v1.proto",
];

fn main() -> std::io::Result<()> {
    let krate = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("codegen sits in the crate").to_path_buf();
    let proto = krate.join("proto");
    let roots = [proto.join("containerd"), proto.join("cri"), proto.clone()];
    let fds = protox::compile(PROTOS, &roots).map_err(|e| std::io::Error::other(e.to_string()))?;
    let out = krate.join("src/gen");
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out)?;
    tonic_prost_build::configure()
        .build_client(false)
        .build_server(true)
        .build_transport(false)
        // Every RPC Kiri has not written answers Unimplemented by itself.
        .generate_default_stubs(true)
        .emit_rerun_if_changed(false)
        .include_file("mod.rs")
        .out_dir(&out)
        // `prost::Name` on every message: events go out in an `Any` named by it.
        .compile_fds_with_config(fds, {
            let mut c = tonic_prost_build::Config::new();
            c.enable_type_names();
            c
        })?;
    println!("wrote {}", out.display());
    Ok(())
}
