# Fix registry

A log of every merged bug fix in Kiri, newest first, together with any later bug that fix caused so chains of regressions can be traced.

## Adding an entry

- Every merged bug-fix pull request adds one entry at the top of the list below, newest first.
- Include the release version it shipped in, or `unreleased` until tagged.
- List the linked issue(s) under `Fixes`, or `no issue`.
- When a later bug or regression is traced to an earlier fix, add it under that earlier fix's `Caused` line (with what broke and how it was found) and point the new fix back to the earlier pull request under `Caused by`, so the link goes both ways.
- Record a chain only when an issue, pull request, or regression check explicitly traces the bug to the earlier change.
- Under `Check`, list the check name(s) from `tests/regressions.tsv`, `tests/e2e.sh`, or `tests/linux-host.sh` that guard the fix, or `none`.

## Fixes

### #1570 Networking: connecting a stopped container to its network again succeeds, as with Docker (unreleased)
- Fixes: #1569 (`network connect` to a network the container was already on answered 409 for a created or exited container too, where Docker succeeds and changes nothing, so Testcontainers `exposeHostPorts` failed)
- Caused: none known
- Caused by: -
- Check: `connect-twice-created`, `crates/kiri/src/daemon/engine.rs::connecting_a_stopped_container_to_its_network_again_changes_nothing`

### #1329 Guest: retire stalled half-closed relays before the relay worker runs out of descriptors (unreleased)
- Fixes: no issue (the VM's relay worker retired a TCP/vsock relay only when its peer sent its own FIN, so a client that ACKed our FIN but kept its socket open left two descriptors held in FIN_WAIT2 each; with the inherited 1024 soft limit spent, accepting an egress connection and failing to dial the host closed the client and reset every outbound TCP connection in the VM. A half-closed relay idle for 60s is now retired, the worker raises its soft limit to the hard one, and a session cap keeps new clients in the backlog)
- Caused: none known
- Caused by: -
- Check: `relay-worker-nofile`, `crates/kiri-init/src/linux/relay.rs::stalled_half_closed_relay_is_retired_and_frees_its_descriptors`, `crates/kiri-init/src/linux/relay.rs::bytes_moving_in_a_half_closed_relay_reset_the_idle_deadline`, `crates/kiri-init/src/linux/relay.rs::a_pile_of_stalled_half_closed_relays_gives_its_descriptors_back`, `crates/kiri-init/src/linux/relay.rs::session_cap_retires_the_stalest_half_closed_relay`

### #1328 Networking: UDP to `host.docker.internal` reaches the Mac's loopback, as TCP does (unreleased)
- Fixes: #1328 (the VM's rules and its relay took TCP only, so a container's UDP datagrams to `host.docker.internal` (`198.19.248.254`) went unanswered; a bridged container's are now taken by a `tproxy` rule and the VM's own (`--network host`) by a `redirect` in `output`, and relayed to the Mac's loopback through the same checks as a TCP connection)
- Caused: none known
- Caused by: -
- Check: `host-internal-udp`, `host-internal-udp-hostnet`, `host-loopback-off-udp`, `crates/kiri-init/src/linux/relay.rs::host_udp_sessions_relay_datagrams_from_bridges_and_the_vm_itself`, `crates/kiri/src/daemon/ports.rs::host_udp_refuses_what_host_bound_refuses`

### #1499 Published ports: survive a burst of connections through the VM's relay (unreleased)
- Fixes: no issue (with 600 requests at once on an Intel Mac whose NAT network was unreachable, about 39% failed on 0.3.3: the guest agent kept the kernel's limit of 1024 open files at two for each connection, its vsock queue held 128, and one refused dial set `NO_FRAMED_RELAY` for good. 1024 connections could also use up the 2048 threads a Mac may allow a process, leaving none for the engine's API. Also here: an image build session ends alone when out of threads, the containerd bridge listens for pipe dials before its hello, and unit tests that failed on Intel or busy Macs)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/ports.rs::a_busy_vm_is_dialled_again_and_never_taken_for_an_older_one`, `crates/kiri-init/src/linux/hostopts.rs::the_agent_may_open_files_for_every_relayed_connection`, `crates/kiri/src/daemon/ports.rs::out_of_threads_closes_the_connection_and_frees_its_permit`, `crates/kiri/src/daemon/grpc.rs::out_of_threads_ends_only_that_session`, `crates/kiri/src/bridge.rs::dialling_a_pipe`

### #1500 Linux: avoid auto-pkexec loop on window open and replace AppImage shadow service on package install (unreleased)
- Fixes: no issue (installing the Linux `.deb`/`.rpm` after previously running the AppImage left `/etc/systemd/system/kiri.service` pointing at `/usr/local/bin/kiri daemon`, which shadowed `/lib/systemd/system/kiri.service`; opening the newer window then auto-triggered `pkexec kiri host-access --restart` on every launch in an infinite loop. `crates/kiri/src/ui/mod.rs` now shows the non-blocking `enginestale` card on Linux instead of auto-launching `pkexec` on window open, `crates/kiri/src/ui/linux.rs` names `/etc/systemd/system/kiri.service` when it overrides the packaged unit, and `packaging/linux/deb/postinst` and `packaging/linux/rpm/kiri.spec` cleanly replace an AppImage-generated `/etc/systemd/system/kiri.service` and AppImage-owned `/usr/local` copies before reloading, reenabling, and restarting)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/ui/mod.rs::should_auto_restart_stale_engine_skips_linux_auto_pkexec`, `crates/kiri/src/ui/linux.rs::restart_mismatch_warns_when_etc_systemd_overrides_package`

### #1485 BuildKit: set `[worker.oci]` `networkMode = "bridge"` in `buildkitd.toml` (unreleased)
- Fixes: #1479 (`buildkitd.toml` omitted `networkMode = "bridge"` under `[worker.oci]`, so BuildKit's default `auto` mode fell back to the host network namespace when CNI was not configured and let parallel Docker build `RUN` steps share a network namespace and collide on bound ports. `crates/kiri/src/daemon/builder.rs` now writes `networkMode = "bridge"` under `[worker.oci]` when the builder starts)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/builder.rs::buildkit_config_sets_oci_worker_bridge_network_mode`

### #1482 Setup: replace dangling CLI plugin symlinks left by uninstalled engines (unreleased)
- Fixes: #1475 (macOS `crates/kiri/src/setup.rs` and Windows `crates/kiri/src/dockerctx.rs` preserved every non-Kiri entry in `~/.docker/cli-plugins`, including dangling symlinks left behind by uninstalled engines such as OrbStack, breaking `docker compose` and `docker buildx`. Setup now replaces confirmed `ErrorKind::NotFound` dangling symlinks while keeping live symlinks, loops, and unreadable entries intact, and Windows avoids following live foreign symlinks into its byte-comparison ownership check)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/setup.rs::replaces_dangling_plugin_links_but_preserves_live_files_and_loops`, `crates/kiri/src/dockerctx.rs::windows_repair_replaces_dangling_plugin_symlink_and_preserves_live_identical_foreign_symlink`

### #1483 UI: scope pull-picker `.have` badge so completed import rows keep their grid (unreleased)
- Fixes: #1458 (the global `.have::before` pull-picker dot rule in `crates/kiri/src/ui/index.html` bled into `.irow.have` rows after import finished, injecting an extra grid item that shifted the checkbox and wrapped the `Imported` status onto a second row. Scoping the rule to `.pp .have::before` preserves both the pull-picker badge and the Import grid layout)
- Caused: none known
- Caused by: -
- Check: `tests/ui/import-result-layout.js`

### #1488 CLI: show actionable Linux guidance for `kiri import` and update docs (unreleased)
- Fixes: #1292 (`kiri import` on Linux fell through to generic usage without explaining that `kiri import` is macOS/Windows-only or how to transfer images via `docker save | kiri load`. `crates/kiri/src/main.rs` now handles `import` explicitly on Linux and docs qualify platform support)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/main.rs::every_advertised_command_dispatches_in_main`

### #1484 API: drain `POST /images/load` padding and keep HTTP/1.1 connection alive (unreleased)
- Addresses: #1478 (`POST /images/load` stopped reading at the tar EOF blocks and closed the connection instead of draining trailing tar padding and returning `Next::KeepAlive`, triggering HTTP/1.1 `EOF` failures for persistent clients such as Paketo Buildpacks and Spring Boot `build-image`; Part 2 blob-eviction handling stays open on #1478)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/api.rs::image_load_takes_gzip_archives`

### #1472 Windows setup: keep kiri as docker's current context when remaking it (unreleased)
- Fixes: no issue (the setup scripts remove the `kiri` context and create it again, and removing the current context makes docker fall back to `default`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-win/src/setup.rs::remaking_the_context_keeps_the_current_one`

### #1416 Linux: activate the existing Kiri window on relaunch (unreleased)
- Fixes: #1323 (each Linux `kiri ui` launch opened another window and registered a second tray icon instead of showing the existing window and forwarding `--start`/`--view`. `crates/kiri/src/ui/linux_activation.rs` claims a session D-Bus name, forwards launch options and Wayland activation tokens to the running owner, and `crates/kiri/src/ui/gtk.rs` replays acknowledged flags across fontconfig watchdog restarts)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/ui/linux_activation.rs::second_launch_forwards_options_to_the_one_window_and_release_hands_over`, `crates/kiri/src/ui/linux_activation.rs::live_owner_that_refuses_a_launch_keeps_the_one_window`, `crates/kiri/src/ui/gtk.rs::fontconfig_replacement_replays_acknowledged_launch_flags`

### #1492 UI: show the What's new card only when What's new is clicked (unreleased)
- Fixes: no issue (Settings -> About rendered the full inline `.updnotes` release-notes card by default whenever an update was available. Removing the inline card keeps About compact and opens release notes only via the `What's new` action)
- Caused: none known
- Caused by: -
- Check: `tests/ui/about-whats-new.js`

### #1489 Engine: protect streamed guest unpacks from concurrent `prune_layers` (unreleased)
- Fixes: #1480 (concurrent `docker pull` operations raced `prune_layers` against unpinned streamed guest unpacks and duplicate same-digest streams, and guest `layers::retain` swept active `.tmp-*` unpack directories owned by live copy children. `StreamUnpackGuard`, `Engine::pinned_layers` before transfer, `InflightStreamDigest` dedup, `vm.has_layer` re-confirm before eviction, and live-PID `.tmp-*` checks close these races)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/engine.rs::stream_unpack_guard_defers_prune_and_deduplicates_inflight_digests`, `crates/kiri-init/src/linux/layers.rs::retain_preserves_live_tmp_dir_and_sweeps_dead_tmp_dir`

### #1346 Linux: a container's Files tab lists, previews and saves its files through the engine (unreleased)
- Fixes: #1346 (on a Linux host the window's Files tab (`list`, `read_text`, `download` in `crates/kiri/src/ui/detail.rs`) read `~/Kiri/<container>/<path>`, which only the Mac's Finder mount (`daemon::nfs`) makes, so it failed with ENOENT for every container and "Show in Finder" opened a folder that isn't there. On Linux, `crates/kiri/src/ui/containerfiles.rs` now does what kiri-win does: a folder is listed with `stat` in the running container, and a file is streamed from `GET /containers/{id}/archive` (so a stopped container's too), following links inside the container, reading past PAX and GNU long-name headers, previewing no more than 256 KiB and saving to `~/Downloads` under a free name without holding the file in memory; the page shows Save to Downloads in place of Show in Finder there)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/ui/detail.rs::live_linux_files_tab` (`tests/linux-files.sh`), `crates/kiri/src/ui/containerfiles.rs::a_listing_reads_every_kind_of_name_and_sorts_folders_first`, `crates/kiri/src/ui/containerfiles.rs::long_names_and_links_are_read_past`, `crates/kiri/src/ui/containerfiles.rs::paths_and_links_stay_in_the_container`

### Security: `kiri import` keeps a network's isolation (unreleased)
- Fixes: no issue (GHSA-56m4-wq85-255j, reported privately. Import made each of a container's networks by name alone and ignored the result, so an `--internal` network, or one with ICC or masquerading off, arrived as an ordinary bridge and the container reached the internet once started. A network of that name Kiri already had was used whatever it allowed. Import now makes the network as it is on the source (internal, driver options, labels, IPv6, attachable), fails the container's import when it can't, and refuses a network Kiri has that is less closed than the source's.)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/import.rs::an_imported_network_keeps_its_isolation`, `crates/kiri/src/import.rs::an_existing_open_network_is_not_used_for_a_closed_one`

### #1471 Windows: detect a Docker Desktop installed for one user (unreleased)
- Fixes: no issue (Kiri only looked for `Docker Desktop.exe` under `%ProgramFiles%`. With a per-user install in `%LOCALAPPDATA%\Programs\DockerDesktop`, `repair_windows_config` took the `desktop-linux` context for a dangling one and switched `currentContext` to `kiri` while Docker Desktop was running. `engine_at_path` did not know that folder either, so Kiri kept `docker_engine` and the backend of Docker Desktop crashed at startup)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/dockerctx.rs::docker_desktop_is_found_for_all_users_or_one`, `crates/kiri-win/src/serve.rs::engine_detection_requires_program_files_and_trusted_owner`

### #1460 WSL: stop `kiri doctor` sending docker to Windows' named-pipe context (unreleased)
- Fixes: #1459 (inside a WSL engine distro, `kiri doctor` suggested `docker context use kiri` even when `kiri` pointed to Windows' named-pipe endpoint that Linux `docker` cannot dial)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/doctor.rs::wsl_docker_is_not_sent_to_the_windows_named_pipe_context`

### #1438 k8s: make `kiri-k8s` mounts recursively shared across restarts (unreleased)
- Fixes: #1420 (`kiri-k8s` mounted `/`, `/sys`, `/run`, and `/var/run` privately after restarts so Cilium failed with `/sys/fs/bpf is mounted on /sys but it is not a shared mount`. Applying recursive shared propagation inside the container's private mount namespace restores shared mounts without leaking to the host)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-init/src/linux/container.rs::rootfs_rshared_makes_sys_and_run_shared_without_leaking_to_host`, `k8s-rootfs-rshared`

### #1473 Import: keep a container's swap limit and oom-score-adj (unreleased)
- Fixes: no issue (`create_body_for` did not copy `MemorySwap` and `OomScoreAdj`, which the engine supports)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/import.rs::keeps_the_swap_limit_and_oom_score`

### #1380 UI: keep empty-state command chips from running into each other (unreleased)
- Fixes: no issue (an empty list's command chips were taller than the 16.8 px text line, so wrapped lines collided vertically)
- Caused: none known
- Caused by: -
- Check: `tests/ui/empty-chips.js`

### #1491 Engine: break `DaemonBridge` `Arc<Engine>` cycle on drop and stabilize `keeperlink` test (unreleased)
- Fixes: no issue (`DaemonBridge` held a strong `Arc<Engine>` while `Engine` owned the plugin manager, so dropped test engines leaked their threads until macOS CI hit thread-limit `WouldBlock`, and `keeperlink`'s late-reply test relied on fixed sleeps)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/engine.rs::a_dropped_engine_is_freed`

### #1462 Guest: fail an exec whose working directory is missing instead of creating it (unreleased)
- Fixes: #1461 (`docker exec -w` with a missing directory created it as root and ran the command instead of failing with `ENOENT`)
- Caused: none known
- Caused by: -
- Check: `exec-workdir-missing-fails`, `exec-workdir-missing-not-made`

### #1476 Engine: the boot layer inventory no longer walks every layer file each time (unreleased)
- Fixes: #1476 (on a Linux host / WSL, every boot asks the agent for `LayerInventory`, a 30 s fast call, and `layers::inventory` in `crates/kiri-init/src/linux/layers.rs` measured each layer's disk usage by walking all of its files. With 267 layers and about 300,000 files on a cold WSL disk that walk took close to 5 minutes, and one build layer holding a `.bun` cache and `node_modules` over 30 s alone, so after a VM loss every boot timed out (`guest agent timed out`, `the VM stopped unexpectedly` every 30 s) and no container could start, across Kiri and Windows restarts. A layer's measured size is now added to its `<hex>.done` marker as an `unpacked_bytes=` line (diff_id kept on the first line) and read from there afterwards. The inventory measures for at most 2 s, a deadline the walk inside one layer also checks, and reports what is left as 0, which the host's image store never takes over a known size; a forked `kiri-measure` child (the agent stays single-threaded) measures the rest at low priority, is reaped by `agent::reap` and stopped at shutdown. On that store the first boot took 4.5 s, the child measured all 269 layers in about 5 minutes, and the next boot took 200 ms. The marker is rewritten only while it is still there, through a temporary file made with `O_EXCL`, so a layer retired meanwhile keeps no marker and a link at the temporary name is never written through)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-init/src/linux/layers.rs::inventory_records_each_layer_size_in_its_marker_once`, `crates/kiri-init/src/linux/layers.rs::inventory_past_its_budget_reports_unmeasured_layers_as_zero`, `crates/kiri-init/src/linux/layers.rs::recording_a_size_neither_revives_a_marker_nor_follows_a_link`, `crates/kiri-init/src/linux/layers.rs::layers_left_unmeasured_are_measured_by_a_child`, `crates/kiri-init/src/linux/layers.rs::failed_or_non_dir_layer_walk_returns_none`

### #1449 follow-up: macOS: keep active bind-mount cache leases warm when unrelated roots retire or are deleted (unreleased)
- Fixes: no issue (#1449 follow-up; `kiri-watch` in `crates/kiri/src/daemon/watch.rs` sent `E\t/mnt/mac` on every `roots_changed`, and `is_local_volume()` returned `false` on `ENOENT` when an unrelated container's bind directory was deleted during its 3 s `KEEP_RECENT` window. Either path bumped `fc->epoch` globally, dropping warm metadata on other active bind mounts from 3-4 ms back to 26-50 ms and flaking back-to-back `bind-fast-cache` runs. `kiri-watch` now overlaps the replacement FSEvents stream before flushing and stopping the old one, skips `E\t/mnt/mac` when a live lease and continuous stream already cover all remaining roots, preserves confirmed local volume status across `ENOENT`/`ENOTDIR` while still revoking on remote mounts or `statfs` errors, shrinks `ACTIVE_ROOTS` before re-checking live containers on retirement, and serializes `L\t/mnt/mac` against `prepare_start`'s `E\t/mnt/mac` with `LEASE_LOCK` + `START_EXPIRE_SEQ` so a stale watcher snapshot cannot re-arm a revoked lease)
- Caused: none known
- Caused by: #1449 (`kiri-watch` expired `/mnt/mac` on every root-set change and treated `ENOENT` in `is_local_volume()` as a non-local mount)
- Check: `bind-watch-retire`, `crates/kiri/src/daemon/watch.rs::retiring_a_root_or_deleting_a_local_dir_keeps_active_lease_without_expire`

### #1373 Compose view resolves YAML aliases in `env_file` (unreleased)
- Fixes: #1373 (Kiri treated anchor and alias names as paths. Windows rejected the asterisk, and the Compose view could show secrets from files it missed. The preflight check, redaction and cache now use the same YAML scan. It resolves each alias where it appears and visits shared values once, including in drafts and local includes.)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/ui/compose.rs::an_env_file_alias_is_read_as_its_anchors_files`, `crates/kiri/src/ui/compose.rs::the_secrets_of_an_anchored_env_file_list_are_hidden`, `crates/kiri/src/ui/compose.rs::env_file_aliases_bind_at_use_and_find_nested_mappings`, `crates/kiri/src/ui/compose.rs::env_file_aliases_visit_shared_nodes_once`, `crates/kiri/src/ui/compose.rs::env_file_drafts_hide_both_readings_and_stamp_included_files`, `crates/kiri/src/ui/compose.rs::env_file_alias_in_a_draft_or_include_refuses_a_pipe_before_compose`

### #1454 Guest: allow at least 8,192 inotify instances and 1,048,576 watches per user in the Mac VM and Kiri's WSL distro (unreleased)
- Fixes: #1454 (the kernel default of 128 is shared by every container, and parallel .NET test hosts used it up. The default number of watches goes by the VM's memory, about 32,000 with 4 GB. A Linux host keeps its own limit.)
- Caused: none known
- Caused by: -
- Check: `inotify-instances`, `inotify-watches`, `crates/kiri-init/src/linux/sys.rs::raise_sysctl_min_raises_only_below_threshold`, `tests/kiri-start.sh`

### #1043 macOS: eliminate avoidable virtiofs FUSE requests and add FSEvents-backed bind-mount cache lease (unreleased)
- Fixes: #1043 (partially addresses #1441, which proposes replacing Apple's virtiofs with `kirifs` + `macfs` and stays open. macOS bind mounts repeatedly asked the host for metadata on writes, closes, directory changes and opens. Patch 0020 skips redundant capability, ACL, flush and stat requests while preserving dirty page writeback. It caches metadata for up to 15 seconds while FSEvents covers all local bind roots. New uncovered roots, unwatched mounts, remote volumes, or lost events revoke the lease. Symlinks and negative entries retain Apple's one-second timeout. Set `KIRI_NO_BIND_CACHE=1` to disable the extended lease. The guest keeps `LOOKUP_CREATE` revalidation from #1002 so an append after a host-side replacement writes to the new file.)
- Caused: retiring or deleting an unrelated bind root during its 3 s `KEEP_RECENT` window evicted warm metadata on active mounts and caused back-to-back `bind-fast-cache` flakes (fixed in #1449 follow-up)
- Caused by: #382, #415 (unconditional `fuse_do_getattr()` on warm `open()`/`opendir()` in patch 0009)
- Check: `bind-fast-cache`, `crates/kiri/src/daemon/watch.rs::lost_events_flag_triggers_epoch_invalidation`, `crates/kiri-init/src/linux/fsnotify.rs::pins_hold_a_roots_directories_but_not_symlinks_or_skipped_trees`, `guest/kernel/patches/0020-virtiofs-fast-bind-mounts.patch`

### #1443 Guest kernel: a `chown` or `chgrp` on a macOS bind mount outlives the VM (unreleased)
- Fixes: #1442 (Apple's virtiofs server accepts a chown without storing it; patches 0009 and 0015 kept the owner on the guest inode, in the VM's memory only. After a VM restart every chowned file was the caller's again: root saw `0:0`, a file chowned and `chmod 600` was readable by every user, and images that fix ownership at start (the postgres entrypoint's `find ! -user postgres -exec chown`, paperless-ngx, linuxserver.io images) chowned their whole bind-mounted tree on every boot. Patch 0019 also stores `uid:gid` in the Mac file's `trusted.kiri.owner` extended attribute (covering both `chown` and gid-only `chown(-1, gid)` / `chgrp`, symlink `lchown`, and cross-directory `mv`/`ln`), and marks the direct parent directory with a `+` suffix (`+` or `uid:gid+`) in the same attribute so un-chowned directories mark their non-directory children loaded during `LOOKUP`/`READDIRPLUS` with zero per-file `FUSE_GETXATTR` round-trips and intact RCU path walks. `trusted.*` needs `CAP_SYS_ADMIN` in the VM, strict parsing rejects malformed trailing values, `listxattr` hides the attribute in both size-query and listing passes, privileged `setxattr`/`removexattr` keeps the cached inode in sync, and volumes without extended attributes keep the owner in memory, as before)
- Caused: none known
- Caused by: #902 (patch 0009 kept the owner in guest memory only)
- Check: `bind-chown-kept-on-mac`, `bind-chown-owner-attr`, `bind-chown-after-evict`, `bind-chown-chmod`, `guest/kernel/patches/0019-virtiofs-chown-kept-on-the-mac.patch`

### #1444 Engine & guest: progress-aware `VmLink` timeouts, non-blocking `Msg::Kill`, crash diagnostics, and `--rm` cleanup on `Event::Lost` (unreleased)
- Fixes: #1444 (under heavy parallel load on Windows/WSL2, `VmLink` disconnected `kiri-init` silently after 30 s when `long_in_flight` dropped before a queued fast RPC's deadline, when `Exec` exceeded `FAST_CALL_TIMEOUT`, or when an active FIFO burst exceeded 30 s; `Msg::Kill` called blocking `wait_root()` inline on single-threaded `kiri-init`; `Event::Lost` left running `auto_remove` containers in state so attached `docker run --rm` hung forever on `wait?condition=removed`; and Linux/WSL2 logs misreported host-process `kiri-init` as an 8 GiB VM without recording the disconnect or agent exit reason. `VmLink` now tracks `last_progress_ms` on FIFO replies and exits, extends fast RPCs while `kiri-init` is actively draining work, treats `Exec` as `call_long`, records and logs the exact disconnect or `Vm::stop_reason` cause, `kiri-init` defers `Msg::Kill` during volume fills and logs daemon disconnects to stderr, Linux/WSL2 logs real host memory as `host agent ready` / `the host agent stopped unexpectedly`, and `Event::Lost` removes running `auto_remove` containers and wakes `wait(condition="removed")` with exit code 255)
- Caused: none known
- Caused by: #948, #1129 (`FAST_CALL_TIMEOUT` + `long_in_flight` still tore down the agent on active FIFO bursts and `long_in_flight` completion races without logging the reason)
- Check: `crates/kiri/src/daemon/vmlink.rs::fast_call_survives_long_call_drop_race_and_active_fifo_burst`, `crates/kiri/src/daemon/engine.rs::lost_vm_removes_auto_remove_containers_and_wakes_wait_removed`, `crates/kiri-init/src/linux/container.rs::kill_or_defer_does_not_block_while_filling_and_delivers_on_ready`, `crash-rm-unblocks`, `parallel-15-load`

### #1412 macOS: retire `host.docker.internal` relays on guest close against hung upstreams and cap sessions (unreleased)
- Fixes: #1412 (under sustained parallel `host.docker.internal` proxy traffic with hung upstreams and container churn on macOS 0.3.2, `relay_guest_target_with` in `crates/kiri/src/daemon/ports.rs` polled forever (`timeout_ms = -1`) once `g_eof` or `t_write_closed` fired while the host target never answered or closed, pinning threads and descriptors until `EMFILE` broke `docker exec`, `docker run`, and DNS; `serve_host_bound` and `serve_ssh_agent` had no `tcp_permit` cap, `dial_loopback` had no connect timeout, and guest `Relay::interest` in `crates/kiri-init/src/linux/relay.rs` registered zero-event pollfds that busy-spun on `POLLHUP`, had framed/UDP backpressure spin windows, and kept half-open relays alive after the host fully closed vsock. `relay_guest_target_with` now probes peer-read closure via zero-byte `send()` on `g_eof` / `t_write_closed` and bounds half-closed target idle waits by `TCP_STALL`; `serve_host_bound` and `serve_ssh_agent` enforce `tcp_permit`; `dial_loopback` bounds connects with `EGRESS_CONNECT`; and guest `Relay` omits zero-event pollfds, matches framed/UDP readiness to real buffer room, and polls half-closed peers with a bounded 250 ms recheck in `vm_relays_loop` and `agent::serve_loop`)
- Caused: none known
- Caused by: #1093 (PR #1093's #1077 fix introduced non-blocking `relay_guest_target_with` bounding target-EOF idle waits with `POST_TARGET_EOF_GRACE`, but left guest-EOF / target-write-closed waits against a silent target unbounded and ignored full peer closure on `guest_fd`)
- Check: `crates/kiri/src/daemon/ports.rs::guest_close_against_hung_upstream_retires_relay_promptly`, `crates/kiri-init/src/linux/relay.rs::relay_retires_on_host_full_close_and_never_polls_zero_events`

### #1410 Linux: prevent Ubuntu AppArmor profile stacking (`kiri-default//&unconfined`) on non-root containers (unreleased)
- Fixes: #1410 (on Linux hosts with `kernel.apparmor_restrict_unprivileged_unconfined=1` such as Ubuntu 26.04 LTS, `kiri-init` wrote `exec kiri-default` before dropping privileges via `setuid`, so `execve` converted the transition into the stacked label `kiri-default//&unconfined` and `kiri-default`'s literal `peer=kiri-default` rules denied intra-container `signal` and `ptrace` for non-root containers, crashing .NET and Go workloads. `kiri-init` now switches `kiri-default` immediately via `changeprofile` while still root for non-root users while keeping deferred `exec` for custom user profiles, and `crates/kiri/src/daemon/apparmor/kiri-default` also permits `peer=kiri-default//&unconfined` for `signal` and `ptrace`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-init/src/linux/apparmor.rs::non_root_kiri_default_switches_before_setuid_while_custom_profiles_stay_deferred`, `crates/kiri/src/daemon/apparmor.rs::the_profile_is_kiris_own_and_complete`

### #1369 macOS: bound daemon start-up store probe so a blocked data folder cannot hang launchd (unreleased)
- Addresses: #1369 (after updating to 0.3.2 on macOS, a LaunchAgent-started daemon hung indefinitely in `Store::read_index`'s `File::open` when the data folder was symlinked to an external APFS volume waiting on kernel/TCC access. `store_before_serving` in `crates/kiri/src/daemon/mod.rs` now records the candidate data folder before marker lookup and runs `Store::default_root`, `Store::open`, and a non-mutating read probe of `images.json` on a worker thread bounded by `STORE_OPEN_TIMEOUT` (15 s) via `wait_bounded`, falling back to `storage::serve_timed_out` which answers `GET /kiri/storage` without filesystem I/O and allows `POST /kiri/storage/retry` without requiring a custom-move marker while keeping mutating `Store::check()` unbounded after the probe succeeds; the LaunchAgent's own macOS TCC access to the external volume is unchanged, so #1369 stays open)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/mod.rs::wait_bounded_gives_up_on_a_stuck_call`, `crates/kiri/src/daemon/storage.rs::timed_out_unavailable_serves_status_without_fs_probe_and_allows_retry_without_marker`

### #1352 macOS: forward wildcard published TCP ports via bridge gateways in the VM (unreleased)
- Fixes: #1352 (in the macOS VM, `ports.rs` published wildcard `-p` bindings with `host_ip = 127.0.0.1` so only `--network host` loopback redirects were installed; bridged containers dialing `<bridge_gateway>:<host_port>` got `Connection refused`. `vm_published_ports` now preserves `[0, 0, 0, 0]` for wildcard bindings and `[127, 0, 0, 1]` for loopback-only bindings, `build_nat_batch` installs `iifname "kiri*"` prerouting DNAT (excluding `host.docker.internal`, `127.0.0.0/8`, and TCP/53 to preserve gateway embedded DNS, after `--internal` bypass and before egress redirects) plus `oifname "kiri*" ct status dnat` hairpin masquerade (and subnet-scoped hairpin masquerade on Linux hosts, including the `NO_MASQ4` iptables fallback), and `create_veth` enables bridge port hairpin mode)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-init/src/linux/netlink.rs::vm_wildcard_published_port_installs_bridge_dnat_and_hairpin_masq_while_loopback_stays_output_only`, `crates/kiri-init/src/linux/relay.rs::vm_bridge_gateway_published_port_reaches_container_from_peer_and_self_and_blocks_internal_and_loopback`

### #1319 macOS: grow the balloon only on a PSI stall that shows a real shortage (unreleased)
- Fixes: #1319 (on a 12 GiB macOS VM running a ~35-container Compose stack, PSI stall events every 30-60 s with 3.5-4.3 GiB MemAvailable each grew `KiriMemoryTarget` by `MEMORY_GROW`, jumped it back to the ceiling, and restarted `SHRINK_COOLDOWN`, so the working-set peak never decayed and the balloon never held more than 576 MiB; `Event::Pressure` in `crates/kiri/src/daemon/engine.rs` now grows only when the event's MemAvailable is under the balloon's headroom and the stall is not the balloon's own reclaim, since the `some 50ms/500ms` PSI trigger also fires on a container limit's reclaim or the shrink's own page-cache reclaim. Inside `SHRINK_SETTLE` (10 s) of a shrink step only a stall under `PRESSURE_CRITICAL_AVAIL` (256 MiB, or half the headroom when that is larger) or a full stall (`mem_stall > 0`) grows, so a guest near the OOM killer still gets memory before the 1 s stats loop next runs; `record_balloon_stats` records each shrink step in `last_shrink` as a monotonic `Instant`, which `settling_after_shrink` reads without a wall clock, and the VM's sleep and loss paths clear it)
- Caused: none known
- Caused by: #1148
- Check: `crates/kiri/src/daemon/engine.rs::pressure_grows_only_when_mem_available_is_under_headroom_and_not_right_after_shrink`, `crates/kiri/src/daemon/engine.rs::pressure_is_shortage_exempts_critical_shortages_from_the_shrink_settle`

### #482 macOS: lower minimum macOS version to 12.3 (Monterey) (unreleased)
- Fixes: #482 (app bundle and Mach-O deployment target required macOS 14+, and `rosetta_installed()` / debug `setInspectable:` lacked runtime guards for macOS 12; `.cargo/config.toml`, `xtask`, `kiri-vmm`, `ui/mac.rs`, and UI JS helpers now target macOS 12.3)
- Caused: none known
- Caused by: -
- Check: `xtask/src/main.rs::macos_bundle_targets_monterey_on_both_architectures`

### #1289 Engine: a tty exec that closes its standard streams before exiting ends with its own exit code, not SIGHUP (unreleased)
- Fixes: no issue (a `docker exec -t` whose process closed its stdin, stdout and stderr and went on running, as GNU coreutils' `close_stdout` does on the way out of `rm`, `cp` and the like, ended at once with exit code 129: `crates/kiri-init/src/linux/agent.rs` closed an exec's PTY master on the first `EIO` from it, before the process was reaped, so the kernel hung its terminal up and SIGHUP killed it. `keep_hung_tty` now keeps any unreaped TTY process's master for `TTY_HUP_WAIT`, exec or container init alike, and the reap before deciding runs for execs too, so one that has exited still closes at once with no wait)
- Caused: none known
- Caused by: #1022 (closed an exec's PTY on `EIO` at once to remove the 100 ms `TTY_HUP_WAIT` stall at the end of every TTY exec)
- Check: `exec-tty-closed-stdio-exit`, `crates/kiri-init/src/linux/agent.rs::tty_hup_pauses_only_unreaped_ttys`

### #1215 Engine: `docker info` reports the VM's memory while it sleeps, not 0 (unreleased)
- Fixes: no issue (`/info` read `MemTotal` only from an awake guest and reported 0 while the VM slept, before its first boot or after the idle sleep, so `docker info` said `Total Memory: 0B` and `minikube start --driver=docker` exited with `RSRC_DOCKER_MEMORY` ("only has 0MiB available"); it now reports the memory the VM boots with, or the host's on Linux)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/api.rs::docker_info_reports_memory_while_the_vm_sleeps`

### #1399 Engine: `docker start -ai` on an exited container delivers early stdin instead of hanging (unreleased)
- Fixes: #1399 (`docker start -ai` on a previously exited container opens `/attach` and starts streaming stdin before `POST /start` transitions the container back to `Running`; `Engine::input` rejected writes while `!c.live && c.status == Status::Exited` with `BrokenPipe`, dropping all piped stdin and leaving the restarted shell hanging forever (diagnosed by alimony on #1399). `Engine::attach` now records the container's exit generation `c.exits` and threads it into `input_for` / `close_stdin_for`, buffering early stdin (bounded to 8 MiB with Condvar backpressure so large streams like `stdin-200mb` drain smoothly) and EOF when `c.exits` matches the attach generation and returning `BrokenPipe` if that run exits; `Event::Exited`, VM loss, and `fail_start_code` clear any unconsumed early input and `early_close`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/engine.rs::attach_on_exited_container_buffers_early_stdin_and_rejects_stale_run`, `stdin-restart-exited`

### #1073 (follow-up) Guest kernel: hold cached dentry across `kiri_event` lookup so `fuse_notify_replaced` fires (unreleased)
- Fixes: #1073 (`kiri_drop_dentry` sets `DCACHE_OP_DELETE` via `fuse_invalidate_entry_cache` when `fc->delete_stale` is true on virtiofs; calling `dput(cached)` before `vfs_path_lookup` unhashed the dentry immediately because inotify pins the inode rather than the dentry, bypassing `fuse_dentry_revalidate` and preventing `fuse_notify_replaced` from raising `IN_ATTRIB`/`IN_DELETE_SELF` on single-file watches. Patch 0018 keeps `cached` referenced across `vfs_path_lookup` and releases it right after; `tests/bind-inotify-rename.sh` also switches BusyBox `inotifyd` from `a` (`IN_ACCESS`) to `e` (`IN_ATTRIB`) and terminates the old watcher on `DELETE_SELF` before re-watching)
- Caused: none known
- Caused by: #1349 (patch 0017 relied on `fuse_dentry_revalidate` running on the expired dentry during `kiri_event`, found by running `bind-inotify-rename` live against the rebuilt 6.18.58 arm64 kernel)
- Check: `bind-inotify-rename`, `guest/kernel/patches/0018-fsnotify-hold-cached-dentry-across-lookup.patch`

### #1073 Guest kernel: replacing a watched file on a macOS bind mount by rename notifies its inotify watch (unreleased)
- Fixes: #1073 (when an editor on the Mac saved by writing a temp file and renaming it over the target, `/proc/kiri-fsnotify` expired the old dentry and emitted `MODIFY`/`CLOSE_WRITE` only on the replacement inode, leaving single-file inotify watches stuck on the dead old inode forever. `fuse_notify_replaced()` now raises `IN_ATTRIB` and, for directories or `i_nlink <= 1`, `IN_DELETE_SELF` once per inode via `FUSE_I_REPLACED` on `caller_owner` mounts whenever `fuse_dentry_revalidate()` sees a different nodeid, stale inode, or `-ENOENT`, or `fuse_direntplus_link()` sees a replaced/stale entry during `READDIRPLUS`; clears `FUSE_I_REPLACED` on same-inode revalidation; deduplicates `FS_DELETE_SELF` in `kiri_deleted()`; unpins `FUSE_I_CHOWN_PINNED` from #1105 on replaced or Mac-deleted files and directories in both `fuse_notify_replaced()` and `kiri_drop_dentry()`; and invalidates the parent directory's cached readdir snapshot and attributes on host `C`/`D` events in `/proc/kiri-fsnotify`)
- Caused: `kiri_event` called `dput(cached)` before `vfs_path_lookup`, letting `DCACHE_OP_DELETE` unhash the expired dentry before `fuse_dentry_revalidate` could call `fuse_notify_replaced`, and `tests/bind-inotify-rename.sh` used BusyBox `inotifyd` letter `a` (`IN_ACCESS`) instead of `e` (`IN_ATTRIB`) (found by live macOS VM verification of `bind-inotify-rename` after #1349)
- Caused by: -
- Check: `bind-inotify-rename`, `crates/kiri/src/daemon/watch.rs::a_file_replaced_by_safe_write_rename_is_reported_even_at_same_size`, `guest/kernel/patches/0017-virtiofs-inotify-replaced-file.patch`

### #1339 Guest kernel: a virtiofs directory listing returns every entry that stays put exactly once while the directory changes (unreleased)
- Fixes: #1152 (a listing of a bind-mounted Mac directory returned every entry twice and, found while reproducing it, lost entries that never changed while other entries in the directory were created, renamed or removed. Apple's virtiofs server numbers entries per open handle: it accepts the offset it handed out last, or 0, and starts over on any other offset; offsets also shift as entries come and go. Patch 0009's shared per-inode directory cache was spliced from replies read by different handles at different times, and a handle whose cached position a create/unlink/rename invalidated resumed with an offset the server does not know (the cause was found by phamduchien on #1152). Patch 0016 has a handle take a snapshot of the directory on its first `getdents` and on every `rewinddir`: it reads all of it from the server in one go, each request resuming at the offset the last reply ended with, and serves `getdents` from that copy with cookies of its own, so a listing is one consistent view and `seekdir`/`telldir` work. A snapshot never changes, so the directory's inode keeps the latest one, reference counted and stamped with the directory's mtime and iversion, and the next listing of a directory that has not changed shares it instead of asking the server again. A create, unlink or rename in the directory drops it, as does the inode's eviction and a warm `opendir` whose GETATTR fails; a new mtime from that GETATTR leaves the stamp stale, so the next listing reads the directory again. A handle keeps its own reference for as long as it lists. The snapshot is freed in `fuse_file_put`, not `fuse_file_free`, which only the failed-open paths reach. A snapshot over 4 MiB is served to its handle but not kept on the inode, and a directory over 64 MiB of entries and names (about 2 million entries) is streamed from the server on its handle instead, without the exactly-once guarantee under concurrent change. Mid-snapshot `-ENOENT` is turned into `-EIO` so glibc/musl cannot treat a failed batch as an empty directory. The read of the whole directory runs under the directory's shared `i_rwsem`, so creates and unlinks in a very large directory wait for it. The first request of a listing is READDIRPLUS and now asks for up to a request's worth of entries, so more of their attributes are primed than before)
- Caused: none known
- Caused by: #382, #415 (patch 0009's `FOPEN_CACHE_DIR`)
- Check: `bind-readdir-churn`, `guest/kernel/patches/0016-virtiofs-readdir-snapshot.patch`

### #1160 Guest kernel: a `chown` on a macOS bind mount outlives the file's guest inode (unreleased)
- Fixes: #1105 (patch 0009 kept an explicit `chown` only on `struct fuse_inode`, which FUSE frees as soon as nothing references it: after `kiri_inject.c` dropped the file's dentry for a change the Mac reported, which `FSEvents` also sends for the container's own writes, or under memory pressure, the next lookup got a new node from Apple's server and so a new inode, owned by the caller: a file chowned and `chmod 600` became readable by other users; a chowned inode with `i_nlink > 0` now holds a reference of its own until its file is deleted in the VM or the share unmounts)
- Caused: none known
- Caused by: -
- Check: `bind-chown-after-evict`, `bind-chown-chmod`, `guest/kernel/patches/0015-virtiofs-chown-outlives-inode.patch`

### #1096 Guest kernel: READDIRPLUS for every readdir batch on virtiofs bind mounts (unreleased)
- Fixes: #1045 (macOS bind mounts: READDIRPLUS only for the first batch, so stat after readdir costs a LOOKUP per entry; when Apple's virtiofs server returns `-ENOENT` or `-ESTALE` on a `FUSE_READDIRPLUS` batch because a directory entry disappeared mid-batch, retries that batch as plain `FUSE_READDIR` so concurrent Mac churn does not yield empty listings)
- Caused: none known
- Caused by: -
- Check: `bind-readdirplus-every-batch`, `guest/kernel/patches/0014-virtiofs-readdirplus-every-batch.patch`

### #1101 Guest kernel: renamed, deleted or replaced folders on a macOS bind mount leave the container's view at once (unreleased)
- Fixes: #1044 (`/proc/kiri-fsnotify` dropped or expired the guest's cached name for a file the Mac changed but skipped directories, so a folder renamed, deleted or replaced on the Mac stayed visible under its old name until Apple's one-second cache timeout; the Mac's watcher also sent nothing when another folder took a folder's name)
- Caused: none known
- Caused by: -
- Check: `bind-dir-rename`, `crates/kiri/src/daemon/watch.rs::a_folder_replaced_by_another_is_deleted_and_created`, `guest/kernel/patches/0013-fsnotify-expire-host-changed-directories.patch`

### #1187 Guest kernel: overwriting a file on an exFAT bind mount no longer empties it and fails with ESTALE (unreleased)
- Fixes: #1185 (opening an existing file with `O_TRUNC` on a macOS bind mount of an exFAT volume truncated the file on `FUSE_OPEN(O_TRUNC)` and then failed with `ENOENT`/`ESTALE`; disables `FUSE_ATOMIC_O_TRUNC` on `caller_owner` mounts so the VFS truncates through the opened handle)
- Caused: none known
- Caused by: -
- Check: `bind-exfat-otrunc`, `guest/kernel/patches/0012-virtiofs-no-atomic-o-trunc.patch`

### #1325 Windows: close named pipe on bridge EOF when client keeps write side open (unreleased)
- Fixes: #1325 (byte-mode clients on `\\.\pipe\kiri` such as Node.js `net.connect` / Testcontainers hung waiting for EOF after `Connection: close` or `POST /exec/{id}/start` when the client kept its write side open, because `to_client` returned on `Reply::Eof` without cancelling the sibling `serve_shared` pipe reader and `Pipe::drop` called `DisconnectNamedPipe` even on normal close. Cancels the pipe reader with a `writer_done` atomic + bounded `read_within(100ms)` to close the edge-triggered `CancelIoEx` race, and restricts `DisconnectNamedPipe` in `Pipe::drop` to aborted handles so `CloseHandle` delivers all buffered bytes followed by clean EOF)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-win/src/serve.rs::eof_from_bridge_closes_pipe_when_client_keeps_write_open`

### #1317 Logs: pace 5,000-line log bursts, yield Win32 script drains, and isolate console layout (unreleased)
- Fixes: #1317 (streaming 5,000+ container log lines on Windows 11 froze the system and mouse pointer because `detail.rs` flushed every 400 frames with no minimum interval, no byte cap, and no adjacent same-stream coalescing, `kiri-win/src/app.rs::run_jobs` drained up to 512 / 8 MiB of `ExecuteScript` calls in a single `WM_RUN` message without yielding to Win32 input/paint, and `index.html` rendered 5,000 uncontained DOM nodes with per-node `drop.remove()` loops and unbounded single-line buffers. Adds a shared paced/byte-bounded `LogBatcher` (`50 ms` min interval, `128 KiB` max batch, `512 KiB` tail cap) across macOS, Linux, and Windows container and Kubernetes log streams, budgets `EvalQueue::drain_budget` to `8` items / `256 KiB` per `WM_RUN` slice, adds `contain: layout style paint` + `content-visibility: auto` on `.console` rows, splits oversized >8 KiB lines, and trims excess DOM rows in one `Range.deleteContents()` call)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/ui/lastlogs.rs::log_batcher_coalesces_caps_bytes_and_paces_5000_line_bursts`, `crates/kiri-win/src/ui_queue.rs::drain_budget_yields_between_streaming_slices_and_rearms_wake`, `tests/ui/logs-5000-lines.js`

### #1384 Proxy: add `kiri proxy` CLI, expose `proxy.json` path/diagnostics, and log startup proxy config (unreleased)
- Fixes: #1384 (on Linux systemd hosts such as `kiri-lite`, `kiri.service` runs with `HOME=/var/lib/kiri-daemon` so `proxy.json` lives at `/var/lib/kiri-daemon/.kiri/proxy.json` rather than `~/.kiri/proxy.json`, yet there was no `kiri proxy` CLI to inspect/configure/import it, `GET /kiri/proxy` omitted the config path and validation problems, `proxy.rs` silently ignored malformed files and UTF-8 BOMs, daemon startup logged nothing about active proxy settings, and pull failure hints only named the GUI `Settings -> Network`. Adds `kiri proxy [status|set|system|off|import|example]` across macOS, Linux, and Windows/WSL, validates `proxy.json` with BOM/size/FIFO guards and password-redacted error reporting, logs active proxy settings and path on daemon startup, notes when `~/.kiri/proxy.json` differs from the daemon path, and adds `(kiri proxy)` to pull failure hints)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/proxy.rs::proxy_json_validates_bom_problems_example_and_private_save`, `crates/kiri/src/proxy_cli.rs::human_output_redacts_passwords_and_notes_ignored_home_proxy_json`

### #1363 Windows: drop stream mutex guards before stopping paused logs and stats (unreleased)
- Fixes: #1363 (closing the Windows window to the tray while container logs, container stats, or Kubernetes pod logs were active deadlocked the UI thread in `WaitOnAddress`: `detail::pause_streams()` and `k8s::pause_logs()` held the temporary `MutexGuard` from `if let Some(...) = ACTIVE_*.lock()....take()` across `stop_*_inner(false)`, which immediately re-locked the same non-reentrant mutex on the same thread. Binds the taken value before `if let` in all three spots so each guard drops before stopping the stream)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-win/src/detail.rs::pause_streams_with_active_logs_and_stats_does_not_deadlock`, `crates/kiri-win/src/k8s.rs::pause_logs_with_active_pod_log_does_not_deadlock`

### #1344 UI: capture Tab and Shift+Tab in the container Terminal prompt (unreleased)
- Fixes: #1344 (pressing `Tab` or `Shift+Tab` inside the container detail Terminal tab's `#term-in` prompt moved focus out of the prompt to the search bar and other window controls because the keydown listener only intercepted `ArrowUp` and `ArrowDown`. Captures unmodified `Tab` / `Shift+Tab` with `preventDefault()` while letting `Escape` blur the prompt for keyboard navigation)
- Caused: none known
- Caused by: -
- Check: `tests/ui/detail-terminal-focus.js`
### #1135 Machines: keep an image user that already has the host uid (unreleased)
- Fixes: #1214 (`kiri machine create --image` renamed an image user with the host uid to the host user and moved its home into the homes folder, so a machine brought over from OrbStack lost its user and home; on Alpine it failed with "the user ... could not be added")
- Caused: none known
- Caused by: -
- Check: `machine-existing-user`, `crates/kiri/src/machine.rs::shell_user_runs_as_whoever_the_machine_has_with_its_home`

### #1348 follow-up: log unexpected `open_tree`/`move_mount` fallback errnos (unreleased)
- Fixes: #1348 follow-up (no issue; `clone_mount_tree` and `attach_mount_tree` discarded kernel `errno` when falling back to legacy path-based `mount(2)`, which could hide unexpected `open_tree`/`move_mount` failures on Linux hosts or LSMs. Preserves `errno` via `Result<_, i32>` and logs unexpected fallback errnos to `kiri-init` stderr while keeping expected fallbacks like `ENOSYS`/`EPERM`/`EOPNOTSUPP`/`ENOTDIR` silent)
- Caused: none known
- Caused by: #1348
- Check: `crates/kiri-init/src/linux/container.rs::mount_descriptor_fallback_classifies_expected_vs_unexpected_errnos`

### Security: read-only bind mounts are made read-only through their mount descriptor (unreleased)
- Fixes: no issue (a read-only bind mount previously mounted read-write and then re-looked up its target path to remount it read-only; if another container wrote to a shared parent volume and swapped the path between the two steps, the remount could hit a decoy mount while leaving the new bind mount writable. `apply_mount_labeled` now clones the mount tree via `open_tree(OPEN_TREE_CLONE | AT_RECURSIVE)`, marks it read-only via `mount_setattr(AT_EMPTY_PATH | AT_RECURSIVE)` before attaching with `move_mount`, falls back to descriptor-based remounting when `mount_setattr` is unavailable, and verifies `(dev, ino)` and read-only state in the pre-5.2 path fallback; `harden_cgroup_mounts_fd` also operates on the mount descriptor directly)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-init/src/linux/container.rs::the_mount_made_is_the_one_made_read_only_whatever_its_path_leads_to`, `crates/kiri-init/src/linux/container.rs::without_a_descriptor_a_path_that_leads_elsewhere_fails_the_start`, `crates/kiri-init/src/linux/container.rs::a_read_only_bind_makes_nested_submounts_read_only_recursively`

### Security: cap `docker load` and `docker import` archive streams against zip bombs (unreleased)
- Fixes: #1232 (classic `docker load` entries streamed to disk with no per-entry, cumulative-stream, or entry-count cap, and `docker import` decompressed gzip/zstd uploads into the store unbounded, allowing a small compressed zip bomb or multi-entry tar bomb to fill disk or exhaust memory. Adds per-entry header checks, cumulative declared-size checks, a `BoundedReader` capping total decompressed archive bytes at `MAX_IMAGE_UNPACK_BYTES` (64 GiB), a 16,384 entry-count cap in `crates/kiri-image/src/archive.rs`, and `copy_bounded` in `crates/kiri/src/daemon/api.rs` for `docker import`, cleaning up any partially ingested blobs and temp files on rejection)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-image/src/archive.rs::an_entry_larger_than_the_image_ceiling_is_refused`, `crates/kiri-image/src/archive.rs::load_refuses_multi_entry_cumulative_bomb_and_cleans_up`, `crates/kiri-image/src/archive.rs::load_refuses_gzip_zip_bomb_and_cleans_up`, `crates/kiri-image/src/archive.rs::load_refuses_entry_count_flood_and_cleans_up`, `crates/kiri/src/daemon/api.rs::copy_bounded_refuses_gzip_bomb_at_limit`

### #365 macOS bind mounts: allow sharing `/opt` and `/usr/local` (unreleased)
- Fixes: #365 (folders under `/opt` and `/usr/local` on macOS were outside `MAC_SHARES` and `mac_share_dirs()`, so bind-mounting them mapped to empty VM folders instead of the Mac's files. Adds `/opt` and `/usr/local` to `MAC_SHARES`, shares them in `mac_share_dirs()` when present on the Mac with `/usr/local` exposed under single-component share name `usr-local` so `/usr` itself is never shared, wires `mac_guest_path`/`mac_host_path` through bind translation and FSEvents watching, and allows `/mnt/mac/opt` and `/mnt/mac/usr-local` in `kiri-init`'s `check_vm_mount_source_for`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/guest.rs::the_share_is_the_macs_folders_not_the_disk`, `crates/kiri/src/daemon/api.rs::mac_shares_and_vm_paths`, `crates/kiri-init/src/linux/container.rs::vm_mount_source_guard_blocks_share_escapes_and_indirect_mac_mounts`

### #1176 follow-up macOS setup: keep SYSTEM_PLUGIN_DIRS to Docker CLI's own system dirs (unreleased)
- Fixes: #1309 (#1176 added `/opt/homebrew/lib/docker/cli-plugins`, `$HOMEBREW_PREFIX/lib/docker/cli-plugins`, and NixOS plugin directories to `SYSTEM_PLUGIN_DIRS` in `crates/kiri/src/setup.rs`, assuming the `docker` CLI searches them automatically; upstream `docker/cli` only searches `/usr/local/lib/docker/cli-plugins`, `/usr/local/libexec/docker/cli-plugins`, `/usr/lib/docker/cli-plugins`, `/usr/libexec/docker/cli-plugins`, `~/.docker/cli-plugins`, and `cliPluginsExtraDirs`, so upgrading from 0.3.0 to 0.3.1 or 0.3.2 on a Mac with an unconfigured Homebrew `docker-compose` binary removed Kiri's `cliPluginsExtraDirs` entry without symlinking `docker-compose` into `~/.docker/cli-plugins`, breaking `docker compose` and the Compose view with `unknown flag: --ansi`. Restricts `SYSTEM_PLUGIN_DIRS` in `crates/kiri/src/setup.rs` to those four standard directories and removes `system_plugin_dirs()`, while also running `setup_cli_plugins_in` in `relink_cli_plugins_in` when migrating Kiri Lite from a `cliPluginsExtraDirs`-only config)
- Caused: none known
- Caused by: #1176
- Check: `crates/kiri/src/setup.rs::unconfigured_homebrew_plugin_dir_does_not_suppress_kiri_plugin_link`

### #1013 follow-up Windows: an unsigned Kiri installs updates again (unreleased)
- Fixes: #1013 follow-up (no issue; #1013 made the Windows updater refuse every update when `kiri-win.exe` carries no Authenticode signature and was built without `KIRI_UPDATE_PUBLIC_KEY`, with `cannot verify update authenticity on an unsigned Kiri build`. The Windows release is unsigned and built without that key, so Kiri 0.3.0 and 0.3.1 could not update themselves at all. `download` and `verify_msi_trust` in `crates/kiri-win/src/update.rs` and the `-Update` step of `contrib/windows/kiri.ps1` now ask for a signature only when there is one to hold the update to: a signed `kiri-win.exe` still takes only an MSI signed by the same certificate, and a build with a feed key still requires the feed's Ed25519 signature. A build with neither installs on the HTTPS feed's SHA-256 and the MSI's own properties, as 0.2.2 did. Only a file with no signature at all counts as unsigned: a signature that is present but does not verify, on `kiri-win.exe` or on the MSI, is refused by both the app and the script)
- Caused: none known
- Caused by: #1013
- Check: `crates/kiri-win/src/update.rs::unsigned_build_without_a_feed_key_does_not_demand_a_signature`

### #1013 follow-up Networking: enforce `--internal` network isolation for published ports (unreleased)
- Fixes: #1013 follow-up (prevents containers attached solely to `--internal` networks from publishing host ports or bypassing isolation over macOS NAT/vsock relays, matching Docker Engine semantics: replaces raw `port_forward_target` checks with `resolve_forwarding_target` and `prospective_forwarding_network` in `crates/kiri/src/daemon/engine.rs` so `--internal` endpoints are skipped while open endpoints take priority; updates `start_on_vm`, `connect`, `disconnect`, and `set_ports` so `--internal`-only containers keep `HostConfig.PortBindings` without binding host listeners, connecting a non-internal network to a running `--internal` container publishes onto it with conflict rollback, and disconnecting the last non-internal network tears down host listeners instead of rebinding to an `--internal` IP; adds `Networks::internal_subnets` in `crates/kiri/src/daemon/network.rs` synced via `INTERNAL_SUBNETS` into `crates/kiri/src/daemon/ports.rs` as defence-in-depth across `start_checked`, `publish_nat`, `open_udp_session`, `open_framed_relay`, `dial_relay_target_with`, and `relay` so `--internal` targets never trip `NAT_DOWN_UNTIL`, emit the NAT-unreachable warning, or fall back to vsock; teaches `crates/kiri-win/src/ports.rs::is_port_affecting_request` to refresh Windows port forwards on `POST /networks/{id}/connect` and `/disconnect`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/network.rs::internal_subnets_tracks_only_internal_bridge_networks`, `crates/kiri/src/daemon/ports.rs::internal_endpoint_never_falls_back_to_vsock_or_trips_nat_warning`, `crates/kiri/src/daemon/ports.rs::check_open_endpoint_rejects_internal_subnets_and_allows_open_endpoints`, `crates/kiri/src/daemon/engine.rs::internal_only_endpoints_never_resolve_host_port_forwards`, `crates/kiri/src/daemon/engine.rs::internal_only_container_start_and_set_ports_skip_host_publishing`, `crates/kiri/src/daemon/engine.rs::connect_open_to_internal_container_publishes_and_rolls_back_on_conflict`, `crates/kiri/src/daemon/engine.rs::open_plus_internal_disconnect_tears_down_host_ports_and_does_not_rebind`, `crates/kiri/src/daemon/engine.rs::disconnect_open_rebinds_to_remaining_open_network_skipping_internal`, `crates/kiri/src/daemon/engine.rs::internal_primary_with_open_extra_routes_ports_only_to_open_and_survives_internal_disconnect`, `crates/kiri-win/src/ports.rs::detects_port_affecting_http_requests`, `internal-port-unpublished`, `open-disconnect-to-internal-unpublishes`

### #1273 Windows: lock verified helper scripts with `FILE_SHARE_READ` across UAC and tighten Microsoft signer check (unreleased)
- Fixes: no issue (`setup::verified` previously opened `kiri-admin.ps1` with default full sharing and closed the handle before `win::elevated_script` triggered UAC and launched elevated `powershell.exe`, allowing a medium-integrity process to modify or replace the script during UAC approval; adds `VerifiedScript` and `sha256_reader` in `crates/kiri-win/src/setup.rs` holding a `FILE_SHARE_READ`-only handle via `win::open_locked_read`, resolving the canonical path from the open handle via `GetFinalPathNameByHandleW`, hashing from that handle, and keeping it alive across `win::elevated_script(&VerifiedScript, ...)` in `setup::elevated`, `setup::tools`, `dns::install`, and `storage::compact_vhdx`; tightens `contrib/windows/kiri-admin.ps1` `-Wsl` signer validation to require `$sig.Status -eq 'Valid'` and an exact unquoted `O=Microsoft Corporation` RDN in `$sig.SignerCertificate.Subject` instead of `-notlike '*Microsoft*'`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-win/src/setup.rs::verified_script_locks_against_tampering_until_dropped`, `crates/kiri-win/src/setup.rs::verified_script_rejects_mismatch_missing_and_resolves_junctions`, `crates/kiri-win/src/setup.rs::final_path_normalizes_multibyte_drive_paths_and_preserves_volume_guid`, `crates/kiri-win/src/setup.rs::admin_script_checks_exact_microsoft_organization`

### #1272 UI: recover macOS and Linux WebViews when renderer process terminates (unreleased)
- Fixes: no issue (#1272; when macOS or Linux terminated an idle WebKit `WebContent` renderer process overnight or under memory pressure, `WKNavigationDelegate` in `crates/kiri/src/ui/mac.rs` and WebKitGTK `WebView` in `crates/kiri/src/ui/gtk.rs` had no termination handler, leaving the window blank and frozen until quit and relaunched; implements `webViewWebContentProcessDidTerminate:` on macOS `NavigationPolicy` and connects `web-process-terminated` on Linux WebKitGTK, adds shared wall-clock `ReloadGuard` (at most 3 reloads in 60 seconds with deferred reopen recovery via `NEEDS_RELOAD`), bounded `QUEUED` buffering (`queue_or_pass`), host stream cleanup via `page_gone()` including `k8s::stop_logs()` and `STORAGE_RO_SHOWN` reset, and single-use launch `view` consumption on initial `ready`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/ui/mod.rs::reload_guard_allows_three_reloads_per_window_and_recovers_after_expiry`, `crates/kiri/src/ui/mod.rs::reload_guard_recovers_if_clock_moves_backwards_and_resets_cleanly`, `crates/kiri/src/ui/mod.rs::begin_terminated_reload_manages_queue_and_needs_reload_across_cap`, `crates/kiri/src/ui/mod.rs::queue_or_pass_bounds_buffered_scripts_while_reloading`, `crates/kiri/src/ui/mac.rs::navigation_policy_registers_web_content_termination_delegate_method`, `crates/kiri/src/ui/gtk.rs::termination_reasons_reload_crashes_and_oom_but_not_explicit_api_stop`

### Seccomp: deny i386 `socketcall(SYS_SOCKETPAIR)` alongside `SYS_SOCKET` with `ENOSYS` (unreleased)
- Fixes: #1015 follow-up (#1147 follow-up; #1180 blocked `socketcall(SYS_SOCKET)` (`nr == 102`, `arg0 == 1`) with `ENOSYS`, leaving `socketcall(SYS_SOCKETPAIR)` (`arg0 == 8`) allowed even though its `args[0]` domain lives in userspace memory beyond classic BPF inspection; replaces `deny_socketcall_socket` with `deny_i386_socketcall_create` on the `AUDIT_ARCH_I386` path in both `seccomp::program()` and `seccomp::boundary()` so both `SYS_SOCKET` (1) and `SYS_SOCKETPAIR` (8) return `ENOSYS` while `SYS_CONNECT` and other non-creating subcalls stay allowed, drops `102` from the unrestricted pass list in `i386_compat_matches_every_native_rule_and_x32_stays_refused`, and extends the ELF32 `int 0x80` probe in `seccomp.rs` and `tests/e2e.sh`)
- Caused: none known
- Caused by: #1147, #1180
- Check: `crates/kiri-init/src/linux/seccomp.rs::i386_compat_matches_every_native_rule_and_x32_stays_refused`, `crates/kiri-init/src/linux/seccomp.rs::kernel_seccomp_executes_i386_elf_and_blocks_int80_escapes`, `seccomp-i386-default`, `seccomp-i386-unconfined`, `seccomp-i386-privileged`

### #1267 Share: add local HTTP Basic Auth password protection across proxy, CLI, UI, and Windows (unreleased)
- Fixes: no issue (adds password/passcode protection for Kiri Share enforced strictly in the local proxy before dialling the local service: adds `ShareAuth` with constant-time `ct_eq`, strict Base64 decoding, redacted `Debug`, `user:pass` and username-agnostic `passcode` matching, and live updates via `ShareAuthHandle`; blocks unauthenticated or malformed HTTP requests with `401 Unauthorized` + `WWW-Authenticate: Basic` and emits status-401 `Event::Request` entries without logging secrets; strips `Authorization` and forces `Connection: close` on regular HTTP streams while blocking post-body/keep-alive pipelined requests and allowing authenticated `101 Switching Protocols` WebSocket upgrades; adds `kiri share --auth` CLI parsing and banner indicator, UI `"Require password"` form/dialog/live toggle across `crates/kiri/src/ui/sharing.rs`, `crates/kiri/src/ui/mod.rs`, `crates/kiri-win/src/engine.rs`, and `crates/kiri/src/ui/index.html`, and translations across all 41 `crates/kiri/src/ui/lang/*.json` locale files)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/share.rs::auth_proxy_blocks_unauthenticated_before_dialing_local`, `crates/kiri/src/share.rs::auth_proxy_forwards_valid_request_strips_header_and_blocks_keepalive`, `crates/kiri/src/share.rs::auth_proxy_forwards_chunked_body_and_blocks_post_body_smuggling`, `crates/kiri/src/share.rs::auth_proxy_websocket_upgrade_and_rejected_upgrade_smuggling`, `crates/kiri/src/share.rs::auth_proxy_live_toggle_via_handle_resets_and_enforces`, `crates/kiri/src/share.rs::cli_parse_share_args_auth`, `crates/kiri/src/ui/sharing.rs::open_value_and_link_json_redact_secrets`, `crates/kiri-win/src/engine.rs::share_auth_commands_parse_from_page`, `tests/ui/share-auth.js`

### #1259 UI: rebalance Images table column widths for Repository and Tag (unreleased)
- Fixes: #1259 (`renderImages` and `fitColumns` in `crates/kiri/src/ui/index.html` previously applied the global `COL_MIN = 110` across all 7 Images columns, starving `Repository` and `Tag` while giving `ID`, `Size`, `Created`, `Pulled`, and `Actions`'s 24px fade gutter excess space and clipping the `ID` copy button; adds per-column `fit`/`min`/`max` bounds in `fitColumns()`, tightens `col-tight`/`col-tag`/`actions` padding in the Images table while keeping `.col-resize` handles on all data columns and preserving the 160px `.tag` cap, and adds `title`/clipping on active `pullRow` repository cells)
- Caused: none known
- Caused by: -
- Check: `tests/ui/images-columns.js`, `tests/ui/imagestag.js`, `tests/ui/digest.js`

### #1236 UI: keep the Compose removal spinner circular (unreleased)
- Fixes: no issue (#1236; `.btn.more.rolling` kept `gap: 7px` from `.btn` and `font-size: var(--fs)` from `.btn.sm` with `color: transparent` while `.btn:is(.ic, .more).rolling::after` lacked `flex: none` and `box-sizing: border-box`, so the ellipsis text and flex gap compressed the `::after` ring horizontally into an off-centre oval during Compose project removal and restart; collapses `.btn.more.rolling` text and gap with `font-size: 0em; gap: 0; color: transparent;` and sets `flex: none; box-sizing: border-box;` on `.btn:is(.ic, .more).rolling::after`)
- Caused: none known
- Caused by: -
- Check: `tests/ui/compose-as-containers.js`

### #1194 & #1130 follow-up Windows: support non-OEM Unicode `diskpart` paths, UTF-8 BOM `setup.json`, and Windows `kiri-image` tests (unreleased)
- Fixes: #1194 follow-up and #1130 follow-up (`contrib/windows/kiri-admin.ps1 -CompactVhdx -NoOptimizeVhd` and `crates/kiri-win/src/storage.rs::compact_vhdx_diskpart_direct` wrote `diskpart /s` scripts in `OEMCP`, turning non-OEM Unicode characters such as Japanese directory or file names into `?` and failing compaction on Windows 11 Home, because `diskpart /s` reads script contents in `OEMCP` and rejects UTF-16/UTF-8; aliases non-OEM paths through temporary ASCII NTFS directory junctions or hardlinks with `finally`/`Drop` cleanup; `crates/kiri-win/src/setup.rs::saved_from` and `crates/kiri/src/wsl.rs::distro_from_setup_json` now strip a leading UTF-8 BOM (`EF BB BF`) before `serde_json::from_slice`; gates Unix-only `kiri-image` `store.rs` tests with `#[cfg(unix)]`, implements Win32 `proc::alive` via `OpenProcess`, opens `finish_ingest_file_opts` writable before `sync_all()` and drops the handle before rename, skips unsupported directory `FlushFileBuffers` in `sync_blobs` on non-Unix, drains `Content-Length` in `serve_recording`, and isolates `the_scheme_cache_is_bounded_and_remembers_failures` from the shared global `SCHEMES` cache)
- Caused: none known
- Caused by: #1194
- Check: `crates/kiri-win/src/storage.rs::diskpart_unicode_alias_handles_non_oem_paths_and_cleans_up`, `crates/kiri-win/src/setup.rs::saved_from_accepts_leading_utf8_bom`

### #1217 Storage (Phase 3B.1-B): host-side single-copy layer store, boot reconciliation, and on-demand `PackLayer` (unreleased)
- Fixes: #1217 (partial; eliminates duplicate host compressed layer copies after durable guest unpack while keeping macOS sleeping pulls deferred and reconstructing blobs on demand via `PackLayer`: adds optional `diff_id` and `unpacked_bytes` to `Layer`, persists `<root>/guest-store-id`, updates `Store::check()` and `diffid.rs` to retain and verify unpacked images whose host layer blobs were evicted, adds `Store::mark_layers_unpacked`, `Store::evict_unpacked_blob` respecting `BLOB_LOCK` and `PINNED`, and `Store::reconcile_guest_layers_report`; wires boot `.store-id` + `LayerInventory` reconciliation before `retain_layers` in `Engine::vm_inner`, post-unpack eviction after `LayerPin` release and without waking a sleeping macOS VM on pull, shared evicted-layer pull deduplication in `LayerTee::has_unpacked`, asleep `unpacked_bytes` reporting in `system_df_with`, `404` vs `serve_tag` repacking in `mirror.rs`, and `PackLayer` + `goflate` + coherent `config.rootfs.diff_ids` handling across `archive::save`, `registry::push`, `buildports.rs`, `scan.rs`, `scan_cli.rs`, `ui`, and `run.rs`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-image/src/store.rs::single_copy_check_eviction_and_reconciliation_invariants`, `crates/kiri-image/src/diffid.rs::evicted_layers_resolve_and_verify_from_recorded_diff_id`, `crates/kiri-image/src/archive.rs::save_with_pack_round_trips_evicted_layer_and_rewrites_diff_ids_coherently`, `crates/kiri-image/src/archive.rs::load_zero_byte_placeholder_reuses_evicted_guest_layer`, `crates/kiri-image/src/registry.rs::push_with_pack_handles_evicted_layer_head_fast_path_and_404_repack`, `crates/kiri-image/src/registry.rs::shared_evicted_layer_is_not_redownloaded_during_pull`, `crates/kiri/src/daemon/vmlink.rs::seed_inventory_and_send_layer_warm_cache_and_report_unpacked_bytes`, `crates/kiri/src/daemon/engine.rs::asleep_pull_tee_deduplicates_evicted_layers_without_waking_vm`, `crates/kiri/src/daemon/engine.rs::boot_reconciliation_drops_unrecoverable_images_and_emits_untag_and_delete_events`, `crates/kiri/src/daemon/engine.rs::retained_layers_keeps_pinned_evicted_layer_after_image_removal`, `crates/kiri/src/daemon/engine.rs::staging_layers_are_not_marked_or_evicted_and_boot_inventory_seeds_durability`, `crates/kiri/src/daemon/ops.rs::system_df_asleep_prefers_unpacked_bytes_over_compressed_size`, `crates/kiri/src/daemon/mirror.rs::lookup_returns_404_for_evicted_pulled_blobs_and_repacks_local_images`, `crates/kiri/src/daemon/mirror.rs::lookup_repacks_multi_layer_evicted_and_invalidates_on_disk_eviction_with_engine_pin`, `crates/kiri/src/daemon/buildports.rs::evicted_layers_resolve_pack_via_engine_and_evict_after_pins_drop`, `crates/kiri/src/scan.rs::layout_and_scan_reconstruct_evicted_layer_and_preserve_layer_attribution`, `crates/kiri/src/run.rs::ensure_layers_does_not_trust_or_evict_uncommitted_staging_without_send_layer`, `start-restores-layer`

### #1246 Engine: fix Docker `--filter` parity across container list, networks, events, and image search (unreleased)
- Fixes: no issue (`GET /containers/json` rejected `before`, `since`, and `is-task` filters, accepted unknown `status` values and non-integer `exited` values instead of returning HTTP 400, and silently defaulted invalid inputs; `GET /networks` treated invalid `type` values such as `bogus` as `builtin` instead of returning HTTP 400; `GET /events` ignored `scope` and `daemon` filters and failed to match `attrs["name"]`, `Actor.ID`, or tag-stripped familiar image names for `image`; `GET /images/search` ignored `is-automated` and parsed non-numeric `stars` as `0` instead of returning HTTP 400. Aligns all four endpoints with Docker Engine 29 semantics without forcing `all=true` for `before`/`since`.)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/api.rs::ps_before_since_and_is_task_filters_follow_docker`, `crates/kiri/src/daemon/api.rs::ps_status_exited_and_network_type_filters_validate_values`, `crates/kiri/src/daemon/ops.rs::events_filter_matches_image_scope_and_daemon_like_docker`, `crates/kiri/src/daemon/ops.rs::search_filters_validate_stars_and_evaluate_is_automated`

### #1245 Engine: support `publish` and `expose` filters on `GET /containers/json` (unreleased)
- Fixes: no issue (`GET /containers/json` rejected `publish` and `expose` container filters as unknown filter keys; adds `PortFilter` supporting `<port>[/<proto>]` and `<start>-<end>[/<proto>]` with default `tcp` and case-insensitive `tcp`/`udp`/`sctp` plus upfront `400 Bad Request` validation, matches `publish` against active bound host ports (`c.forwards.bound`) so stopped and `--network host` containers do not match as in Docker, matches `expose` against `c.spec.exposed` and `c.spec.ports` container ports across running and `--all` containers, and preserves OR semantics within a key and AND semantics across filter keys)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/api.rs::ps_publish_and_expose_filters_match_like_docker`, `crates/kiri/src/daemon/api.rs::ps_publish_and_expose_invalid_filters_return_bad_request_400`

### #1217 Storage (Phase 3B.1-A): bump agent protocol to 15 with `.store-id`, `LayerInventory`, and `PACK_LAYER` (unreleased)
- Fixes: #1217 (foundational protocol and guest agent support for single-copy layer storage: bumps `kiri-proto::PROTOCOL` from `14` to `15`, extends `Hello` with `store_id`, adds `Msg::LayerInventoryQuery` / `Msg::LayerInventory` and `copy_op::PACK_LAYER`, persists `<DATA>/.store-id` atomically from `/dev/urandom` in `kiri-init`, scans committed `.done` layer inventory in `kiri-init`, implements symlink-confined chroot `pack_layer_job` streaming deterministic OCI tars via `kiri_proto::layertar` preserving whiteouts, opaque dirs, hardlinks, nanosecond PAX mtimes, and `security.*`/`user.*` xattrs while stripping `trusted.*`, and exposes `store_id()`, `layer_inventory()`, and `pack_layer()` on `VmLink`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-proto/src/lib.rs::hello_store_id_layer_inventory_and_pack_layer_protocol_15`, `crates/kiri-proto/src/layertar.rs::explicit_pax_mtime_record_preserves_subseconds`, `crates/kiri-init/src/linux/mod.rs::store_id_is_created_with_valid_32_hex_and_persists_across_restarts`, `crates/kiri-init/src/linux/layers.rs::inventory_returns_only_committed_done_layers_sorted_ignoring_staging`, `crates/kiri-init/src/linux/agent.rs::layer_inventory_query_encodes_only_done_layers_with_exact_diff_id`, `crates/kiri-init/src/linux/copy.rs::pack_layer_preserves_subsecond_pax_mtime_and_lexicographical_order`, `crates/kiri-init/src/linux/copy.rs::pack_layer_round_trip_untar_in_to_pack_layer_job_to_untar_in`, `crates/kiri/src/daemon/vmlink.rs::hello_store_id_parses_and_validates_format_and_protocol`, `crates/kiri/src/daemon/vmlink.rs::layer_inventory_parses_wire_entries_and_rejects_malformed_lines`, `crates/kiri/src/daemon/vmlink.rs::pack_layer_from_stream_transfers_chunks_and_surfaces_errors`

### #1217 Storage: bound `layer-tars/` cache with lock-safe LRU eviction and post-build cap (unreleased)
- Fixes: #1217 (Storage Phase 3A: unpacked layer tars in `layer-tars/` grew without limit across builds when referenced base images stayed pulled; adds `DEFAULT_LAYER_TAR_CAP_BYTES` (`1 GiB`) and `KIRI_LAYER_TAR_CACHE_MB` override (`0` evicts all unpinned tars), sets mtime via a monotonic `CLOCK_REALTIME` floor on both newly unpacked layer tars and `Store::layer_tar()` cache hits (avoiding Linux ext4 coarse jiffy mtime inversion while keeping `tar_stamps` valid), implements lock-safe `Store::evict_layer_tars` under `BLOB_LOCK` skipping `PINNED` entries, runs eviction after `Ports::drop` releases build pins, after `Store::layer_tar` creates a new tar exceeding the cap, and inside `Engine::prune_blobs()` / `storage::reclaim()`, and verifies transparent `diff_id`-checked regeneration from `blobs/sha256/`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-image/src/store.rs::layer_tar_lru_eviction_keeps_newest_and_pinned_and_regenerates_evicted`, `crates/kiri-image/src/store.rs::layer_tar_zero_sleep_evicts_hit_before_newly_created_on_coarse_tick`, `crates/kiri-image/src/store.rs::layer_tar_cap_zero_evicts_all_unpinned_while_sparing_pinned`, `crates/kiri-image/src/store.rs::concurrent_layer_tar_and_eviction_never_drops_pinned_tars`, `crates/kiri/src/daemon/buildports.rs::post_build_drop_evicts_oldest_layer_tars_and_next_build_regenerates_from_blob`, `crates/kiri/src/daemon/engine.rs::prune_blobs_evicts_layer_tars_over_cap_and_preserves_blobs`, `crates/kiri/src/daemon/storage.rs::reclaim_prunes_orphaned_blobs_on_both_wsl_and_native_linux`

### #1217 BuildKit GC, Storage UI visibility, stale download cleanup, and >2 GiB reclaim banner (unreleased)
- Fixes: #1217 (caps BuildKit's default cache calculation on macOS to `vm_disk_gb() << 30`, supports Docker `daemon.json` `builder.gc.defaultKeepStorage` when writing `[worker.oci]` BuildKit GC keys into `buildkitd.toml`, tracks `cache_limit` in `Registries` and refreshes idle/stopped builders when `cache_gb` changes, stops `builder::cache` from unpausing paused builders via `exec_create`, safely reclaims orphaned `buildx_buildkit_*_state` volumes in `builder::prune` without interrupting active builds, reuses `volume_sizes_snapshot` when `/kiri/disk-usage` runs while the VM is asleep, orders `/build/prune?all=1` before `/containers/prune` in UI `storage_prune`, excludes the builder volume from the UI `Volumes` slice while deduping BuildKit `du` vs volume size and counting Forge cache, shows build cache size in `builderPref()` and `storagePruneRow()`, adds a dismissible `>2 GiB` reclaim banner persisted in `localStorage` in Settings -> Storage, and cleans stale staged update and Windows setup installers on startup and setup completion)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/daemon_json.rs::builder_gc_default_keep_storage_is_parsed_and_preserved`, `crates/kiri/src/daemon/builder.rs::cache_cap_and_config`, `crates/kiri/src/daemon/builder.rs::paused_builder_is_not_unpaused_by_cache_poll_and_orphaned_volume_prunes_safely`, `crates/kiri/src/daemon/builder.rs::set_settings_triggers_refresh_only_when_cache_limit_changes_and_idle`, `crates/kiri/src/daemon/ops.rs::system_df_uses_cached_volume_sizes_only_without_wake`, `crates/kiri/src/ui/storage_prune.rs::storage_prune_runs_build_before_containers_and_images`, `crates/kiri/src/update.rs::clean_stale_removes_old_or_partial_stages_and_keeps_valid_newer_and_downloads`, `crates/kiri-win/src/update.rs::clean_stale_reclaims_old_or_partial_msis_even_with_locked_log_and_keeps_valid_newer`, `crates/kiri-win/src/setup.rs::clean_stale_downloads_deletes_only_when_setup_done_is_true`, `tests/ui/storage-usage.js`

### #1217 Storage: automatic idle `fstrim` on macOS and safe sparse VHDX guard and usage cache on Windows (unreleased)
- Fixes: #1217 (partial), #1194 follow-up (on macOS, deleting containers, layers, volumes, or build caches left `vm/data.img` sparse blocks un-trimmed until manual `Settings -> Storage -> Reclaim` or an hourly `kiri-trim` wake, while `kiri-trim` ran `FITRIM` unconditionally every hour even on idle VMs; adds `Engine::disk_dirty` set only on actual guest deletions, `storage::auto_reclaim_on_idle` invoked in `start_sleeper` before `sleep_if_idle()` via `awake_link()`, shared `RECLAIMING`, and bounded 30 s `TrimDisk` RPC without calling `hold_awake()`/`touch()` or blocking Stop/Quit/Move, and gates `kiri-init`'s `trim::run` on `bfree` increases; on Windows, removes the broken silent `wsl --manage --set-sparse true --allow-unsafe` call from `storage::reclaim()`, detects NTFS `FILE_ATTRIBUTE_SPARSE_FILE` via Win32 `GetFileAttributesW` to expose `vhdx_sparse` when true and skip offline `compact_vhdx` + UAC on sparse VHDX files, and persists `(in_use, capacity)` in `%LOCALAPPDATA%\Kiri\vhdx-usage` so stopped engines continue reporting `disk_host`, `disk_in_use`, `disk_limit`, and `reclaimable` accurately)
- Caused: none known
- Caused by: #1194
- Check: `crates/kiri/src/daemon/storage.rs::auto_reclaim_on_idle_respects_busy_errors_and_never_resets_idle_clock`, `crates/kiri/src/daemon/engine.rs::disk_dirty_tracks_actual_guest_deletions_and_ignores_noops`, `crates/kiri/src/daemon/builder.rs::prune_marks_disk_dirty_only_when_space_reclaimed_is_nonzero`, `crates/kiri/src/daemon/vmlink.rs::trim_disk_timeout_bounds_stalled_guest_without_waiting_for_long_timeout`, `crates/kiri-init/src/linux/trim.rs::should_trim_for_bfree_skips_unless_free_blocks_increased`, `crates/kiri-win/src/storage.rs::vhdx_usage_cache_round_trips_atomically_and_clears`, `crates/kiri-win/src/storage.rs::report_uses_cached_vhdx_usage_and_overhead_when_stopped_and_omits_false_vhdx_sparse`, `crates/kiri-win/src/storage.rs::sparse_vhdx_runs_fstrim_only_and_skips_compact_vhdx`

### #1216 Storage: prune orphaned host blobs, orphaned layer tars, and failed pull blobs safely across all sibling paths (unreleased)
- Fixes: #1216 (failed registry pulls via mirrors or missing-platform manifests could leave newly downloaded config/layer blobs orphaned on disk, and unreferenced host blobs in `blobs/sha256/`, orphaned `layer-tars/`, and stale exited-writer `tmp/` / `ingest/` files had no garbage-collection path on `docker rmi`, `docker image prune`, `docker builder prune` / `docker system prune`, container removal, `kiri storage reclaim`, Windows `Compact disk`, or daemon start; adds `Store::prune_unreferenced_blobs_with`, `Store::has_prune_candidates`, and `Engine::prune_blobs` with index-lock corrupt-backup checks, in-lock pin/container/`forge_epoch` guards, `kiri-forge` step-cache retention, failed `import` cleanup, and WSL/Linux/macOS reclaim parity preserving #1139)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-image/src/store.rs::prune_unreferenced_blobs_sweeps_orphans_keeps_referenced_pinned_and_skips_damaged_index`, `crates/kiri-image/src/registry.rs::failed_pull_cleans_up_partially_downloaded_blobs`, `crates/kiri/src/daemon/engine.rs::prune_blobs_keeps_containers_pins_forge_cache_and_skips_damaged_lists`, `crates/kiri/src/daemon/ops.rs::image_prune_sweeps_orphaned_blobs_without_touching_container_blobs`, `crates/kiri/src/daemon/storage.rs::reclaim_prunes_orphaned_blobs_on_both_wsl_and_native_linux`

### #1234 Windows: stop `kiri engine start` leaking pipe handles and self-heal `setup.json` NULs (unreleased)
- Fixes: #1182 follow-up and #1130 follow-up (`start_windows_engine` spawned `kiri-win.exe --background` via `std::process::Command::spawn()`, which passes `bInheritHandles = TRUE` without `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, leaking inheritable caller stdout/stderr pipes and redirected handles so PowerShell `2>&1`, `cmd.exe | findstr`, and process-capture callers hung until `kiri-win.exe` exited; additionally `wsl::distro()` read `setup.json` without stripping embedded UTF-16 NUL bytes and BOMs while `setup::saved_from()` stripped NULs in memory without proactively healing legacy NUL-contaminated `setup.json` files on disk)
- Caused: none known
- Caused by: #1182
- Check: `crates/kiri/src/wsl.rs::windows_detached_spawn_does_not_inherit_caller_pipes`, `crates/kiri/src/wsl.rs::distro_from_setup_json_strips_utf16_nuls_and_bom`, `crates/kiri-win/src/setup.rs::clean_distro_name_strips_utf16_nuls_and_heals_setup_json`

### #1233 Linux & tests: fix window feature build, add CI check, and deflake ext4 layer check (unreleased)
- Fixes: no issue (`main()` in `crates/kiri/src/main.rs` moved `raw_args` into `args` before `fontconfig::reexec_if_bypassed(&raw_args)` borrowed it under `#[cfg(all(target_os = "linux", feature = "window"))]`, breaking `cargo build -p kiri --features window` on Linux; adds a `Linux window build check` step in `.github/workflows/tests.yml`; also fixes `daemon::buildports::tests::what_a_view_keeps_of_a_pulled_layer_goes_with_it_and_is_checked` where an in-place same-size write within Linux ext4's ~4 ms mtime tick preserved `(size, mtime_ns, ctime_ns, ino)` so `Store::layer_tar` skipped re-hashing)
- Caused: none known
- Caused by: #1078 (added `fontconfig::reexec_if_bypassed(&raw_args)` in #1099 after #1039 moved `raw_args`)
- Check: `crates/kiri/src/daemon/buildports.rs::what_a_view_keeps_of_a_pulled_layer_goes_with_it_and_is_checked`

### #1210 Mac VM: add structured balloon diagnostics, status telemetry, and 6 GiB 15-container regression coverage (unreleased)
- Fixes: #1210 (on v0.3.0 before #1148 landed, a 6 GiB macOS VM with 15 idle containers and large sparse `Committed_AS` stayed pinned at the ceiling while nothing in `daemon.log`, `kiri engine status`, `/info`, or `kiri diag report` explained what target or reason the balloon controller held; adds change-driven and rate-limited `balloon target` daemon logs, `BalloonReason` classification covering `psi_stall`, `demand_growth`, `cooldown`, `ws_decay`, `deflation_lag`, `reclaim`, `live_usage`, `active_floor`, `idle_floor`, `memory_min`, `ceiling`, `memory_kill`, and `disabled`, exposes `KiriMemoryBalloon`, `KiriMemoryAvailable`, `KiriMemoryCommitted`, and `KiriMemoryReason` in `/info`, `kiri engine status`, and `kiri diag report`, and adds regression coverage for the 6 GiB 15-container workload alongside #988/#1083 OOM protection)
- Caused: none known
- Caused by: #918
- Check: `crates/kiri/src/daemon/engine.rs::fifteen_idle_containers_6gib_with_high_committed_as_and_zero_psi_shrinks_balloon`, `crates/kiri/src/daemon/engine.rs::balloon_oom_protection_invariants_hold_across_pressure_growth_and_floors`, `crates/kiri/src/daemon/engine.rs::balloon_diagnostic_logging_tracks_reasons_without_spam`, `crates/kiri/src/engine_cli.rs::status_report_includes_balloon_target_size_and_reason_when_awake`, `crates/kiri/src/diag/report.rs::report_includes_vm_memory_and_balloon_reason_when_awake`

### #1218 UI: a container's Logs tab no longer restyles every line for each new one (unreleased)
- Fixes: #1211 (with 5,000 lines in a container's Logs tab, each batch of new lines froze the window ~230 ms on Windows: `#content:has(> #dbody > :is(.term, .console)) > :not(#dbody)` made every appended line restyle the whole log; the rule now drops its `:has()` condition, as `flex-shrink` only applies while `#content` is a flex column)
- Caused: none known
- Caused by: #1022 (added the `:has()` rule to fit the detail Logs and Terminal tabs to the pane)
- Check: `tests/ui/logs-5000-lines.js`

### #1205 Windows: send control HTTP requests in one pipe message and reassemble split request lines while stopped (unreleased)
- Fixes: #1205 (`post_over_stream` and `get_json_over_stream` used `write!`, which emits multiple writes for formatted strings; on Windows message-mode named pipes each write arrives as a separate message, so `kiri-win`'s single `read_within` while stopped only saw `"POST "` and refused `kiri start` / `POST /kiri/wake` with HTTP 503; both clients now send one `write_all` message and `kiri-win` accumulates pipe messages up to `\r\n` before inspecting stopped-gate control requests)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/wsl.rs::windows_control_post_fits_in_one_pipe_message`, `crates/kiri/src/wsl.rs::windows_control_get_fits_in_one_pipe_message`, `crates/kiri-win/src/serve.rs::stopped_pipe_accepts_split_wake_and_stop_messages`

### #1192 Images: reject repository names like `my..app` that Docker refuses (unreleased)
- Fixes: no issue (`Reference::parse` accepted any combination of `.`, `_` and `-` between alphanumeric runs in a repository path component, allowing names such as `my..app`, `a._b`, `a___b` and `a-.b` that Docker's `distribution/reference` `pathComponent` grammar rejects as `invalid reference format`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-image/src/reference.rs::path_separators_follow_docker_grammar`

### #1193 Filters: refuse `dangling=yes` and other boolean values Docker refuses instead of pruning unused images (unreleased)
- Fixes: no issue (`Filters::bool` treated any value other than `true`/`1` as `false` instead of following Docker's `GetBoolOrDefault` rules, so `docker image prune -f --filter dangling=yes` or a typo like `dangling=ture` was read as `dangling=false` and deleted every unused tagged image, and volume list, network list and image search returned the opposite set instead of HTTP 400 `invalid filter '...'`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/ops.rs::image_prune_refuses_a_dangling_value_docker_refuses`, `crates/kiri/src/daemon/filters.rs::bool_filters_read_like_docker`

### #129 Clear a container's PID limit on update (unreleased)
- Fixes: the PID limit reset in #129 (`docker update --pids-limit=-1` left the earlier cap in `pids.max`)
- Caused: none known
- Caused by: -
- Check: `update-clear-pids-limit`

### #1201 macOS: Quit and Restart engine no longer wait 35 s for an engine the window started (unreleased)
- Fixes: #1201 (`update::stop_engine` decided the engine was still running with `kill(pid, 0)` alone; an engine the window started itself (`spawn_daemon`) is the window's child and is never waited for, so after it exited on SIGTERM it stayed a zombie that `kill(pid, 0)` still found: Quit waited SIGTERM's 30 s and SIGKILL's 5 s, then logged `engine did not stop on quit`, and `restart_engine` failed with `the engine (process N) did not stop`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/update.rs::an_engine_the_window_started_counts_as_stopped_once_it_exits`

### #1162 Builds: show live progress and history for `kiri-forge` builds (unreleased)
- Fixes: #1162 (`kiri build` / `kiri-forge` builds streamed progress only to the CLI and were omitted from the Builds view, which queried only `docker buildx history`; adds daemon-side live step, log, warning, and persisted `_index.json` history tracking with per-build log/step/warning caps, `0o700` history directory permissions on Unix, source-aware BuildKit/Forge merging and cache eviction, and UI live-progress/layers support)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/nativebuild.rs::forge_build_tracks_live_progress_steps_logs_warnings_and_persists_history`, `crates/kiri/src/daemon/nativebuild.rs::forge_unterminated_printf_cached_is_not_counted_as_cache_hit`, `crates/kiri/src/daemon/nativebuild.rs::forge_history_index_reads_summaries_without_step_logs_and_keeps_running_builds`, `crates/kiri/src/daemon/nativebuild.rs::forge_list_snapshot_keeps_build_completing_between_active_and_disk_reads`, `crates/kiri/src/daemon/nativebuild.rs::forge_history_index_file_cannot_collide_with_build_id_endpoints`, `crates/kiri/src/daemon/nativebuild.rs::forge_build_caps_total_logs_steps_and_warnings`, `crates/kiri/src/builds.rs::forge_and_buildkit_lists_merge_newest_first_and_validate_ids`, `crates/kiri/src/builds.rs::merge_keeps_buildx_builder_named_forge_separate_and_preserves_running_over_limit`, `crates/kiri/src/builds.rs::buildkit_detail_and_layers_emit_source_and_status_and_evict_cache`, `tests/ui/builds-running.js`

### #1194 Windows: elevate offline `ext4.vhdx` compaction via UAC and wait for `vmwp.exe` lock release (unreleased)
- Fixes: #1194 (`storage::compact_vhdx` ran `Optimize-VHD` and `diskpart.exe` via un-elevated `CreateProcessW`, failing with Win32 `ERROR_ELEVATION_REQUIRED` (`os error 740`) when `kiri-win.exe` ran under a standard desktop user token or when a second "Run as administrator" launch delegated via `WM_SHOW` to the non-elevated tray instance, ran compaction before `vmwp.exe` or sibling WSL 2 distros released `ext4.vhdx`, and decoded `diskpart.exe` OEM output as WSL UTF-16LE)
- Caused: non-OEM Unicode paths under `diskpart /s` (`kiri-admin.ps1 -CompactVhdx -NoOptimizeVhd` and `compact_vhdx_diskpart_direct`) lost non-OEM characters in `OEMCP`, resolved by temporary NTFS junction/hardlink aliasing
- Caused by: -
- Check: `crates/kiri-win/src/storage.rs::compact_script_and_admin_helper_validate_paths_and_fallback_order`, `crates/kiri-win/src/storage.rs::compact_uac_cancel_and_utf8_diskpart_errors_classify_cleanly`, `crates/kiri-win/src/storage.rs::vhdx_unlock_wait_retries_before_escalating_to_wsl_shutdown`

### #1198 Network & registries: add SOCKS5 proxy support and Docker Hub TLS reset guidance (unreleased)
- Fixes: no issue (macOS `scutil --proxy` ignored `SOCKSEnable`/`SOCKSProxy`/`SOCKSPort`, Windows `Internet Settings\ProxyServer` ignored `socks=` entries, `kiri-image` and Kiri's HTTP clients lacked pure-Rust RFC 1928 / RFC 1929 SOCKS5 `CONNECT` tunnelling and remote domain resolution, and Docker Hub TLS handshake resets or un-evaluated PAC scripts surfaced raw transport errors without `Settings -> Registries` or `Settings -> Network` guidance; diagnostic report `930d05`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-image/tests/socks5_proxy.rs::socks5_tunnels_tls_registry_with_auth_remote_dns_and_no_proxy_bypass`, `crates/kiri/src/daemon/proxy.rs::scutil_and_custom_urls_support_socks5_and_container_loopback_rewrite`, `crates/kiri-win/src/engine.rs::windows_proxy_parses_socks_and_relays_loopback_ports`, `crates/kiri/src/daemon/api.rs::failed_pulls_say_what_to_fix`

### #1175 UI: preserve per-container Terminal command history across page visits (unreleased)
- Fixes: #1175 (`openDetail()` reset `term.history` to `[]` and left `#term-in` un-cleared on the shared `termEl` element, so leaving a Compose service or standalone container page and reopening its Terminal tab lost all previously executed commands for `ArrowUp` and `ArrowDown`)
- Caused: none known
- Caused by: -
- Check: `tests/ui/terminal-history.js`

### #1168 macOS: attribute `/Library/LaunchDaemons/dev.kiri.docker-socket.plist` to Kiri via a signed root-owned helper and migrate legacy `/bin/sh` plists (unreleased)
- Fixes: #1168 (`/Library/LaunchDaemons/dev.kiri.docker-socket.plist` invoked `/bin/sh -c` without `AssociatedBundleIdentifiers`, so `backgroundtaskmanagementd` displayed it as `sh` under `Unknown Developer` in Login Items & Extensions, `docker_socket_script` skipped migrating legacy plists when `/var/run/docker.sock` already pointed to Kiri, and `kiri setup --uninstall` did not clean up `/Library/PrivilegedHelperTools/dev.kiri.docker-socket`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/setup.rs::docker_socket_plist_helper_migration_and_uninstall_preserve_security_and_attribution`, `crates/kiri/src/bin/kiri_docker_socket.rs::creates_symlink_only_when_path_is_absent_and_preserves_other_engines`

### #1190 Linux: enforce SELinux `container_t` + MCS confinement, `:z` / `:Z` bind relabelling, and `--security-opt label=...` (unreleased)
- Fixes: no issue (Linux hosts with SELinux active and `container-selinux` installed previously ran containers unconfined as `unconfined_service_t`, ignored `:z` and `:Z` bind-mount relabelling and `--security-opt label=...`, omitted `name=selinux` from `docker info` `SecurityOptions` and `ProcessLabel`/`MountLabel` from `docker inspect`, and did not recommend `container-selinux` in RPM packaging)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/selinux.rs::label_security_opts_validate_and_prevent_context_injection`, `crates/kiri/src/daemon/selinux.rs::start_classifies_absent_no_policy_no_permission_and_loaded`, `crates/kiri/src/daemon/api.rs::selinux_binds_relabel_modes_inspect_labels_and_security_opt_validation`, `crates/kiri-init/src/linux/selinux.rs::relabel_tree_labels_nested_files_and_never_follows_symlinks_outside`

### #260 Packaging & CLI: recommend GTK 3 and WebKitGTK 4.1 in Linux `.rpm` and `.deb` packages and report missing window libraries in `kiri ui` (unreleased)
- Fixes: #260 (the full `kiri` `.rpm` and `.deb` declared hard `Requires:` / `Depends:` on GTK 3 and WebKitGTK 4.1 instead of `Recommends:`, preventing `dnf install` on RHEL, Rocky Linux and AlmaLinux without EPEL and forcing GUI libraries onto headless `--no-install-recommends` servers, while `kiri ui` failed with raw `ld.so` output when those libraries were absent; related to #532)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/main.rs::missing_window_libs_parses_ld_trace_and_formats_guidance`

### #1183 Build SSH & tests: accept explicit-parameter PKCS#8 EC keys and isolate parallel 3-OS unit tests (unreleased)
- Fixes: no issue (macOS `/usr/bin/openssl` LibreSSL writes explicit RFC 3279 NIST curve parameters in `openssl genpkey -algorithm EC` PKCS#8 keys, which `ring` rejected with `x509: unsupported private key type` during `kiri build --ssh`; parallel multi-threaded unit runs could also collide on `compose::tests::tdir`, `fork()` fd inheritance in `kiri-init`, `ETXTBSY` in `tools::tests`, and non-AppArmor WSL 2 `apparmor_parser` stderr)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/sshfwd.rs::explicit_domain_and_redundant_curve_pkcs8_ec_keys_parse_and_sign`

### #1159 Keep the push scope when a blob HEAD requests pull (unreleased)
- Fixes: #1159 (a push cached a pull-only Bearer token and the registry refused the upload)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-image/src/registry.rs::a_pull_challenge_on_head_does_not_drop_the_push_scope`

### #1182 Windows: launch `kiri-win.exe --background` and wait for `\\.\pipe\kiri` on `kiri engine start` (unreleased)
- Fixes: #1182 (`kiri engine start` and `kiri start` on Windows ran a one-shot `wsl.exe ... kiri engine start` and exited 0 when `kiri-win.exe` was not running, leaving `\\.\pipe\kiri` absent and allowing WSL to auto-terminate the engine distro seconds later)
- Caused: #1234 (`start_windows_engine` spawned `kiri-win.exe --background` with `bInheritHandles = TRUE`, leaking caller stdout/stderr pipe handles so piped/captured callers hung until `kiri-win.exe` exited)
- Caused by: #983
- Check: `crates/kiri/src/wsl.rs::windows_engine_start_locates_kiri_win_and_classifies_wake_errors`

### #1082 Builder: raise `/grpc` concurrent `Solve` stream cap and pace rewritten `SolveRequest` HTTP/2 flow control (unreleased)
- Fixes: #1082 (`docker compose build` with 17 or more services on the built-in builder failed with `Unavailable: the connection is draining` because `POST /grpc` capped concurrent `Control/Solve` streams at 16 and terminated the HTTP/2 connection with `GOAWAY`, and sent rewritten multi-frame `SolveRequest` `DATA` frames without pacing against `buildkitd`'s HTTP/2 receive windows or absorbing pre-credited `WINDOW_UPDATE` increments)
- Caused: #1174 (`write_server_data_paced` waited indefinitely in `Condvar::wait` when `buildkitd` ended a stream early via `RST_STREAM`, `HEADERS+END_STREAM`, `DATA+END_STREAM`, or `GOAWAY`, resurrected a `65,535` stream window and wrote `DATA` onto already-reset streams when a sibling stream received `WINDOW_UPDATE`, triggering connection-level `GOAWAY(STREAM_CLOSED)`, and hung on client disconnect while flow-control windows were zero)
- Caused by: #899
- Check: `compose-parallel-23-grpc`, `crates/kiri/src/daemon/grpc.rs::proxy_grpc_handles_many_parallel_solve_and_status_streams_without_draining`

### #417 Resolve Windows Compose drive paths for bind mounts (unreleased)
- Fixes: #417 (with `COMPOSE_CONVERT_WINDOWS_PATHS=1`, a relative project bind or local `o=bind` volume converted to `/i/.../` resolved inside the WSL engine distro and appeared empty)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/binds.rs::windows_compose_resolves_converted_drive_mounts`

### #1177 Windows & WSL: refresh stale host IPs across Wi-Fi changes, guard `Hub::retire_if` and half-close `EOF` delivery, and fall back when Desktop is unmounted (unreleased)
- Fixes: post-merge regressions from #1109 (`load_persisted_windows_host_ips_from` marked `win-host-ips.json` as live `from_windows: true` at startup, `lookup_host_ip_in` appended probed addresses via `.extend()` instead of replacing stale ones, and `before_container_op` skipped syncing within 2 s, breaking `-p <new_wifi_ip>:port:cport` with `EADDRNOTAVAIL` and accepting stale Wi-Fi IPs), #1149 (`Hub::retire` retired the active bridge unconditionally on trailing `EMFILE` close frames from an already-replaced bridge and `try_send` could drop semantic client half-close `EOF` when `CTL_QUEUE` was full), and #1119 (`diag::save_report` failed when `FOLDERID_Desktop` returned `None` or an unmounted OneDrive folder instead of falling back to `%USERPROFILE%\Desktop`, `%USERPROFILE%`, and `temp_dir()`)
- Caused: none known
- Caused by: #1109, #1119, #1149
- Check: `crates/kiri/src/daemon/ports.rs::wifi_ip_change_replaces_stale_host_ips_without_spawning_ipconfig_on_wildcard_ports`, `crates/kiri-win/src/ports.rs::before_container_op_syncs_immediately_without_two_second_skip`, `crates/kiri-win/src/serve.rs::retire_if_ignores_trailing_exhaustion_from_replaced_bridge_and_delivers_eof_under_full_ctl_queue`, `crates/kiri-win/src/diag.rs::save_report_falls_back_when_shell_desktop_is_missing_or_unmounted`

### #1163 WSL & Linux: autoload `kvm_intel` or `kvm_amd` when `/dev/kvm` is missing (unreleased)
- Fixes: no issue (WSL 2 ships x86 KVM as loadable `kvm_intel`/`kvm_amd` modules without `udev` in `kiri-linux` or non-udev distros, leaving `/dev/kvm` absent for nested virtualisation and `--device /dev/kvm` containers until manually probed)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-init/src/linux/hostopts.rs::kvm_module_for_cpuinfo_and_kiri_start_autoload`

### #1174 Builder: wake paced `/grpc` writes on peer stream termination and client disconnect without poisoning sibling streams (unreleased)
- Fixes: no issue (when a multi-frame `SolveRequest` filled `buildkitd`'s `65,535` HTTP/2 window, `write_server_data_paced` deadlocked on `RST_STREAM`, early `HEADERS+END_STREAM` / `DATA+END_STREAM`, or `GOAWAY`, wrote `DATA` frames onto already-reset streams when a sibling `WINDOW_UPDATE` woke the condvar so `buildkitd` aborted all parallel Compose builds with `GOAWAY(STREAM_CLOSED)`, and stayed parked in `Condvar::wait` after client `Ctrl-C` disconnect)
- Caused: none known
- Caused by: #1153
- Check: `crates/kiri/src/daemon/grpc.rs::paced_solve_aborts_cleanly_on_rst_stream_early_trailers_and_goaway_without_poisoning_sibling_streams`, `crates/kiri/src/daemon/grpc.rs::paced_solve_exits_promptly_when_client_disconnects_with_zero_window`

### #1119 Save and reveal a diagnostics report on the Windows Desktop (unreleased)
- Fixes: #1050 (diagnostics report saving in `kiri-win` and `kiri diag report` guessed `%USERPROFILE%\Desktop` instead of resolving `FOLDERID_Desktop`, and `win::resolve` looked for `explorer.exe` under `System32` instead of the Windows directory)
- Caused: #1177 (`diag::save_report` required `FOLDERID_Desktop` to exist on disk without falling back when OneDrive Desktop was unmounted or running without a shell Desktop)
- Caused by: -
- Check: `crates/kiri-win/src/diag.rs::report_uses_the_shell_desktop`, `crates/kiri-win/src/diag.rs::save_report_writes_into_redirected_unicode_desktop`, `crates/kiri/src/wsl.rs::windows_cli_report_prefers_shell_desktop_over_profile_guess`, `crates/kiri-win/src/win.rs::explorer_resolves_to_the_installed_shell`

### #1142 Windows: direct WSL storage reclaim to Settings -> Storage -> Compact disk (unreleased)
- Fixes: #1139 (`kiri storage reclaim` reported native Linux success on WSL without shrinking the Windows disk)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/storage.rs::wsl_reclaim_requires_windows_ui_while_native_linux_succeeds`, `crates/kiri/src/daemon/storage.rs::http_api_and_cli_reclaim_surface_409_guidance_on_wsl_and_200_on_native_linux`

### #1178 Daemon: validate CPU limits, apply guest cgroup updates before saving state, and reject `--uts host` hostname conflicts (unreleased)
- Fixes: no issue (follow-up to #1120 and #1092: `limits_from` accepted out-of-range `CpuPeriod`, `CpuQuota`, and sub-`0.01` `NanoCpus` values while conflating `NanoCpus` with `CpuQuota`/`CpuPeriod` in `inspect` and accepting conflicting options; `Engine::update` overwrote `spec.limits` and wrote `containers.json` before applying live guest cgroup updates; `POST /containers/create` accepted explicit `Hostname`/`Domainname` alongside `UTSMode: "host"` instead of returning Docker's `400` conflict error, and `kiri import` forwarded Docker's synthetic `Config.Hostname` on `UTSMode: "host"` containers)
- Caused: none known
- Caused by: #1092, #1120
- Check: `crates/kiri/src/daemon/api.rs::cpu_limits_validate_bounds_reject_conflicts_and_match_docker_inspect`, `crates/kiri/src/daemon/engine.rs::failed_guest_update_preserves_container_limits_and_persisted_state`, `crates/kiri/src/daemon/api.rs::uts_host_rejects_hostname_and_domainname_while_allowing_empty`, `crates/kiri/src/import.rs::builds_the_create_body`

### #1134 Packaging: harden macOS Homebrew formula support and complete NixOS flake (unreleased)
- Fixes: no issue (macOS Homebrew formula installs via `$(brew --prefix)/bin/kiri` persisted versioned `Cellar/kiri/<version>` paths across `kiri setup`, wrote a duplicate `dev.kiri.daemon.plist` alongside `homebrew.mxcl.kiri.plist`, and allowed self-update into `Cellar`; Linux/NixOS lacked `kiri` vs `kiri-lite` flake split, `overlays.default`, `services.kiri.{enableDockerCli,users,socketGroup}`, NixOS `systemd.services.kiri.path`, and `/run/current-system/sw` tool/plugin lookups)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/update.rs::homebrew_formula_bundle_detection_normalization_and_self_update_guard`, `crates/kiri/src/setup.rs::homebrew_formula_bundle_normalizes_to_opt_across_upgrades_and_coexists_with_brew_services`, `crates/kiri/src/guest.rs::agent_binary_prefers_canonical_sibling_kiri_init_before_nixos_and_fhs_paths`, `crates/kiri/tests/nix_flake.rs::flake_nix_exports_packages_overlay_module_options_and_matches_kiri_service`

### #1143 Layers & daemon: include the OS error when tar unpacking fails and guide recovery when the VM disk is full (unreleased)
- Fixes: #1143 (`tar::Entry::unpack_in` places the underlying `io::Error` such as `No space left on device (os error 28)` in `Error::source()` behind `"failed to unpack \`...\`"`, which `{e}` and `e.to_string()` omitted across guest layer unpacking, `COPY_PORT` streaming unpacks, and daemon `Error::Io` responses, hiding full-disk failures and lacking VM/WSL disk recovery guidance)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-proto/src/lib.rs::fmt_err_chain_preserves_nested_os_errors_without_duplicates`, `crates/kiri-init/src/linux/layers.rs::layer_unpack_surfaces_enospc_os_cause_and_cleans_staging`, `crates/kiri/src/daemon/rofs.rs::nospace_guidance_preserves_os_error_and_ignores_container_tmpfs`

### #1154 Linux: allow Kiri's build image mirror through `INPUT` drop firewalls and track settled bridge gateways (unreleased)
- Fixes: #1069 (`kiri compose up --build` and BuildKit builds on Linux hosts with `ufw` or `INPUT` `DROP`/`REJECT` rules stalled 30 s per mirror dial, taking ~121 s on metadata fetches and ~30-63 s per layer wave because `INPUT` allowed only UDP/TCP 53 from `kiri+` while dropping Kiri's host image mirror TCP port `47391`, and `mirror::upload_endpoint` did not bind or mark stale a bridge gateway settled after startup)
- Caused: none known
- Caused by: #705
- Check: `fwdrop-ufw-build-mirror`, `crates/kiri-init/src/linux/firewall.rs::input_drop_allows_dns_and_ipv4_build_mirror_port_and_tracks_port_changes`, `crates/kiri-init/src/linux/firewall.rs::wsl_nft_docker_user_and_input_drop_forwarding_without_iptables_binary`, `crates/kiri/src/daemon/mirror.rs::upload_endpoint_follows_settled_bridge_gateway_and_serves_current_engine`

### #1176 Setup, services & DNS: stamp copied Windows CLI plugins, watch live Docker Desktop plugins, guard Homebrew LaunchAgent and WSL socket toggles, and answer `NXDOMAIN` on DoH `Supplemental` misses (unreleased)
- Fixes: #1150 follow-up (cross-volume `Copy-Item` in `setup-tools.ps1` and `kiri.ps1` omitted `.kiri-cli-plugins.json` and `repair_windows_config` had no SHA-256 content fallback, misclassifying Kiri's own copied plugins as foreign; installing or uninstalling Docker Desktop while `kiri-win` ran did not re-heal `~/.docker/cli-plugins`), #1054 follow-up (`setup.rs` `SYSTEM_PLUGIN_DIRS` omitted Apple Silicon Homebrew `/opt/homebrew/lib/docker/cli-plugins` and NixOS system plugin paths), #1134 follow-up (`set_start_at_login` fell back to creating a duplicate `dev.kiri.daemon.plist` when `brew services` was active without `~/Library/LaunchAgents/homebrew.mxcl.kiri.plist` or without `<key>RunAtLoad</key>`), #1131 follow-up (`kiri.service` `ExecStartPost` and `maybe_link_docker_sock` recreated `/run/docker.sock` on restart after WSL socket integration was disabled on an engine distro), and #1145 follow-up (macOS `Supplemental` DoH/DoT domains with no UDP servers answered `SERVFAIL` instead of `NXDOMAIN` when `DNSServiceGetAddrInfo` completed cleanly with `NoSuchRecord`)
- Caused: #1309 (adding `/opt/homebrew/lib/docker/cli-plugins`, `$HOMEBREW_PREFIX/lib/docker/cli-plugins`, and NixOS plugin directories to `SYSTEM_PLUGIN_DIRS` in `crates/kiri/src/setup.rs` broke `docker compose` in 0.3.1 and 0.3.2 on Macs with an unconfigured Homebrew `docker-compose` binary; fixed in `#1176 follow-up`)
- Caused by: #1054, #1131, #1134, #1145, #1150
- Check: `crates/kiri/src/dockerctx.rs::unstamped_copied_cli_plugins_are_stamped_yield_to_desktop_and_keep_foreign_copies`, `crates/kiri-win/src/engine.rs::external_plugin_watcher_detects_docker_desktop_install_and_uninstall_transitions`, `crates/kiri/src/setup.rs::brew_services_login_toggle_never_create_duplicate_plist`, `crates/kiri-win/src/wslsync.rs::engine_distro_install_sh_and_wsl_integration_match_linux_host`, `crates/kiri/src/daemon/dns.rs::supplemental_doh_resolver_returns_nxdomain_and_nodata_without_udp_servers`

### #1132 macOS, guest & client: serialise `daemon.lock`, macOS read-only storage diagnostics, netlink `ENOBUFS` recovery, and idempotent stop (unreleased)
- Fixes: #768 follow-up (when Mac SSD low free space caused sparse `vm/data.img` block allocation to fail and remounted `/var/lib/kiri` read-only inside the VM, macOS showed Linux `dmesg`/`fsck` instructions instead of Mac low-disk and `kiri engine restart` guidance), #590 follow-up (`Response::error()` returned `""` on empty error bodies and UI container `stop` surfaced `404` on an already auto-removed `--rm` container), plus macOS split-brain second daemon startup race (`daemon.lock`, 30 s LaunchAgent wait, and single-flight update guards) and guest `Netlink` `ENOBUFS` (`os error 105`) under `k3s` and multi-bridge dumps
- Caused: none known
- Caused by: #590, #602, #768
- Check: `crates/kiri/src/daemon/mod.rs::exclusive_daemon_lock_prevents_second_daemon_from_stealing_socket`, `crates/kiri/src/update.rs::start_engine_waits_for_slow_launch_agent_and_held_daemon_lock`, `crates/kiri/src/update.rs::single_flight_guard_blocks_overlapping_update_and_releases_on_drop`, `crates/kiri/src/daemon/rofs.rs::macos_readonly_message_distinguishes_host_low_disk_and_ignores_container_ro_rootfs`, `crates/kiri-init/src/linux/netlink.rs::netlink_open_enlarges_rcvbuf_enables_cap_ack_and_retries_enobufs_dump`, `crates/kiri/src/client.rs::response_error_falls_back_to_http_status_when_message_or_body_is_empty`, `crates/kiri/src/ui/mod.rs::stop_treats_404_as_done_while_other_actions_keep_404_error`

### #1083 Mac VM: deflate `KiriMemoryTarget` to live usage plus headroom after startup spikes (unreleased)
- Fixes: #1083 (on macOS VMs running multi-service Compose stacks, `KiriMemoryTarget` stayed pinned at the memory ceiling indefinitely because unfaulted virtual `Committed_AS` added up to 4 GiB on top of `U_live + H(C)` and `ws_peak` grew above `ceiling - H(C)` during startup bursts)
- Caused: #1319 (PSI stall events with 3.5-4.3 GiB MemAvailable still grew the target by `MEMORY_GROW` and restarted `SHRINK_COOLDOWN` on every event, so `ws_peak` never decayed on a large idle stack; found from @Bigsy's `balloon target` logs)
- Caused by: #918
- Check: `crates/kiri/src/daemon/engine.rs::compose_stack_12gib_deflates_to_used_plus_headroom_and_regrows_on_spike`, `crates/kiri/src/daemon/engine.rs::sparse_committed_as_is_clamped_and_does_not_pin_ram`

### #1179 Builder & guest: restore Forge step hostnames and proxy env, raise netlink `SO_SNDBUF` with egress rollback, and fall back cleanly when `nft_masq` is missing (unreleased)
- Fixes: #1155 (on managed Ubuntu Linux sandboxes where `nft_masq` is unavailable and cannot be autoloaded, `install_nat` rejected `masq4_rule` with `ENOENT`, deleted `kiri0`, and failed every bridged container start), #1158 (on macOS with Cloudflare WARP or large VPN split-tunnel route tables, `Netlink::open` left `SO_SNDBUF` at `wmem_default` so batches of 325 or more IPv4 CIDRs failed with `EMSGSIZE`, `Netlink::request` left unread ACKs on error, and `set_egress_routes` kept failed routes in `EGRESS_ROUTES` so `kiri0` could not come up), plus #1039 `0.3.0` regressions where `Engine::step_run` hardcoded `extra_hosts: &[]` and omitted `proxy::container_env()` while `write_etc_files` skipped `extra_hosts` for `run_flags::STEP`
- Caused: none known
- Caused by: #1039, #1085, #1132
- Check: `crates/kiri/src/daemon/buildports.rs::step_hosts_and_proxy_env_preserve_explicit_overrides`, `crates/kiri-init/src/linux/container.rs::step_write_etc_files_includes_mapped_extra_hosts`, `crates/kiri-init/src/linux/netlink.rs::netlink_sndbuf_and_large_egress_batch_and_error_drain`, `crates/kiri-init/src/linux/net.rs::set_egress_routes_rolls_back_on_failed_refresh`, `crates/kiri-init/src/linux/net.rs::nft_masq_missing_falls_back_without_tearing_down_bridge`, `crates/kiri-init/src/linux/firewall.rs::nat_masq_changes_syncs_and_cleans_postrouting_idempotently`

### #1131 Windows & WSL: bring `install.sh` `kiri.service` to Linux package parity, support WSL integration in an existing user engine distro, and fix `start-stall-exec` `start_gate` race (unreleased)
- Fixes: #1125 (`contrib/wsl/install.sh` wrote a minimal `kiri.service` lacking `KIRI_SOCKET`, `KIRI_SOCKET_GROUP`, `RuntimeDirectory`, `/run/docker.sock` link hooks, and `LimitNPROC`/`LimitCORE`/`TasksMax=infinity`, printed `/var/lib/kiri-daemon/.kiri/run/docker.sock` instead of `/run/kiri/docker.sock`, had no opt-in Linux `docker`/Compose/`buildx` installer, and `parse_wsl_distros` hid an existing user WSL distro chosen to run the engine from Settings -> Resources -> WSL integration), #311 (`exec_create` with `--user` blocked on a shut `start_gate` during volume fill so a concurrent `docker pause` froze the container before `exec_start` and failed the TCP upgrade with `409`)
- Caused: none known
- Caused by: #1122
- Check: `crates/kiri-win/src/wslsync.rs::engine_distro_install_sh_and_wsl_integration_match_linux_host`, `crates/kiri/src/tools.rs::linux_cli_installer_verifies_pins_replaces_stubs_and_preserves_external_docker`, `tests/ui/wsl-integration.js`, `crates/kiri/src/daemon/engine.rs::exec_during_shut_start_gate_skips_early_user_read_and_waits_out_concurrent_pause`

### #1147 Seccomp: dispatch `AUDIT_ARCH_I386` to i386 syscall rules on x86-64 (unreleased)
- Fixes: #1015 (on x86-64 Linux and WSL 2, `kiri-init`'s built-in seccomp filter and host `boundary()` rejected `AUDIT_ARCH_I386` with `EPERM`, causing every dynamic and static 32-bit process, including Android/redroid services under `seccomp=unconfined` and `--privileged`, to crash with `SIGSEGV`)
- Caused: none known
- Caused by: -
- Check: `seccomp-i386-default`, `seccomp-i386-unconfined`, `seccomp-i386-privileged`, `crates/kiri-init/src/linux/seccomp.rs::i386_compat_matches_every_native_rule_and_x32_stays_refused`, `crates/kiri-init/src/linux/seccomp.rs::kernel_seccomp_executes_i386_elf_and_blocks_int80_escapes`

### #1149 Windows & WSL bridge: close half-closed Unix sockets, raise bridge `RLIMIT_NOFILE`, and recover cleanly on `kiri engine restart` (unreleased)
- Fixes: #1049 (`kiri-win` omitted `CLOSE` frames after half-closed pipe connections finished with `EOF` and `kiri bridge` kept `Conn` entries, writer threads, and connected client `UnixStream` descriptors open until hitting the 10,240 soft `RLIMIT_NOFILE` limit with `os error 24`, misreported bridge descriptor exhaustion as `"Kiri's engine did not start"`, and `kiri engine restart` on Windows neither fell through past a failed bridge pipe nor prevented an async stop from racing the subsequent wake)
- Caused: #1177 (trailing `EMFILE` close frames from a dying bridge called unconditional `hub.retire()` even after a replacement bridge had started, and `try_send` could drop semantic client half-close `EOF` under a full `CTL_QUEUE`)
- Caused by: -
- Check: `crates/kiri/src/bridge.rs::half_close_keepalive_errors_upgrades_and_aborts_leak_zero_fds_or_entries`, `crates/kiri-win/src/serve.rs::half_closed_completed_replies_send_close_and_exhausted_bridge_is_retired`, `crates/kiri-win/src/refuse.rs::bridge_exhaustion_is_reported_as_bridge_failure_not_engine_start_failure`, `crates/kiri/src/engine_cli.rs::recoverable_stop_pipe_errors_fall_through_while_moving_and_unsetup_abort`

### #1180 Guest & daemon: check target-user execute permissions and path commands before start, bound paused `exec_start` wait, close i386 `socketcall(SYS_SOCKET)` vsock bypass, and drain `.trash` on low disk space (unreleased)
- Fixes: #1121 follow-up (`container_child` checked `access(X_OK)` as `uid 0` and ignored slash-path commands so `0700 root:root` binaries run as a non-root user and missing/non-executable path commands passed `root_ready`, transitioned fresh containers out of `created`, and let `docker exec -d` succeed with HTTP `200` on missing commands), #311 follow-up (`Engine::exec_start` waited without a timeout on `changed.wait` if a container paused during `wait_for_start` stayed paused), #1015 follow-up (32-bit `socketcall(SYS_SOCKET)` on x86-64 hid the socket domain in userspace memory past `deny_vsock` until answered with `ENOSYS`), #1113 follow-up (`layers::receive` and `copy::layer_unpack` could hit a false `ENOSPC` while `kiri-trash` had not yet finished unlinking pending `.trash/reap-*` trees)
- Caused: none known
- Caused by: #1122, #1129, #1131, #1147
- Check: `run-path-missing-created`, `run-user-0700-126`, `exec-detach-missing-fails`, `crates/kiri-init/src/linux/container.rs::target_user_execute_permissions_and_path_commands_match_docker`, `crates/kiri/src/daemon/api.rs::exec_start_detached_returns_400_and_attached_streams_oci_refusal`, `crates/kiri/src/daemon/engine.rs::exec_pause_wait_times_out_cleanly_when_container_stays_paused`, `crates/kiri-init/src/linux/seccomp.rs::kernel_seccomp_executes_i386_elf_and_blocks_int80_escapes`, `crates/kiri-init/src/linux/rmtree.rs::drain_trash_for_space_skips_ample_disk_and_drains_when_low_or_forced`, `crates/kiri-init/src/linux/layers.rs::layer_unpack_drains_pending_trash_before_hitting_enospc`

### #1130 Windows: excluded-port backoff, fallible thread spawns, NUL-clean distro, and non-empty errors (unreleased)
- Fixes: no issue (Windows diagnostic reports: `ports.rs` retried `WSAEACCES` `10013` excluded ports every 3 s across every host interface without `winnat` guidance, bare `std::thread::spawn` panicked `kiri-win` under `ERROR_COMMITMENT_LIMIT` `1455`, legacy `setup.json` `"distro"` values with UTF-16 NUL bytes failed `wsl.exe` invocation, and `client::Response::error()` / `engine::expect_done` could surface empty errors or fail `stop` on vanished `--rm` containers as a follow-up to #590)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-win/src/ports.rs::excluded_port_errors_explain_winnat_and_collapse_interfaces`, `crates/kiri-win/src/ports.rs::failed_binds_back_off_deduplicate_logs_prune_and_log_recovery`, `crates/kiri-win/src/win.rs::spawn_helpers_run_named_threads_and_report_os_exhaustion_without_panicking`, `crates/kiri-win/src/setup.rs::clean_distro_name_strips_utf16_nuls_and_heals_setup_json`, `crates/kiri-win/src/client.rs::response_error_trims_and_falls_back_to_http_status_when_empty`, `crates/kiri-win/src/engine.rs::idempotent_stop_accepts_304_and_404_while_start_keeps_404_error`

### #1141 Keep the VM awake during container layer preparation and copy/commit/export streams (unreleased)
- Fixes: #1140 (the VM could sleep as idle while `POST /containers/create` unpacked image layers or while stopped-container `cp`, `export`, `commit`, `upper`, `pull`, `system df`, or disk-trim operations ran with zero running containers)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/engine.rs::create_keeps_the_vm_awake_until_layer_preparation_finishes`, `crates/kiri/src/daemon/engine.rs::sibling_copy_export_commit_and_upper_streams_keep_vm_awake_until_closed`

### #1129 Guest & daemon: stage large container, volume, and layer removals into `.trash` with bounded inline sweep and a background reaper (unreleased)
- Fixes: #1113 Windows 0.3.0: removing a volume or container with many files restarts the engine after 30 s and kills all running containers
- Caused: #1444 (`long_in_flight` dropped to 0 before queued fast RPCs completed and `Exec` stayed on `FAST_CALL_TIMEOUT`, silently disconnecting `kiri-init` under heavy parallel container load)
- Caused by: #948
- Check: `volume-rm-many-files-exec`, `crates/kiri-init/src/linux/rmtree.rs::async_trash_stages_atomically_closes_fds_reaps_0000_and_stops_cleanly`, `crates/kiri/src/daemon/vmlink.rs::long_call_stretches_concurrent_fast_exec_and_stats_deadlines`

### #1138 Windows setup: keep other engines' CLI plugins instead of overriding them through `cliPluginsExtraDirs` (unreleased)
- Fixes: #1138 (`repair_windows_config`, `setup-tools.ps1`, and `kiri.ps1` appended Kiri's `cli-plugins` directory to `cliPluginsExtraDirs` in `%USERPROFILE%\.docker\config.json` and re-added it on startup, putting Kiri's `docker-compose.exe` and `docker-buildx.exe` ahead of Docker Desktop's `C:\Program Files\Docker\cli-plugins` for every context including `desktop-linux`)
- Caused: none known
- Caused by: #984
- Check: `crates/kiri/src/dockerctx.rs::windows_cli_plugins_coexist_with_docker_desktop_and_preserve_manual_edits`, `crates/kiri/src/setup_win.rs::repairs_wiped_docker_config_and_dangling_desktop_linux_context`

### #1124 Mount only the requested subpath for volume-subpath mounts (unreleased)
- Fixes: #1123 (`VolumeOptions.Subpath` / `volume-subpath` was ignored and mounted the entire volume root, causing containers and Compose `volume: subpath:` services to expose the whole volume and hit directory loops when mounting a volume alongside its subfolder)
- Caused: none known
- Caused by: -
- Check: `volume-subpath-dir`, `volume-subpath-file`, `volume-subpath-nested-no-loop`, `volume-subpath-symlink-confined`, `volume-subpath-missing-fails`, `crates/kiri/src/daemon/api.rs::volume_subpath_validates_encodes_and_prevents_orphan_volumes`, `crates/kiri-init/src/linux/container.rs::volume_subpath_confines_symlinks_detects_files_and_rejects_missing`

### #1109 Skip `ipconfig.exe` probe on published port starts when `kiri-win` reported host IPs or WSL interop is off (unreleased)
- Fixes: no issue (starting a container with `-p` on Windows stalled for 10 s because WSL's NAT `eth0` address was absent from `kiri-win`'s host IP list, causing `is_windows_host_ip` to spawn `ipconfig.exe` inside Kiri's interop-disabled WSL distro where `/init` timed out after 10 s)
- Caused: #1177 (`load_persisted_windows_host_ips_from` loaded `win-host-ips.json` with `from_windows: true` and `lookup_host_ip_in` extended rather than replaced probed addresses, skipping `ipconfig.exe` and retaining stale host IPs across Wi-Fi changes)
- Caused by: #857
- Check: `crates/kiri/src/daemon/ports.rs::a_list_from_windows_answers_without_running_ipconfig`, `crates/kiri/src/daemon/ports.rs::persisted_windows_host_ips_round_trip_without_running_ipconfig`, `crates/kiri/src/daemon/ports.rs::ipconfig_runs_while_windows_has_sent_no_list`, `crates/kiri/src/daemon/ports.rs::wsl_interop_guard_skips_ipconfig_when_interop_is_disabled`

### #1122 Refuse container starts and execs whose user or command cannot be found (unreleased)
- Fixes: #1121 (`docker run` with an unknown user or a missing bare command on `$PATH` and `docker exec -u` with an unknown user or group started a process that wrote the reason to its stderr and exited 127 instead of refusing the request with Docker's API error)
- Caused: #1131 (`exec_create` waited on `start_gate` before reading `/etc/passwd`, delaying `POST /exec/{id}/start` during a volume fill until a concurrent `docker pause` froze the container and caused `start-stall-exec` in `e2e-linux` to receive `409` on TCP upgrade); `kiri-init` also waited up to 2 s for an exec's status when `docker pause` or `docker commit` froze its container at that moment, and served no other container meanwhile (unreleased)
- Caused by: -
- Check: `missing-start-error`, `missing-said-once`, `run-user-unknown`, `run-user-unknown-said-once`, `init-missing-127`, `exec-user-unknown`, `exec-user-unknown-exit`, `exec-user-unknown-said-once`, `exec-missing-127`, `crates/kiri-init/src/linux/container.rs::a_refused_start_is_the_reason_alone`, `crates/kiri-init/src/linux/container.rs::an_exec_status_pipe_says_why_it_was_refused`, `crates/kiri-init/src/linux/container.rs::a_command_on_no_path_directory_is_not_found`, `crates/kiri/src/daemon/engine.rs::an_exec_with_an_unknown_user_is_a_bad_request`, `crates/kiri/src/daemon/engine.rs::an_exec_user_is_looked_up_as_docker_looks`, `exec-frozen-no-stall`, `crates/kiri-init/src/linux/container.rs::an_exec_into_a_frozen_container_is_not_waited_for`

### #1120 Clear a container's CPU quota on update (unreleased)
- Fixes: the CPU quota reset in #129 (`docker update --cpu-quota=-1` left the previous quota in `cpu.max`)
- Caused: none known
- Caused by: -
- Check: `update-clear-cpu-quota`, `crates/kiri/src/daemon/api.rs::a_cpu_quota_can_be_removed_and_set_again`

### #1117 Enable Landlock in the macOS guest kernel (unreleased)
- Fixes: #1114 (`guest/kernel/kiri.config` omitted `CONFIG_SECURITY_LANDLOCK=y`, so unprivileged containers received `ENOSYS` when installing Landlock filesystem restrictions)
- Caused: none known
- Caused by: -
- Check: `landlock-default`

### #1108 Open Security advisory links with `xdg-open` and restored user environment on Linux (unreleased)
- Fixes: no issue (`scan::open_advisory` unconditionally spawned `/usr/bin/open`, which does not exist on Linux, and did not restore the user's `XDG_CACHE_HOME` when `kiri-window` ran under fontconfig cache isolation)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/scan.rs::an_advisory_opens_with_the_platforms_opener`

### #1116 Open a container's local address from its More menu (unreleased)
- Fixes: #1111 (the menu closed without sending the address to the host)
- Caused: none known
- Caused by: -
- Check: `tests/ui/container-menu-open.js`

### #1106 Protocol: drop undecodable frames of every fire-and-forget kind without replying (unreleased)
- Fixes: no issue (`kiri_proto::takes_no_reply` only recognised `DnsRename` and `SetEgressRoutes`, so a truncated or undecodable frame of any other fire-and-forget kind answered with `Msg::Error` and desynchronised the host `VmLink` reply FIFO as a follow-up to #948)
- Caused: none known
- Caused by: -
- Check: `crates/kiri-proto/src/lib.rs::every_fire_and_forget_frame_is_known_to_take_no_reply`, `crates/kiri-init/src/linux/agent.rs::undecodable_fire_and_forget_frames_are_dropped_while_ping_stays_in_lockstep`, `crates/kiri/src/daemon/vmlink.rs::truncated_fire_and_forget_frames_do_not_desynchronise_next_ping_call`

### #1098 Images, guest kernel & machines: legacy `RootFS` load, push gzip cache, loop write/MD5, and loop partition sync (unreleased)
- Fixes: #1064 (`docker load` rejected archives with legacy uppercase `"RootFS"` or omitted `"type"` and did not reuse verified local store layers on 0-byte placeholders), #1035 (`kiri-image` archive test fixture directory names contained `:` and failed on Windows), #1056 / #1094 (`guest/kernel/kiri.config` lacked `CONFIG_BLK_DEV_WRITE_MOUNTED=y`, causing `mount -o loop` to fail with `EBUSY`), #1074 / #1075 (`guest/kernel/kiri.config` lacked `CONFIG_CRYPTO_MD5=y` for `dm-crypt` loop-AES LMK mappings), #1070 (`Client::push` re-gzipped unchanged plain-tar layers on every push instead of checking `HEAD` from cached `(gzip_digest, gzip_size)` stamps), #977 (`/dev/loopNpM` partition block nodes did not appear or disappear dynamically in privileged Kiri machines across `losetup -P` and `losetup -d`)
- Caused: none known
- Caused by: -
- Check: `load-legacy-rootfs-and-layer-reuse`, `guest-kernel-write-mounted`, `guest-kernel-loopaes-md5`, `machine-loop-partitions`, `crates/kiri-image/src/archive.rs`, `crates/kiri-image/src/compress.rs`, `crates/kiri-init/src/linux/devsync.rs`

### #1137 macOS: fall back to `scutil --dns` resolvers and the system resolver when `/etc/resolv.conf` servers do not answer (unreleased)
- Fixes: #1137 (under a full-tunnel VPN such as OpenVPN alongside Tailscale MagicDNS, `/etc/resolv.conf` listed only Tailscale's unreachable `100.100.100.100` / `fd7a:115c:a1e0::53` resolvers while `parse_scutil_dns` discarded `resolver #2`'s `8.8.8.8` / `8.8.4.4`, `select_mac_resolvers` skipped `scutil --dns` primary resolvers whenever `/etc/resolv.conf` was non-empty, `relay_query` waited sequentially without failing over on `SERVFAIL`/`REFUSED` or falling back to `DNSServiceGetAddrInfo`, and `egress_prefers_dns_relay` missed `0.0.0.0/1` + `128.0.0.0/1` `def1` full-tunnel routes)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/dns.rs::full_tunnel_vpn_with_dead_resolv_conf_falls_back_to_scutil_resolvers_promptly`, `crates/kiri/src/daemon/dns.rs::system_resolver_fallback_answers_when_all_udp_upstreams_drop_packets`, `crates/kiri-init/src/linux/net.rs::parse_egress_routes_orders_longest_prefix_first_and_supports_bypass_prefixes`

### #1097 Daemon, guest & DNS: close-on-exec sockets, `ENTRYPOINT [""]`, PAX newline xattrs, and VPN split-DNS (unreleased)
- Fixes: #1089 (`kiri-forge worker` inherited bound TCP/UDP listening sockets without `FD_CLOEXEC`, blocking published port recreation with `409 port is already allocated`), #1091 (images built with `ENTRYPOINT [""]` failed to start instead of clearing `Entrypoint` and running `CMD`), #1068 (`kiri-init` failed with `"malformed pax extension"` when a binary `SCHILY.xattr.*` record contained `0x0a`, and `tar-rs` allowed embedded newlines in non-path PAX records), #1067 (`mac_resolvers` missed `scutil --dns` `Supplemental` VPN split-DNS resolvers when a security NetworkExtension activated `prefer_relay`)
- Caused: none known
- Caused by: -
- Check: `publish-recreate-after-forge-build`, `entrypoint-image-empty`, `pax-xattr-newline`, `crates/kiri/src/fdclean.rs`, `crates/kiri/src/forge_mgr.rs`, `crates/kiri-init/src/linux/tarnum.rs`, `crates/kiri/src/daemon/dns.rs`

### #1095 Harden close-on-exec handling for published port sockets and wake pipes (unreleased)
- Fixes: #1089 (published-port TCP/UDP/`lo0` sockets and wake pipes via Linux `pipe2(O_CLOEXEC)` must carry `FD_CLOEXEC` at creation so daemon child processes such as `kiri-forge worker` never hold a container's host port or listener pipe open)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/ports.rs::a_published_port_is_not_held_by_a_child_started_while_it_was_published`

### #1078 Linux: recover from stalled user fontconfig cache in `kiri ui` and report in `kiri doctor` (unreleased)
- Fixes: #1078 Linux: blank window caused by a stale user fontconfig cache (`WebKitWebProcess` spins at 100% CPU) - not fixed by #791
- Caused: #1233 (`fontconfig::reexec_if_bypassed(&raw_args)` in `crates/kiri/src/main.rs` failed to compile on Linux under `--features window` because `raw_args` had been moved earlier in `main()`, found during 0.3.1 Linux verification)
- Caused by: -
- Check: `crates/kiri/src/fontconfig.rs`, `crates/kiri/src/doctor.rs`

### #1033 UI: fix type-checker-flagged issues in `crates/kiri/src/ui/index.html` (unreleased)
- Fixes: #638 (`setRail` passed a boolean to `setAttribute("aria-pressed")`, `dgTime` called `isNaN` on a `Date`, and `[data-smore]` chained `void` `closeMenu()` / `showMenu()` with `||`)
- Caused: none known
- Caused by: -
- Check: `tests/ui/window-script-types.js`

### #1093 Builder & daemon: proxy relay in HTTP clients, buildx plugin discovery, atomic `/etc` writes, and vsock half-close fix (unreleased)
- Fixes: #1034 (generated per-container `/etc` files were written in place instead of atomically via `create_new` + `rename` without following symlinks), #1065 (`kiri build` BuildKit fallback missed `docker-buildx` installed under `cliPluginsExtraDirs`, system plugin directories, or Kiri's bundled `cli-plugins` folder), #1077 (`host.docker.internal`, outbound egress, and SSH agent vsock relays hung waiting for guest EOF when the host closed first on macOS `Virtualization.framework`, and `VsockStream::drop` did not call `VZVirtioSocketConnection::close` on the VM queue), #1086 (Forge, updater, tools, scanner, and `buildfetch` HTTP clients ignored Kiri's configured proxy and Windows WSL loopback proxy relay)
- Caused: #1412 (non-blocking `relay_guest_target_with` bounded target-EOF idle waits with `POST_TARGET_EOF_GRACE` but left guest-EOF and target-write-closed waits against a silent target unbounded and ignored full peer closure on `guest_fd`)
- Caused by: -
- Check: `host-internal-server-close`, `crates/kiri/src/daemon/hostetc.rs`, `crates/kiri/src/forge_mgr.rs`, `crates/kiri/src/kiribuild.rs`, `crates/kiri-vmm/src/apple.rs`

### #1092 Daemon & images: network disconnect `none`, `IpcMode`/`UTSMode`, healthcheck cap, and image reference parity (unreleased)
- Fixes: #1018 (`Reference::parse` kept legacy `index.docker.io` as a separate registry instead of normalising it to `docker.io`), #1019 (`docker images --filter reference=` matched at most one `*`, supported neither `?` nor character classes, and let `*` cross `/`), #1052 (`Health::next_wait` slept the full `start_interval` even when less of `start_period` remained), #1066 (`HostConfig.IpcMode` defaulted to `""` instead of `"private"`, inspect dropped explicit `--ipc` and `--uts` modes, and `kiri-init` did not enforce IPC/UTS namespace modes), #1084 (`docker network disconnect none` was refused with `400 Bad Request`, preventing `--network none` containers from joining another network)
- Caused: none known
- Caused by: -
- Check: `image-index-docker-io`, `image-ls-reference-glob`, `disconnect-none-join`, `ipc-mode-inspect`, `ipc-mode-shareable`, `health-start-interval-capped`, `crates/kiri-image/src/reference.rs`, `crates/kiri/src/daemon/api.rs`, `crates/kiri/src/daemon/engine.rs`, `crates/kiri/src/daemon/hostopts.rs`, `crates/kiri-init/src/linux/hostopts.rs`, `crates/kiri/src/daemon/health.rs`

### #1060 Builds: one build-history query at a time, with a time limit (unreleased)
- Fixes: #1016 (overlapping `buildx` build-history queries could pile up without a timeout, drop queued refreshes, or query duplicate builder aliases of the same node)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/singleflight.rs`

### #1059 UI: Compose view projects made without a compose file (unreleased)
- Fixes: #1031 (Compose groups whose containers carried only `com.docker.compose.project` without a compose file or service label showed a false missing-file warning and phantom uncreated row, and sent actions through `docker compose -p`)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/ui/mod.rs`, `tests/ui/compose-no-compose-file.js`, `tests/ui/compose-label-only-services.js`, `tests/ui/compose-no-compose-file-actions.js`

### #1029 Guest kernel: repair unfinished L4 checksums on unflagged virtio-net RX frames (unreleased)
- Fixes: #1029 macOS: containers can't reach another VM on the same Mac: its TCP replies arrive with unfinished checksums and are dropped
- Caused: none known
- Caused by: -
- Check: `guest/kernel/patches/0011-virtio-net-repair-unfinished-checksums.patch`

### #377, #411, #872 Import & Images: strip OrbStack `/mnt/mac` bind prefix on macOS and accept canonical digest-pinned `RepoTags` in `docker load` (unreleased)
- Fixes: #411 (`translate_bind_source_for` stripped Docker Desktop's `/host_mnt/` prefix on macOS but omitted OrbStack's `/mnt/mac/` prefix, so OrbStack containers recording `/mnt/mac/Users/...` binds were rejected by `guest_share_path` on import), #377 / #872 (`load_docker` rejected `@sha256:` entries in `manifest.json` `RepoTags`, breaking `kiri import` of digest-pinned images and `docker save | docker load` round-trips of digest-pinned images)
- Caused: none known
- Caused by: #835, #867
- Check: `import-host-mnt-container`, `import-host-mnt-binds`, `import-host-mnt-reads`, `digest-image-by-reference`, `crates/kiri/src/import.rs`, `crates/kiri-image/src/archive.rs`

### #1013 Security & Compatibility: verify uncompressed layer `diff_ids`, harden bind/volume/caller/network/DNS/AppArmor/Kubernetes/WebView/updater boundaries, and add `host_binding_ipv4`, `enable_icc=false`, `gateway_mode_ipv4=isolated`, and `KIRI_HOST_LOOPBACK=off` (unreleased)
- Fixes: #213 (`com.docker.network.bridge.enable_icc=false` bridge port isolation), #985 (`com.docker.network.bridge.host_binding_ipv4` default host IP for published TCP/UDP ports), #992 (refuse creating an unreachable user network named `default` and refuse network/broadcast IPAM gateways), #993 (skip `XGlobalHeader` in `keep_zero_time`, accept leading-NUL octal tar fields, and bound `kiri-init` directory removal with iterative `rmtree` past `PATH_MAX`), #994 (`kiri diag` truncated JSON secret redaction), #995 (`KIRI_HOST_LOOPBACK=off` to block `host.docker.internal` loopback access), #1001 (`com.docker.network.bridge.gateway_mode_ipv4=isolated` and full `--internal` nftables + UDP/TCP DNS isolation with per-bridge `SO_BINDTODEVICE`), plus defense-in-depth hardening across image `rootfs.diff_ids` & `kiri-zstd` decompression, pinned `kiri-buildkit` & `rancher/k3s` digests, strict local volume `type`/`device` & macOS `/mnt/mac` bind confinement, WSL `distro_source` & `Caller::Wsl` admin gates, image label stripping & deterministic 3-tier domain routing, Linux `kiri-default` AppArmor profile, `kubeconfig::from_k3s` credential allowlist, `weburl` + CSP + WebView navigation + i18n markup parity, macOS `as_admin` atomic writes, and Windows MSI Authenticode / Ed25519 update verification
- Caused: Windows auto-update refused on every unsigned build, which is every Windows release so far: 0.3.0 and 0.3.1 answered Download with `cannot verify update authenticity on an unsigned Kiri build` (found from a user's report of the update card; fixed by the #1013 follow-up above)
- Caused by: -
- Check: `image-load-diffid-mismatch-refused`, `bind-share-ancestors-and-proc-refused`, `volume-driver-allowlist`, `dns-and-domainname-control-chars-refused`, `internal-dns-refused`, `internal-netadmin-blocked`, `isolated-host-unreached`, `publish-bridge-default-host-ip`, `icc-off-no-peer`, `icc-off-connect-no-peer`, `network-name-default-refused`, `crates/kiri-image/src/diffid.rs`, `crates/kiri-zstd/src/lib.rs`, `crates/kiri/src/daemon/builder.rs`, `crates/kiri-init/src/linux/rmtree.rs`, `crates/kiri-init/src/linux/volmount.rs`, `crates/kiri/src/daemon/proxy.rs`, `crates/kiri/src/daemon/apparmor.rs`, `crates/kiri/src/kubeconfig.rs`, `crates/kiri/src/weburl.rs`, `crates/kiri/src/usb/helper.rs`, `crates/kiri-win/src/update.rs`, `crates/kiri/src/diag/redact.rs`, `tests/ui/csp.js`, `tests/ui/domain-label.js`, `tests/ui/tr-markup.js`, `tests/ui/typed-values.js`

### #984 Windows: format `npipe:////` context URLs with four slashes in `kiri-win` and `kiri import` and self-heal two-slash `npipe://./pipe/` contexts (unreleased)
- Fixes: #984 (`kiri-win/src/engine.rs` and `import.rs` formatted `\\.\pipe\kiri` as `npipe://./pipe/kiri` with two slashes instead of `npipe:////./pipe/kiri`, and `repair_windows_config` did not upgrade existing two-slash `npipe://./pipe/kiri` context endpoints on `kiri update <container>` or startup)
- Caused: none known
- Caused by: #988
- Check: `crates/kiri-win/src/engine.rs`, `crates/kiri/src/dockerctx.rs`, `crates/kiri/src/setup_win.rs`

### #381, #382, #420, #984 macOS, Networking & Windows/WSL: preserve virtiofs `chown` across host fsnotify events, attach secondary networks before PID 1 execs, format `npipe:////` context URLs with four slashes, and preserve WSL virtual/cgroup binds and local bind volumes (unreleased)
- Fixes: #382 (`kiri_inject.c` called `__d_drop` on `C`/`M`/`A` host fsnotify events, evicting `struct fuse_inode` and losing in-memory `chown_uid`/`chown_gid` on macOS bind mounts when `FSEvents` echoed container writes), #381 (`start_on_vm` spawned the container process before attaching `spec.extra_networks`, causing fast `docker compose run` commands on secondary external networks to run before `eth1` and its IPv4 default route were attached), #984 (`setup_win::npipe_host` formatted `\\.\pipe\kiri` with two slashes `npipe://./pipe/kiri` instead of four `npipe:////./pipe/kiri`), #420 / #358 (WSL distro bind translation rewrote `/run/host-services/ssh-auth.sock` and `/sys` paths into `/mnt/wsl/kiri/roots/<distro>/...` and `POST /volumes/create` did not resolve local `o=bind` volume `device` paths relative to the calling WSL distro or Windows drive)
- Caused: none known
- Caused by: #1002
- Check: `bind-chown-chmod`, `internal-first-external-default`, `host-services-ssh-agent-mount`, `compose-wait`, `cgroupns-host-unpriv-ro`, `crates/kiri/src/setup_win.rs`, `crates/kiri-proto/src/lib.rs`, `crates/kiri/src/daemon/binds.rs`

### #269, #984 Windows & WSL: avoid clobbering `%USERPROFILE%\.docker\contexts` through Docker Desktop's WSL symlink, self-heal `unix://` `kiri` context on Windows, and ignore empty `KIRI_UPDATE_URL` (unreleased)
- Fixes: #269 (enabling WSL integration when `~/.docker/contexts` in WSL was symlinked to `/mnt/c/Users/<user>/.docker/contexts` overwrote Windows's `npipe:////./pipe/kiri` `kiri` context with a Linux `unix://` socket), #984 (`KIRI_UPDATE_URL=""` from `setx` caused `kiri update --check` to fail with `http: empty string` instead of using the default feed)
- Caused: none known
- Caused by: #1002
- Check: `crates/kiri-win/src/wslsync.rs`, `crates/kiri/src/dockerctx.rs`, `crates/kiri/src/update.rs`

### #984 Windows CLI: support `kiri update --check` against the Windows release feed (unreleased)
- Fixes: #984 (`kiri.exe update --check` fell through to `docker update --check` with `unknown flag: --check` on Windows)
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/update.rs`, `crates/kiri/src/main.rs`

### #1002 Release gate fixes: virtiofs deleted-file revalidation across `docker run --rm`, offline `kiri domains set/reset`, netns lock takeover after stuck container start, transient `429` manifest retries, WSL `statvfs` `f_bfree` usage, and WSL `kiri` context hash (unreleased)
- Fixes: #399 (back-to-back `docker run --rm -v` sees 1 s `ENOENT` recreating a host-deleted file), #744 (`kiri domains set` and `kiri domains reset` failed when the daemon was stopped), #190 (`statvfs_usage` used `f_bavail` instead of `f_bfree`, counting ~55 GB of ext4 reserved blocks on WSL's sparse `ext4.vhdx` as used), #269 (`wslsync.rs` hardcoded the wrong SHA-256 for Docker context `kiri`), `agent-dies-beside-stuck-start` (`claim_host_netns` failed when a dead agent's frozen child still held `@kiri-engine-netns`), `pulls-of-different-images-at-once-leave-a-sound-index` (`Client::manifest` did not retry HTTP `429` / transient registry errors)
- Caused: Enabling WSL integration in a distro where Docker Desktop had symlinked `~/.docker/contexts` to `/mnt/c/Users/<user>/.docker/contexts` overwrote Windows's `npipe:////./pipe/kiri` `kiri` context with `unix:///mnt/wsl/kiri/sockets/<distro>/docker.sock` (found during 0.3.0 release-gate restore on Windows); immediate `watch::notify()` on macOS bind-mount container starts caused `FSEvents` `C`/`M`/`A` notifications to hit `kiri_inject.c`'s `__d_drop` and evict `struct fuse_inode`'s in-memory `chown_uid`/`chown_gid` (`bind-chown-chmod`)
- Caused by: #825, #846, #852, #970
- Check: `agent-dies-beside-stuck-start`, `pulls-of-different-images-at-once-leave-a-sound-index`, `crates/kiri/src/domains_cli.rs`, `crates/kiri-image/src/registry.rs`, `crates/kiri-win/src/wslsync.rs`

### #983 CLI: add `kiri engine start | stop | restart | status [--json]` across macOS, Linux, and Windows (unreleased)
- Fixes: #983 Add CLI commands to start, stop and inspect the Kiri engine
- Caused: #1182 (`kiri engine start` on Windows exited 0 after running `wsl.exe` without launching `kiri-win.exe --background` or verifying `\\.\pipe\kiri`)
- Caused by: -
- Check: `crates/kiri/src/engine_cli.rs`, `crates/kiri-win/src/refuse.rs`

### #989 macOS & Kubernetes: stop watching `/Users` and `/Volumes` on `kiri-k8s`, coalesce `k3s` timers with `10 ms` `timerslack_ns`, and watch LoadBalancer services instead of polling `kubectl` every 3 s (unreleased)
- Fixes: #989 macOS: idle VM burns a full host core while the Kubernetes cluster is running
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/engine.rs`, `crates/kiri-init/src/linux/hostopts.rs`, `crates/kiri-init/src/linux/container.rs`

### Start: evict stale `VmLink::layers` entries and re-send layers when `run` reports `"is not unpacked"` (unreleased)
- Fixes: `start-restores-layer` (`docker start` failed with `layer sha256:… is not unpacked` when an unpacked layer directory disappeared on the guest's disk without a VM restart)
- Caused: none known
- Caused by: #776
- Check: `start-restores-layer`, `crates/kiri/src/daemon/engine.rs`

### #602 macOS: spawn daemon directly when LaunchAgent `kickstart` exits 0 without starting engine (unreleased)
- Fixes: #602 Clicking Start on macOS does nothing when `launchctl kickstart` exits 0 without starting `kiri daemon`
- Caused: #1132, `start_engine_with` polled `alive()` for only 2.5 s after `launchctl kickstart` and spawned a second `kiri daemon` that unlinked `docker.sock` while the LaunchAgent daemon was still restoring containers and holding `vm/data.img` (found in 0.3.0 diagnostic report `f6040083`)
- Caused by: -
- Check: `crates/kiri/src/update.rs`

### #936 follow-up Volumes: persist measured volume byte sizes across VM sleep and restarts (unreleased)
- Fixes: #936 Volumes view shows `—` whenever the Linux VM is asleep or more than 30s after idle sleep
- Caused: none known
- Caused by: #936
- Check: `crates/kiri/src/daemon/ops.rs`, `tests/ui/volumes-size.js`

### #948 Engine & Guest: bound `VmLink` write/RPC waits and `kiri-init` TTY `recv_fd`, and refuse `exec_start` on paused containers (unreleased)
- Fixes: #948 macOS/guest `VmLink` deadlock where hundreds of `kiri-api` threads block forever on a wedged guest or frozen TTY child
- Caused: #1113, `FAST_CALL_TIMEOUT` (30 s) disconnected the VM when `Msg::Remove`, `Msg::RemoveVolume`, `--rm` teardown, or boot `Msg::Retain` spent more than 30 s unlinking cold files inline on `kiri-init`'s single-threaded loop
- Caused by: -
- Check: `crates/kiri/src/daemon/vmlink.rs`, `crates/kiri-init/src/linux/container.rs`, `crates/kiri/src/daemon/engine.rs`

### #981 Engine: docker container prune and system prune keep stopped machines (unreleased)
- Fixes: #975 A stopped machine is deleted by docker container prune / docker system prune, with everything in it
- Caused: none known
- Caused by: -
- Check: `machine-prune-keeps`, `crates/kiri/src/daemon/ops.rs`

### #936 Volumes view: show each volume's disk size loaded asynchronously with daemon caching (unreleased)
- Fixes: #936 Volumes view: show each volume's size, loaded asynchronously
- Caused: Volume sizes were cached only in memory with a 30s TTL and skipped asleep VMs, causing the Volumes tab to show `—` whenever the VM was asleep (fixed in #936 follow-up)
- Caused by: -
- Check: `tests/ui/volumes-size.js`, `crates/kiri/src/daemon/ops.rs`

### #982, #984 CLI & Windows: exit 0 without side effects on `--help` / `-h` and `--version` / `-V` / `-v`, enable Windows `kiri import` / `setup` / `build-with`, self-heal `~/.docker/config.json`, and allow `runkiri.com` / `canestack.com` About links (unreleased)
- Fixes: #982 `--help` / `-h` executes commands instead of printing usage, #984 Windows 0.2.2: `kiri import` missing from Windows CLI, uninstalling Docker Desktop wipes `~/.docker/config.json`, and `kiri setup` / `kiri build-with` / `kiri --version` fail
- Caused: #1138 (`repair_windows_config` re-appended Kiri's `cli-plugins` folder to `cliPluginsExtraDirs` in `~/.docker/config.json` even beside Docker Desktop, overriding Docker Desktop's Compose and buildx across contexts; reported in #1138)
- Caused by: -
- Check: `crates/kiri/src/main.rs`, `crates/kiri/src/setup_win.rs`, `crates/kiri/src/dockerctx.rs`, `crates/kiri-win/src/engine.rs`

### #932 Networking: return `NODATA` for external `AAAA` queries on IPv4-only networks and relay enterprise macOS VPN tunnels through the host (unreleased)
- Fixes: #932 Containers and the Kubernetes node fail to reach Docker Hub with IPv6 `Network unreachable` and `TLS handshake timeout` under macOS VPN / packet-tunnel extensions
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/ports.rs`, `crates/kiri-init/src/linux/dns.rs`

### #938 Windows (WSL 2): bundle `zoneinfo`, self-heal `/etc/localtime`, and prevent bind mounts from creating timezone directories (unreleased)
- Fixes: #938 Windows: `/etc/localtime` is a directory in Kiri WSL, breaking common bind mounts
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/localtime.rs`, `crates/kiri-init/src/linux/localtime.rs`, `scripts/kiri-linux.sh`

### #935 Machines: use local images before pulling and mount `--systemd` `/tmp` and `/run` with `exec` (unreleased)
- Fixes: #935 `kiri machine create`: `--systemd` machines get a `noexec` `/tmp`, and `--image` always pulls instead of using a local image
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/machine.rs`

### #934 Guest kernel: enable ext2/ext3 and FAT/vfat for loop-mounted disk images (unreleased)
- Fixes: #934 Guest kernel has no ext2 or FAT/vfat, so loop-mounted disk images can't be mounted (`pmbootstrap install`, SD-card/EFI images)
- Caused: none known
- Caused by: -
- Check: `guest-kernel-ext2-vfat`

### #929 macOS: hide the automatic `<` Finder entry for the Kiri NFS mount (unreleased)
- Fixes: #929 Kiri appears as `<` in the Finder sidebar on macOS
- Caused: none known
- Caused by: -
- Check: `finder-mount-nobrowse`

### #473 Mac: bind unprivileged low ports (`<1024`) on loopback and allow disabling `VZNATNetworkDeviceAttachment` (`kiri vm set --shared-nat off`) for Cloudflare WARP and strict TLS firewalls (unreleased)
- Fixes: #473 Port forwarding for ports `<1024` fails without root on macOS even when binding `127.0.0.1`, #383 Cloudflare WARP breaks container networking on macOS (`InternetSharing` conflict), #350 TLS 1.3 handshake hangs when corporate firewall drops non-DF packets from macOS `InternetSharing` NAT
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/vm_cli.rs`, `crates/kiri/src/daemon/ports.rs`

### #382, #415 Guest kernel: persist explicit `chown` ownership on virtiofs inodes and enable close-to-open page/dir caching with 1 MiB read-ahead (unreleased)
- Fixes: #382 `chown` on macOS bind mounts returns 0 without updating file owner, breaking subsequent `chmod` (`initdb`, PostgreSQL, npm) as that user; #415 Slow small-file read throughput on macOS virtiofs bind mounts
- Caused: #1152 (patch 0009's `FOPEN_CACHE_DIR` on Apple's virtiofs server: a directory listing in a container lost entries that never changed, or returned them twice, while other entries in the directory were created, renamed or removed; fixed by patch 0016); #1043, #1441 (unconditional `fuse_do_getattr()` on warm `open()`/`opendir()` added an extra round trip per open even when FSEvents kept metadata fresh)
- Caused by: -
- Check: `bind-chown-chmod`

### #864 Images: free unreferenced blobs on tag overwrite with race-free blob pinning (unreleased)
- Fixes: #864 An image replaced under its name disappears, but its blobs stay on the Mac and nothing can remove them
- Caused: none known
- Caused by: #877 (`Store::pin` updated `PINNED` without `BLOB_LOCK`, allowing `remove_unpinned` past its check to race with `archive::load`'s fast path)
- Check: `crates/kiri-image/src/store.rs`, `crates/kiri-image/src/archive.rs`

### #734 Builder: load images built by containerized Docker CLIs into Kiri's store (unreleased)
- Fixes: #734 `docker build` from a `docker` CLI inside a container leaves the image out of Kiri's store
- Caused: #1082, `POST /grpc` capped concurrent `Control/Solve` streams at 16 (`MAX_CONCURRENT_SOLVE_STREAMS = 16`) and terminated the HTTP/2 connection with `GOAWAY` (`"the connection is draining"`) when `docker compose build` built 17 or more services in parallel
- Caused by: -
- Check: `crates/kiri/src/daemon/grpc.rs`

### #763 macOS: discover GPG `S.gpg-agent.ssh` and translate host SSH agent socket bind mounts (unreleased)
- Fixes: #763 support mac GPG `SSH_AUTH_SOCK`
- Caused: none known
- Caused by: -
- Check: `mac-gpg-ssh-agent-mount`, `crates/kiri/src/daemon/ports.rs`, `crates/kiri/src/daemon/api.rs`

### #816 Kubernetes: support custom k3s version, extra `k3s server` arguments, and `~/.kiri/k8s-manifests` auto-deploy manifests in `kiri k8s` (unreleased)
- Fixes: #816 Kiri Kubernetes - support more k3s arguments
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/k8s.rs`, `crates/kiri-win/src/k8s.rs`

### #556 macOS: edit shell profiles only once on initial setup, skip profiles that already reference `.kiri/bin`, and support `kiri setup --no-profiles` (unreleased)
- Fixes: #556 macOS: shell profile lines come back on every launch, with no way to opt out
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/setup.rs`

### #303 TLS: trust the system certificate store across macOS, Linux and Windows, respecting distrusted roots and `KIRI_TLS_ROOTS=webpki` (unreleased)
- Fixes: #303 Trust system certificate store (corporate / private CA roots) for image pulls, logins, updates, tool downloads and Share
- Caused: none known
- Caused by: -
- Check: `tls-company-root-pull`, `tls-company-root-login`, `tls-unknown-root-refused`, `crates/kiri-image/src/roots.rs`, `crates/kiri/src/daemon/hostroots.rs`

### #768 Storage & WSL: detect read-only / `emergency_ro` storage filesystems and report actionable recovery steps (unreleased)
- Fixes: #768 Windows (WSL 2) / Linux: when `ext4.vhdx` or `/var/lib/kiri` is remounted read-only (`emergency_ro`), overlayfs mounts container rootfs read-only or daemon startup fails with opaque `EROFS` errors instead of actionable `e2fsck` / storage recovery guidance
- Caused: #1132, guest `/var/lib/kiri` read-only errors inside the macOS VM surfaced Linux `dmesg` / `fsck` instructions instead of detecting Mac host low free disk space and guiding `kiri engine restart` (found in 0.3.0 diagnostic report `3f7deb87`)
- Caused by: -
- Check: `crates/kiri/src/daemon/rofs.rs`, `crates/kiri-init/src/linux/sys.rs`, `crates/kiri-win/src/wslsync.rs`, `crates/kiri-win/src/refuse.rs`

### #783 Engine: serialize `containers.json` by reference without cloning container specs (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/engine.rs`

### #839, #784 API: support `limit` on `GET /containers/json` (`docker ps -l` / `-n`) across all states and borrow networks without cloning (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `ps-limit-latest`, `crates/kiri/src/daemon/api.rs`

### #796 Guest kernel: check caller owner mode bits and superblock capabilities on virtiofs (unreleased)
- Fixes: #796 Concurrent non-root bind-mount file and directory creation on macOS fails intermittently with EACCES/EPERM when root or `/proc/kiri-fsnotify` touches the shared inode
- Caused: none known
- Caused by: -
- Check: `bind-nonroot-parallel`, `bind-nonroot-ro`

### #770 Windows: map WSL Compose label paths to `\\wsl.localhost\<distro>\…` and Windows drives (unreleased)
- Fixes: #770 Windows: Compose section says "Kiri can't find this project's compose file" for every project started inside the WSL distro
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/ui/compose.rs`, `crates/kiri/src/daemon/api.rs`

### #841 API: refuse invalid restart policies on create and update (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `restart-policy-refused`

### #575 CLI: Kiri bundles Docker Compose 5.8.0 (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #207 Hardening: poison-tolerant Share locks, 0600 Share files, non-localhost Share warning, daemon connection cap and header timeout, and `kiri-init` panic hook (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/share.rs`, `crates/kiri/src/daemon/mod.rs`, `crates/kiri/src/daemon/ports.rs`, `crates/kiri/src/daemon/http.rs`, `crates/kiri-init/src/linux/mod.rs`

### #465 Images: load OCI image-layout archives and verify existing content-addressed blobs in memory (unreleased)
- Fixes: #465 Load OCI image-layout archives (`index.json` + `blobs/sha256/...`) in `docker load`
- Caused: #864 (`Store::pin` in #877 did not acquire `BLOB_LOCK`, leaving a narrow window where `remove_unpinned` deleted a shared blob after `archive::load` pinned it; caught by `loads_and_removals_of_images_sharing_a_layer_do_not_race` in CI)
- Caused by: -
- Check: `load-oci-ref`, `load-oci-ref-runs`, `load-oci-untagged`, `load-oci-tampered`, `load-oci-native`, `load-oci-platform`, `load-oci-platform-json`, `load-oci-no-platform`, `load-oci-buildx`, `load-oci-buildx-runs`, `load-oci-buildx-multi`, `load-oci-buildx-multi-runs`

### #764 Linux: discard published ports for `--network host` containers at runtime so container listeners don't fail with `EADDRINUSE` (unreleased)
- Fixes: #764 Linux: `ports` are applied with `network_mode: host`, so the container's listener fails with EADDRINUSE
- Caused: none known
- Caused by: -
- Check: `hostnet-ports-discarded`

### #836 CLI & Daemon: discover WSL 2 integration sockets, fail fast on non-root Linux daemon, grant invoking sudo user access, and distinguish socket permission errors (unreleased)
- Fixes: #836 Kiri isn't running. Open Kiri, or start it with `kiri daemon`
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/client.rs`, `crates/kiri/src/daemon/mod.rs`, `crates/kiri/src/docker.rs`

### #487 UI & Diagnostics: add Windows bind-watch toggle, fix narrow socket layout, and remove macOS copy on Linux/Windows (unreleased)
- Fixes: #487 Windows: `C:\` bind-mount file changes don't trigger inotify inside containers (Settings UI toggle)
- Caused: none known
- Caused by: -
- Check: `tests/ui/watch-bind-mounts.js`, `tests/ui/dockersock-narrow.js`, `crates/kiri/src/diag/report.rs`, `crates/kiri/src/daemon/storage.rs`, `crates/kiri-win/src/main.rs`

### #645 Localization: Ukrainian's Share is a button, and other wording fixes (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #745, #134 HTTP: drain bounded chunked trailers, handle `Expect: 100-continue`, and reject conflicting request framing (unreleased)
- Fixes: #745 Chunked HTTP/1.1 request bodies with trailers corrupt subsequent requests on keep-alive connections; #134 Handle `Expect: 100-continue` before reading request bodies and reject ambiguous `Transfer-Encoding` + `Content-Length` framing per RFC 9112
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/daemon/http.rs`

### #746 Images: validate image reference characters and TOML-escape `buildkitd.toml` registry tables (unreleased)
- Fixes: #746 A loaded image whose name has a quote in it breaks buildkitd.toml, and every build after it
- Caused: `load_docker` rejected canonical `repo@sha256:…` entries in `manifest.json` `RepoTags`, breaking `kiri import` of digest-pinned images (#377, #872) and `docker save | docker load` round-trips (found during 0.3.0-rc release gate)
- Caused by: -
- Check: `crates/kiri-image/src/reference.rs`, `crates/kiri/src/daemon/mirror.rs`

### #773 Volumes: `docker volume rm --force` refuses volumes in use and succeeds when missing, as Docker does (unreleased)
- Fixes: #773 `docker volume rm --force` removes a volume that a container still uses
- Caused: none known
- Caused by: -
- Check: `vol-rm-force-in-use`, `vol-rm-force-missing`

### #840 CLI: `kiri update --help` prints usage without checking for updates (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/update.rs`

### #743 CLI: `kiri --help` lists only commands compiled for this OS (unreleased)
- Fixes: #743 Linux: `kiri --help` lists macOS-only commands (`setup`, `update`, `import`, `bench`, `boot`) that immediately fail
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/main.rs`

### Build: serve digest-pinned local bases, relay default-bridge stub DNS, and support host-network builds (unreleased)
- Fixes: #209 Windows: docker build hangs when a RUN step needs network (BuildKit has no usable DNS); #288 BuildKit fails to resolve digest-pinned FROM image already pulled into Kiri's image store; #330 Linux: containers have no DNS on the default bridge; Compose/BuildKit builds can't resolve a digest-pinned base; bun install gets ConnectionRefused
- Caused: none known
- Caused by: -
- Check: `dns-default-bridge-stub`, `build-pinned-digest`, `build-host-network-dns`

### #640, #218, #761 Windows: forward published UDP and host-IP/LAN TCP ports to WSL 2, and write `kiri diag report --out` on the Windows filesystem (unreleased)
- Fixes: #640 [Windows] Published UDP Ports Are Not Forwarding Packets to Containers; #218 Windows: publishing a port on a host IP (-p IP:port:port) fails with 'Address not available (os error 99)'; 0.0.0.0 is loopback-only; #761 `kiri diag report --out <path>` on Windows wrote inside the WSL rootfs instead of the Windows path
- Caused: #1109 (in WSL 2 NAT mode, WSL's own `eth0` address was missing from `kiri-win`'s host IP list so `is_windows_host_ip` fell back to spawning `ipconfig.exe`, stalling container starts with published ports for 10 s when WSL interop was disabled)
- Caused by: -
- Check: `crates/kiri-win/src/ports.rs`, `crates/kiri/src/daemon/ports.rs`, `crates/kiri/src/wsl.rs`

### #550 Windows: resolve host.docker.internal and host.kiri.internal to 192.168.65.254 and relay to Windows loopback (unreleased)
- Fixes: #550 Windows: host.docker.internal resolves to the WSL VM's bridge gateway (172.17.0.1) instead of the Windows host, unlike Docker Desktop
- Caused: none known
- Caused by: -
- Check: `crates/kiri/src/hostrelay.rs`

### #810 Networks: disconnect and reconnect a running container's first network cleanly at Layer 2/3, DNS, and port forwarding (unreleased)
- Fixes: #789 A running container can't leave its first network, so its network aliases can't be changed (follow-up to #418)
- Caused: none known
- Caused by: -
- Check: `leave-first-running-disconnect`, `leave-first-running-reconnect`, `leave-first-running-promote`

### #410 Import: containers keep the files they wrote outside their volumes (unreleased)
- Fixes: #410 Docker Desktop import drops each container's writable layer (data outside volumes is lost); docker diff fails with chroot error
- Caused: none known
- Caused by: -
- Check: `upper-import-accepted`, `upper-diff-before-start`, `upper-size-rw`, `upper-start-sees-added`, `upper-start-hides-deleted`, `upper-refused-once-started`, `import-upper-imports`, `import-upper-nothing-left`, `import-upper-not-whole-etc`, `import-upper-runs-with-files`, `diff-never-started`, `commit-never-started`

### #744 CLI: `kiri domains` says when the daemon is not running (unreleased)
- Fixes: #744 kiri domains prints "No such file or directory (os error 2)" with no engine
- Caused: none known
- Caused by: -
- Check: none

### #290 Linux: use GTK clipboard for Kubernetes Settings Copy buttons (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #272 UI: Persian wording, consistent terms and half-spaces (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #512 Mac: the window drags from its strip from where the button went down (unreleased)
- Fixes: #337 macOS 26: dragging the window from the top strip doesn't move the window
- Caused: none known
- Caused by: -
- Check: none

### #190 Windows: ignore unrelated processes whose parent PID was recycled in the window usage tree (unreleased)
- Fixes: #190 Windows: window usage counts unrelated processes when a recycled parent PID matches a child of Kiri
- Caused: none known
- Caused by: -
- Check: none

### #395 Windows: fail fast on a refusing daemon socket, recover waiters when the daemon comes up, and bound Start's ping loop (unreleased)
- Fixes: #395 Windows: leftovers from the WSL restart fix (#318)
- Caused: none known
- Caused by: #318
- Check: none

### #514 Windows: cancel in-flight terminal opens on close or replacement (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #652 Tests: kiri-win's tests pass on Windows (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #259 Windows: cancellable pull reads on Windows (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #493 Windows: open jsonfile for writing before sync so FlushFileBuffers succeeds (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: #452
- Check: none

### #411 Import: translate Docker Desktop `/host_mnt` and `/run/desktop/mnt/host` bind sources and report reasons for unimported containers (unreleased)
- Fixes: #411 Docker Desktop import: containers with `/host_mnt` bind-mount sources are skipped silently
- Caused: none known
- Caused by: -
- Check: `import-host-mnt-container`, `import-host-mnt-binds`, `import-host-mnt-reads`

### #456 Builds: include Kiri's default BuildKit builder from compose builds (unreleased)
- Fixes: #456 Builds view misses `docker compose build` history from Kiri's `default` builder
- Caused: none known
- Caused by: -
- Check: none

### #757 API: accept RFC 9112 §3.2.2 absolute-form HTTP request targets on the Docker socket (unreleased)
- Fixes: #757 `GET http://127.0.0.1:2376/containers/json HTTP/1.1` over the Docker socket fails with 404 (dockerode / docker-modem / Lando)
- Caused: none known
- Caused by: -
- Check: `absolute-form-ping`, `absolute-form-containers`

### #589 Mac: host.docker.internal reaches a server on ::1, such as Node's localhost (unreleased)
- Fixes: #258 macOS: host.docker.internal reaches only the Mac's 127.0.0.1, not ::1, so localhost dev servers are unreachable
- Caused: none known
- Caused by: -
- Check: none

### #454 Networks: ignore IPv6 IPAM subnets when IPv6 is disabled, as Docker does (unreleased)
- Fixes: #433 `POST /networks/create` with `EnableIPv6: false` (or omitted) and an IPv6 subnet in `IPAM.Config` was refused instead of ignoring the IPv6 subnet as Docker does (`mailcow-dockerized`)
- Caused: none known
- Caused by: -
- Check: `network-ipv6-subnet-ignored-when-disabled`

### #355 Settings → Storage: move Kiri's data folder to another drive (unreleased)
- Fixes: #355 Custom storage directory (Settings → Storage location)
- Caused: none known
- Caused by: -
- Check: `tests/ui/storage-location.js`

### #577 Network: show default Docker socket owner and accurate CLI binding across macOS, Linux, Windows, and Windows setup (unreleased)
- Fixes: #577 Settings → Network: show who owns the default Docker socket (`/var/run/docker.sock` / `\\.\pipe\docker_engine`), offer to link it when free on macOS, and show `DOCKER_HOST` hint when another engine owns it; #369 report plain `docker` CLI binding accurately when another context or `DOCKER_HOST`/`DOCKER_CONTEXT` overrides Kiri, and apply "Make Kiri the default for docker" in Windows setup
- Caused: none known
- Caused by: -
- Check: none

### #368 Settings: add Start Kiri at sign-in and Stop the engine when Kiri quits (unreleased)
- Fixes: #368 macOS: setting to stop the engine when Kiri quits; #703 Add "Launch at startup" toggle in app settings
- Caused: none known
- Caused by: -
- Check: none

### #706, #539 UI: Linux tray icon and unified window-close setting (Hide vs Close) across macOS, Windows and Linux (unreleased)
- Fixes: #405 Linux: close the window to the tray, as on Windows; #168 Release or suspend WebView2 memory when window is closed to tray (Lightweight background mode)
- Caused: none known
- Caused by: -
- Check: `tests/ui/closebutton.js`

### #384 macOS: configurable VM disk size with online ext4 growth (unreleased)
- Fixes: #384 macOS: VM data.img is fixed at 64 GiB with no disk size setting
- Caused: none known
- Caused by: -
- Check: `tests/disk-grow.py`, `tests/ui/resources-disk.js`

### #487 Windows: opt-in file-change events for `C:\` bind mounts (unreleased)
- Fixes: #487 Windows: file watchers in containers never hear of changes made on Windows to files in `C:\` bind mounts

### #319 Mac: relay outbound container TCP for split-tunnel VPN routes and security network extensions (unreleased)
- Fixes: #319 Mac: containers can't reach hosts behind a split-tunnel VPN; #367 Mac: containers have no working HTTP/HTTPS when a security network extension is active (DNS answers 198.18.x, TCP reset); #616 macOS: large HTTPS downloads from Google-fronted hosts stall in containers (~10 KB/s) while the Mac gets 17 MB/s; Cloudflare is fine

### #127 Linux: standalone root daemon serves 0660 `/run/kiri/docker.sock` for containerized SDK clients (unreleased)
- Fixes: #127 Linux daemon: Docker-compatible socket access for containerized SDK clients
- Caused: none known
- Caused by: -
- Check: `socket-container-uid-group`

### #749 Linux: `kiri update --check` checks the release feed instead of falling through to `docker update` (unreleased)
- Fixes: #749 Linux: `kiri update --check` falls through to `docker update`

### #435 Mac: hand the VM its network settings directly when DHCP does not answer (unreleased)
- Fixes: #435 Containers have no internet: VM never gets IPv4/uplink lease when another app binds UDP 67
- Caused: none known
- Caused by: -
- Check: none

### #735 macOS: reach loopback-published ports and Kiri's resolver from `--network host` containers (unreleased)
- Fixes: #732 macOS: `--network host` containers have no DNS and can't reach ports published on 127.0.0.1, so a host-network BuildKit can't push to a local registry
- Caused: none known
- Caused by: -
- Check: `hostnet-published-loopback`, `hostnet-published-localhost`, `hostnet-published-every-address`, `hostnet-published-gone`, `hostnet-dns-kiri`, `hostnet-dns-names`

### #402 Guest kernel: drop stale cached bind-mount file dentries on host change (unreleased)
- Fixes: #399 macOS: bind-mounted files deleted or replaced on the Mac return ENOENT or stale cached contents until Apple's cache timeout
- Caused: none known
- Caused by: -
- Check: `bind-recreate`

### #722 Engine: prune unreferenced unpacked layers immediately on image removal, prune, tag overwrite and container removal (unreleased)
- Fixes: #722 Unpacked layers in `/var/lib/kiri/layers` are not removed when images are removed or pruned, or when Kiri is quit and reopened
- Caused: none known
- Caused by: -
- Check: `layer-gc-rmi-df`, `layer-gc-rmi-disk`, `layer-gc-container-keeps-layer`

### #344 Guest kernel: link the arm64 vDSO with both hash tables for macOS 14's Rosetta (unreleased)
- Fixes: #344 macOS 14 (Apple silicon): every linux/amd64 container aborts with Rosetta "Failed to find vdso DT_HASH"
- Caused: none known
- Caused by: -
- Check: `rosetta-vdso-dt-hash`

### #245 Engine: mount volumes and binds for `docker cp` on non-running containers and refuse read-only archive writes (unreleased)
- Fixes: #245 `docker cp` on a created or stopped container ignores named volumes and bind mounts, and `PUT /containers/{id}/archive` does not refuse read-only mounts or `--read-only` rootfs with 403 Forbidden
- Caused: none known
- Caused by: -
- Check: `cp-created-volume-out`, `cp-created-volume-in`, `cp-created-volume-copyup`, `cp-created-bind-mounts`, `cp-created-nested-mounts`, `cp-ro-volume-refused`, `cp-ro-rootfs-refused`, `cp-created-symlink-confined`

### #515 Host relay: close open proxy connections when the relay stream ends (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #715 DNS: Go clients' SRV lookups are answered here, and forwarded lookups are never silently dropped (unreleased)
- Fixes: #715 Go gRPC clients (RoadRunner's Temporal plugin) fail with "context deadline exceeded" resolving container names via 127.0.0.11 while getent/nslookup/dig work
- Caused: none known
- Caused by: -
- Check: `dns-user-net-srv-nodata`

### #484 Daemon: log memory-kill figures, relieve the balloon first, and attribute op stops (unreleased)
- Fixes: #474 Daemon: log memory-kill figures and attribute Kiri-initiated stops to their operation
- Caused: none known
- Caused by: -
- Check: none

### #537 Engine: report cgroup CPU throttling in container stats (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `stats-cpu-throttling`

### #779 Bench: fail the API benchmark on curl errors instead of timing failed runs (unreleased)
- Fixes: #669 `bench/api.sh` passes `--ignore-failure` to `hyperfine` on `api-exec`, masking curl failures and recording time-to-failure as valid timings
- Caused: none known
- Caused by: -
- Check: none

### #545 Linux: a memory limit gets as much swap again, and `--memory-swap` is applied, as on Docker (unreleased)
- Fixes: #523 Linux: containers with `--memory` get `memory.swap.max = 0` and `--memory-swap` is ignored; #690
- Caused: none known
- Caused by: -
- Check: `limit-memory-swap`, `limit-memory-swap-inspect`, `limit-memory-swap-refused`, `limit-memory-swap-update`

### #597 Linux host: start containers when the engine runs in a user namespace (unreleased)
- Fixes: #597 Linux host: containers fail to start when the engine runs in a user namespace (`mknod dev/null: Operation not permitted`, default `nofile` above `rlim_max`)
- Caused: none known
- Caused by: -
- Check: `userns-run`, `userns-run-privileged`

### #620 Engine: inspect keeps an exposed port's protocol, UDP included (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `inspect-exposed-udp`

### #193 Networks: give secondary external networks an IPv4 default route and hand default routes over on disconnect (unreleased)
- Fixes: #381 macOS: no IPv4 default route when an internal network occupies eth0
- Caused: none known
- Caused by: -
- Check: `connect-keeps-default`, `internal-first-no-default`, `internal-first-external-default`, `internal-first-external-restart`, `disconnect-last-external-no-default`, `internal-first-second-external`, `disconnect-hands-default-on`, `internal-first-ipv6-no-default`, `disconnect-hands-ipv6-default-on`

### #759 Engine: inspect gives back HostConfig's Binds, Mounts and Tmpfs, so a recreate keeps its volumes (unreleased)
- Fixes: #610 Engine: `docker inspect` drops `HostConfig.Binds`, `HostConfig.Mounts`, `HostConfig.Tmpfs` and `Config.Volumes`, so Watchtower, Portainer and Arcane lose volumes and binds when recreating containers
- Caused: none known
- Caused by: -
- Check: `inspect-binds`, `inspect-mounts-tmpfs`, `inspect-recreate-mounts`

### #728 Networks: NetworkMode bridge with other networks in EndpointsConfig joins only those, as Docker does (unreleased)
- Fixes: #727 Engine: `NetworkMode: "bridge"` + one `EndpointsConfig` network joins both networks with bridge DNS, so `k3d cluster create` agents can't reach the server
- Caused: none known
- Caused by: -
- Check: `testcontainers-endpoints`

### #171 Linux: the window no longer goes blank on hover with WebKitGTK 2.54 (unreleased)
- Fixes: #587 Kiri doesn't render UI
- Caused: none known
- Caused by: -
- Check: none

### #131 Containers: expose /.dockerenv for SDK detection (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `container-marker`, `container-marker-nonroot`, `container-marker-readonly`, `container-marker-readonly-nonroot`, `container-marker-restart`, `container-marker-link`, `diff-no-marker`, `export-has-marker`, `commit-no-marker`

### #655 Finder: show container symlinks as symlinks and omit /proc and /sys (unreleased)
- Fixes: #648 Finder mount (~/Kiri) causes 100% CPU via infinite directory recursion on container symlinks
- Caused: none known
- Caused by: -
- Check: `finder-symlink-is-link`, `finder-no-proc-sys`

### #549 Engine: fall back to clone(2) when seccomp blocks clone3 (unreleased)
- Fixes: #529 Containers fail to start with `clone3: Function not implemented (os error 38)` when seccomp blocks `clone3`
- Caused: none known
- Caused by: -
- Check: `clone3-seccomp-fallback`

### #723 Windows: the window's own refresh no longer keeps the VM awake (unreleased)
- Fixes: #668 Windows: the window's own refresh keeps the VM from sleeping
- Caused: none known
- Caused by: -
- Check: none

### #524 Import: keep volume xattrs with GNU tar (unreleased)
- Fixes: #485 kiri import loses user.* extended attributes on named volumes (Supabase Storage 500 ENODATA)
- Caused: none known
- Caused by: -
- Check: `import-volume-xattrs`

### #137 Archives: preserve directory-contents paths for docker cp (unreleased)
- Fixes: #617 `docker cp container:/dir/. dest` copies the folder itself instead of its contents
- Caused: none known
- Caused by: -
- Check: `archive-directory-contents`, `cp-out-dot`

### #571 Linux: keep the SSH agent socket under /run/kiri, not /run/host-services (unreleased)
- Fixes: #420 Linux host: engine creates /run/host-services as root 0700, so Docker Desktop for Linux can't start
- Caused: none known
- Caused by: -
- Check: `host-services-untouched`, `host-services-ssh-agent-mount`

### Engine: run containers on a hybrid cgroup tree such as stock WSL 2 (unreleased)
- Fixes: #277 Windows: containers fail on a stock WSL2 — Kiri Linux boots a hybrid cgroup tree, so `kiri-init` exits 1
- Caused: none known
- Caused by: -
- Check: `wsl-hybrid-cgroup`

### #595 Copy: keep the archive's owners on PUT /containers/{id}/archive, and chown to Config.User on copyUIDGID (unreleased)
- Fixes: #594 PUT /containers/{id}/archive (docker cp) gives files to root; Docker keeps the archive's owners
- Caused: none known
- Caused by: -
- Check: `cp-in-keeps-owner`, `cp-in-keeps-dir-and-symlink-owner`, `cp-in-copy-uidgid`

### #673 Layers: an empty number in a tar header is 0, as in Docker, so servicebus-emulator unpacks (unreleased)
- Fixes: #618 Layers: an empty number in a tar header is 0, as in Docker, so servicebus-emulator unpacks
- Caused: none known
- Caused by: -
- Check: `import-empty-numbers`

### Engine: `seccomp=unconfined` warns that Kiri's host boundary stays in place (unreleased)
- Fixes: #516 Apache Iggy can't start: the host-boundary filter blocks io_uring, and `seccomp=unconfined` / `--privileged` can't lift it
- Caused: none known
- Caused by: -
- Check: `seccomp-unconfined-warns`, `seccomp-unconfined-colon-warns`, `seccomp-unconfined-api-warnings`, `seccomp-default-no-warning`, `seccomp-unconfined-io-uring-blocked`

### Build mirror: leave a registry's tags to the registry (unreleased)
- Fixes: #57 Builds for a foreign platform use the local image of the same tag and ignore --platform (Invalid ELF image for this architecture)
- Caused: none known
- Caused by: -
- Check: `build-platform-pulled-tag`, `build-local-tag`

### #464 Engine: oversized guest replies are capped to the frame limit instead of stopping the VM (unreleased)
- Fixes: #463 A big `docker top` or Files-tab listing restarts the whole VM
- Caused: none known
- Caused by: -
- Check: `top-frame-cap`

### #490 Engine: systempaths=unconfined, MaskedPaths and ReadonlyPaths are applied (unreleased)
- Fixes: #378 Engine: --security-opt systempaths=unconfined is ignored, breaking bubblewrap (bwrap) inside non-privileged containers
- Caused: none known
- Caused by: -
- Check: `systempaths-default`, `systempaths-unconfined`, `systempaths-unconfined-colon`, `systempaths-privileged`, `systempaths-inspect`, `systempaths-inspect-default`, `systempaths-inspect-privileged`, `systempaths-api-lists`, `systempaths-api-bad-rel`, `systempaths-api-bad-dotdot`, `systempaths-bwrap`, `systempaths-symlink-escape`

### Builder: restart an idle running builder after a registry settings change (unreleased)
- Fixes: #329 Support insecure-registries (plain-HTTP and self-signed private registries), and read Docker's daemon.json; #118 Registry mirrors for Docker Hub (Settings + CLI)
- Caused: none known
- Caused by: #119
- Check: `insecure-selfsigned-build`, `insecure-selfsigned-unlisted-build-refused`, `mirror-build`

### #608 Mac: the memory balloon leaves the guest its headroom, so containers don't stall every few seconds (unreleased)
- Fixes: #509 Containers on a user network get TCP resets under sustained load (Supabase local stack: Kong → PostgREST); #646 kiri-balloon oscillates violently on idle VM: 100% CPU, 18+ TB page-in thrashing, bloated host RAM; #210 macOS: containers report hundreds of GB of block reads while the guest has no page cache
- Caused: none known
- Caused by: -
- Check: none

### #430 Windows: hand docker_engine back to Docker Desktop before it starts (unreleased)
- Fixes: #426 Windows: Docker Desktop fails to start ("Access is denied" on \.\pipe\docker_engine) while Kiri serves the pipe
- Caused: none known
- Caused by: -
- Check: none

### #546 Linux: accounts from SSSD, LDAP or Entra ID can use the engine (unreleased)
- Fixes: #349 Setup fails with "no account named <user>" for directory (non-/etc/passwd) users
- Caused: none known
- Caused by: -
- Check: `access-directory-accounts`

### #119 Images: registry mirrors for Docker Hub, in Settings and the CLI (unreleased)
- Fixes: #118 Registry mirrors for Docker Hub (Settings + CLI); #329 Support insecure-registries (plain-HTTP and self-signed private registries), and read Docker's daemon.json; #611 Could support for pulling images from private repositories be added as soon as possible?
- Caused: `build()` and `prune()` in `daemon/builder.rs` took `Busy::new()` before `ensure_running()` checked `!builder_busy()`, so a running builder was never restarted after a mirror or insecure-registry change and `mirror-build` and `insecure-selfsigned-build` failed (found running `tests/linux-host.sh` on Linux 6.8)
- Caused by: -
- Check: `insecure-http-unlisted-refused`, `insecure-tls-unlisted-refused`, `insecure-login-unlisted-refused`, `insecure-cli-add`, `insecure-cli-refuses-everything`, `insecure-http-pull`, `insecure-http-push`, `insecure-selfsigned-pull`, `insecure-http-login`, `insecure-http-auth-pull`, `insecure-other-port-still-refused`, `insecure-docker-info`, `insecure-build`, `insecure-selfsigned-build`, `insecure-removed-refused`, `insecure-hand-edit`, `insecure-hand-edit-keeps-keys`, `mirror-http-pull`, `mirror-docker-info`, `mirror-build`, `insecure-cli-remove`, `mirror-cli-add`, `hub-downgrade-refused`, `socket-mount-settings-refused`, `mirror-cli-plain-needs-listing`, `insecure-daemon-json`

### #460 DNS: on a user-defined network, the next --dns server is tried when the first one refuses (unreleased)
- Fixes: #455 User-defined network: embedded resolver does not fall back when the first --dns server refuses (default bridge does)
- Caused: none known
- Caused by: -
- Check: `dns-user-net-next-after-refusal`, `dns-user-net-all-refused-fails-at-once`, `dns-user-net-next-after-silence`, `dns-user-net-fourth-server-unused`

### #712 Windows: enable both WSL optional components in one call (unreleased)
- Fixes: #297 Windows: setup fails with WSL_E_WSL_OPTIONAL_COMPONENT_REQUIRED - the "Subsystem for Linux" optional component is never enabled
- Caused: none known
- Caused by: -
- Check: none

### #468 Engine: replace DNS names when a container is renamed (unreleased)
- Fixes: #467 docker rename leaves stale DNS names on user-defined networks
- Caused: none known
- Caused by: -
- Check: `rename-dns-new`, `rename-dns-new-extra-net`, `rename-dns-old-gone`, `rename-dns-old-gone-extra-net`, `rename-dns-keeps-own-servers`, `rename-dns-alias-extra-net`, `rename-dns-ipv6-only-aaaa`, `rename-dns-ipv6-only-no-a`, `rename-dns-host-name-stays-host`, `rename-name-starts-with-letter`, `rename-dns-before`, `rename-dns-alias`, `rename-dns-ipv6-only-old-gone`

### #730 Registry: sign-in fields sent as JSON null read as empty, as in Docker (unreleased)
- Fixes: #654 Image pull ignores X-Registry-Auth when the JSON has null fields, so Testcontainers (docker-java) pulls from private registries get 401
- Caused: none known
- Caused by: -
- Check: `auth-null-fields`, `auth-null-fields-wrong`, `pull-auth-null-fields`, `pull-auth-null-std-b64`, `pull-auth-all-null`

### #716 Layers: a path named again as another kind takes the later entry, as in Docker (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `layer-same-path-retyped`

### #713 Windows: a wsl.exe that hangs after a wake is ended and docker is served on a new bridge (unreleased)
- Fixes: #93 After long idle / Windows sleep, `docker` fails with "Kiri is stopped: press Start" and the bridge is not rebuilt; #395 Windows: leftovers from the WSL restart fix (#318)
- Caused: none known
- Caused by: #318 (for #395)
- Check: none

### #709 Layers: set folder times faster on layers with many folders (unreleased)
- Fixes: #676 Image layers: directories lose their modification time (every one shows when Kiri unpacked the layer)
- Caused: none known
- Caused by: #677
- Check: `import-dir-mtime`, `layer-dir-times-alpine`, `layer-dir-times-edges`, `layer-dir-times-cp-out`, `layer-dir-times-commit`

### #705 Engine: containers reach the internet on a Linux host whose firewall drops forwarded traffic (unreleased)
- Fixes: #247 Bridge containers have no outbound TCP/UDP when host FORWARD policy is DROP (no accept or MASQUERADE rules for kiri0); #261 Linux: bridge containers can't reach Tailscale/VPN networks (NAT only on default-route NIC, bridges in no firewalld zone)
- Caused: none known
- Caused by: #696
- Check: `fwdrop-internet`, `fwdrop-user-network`, `fwdrop-rules`, `fwdrop-kept-apart`, `fwdrop-ufw-internet`, `fwdrop-ufw-reload`, `fwdrop-nft-warns`, `fwdrop-flush-rebuilt`, `fwdrop-ufw-rules`, `fwdrop-nft-advice-works`, `fwdrop-nft-warning-gone`

### #700 Linux: Kiri's networks keep clear of Docker's, whichever engine starts first (unreleased)
- Fixes: #489 Linux: default bridge takes 172.17.0.0/16 while docker0 already owns it — containers cannot reach their own gateway
- Caused: none known
- Caused by: -
- Check: `taken-default-bridge-moves`, `taken-pool-network-moves`, `taken-user-subnet-refused`, `taken-stop`, `taken-by-other-bridges`, `taken-wake`, `taken-default-bridge-internet`

### #704 Windows: docker brings Kiri back after WSL restarts, a wake or a dead bridge, and only a real Stop says Kiri is stopped (unreleased)
- Fixes: #93 After long idle / Windows sleep, `docker` fails with "Kiri is stopped: press Start" and the bridge is not rebuilt
- Caused: none known
- Caused by: -
- Check: `engine-stopped-says-kiri-start`

### #677 Layers: directories keep the layer's modification time, as in Docker (unreleased)
- Fixes: #676 Image layers: directories lose their modification time (every one shows when Kiri unpacked the layer)
- Caused: #709, walking each folder path from the layer root slowed first docker run on layers with 50,000 folders and kept the earlier mtime for duplicate path spellings (found benchmarking large layers)
- Caused by: -
- Check: `import-dir-mtime`, `layer-dir-times-alpine`, `layer-dir-times-edges`, `layer-dir-times-cp-out`, `layer-dir-times-commit`

### #696 Engine: containers reach the internet on a Linux host that also has Docker (unreleased)
- Fixes: #247 Bridge containers have no outbound TCP/UDP when host FORWARD policy is DROP (no accept or MASQUERADE rules for kiri0); #330 Linux: containers have no DNS on the default bridge; Compose/BuildKit builds can't resolve a digest-pinned base; bun install gets ConnectionRefused
- Caused: #705, rules placed in DOCKER-USER were not re-added after iptables -F DOCKER-USER and a failed iptables-legacy attempt was never retried (found testing firewall reloads)
- Caused by: -
- Check: `dockerfw-internet`, `dockerfw-rules`, `dockerfw-docker-kept-apart`, `dockerfw-docker-reachable`

### #685 Guest: an image with no layers starts (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `load-no-layers-run`, `build-no-layers-run`

### #684 Guest: a file time of 0 in a layer or a docker cp archive stays 0 (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `layer-special-files`, `cp-in-zero-time`

### #683 Guest: containers get runc's /dev/core link (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `dev-core-link`

### #682 Guest: images of 60 or more layers start (unreleased)
- Fixes: #253 Images with 60 or more layers fail to start: "mount …/rootfs: No such file or directory"
- Caused: none known
- Caused by: -
- Check: `build-65-layers-run`, `build-65-layers-lowest`, `layers-59-to-125`, `layers-125-lifecycle`

### #679 Guest: device nodes and fifos in image layers are unpacked as such (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `layer-special-files`, `userns-layer-devices`

### #664 Guest: a numeric user /etc/passwd does not list runs with group 0 (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `user-boundaries`, `user-numeric-unlisted-gid`

### #662 Guest agent: containers and build steps have no process or core-size limit, as on Docker Engine (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `build-ulimits`, `ulimit-default`, `ulimit-set`, `ulimit-set-inspect`

### #661 Image store: a docker rmi during save, load or push no longer deletes a blob in use (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `rmi-during-save`

### #660 Linux units: containers get Docker's process, core-size and task limits (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #659 Engine: on Linux, docker info's NCPU is the CPUs the engine may run on (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `ncpu-engine-cpus`, `ncpu-affinity`

### #658 Engine: a request over the agent's frame limit fails alone (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `frame-limit-request-alone`

### #680 Tests: rm-f-exit-code counts a docker wait that arrives after the removal as late (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `rm-f-exit-code`

### #670 Tests: two timing tests hold on a slow machine (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: #650
- Check: none

### #651 Engine: refused uploads end cleanly, a body that is too large gets an answer, and bind folders are made as Docker makes them (unreleased)
- Fixes: #500 docker load: a load that worked can be reported as failed ("broken pipe")
- Caused: none known
- Caused by: -
- Check: `bind-v-creates`, `bind-create-0200`, `body-too-large-answered`, `body-too-large-chunked`

### #650 Engine: a stop, kill or rm -f during a start waits for the start, as Docker does (unreleased)
- Fixes: no issue
- Caused: #670, start-wait unit tests used a 100 ms timing window that failed on a slow CI runner (found on the first CI run)
- Caused by: #621
- Check: `kill-during-start`, `kill-stuck-start`

### #644 Windows: a set-up Kiri opens its main window when WSL is slow to answer (unreleased)
- Fixes: #427 Windows: Kiri opens on "Install WSL" when WSL is installed but slow to answer
- Caused: none known
- Caused by: -
- Check: none

### #642 DNS: a container starts even when Kiri's listener on the network's gateway cannot be opened (unreleased)
- Fixes: #477 WSL 2 Linux host: user-defined bridge networks fail at gateway DNS bind (EINVAL)
- Caused: none known
- Caused by: -
- Check: none

### #637 UI: Terminal tab — each output lands under its own command (unreleased)
- Fixes: #338 Can't execute commands properly inside built in container terminal
- Caused: none known
- Caused by: -
- Check: none

### #636 UI: Logs tab — Find in logs keeps its focus while lists refresh (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #635 UI: Builds — a build two builders report is listed once (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #632 UI: Update card and Diagnostics › Logs — fit a narrow window (unreleased)
- Fixes: #614 UI: update card and Diagnostics > Logs break in narrow windows
- Caused: none known
- Caused by: -
- Check: none

### #601 Keep terminal command input focused during list refreshes (unreleased)
- Fixes: #586 [UI / Terminal] Input loses focus and cursor disappears every ~5s while typing or idle on Windows
- Caused: none known
- Caused by: -
- Check: none

### #291 UI: apply theme attribute on root element so theme switching works on Linux (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #122 VM disk: space freed inside Linux goes back to the Mac (unreleased)
- Fixes: #123 macOS: VM data.img retains host disk allocation after guest files are deleted
- Caused: none known
- Caused by: -
- Check: `after-trim-run`, `after-trim-user`, `after-trim-exec`

### #504 Mac: ~/.kiri/daemon.log stays under 5 MiB (unreleased)
- Fixes: #441 macOS: ~/.kiri/daemon.log has no size limit and keeps growing
- Caused: none known
- Caused by: -
- Check: none

### #631 Mac: each test app has its own Local Network identity, and a blocked pull says so (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #627 Windows: first run no longer flashes Install WSL, and a WSL that never answers is given 15 s (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `tests/ui/setup-wsl-unknown.js`

### #625 docker top: long formats, sorting, column widths and Docker's rule on titles (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `top-l`, `top-l-values`, `top-efl-cmd`, `top-sort`, `top-sort-k`, `top-width`, `top-title-refused`, `top-title-no-pid`

### #624 DNS: a container can run its own server on port 53, and builds on Windows use Kiri's resolver (unreleased)
- Fixes: #209 Windows: docker build hangs when a RUN step needs network (BuildKit has no usable DNS)
- Caused: none known
- Caused by: -
- Check: `dns-default-bridge-gateway`, `dns-default-bridge-no-loopback`, `build-resolvconf`, `build-no-public-resolver`, `user-net-own-dns-server`, `user-net-own-dns-names`, `user-net-own-dns-upstream`

### #623 Engine: prune and image list filters as Docker reads them; a label filter no longer deletes what lacks the label (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `image-ls-untagged-row`, `image-ls-dangling`, `image-ls-dangling-false`, `image-ls-until`, `system-prune-label`, `image-prune-label-keeps`, `image-prune-all-label-keeps`, `network-prune-until`, `volume-prune-keeps-opts`, `build-prune-until-date`

### #622 Engine: docker run --rm keeps exit code 137 when rm -f kills the container (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `rm-f-exit-code`

### #621 Engine: a container start can no longer hang beside docker system df, and a stuck start can be removed (unreleased)
- Fixes: #439 Linux: an agent crash goes unnoticed while an `--init` container runs, and the engine hangs until restarted
- Caused: #650, stop, kill and rm -f cancelled an in-flight start with 409 instead of waiting for it to finish and answering 204 as Docker does (found comparing start races with Docker)
- Caused by: -
- Check: `starts-beside-df`, `rm-f-stuck-start`, `agent-dies-beside-stuck-start`, `rm-f-during-start`, `stop-during-start`, `churn-beside-df`

### #628 Tests: two checks no longer pass or fail on a registry's refusal (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #615 Tests: Windows skips the kernel features WSL lacks, and a check the registry refused is run again (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #613 kiri update with a container is Docker's update; the suite can run through kiri's commands (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `update-memory`, `update-cpus`, `update-restart-policy`, `update-kept`

### #612 Engine: nine more answers as Docker gives them (unreleased)
- Fixes: #410 Docker Desktop import drops each container's writable layer (data outside volumes is lost); docker diff fails with chroot error
- Caused: none known
- Caused by: -
- Check: `limit-shares-default`, `limit-shares-inspect`, `status-tag`, `status-connect`, `status-disconnect`, `status-exec-detached`, `status-start-still-204`, `api-too-old`, `api-too-old-status`, `api-min-served`, `api-newer-served`, `cp-proc-by-link`, `cp-sys-by-link`, `cp-link-still-copies`, `cp-tar-mode`, `diff-never-started`, `commit-never-started`, `create-missing-network`, `missing-network-inspect`, `start-missing-network`, `start-missing-network-status`, `run-missing-network`, `run-missing-network-no-pull`, `run-missing-network-removed`

### #600 Engine: a missing container named at create is a 400, as Docker answers, so the docker CLI no longer pulls the image first (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `link-missing`, `netns-missing`, `pid-container-unknown`, `volumes-from-unknown`

### #596 Engine: image inspect reports uncompressed layer IDs, and image labels are read once per image (unreleased)
- Fixes: #573 image inspect reports compressed manifest digests in RootFS.Layers instead of uncompressed diff_ids (breaks trivy image --image-src docker)
- Caused: none known
- Caused by: #393
- Check: `image-inspect-rootfs-diffid`, `image-labels-inspect`, `image-labels-filter`, `image-labels-filter-not`, `image-labels-api-empty`, `container-labels-inherited`, `container-labels-override`, `commit-keeps-labels`

### #360 A user's own group is one of its supplementary groups, as with Docker (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `user-groups-primary`, `user-groups-exec`

### #276 Images: `docker images localhost:5000/app` finds the image (a registry port is not a tag) (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #552 Engine: a taken container name says which container has it, as Docker does (Testcontainers reaper) (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #592 Engine: a pull sent with a JSON body no longer breaks the next request (Testcontainers for Node) (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #393 Engine: expose image Config.Labels and inherit image labels on container create (unreleased)
- Fixes: #206 Image inspect omits Config.Labels even though labels exist in the exported image config
- Caused: #596, reading each image's config from disk on every listing slowed 200-image docker images calls from ~0.4 ms to ~4-5 ms (found while updating image inspect)
- Caused by: -
- Check: none

### #590 Stop on a stopped container, and removing a build already gone, are no longer errors (unreleased)
- Fixes: no issue
- Caused: #1132, stopping an auto-removed `--rm` container in the UI still failed on `404`, and `Response::error()` returned an empty string on empty error bodies
- Caused by: -
- Check: `machine-stop-again`, `machine-start-again`

### #588 Engine: eight Docker behaviour differences fixed (--volumes-from, --pid, docker top, exposed ports, connection close) (unreleased)
- Fixes: #347 Engine: `--pid container:NAME` and `--pid host` are dropped without an error; #348 API: `docker top` ignores the ps arguments (`ps_args`); #423 Kiri reports a custom bridge name that it does not use; #440 Images: a damaged images.json is repaired without a warning, and the image made last drops out of the list; #450 Engine: `--volumes-from` is ignored without a word, so backups made with it are empty; #479 .NET Testcontainers 4.11.0 hangs after container-start 204 response on Kiri 0.2.1; #492 docker inspect leaves unpublished EXPOSE ports out of NetworkSettings.Ports, so Traefik's docker provider cannot find a container's port; #520 Daemon ignores `Connection: close` on Windows named pipe; Docker.DotNet / Testcontainers hang on 204 responses; #551 Engine exec inspect returns status code null for not finished commands
- Caused: none known
- Caused by: #242 (for #440)
- Check: `connection-close-start`, `http10-start-closes`, `keep-alive-start-stays`, `connection-close-said`, `http10-ping-closes`, `pid-mode-inspect`, `pid-container-sees`, `pid-container-pid1`, `pid-host-sees-more`, `pid-own-default`, `pid-container-stopped`, `pid-container-unknown`, `bridge-name-refused`, `bridge-name-nothing-made`, `bridge-name-empty`, `port-exposed-null`, `port-exposed-stopped`, `volumes-from-running`, `volumes-from-ro`, `volumes-from-inspect`, `volumes-from-stopped`, `volumes-from-unknown`, `volumes-from-anon-kept`, `top-aux`, `top-aux-master`, `top-eo`, `top-eo-rss`, `top-ps-args-refused`, `ij-setup`, `ij-info-warns`, `ij-info-names-lost`, `ij-layers-kept`, `ij-layers-kept-next-start`, `ij-warning-gone`

### #584 Networks: a container can leave its first network, as with Docker (unreleased)
- Fixes: #418 Kiri refuses to disconnect a container from its first network, and .NET Aspire (DCP) fails
- Caused: none known
- Caused by: -
- Check: `leave-first-network`, `leave-first-inspect`, `leave-first-default-route`, `leave-first-dns`, `leave-first-no-eth1`, `leave-first-running-refused`, `leave-last-network`, `leave-last-reconnect`, `leave-first-network-rm`

### #582 Engine: an empty --entrypoint clears the image's, as Docker does (unreleased)
- Fixes: #445 docker run --entrypoint= (empty) fails: exec "/usr/local/bin/": is a directory (Docker resets the entrypoint)
- Caused: none known
- Caused by: -
- Check: `entrypoint-empty-eq`, `entrypoint-empty-arg`, `entrypoint-empty-no-cmd`

### #581 DNS: a container's networks are searched by network name, as Docker does (unreleased)
- Fixes: #294 Embedded DNS answers from the first-joined network, so Compose service aliases resolve to another project's container
- Caused: none known
- Caused by: -
- Check: `dns-own-project-first`, `dns-shared-still-searched`

### #562 Engine: docker load accepts gzip-compressed archives (unreleased)
- Fixes: #528 Windows: docker load fails on gzip-compressed archives: "numeric field did not have utf-8 text ... when getting cksum"
- Caused: none known
- Caused by: -
- Check: `load-gzip`

### #451 Engine: the ancestor filter matches the image a name means, as in Docker, not every tag of it (unreleased)
- Fixes: #442 Engine: `docker ps --filter ancestor=alpine` also lists containers of other alpine tags
- Caused: none known
- Caused by: -
- Check: `filter-ancestor-tag`, `filter-ancestor-id`, `filter-ancestor-no-glob`

### #428 Engine: --add-host overrides host.docker.internal, as on Docker (unreleased)
- Fixes: #425 `--add-host host.docker.internal:<ip>` is ignored: Kiri's own entry comes first in /etc/hosts
- Caused: none known
- Caused by: -
- Check: `add-host-override`

### #507 Networks: a container on the default bridge that joins a user network resolves its names (unreleased)
- Fixes: #449 A container on the default bridge that joins a user network can't resolve that network's names (k3d's load balancer fails)
- Caused: none known
- Caused by: -
- Check: `connect-running-resolv`, `connect-running-dns`, `connect-before-start-dns`, `connect-dns-internet`

### #448 Networks: the id filter is a regular expression, as in Docker, so k3d finds its network (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `filter-network-id-regex`, `filter-network-id-short`

### #351 Networks: the address pool skips only on-link routes, as Docker does (unreleased)
- Fixes: #228 Linux: `docker network create` without an explicit subnet always fails with "no free subnet left" (breaks kind)
- Caused: none known
- Caused by: -
- Check: none

### #564 Localization: Korean's Compose Discard is not Cancel (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #576 Localization: Italian's Switch back is not Go back (unreleased)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #561 UI: First launch — a failed setup step waits in a checklist instead of closing Kiri (0.2.2)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #558 UI: Compose — Remove project takes it off the list, and an empty section says so every time (0.2.2)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #548 UI: Lists — a refresh no longer lays out every row again (0.2.2)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #547 UI: Compose — folding a project keeps its row under the pointer (0.2.2)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #540 Networks: Testcontainers for .NET joins only its own network, and aliases resolve (0.2.2)
- Fixes: #407 Container created with only NetworkingConfig.EndpointsConfig also joins bridge; network aliases don't resolve (breaks Testcontainers WithNetworkAliases)
- Caused: none known
- Caused by: -
- Check: `testcontainers-endpoints`

### #521 Engine: a named pipe read, or a writer that never stops, no longer holds the agent (0.2.2)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #519 Windows: the window opens whatever the page's size (0.2.2)
- Fixes: #495 Windows: Blank screen on launch - assembled page exceeds WebView2 NavigateToString 2MB limit; #281 [Windows] RTL languages (Arabic and Persian) cause blank UI after restart
- Caused: none known
- Caused by: -
- Check: none

### #506 Security: import runs only an official image as its volume helper (0.2.2)
- Fixes: no issue
- Caused: none known
- Caused by: #491
- Check: none

### #505 Windows: launching Kiri at login no longer undoes a Stop (0.2.2)
- Fixes: #394 Windows: launching Kiri at login undoes a Stop
- Caused: none known
- Caused by: -
- Check: none

### #491 Import: volumes, shared-network containers and digest-pinned images come across; a volume in use is not copied (0.2.2)
- Fixes: #345 kiri import copies a volume while a running container is writing to it, and reports done; #375 kiri import: containers using --network container:<id> fail with "conflicting options: hostname and the network mode" and drop container options; #376 kiri import: volume import fails when source lacks 5 hardcoded helper images, and container import leaves empty volumes marked "Already in Kiri"; #377 kiri import: containers using digest-pinned untagged images (repo@sha256:...) fail with "No such image"
- Caused: #506, the volume-import helper was chosen by image name and author-set creation date rather than an official pull digest (found in a review of merges since 0.2.1)
- Caused by: -
- Check: none

### #334 Container files in Finder show volumes and bind mounts (0.2.2)
- Fixes: #317 macOS: a container's Files tab shows only the image's files; volumes, bind mounts and files written at runtime show "This folder is empty"
- Caused: none known
- Caused by: -
- Check: `finder-volume`, `finder-bind`

### #332 Mac: the traffic lights stay in the strip after switching themes (0.2.2)
- Fixes: #187 macOS: window traffic-light buttons shift upward after switching themes
- Caused: none known
- Caused by: -
- Check: none

### #352 Mac: ⌘C, ⌘V, ⌘X, ⌘A and ⌘Z work in the window's text fields (0.2.2)
- Fixes: #340 Unable to copy & paste anything from/to textfield in setting panel
- Caused: none known
- Caused by: -
- Check: none

### #60 Security: Linux, WSL: containers reach the internet and are firewalled on kernels before 6.3 (0.2.2)
- Fixes: #44 Bridge-network containers have no outbound connectivity on Windows/WSL 2 (no MASQUERADE rule for bridge subnets); #432 Linux host on kernel 5.15: containers get no network ("kiri-init: no uplink: Invalid argument")
- Caused: none known
- Caused by: -
- Check: none

### #406 Ports: a published TCP connection stays open however long it is quiet (0.2.2)
- Fixes: #388 Published ports close TCP connections after ~300 s of inactivity
- Caused: none known
- Caused by: -
- Check: none

### #476 Engine: a tmpfs volume keeps its owner and mode; e2e checks for healthchecks, Compose and locked-down runs (0.2.2)
- Fixes: #296 Engine: a tmpfs volume loses its uid, gid and mode when the image doesn't have the mount target; #358 e2e has no checks for healthchecks, Compose depends_on conditions, up --wait or up --build
- Caused: none known
- Caused by: -
- Check: `health-healthy`, `health-unhealthy`, `health-streak`, `health-timeout`, `health-start-interval`, `health-filter-unhealthy`, `health-filter-healthy`, `compose-wait`, `compose-db-healthy`, `compose-built`, `compose-host-to-ctr`, `compose-ctr-to-host`, `compose-down-keeps`, `locked-tmpfs`, `locked-ro-root`, `locked-caps`, `locked-nnp`, `locked-not-pid1`, `locked-only-lo`, `tmpfs-volume-owner`, `tmpfs-volume-owner-restart`, `volume-copy-up-owner`

### #452 Engine: a damaged container list no longer costs containers their logs, files or volumes (0.2.2)
- Fixes: #438 Engine: a damaged containers.json makes the engine delete every container's logs and files
- Caused: #493 (open PR), jsonfile::sync opened a read-only handle before calling sync_all(), failing with PermissionDenied (os error 5) on Windows (found by jsonfile::tests::replace_leaves_only_the_new_file)
- Caused by: -
- Check: `cj-copy-kept`, `cj-info-warns`, `cj-readable-listed`, `cj-nothing-deleted`, `cj-nothing-deleted-after-run`, `cj-readable-logs`, `cj-readable-files`, `cj-prune-refused`, `cj-prune-kept-volumes`, `cj-volume-rm-refused`, `cj-volume-rm-kept-volumes`, `cj-next-start-deletes-nothing`

### #447 Engine: the agent does not wait on an old process's output when its process ID is reused (0.2.2)
- Fixes: no issue
- Caused: none known
- Caused by: #341
- Check: none

### #363 Engine: an --init container's PID 1 keeps none of the agent's descriptors (0.2.2)
- Fixes: #248 Removing a network leaks its DNS listener: next network on the same subnet fails with 'dns bind: Address in use'; #439 Linux: an agent crash goes unnoticed while an `--init` container runs, and the engine hangs until restarted
- Caused: none known
- Caused by: -
- Check: `network-rm-init-gateway-dns`, `network-rm-failed-start-gateway-dns`, `network-rm-init-same-subnet`, `network-rm-init-dns`, `init-stdin-eof`

### #255 Engine: loop devices in the guest kernel (0.2.2)
- Fixes: #254 losetup fails in privileged containers: the guest kernel has no loop devices
- Caused: none known
- Caused by: -
- Check: none

### #372 /info reports the daemon's time, so Compose 5.7 attaches (0.2.2)
- Fixes: #346 `/info` returns an empty `SystemTime`, which breaks attached `docker compose up` and `docker compose logs -f` on Compose 5.7+
- Caused: none known
- Caused by: -
- Check: `info-system-time`

### #313 Fixes from reviewing the 0.2.2 merges: VM boot, docker rm, import and setup edge cases (0.2.2)
- Fixes: #408 Kiri `import` command not working
- Caused: none known
- Caused by: #267, #306, #307, #312
- Check: `crash-rm-frees-layer`, `created-rm-frees-layer`

### #398 Fix layer extraction of hard links to symlinks (0.2.2)
- Fixes: #302 Layers with an absolute hard-link target fail to unpack (failed to unpack usr/bin/perl5.38.2); #409 Unpack fails when a hard link targets a symlink (breaks Nix images such as supabase/postgres)
- Caused: none known
- Caused by: -
- Check: `layer-hardlink-symlinks`

### #390 Testcontainers' Mongo, and other exec-based containers, start on Kiri (0.2.2)
- Fixes: #387 exec start / attach answer 101 to clients that didn't ask to upgrade; Testcontainers reads no ExitCode
- Caused: none known
- Caused by: -
- Check: `testcontainers-exec`

### #198 Engine: close the connection when the client sends `Connection: close` (0.2.2)
- Fixes: #225 Windows: Docker API ignores Connection: close, so a body-less 204 (container start) hangs Testcontainers for .NET
- Caused: none known
- Caused by: -
- Check: `testcontainers-close`

### #343 Containers: exec straight after start finds the image's users (0.2.2)
- Fixes: #311 Linux: immediate docker exec fails with unknown user after starting a container with a fresh named volume; #416 Named volume is only partly populated when the container is reported started; #527 PUT /containers/{id}/archive right after /start answers 200 but the file never appears (breaks Testcontainers LocalStack)
- Caused: none known
- Caused by: -
- Check: `testcontainers-copy-after-start`, `volume-user-ready`

### #242 image store: atomic writes, a write lock, and fail-soft index recovery (0.2.2)
- Fixes: #224 image store: a shorter rewrite leaves trailing bytes in images.json, and every pull fails
- Caused: #440 (fixed in #588), repairing a damaged images.json happened silently with no docker info warning and let the next start delete unpacked layers of dropped images (found reproducing index recovery)
- Caused by: -
- Check: none

### #403 Engine: images list newest first, and a missing working directory is made for non-root and read-only containers (0.2.2)
- Fixes: #364 Image list order differs from Docker Engine: older images appear first; #370 Non-root container with a missing WorkingDir fails to start (os error 2); breaks DDEV
- Caused: none known
- Caused by: -
- Check: `images-newest-first`, `workdir-created-nonroot`, `workdir-created-nonroot-mode`, `workdir-created-readonly`, `workdir-created-readonly-nonroot`

### #392 Engine: the name filter is a regular expression, as in Docker, so k3d finds its nodes (0.2.2)
- Fixes: #385 Engine: `name` filter is not a regex (`^[/]?name$` matches nothing), so `k3d cluster create` fails
- Caused: none known
- Caused by: -
- Check: `filter-name-regex-k3d`, `filter-name-regex-optional-slash`, `filter-name-regex-class`, `filter-name-regex-anchored`

### #396 Tests: kiri-init unit tests compile again after #371 (0.2.2)
- Fixes: no issue
- Caused: none known
- Caused by: #341, #371
- Check: none

### #318 Windows: Docker works again after WSL restarts (0.2.2)
- Fixes: #93 After long idle / Windows sleep, `docker` fails with "Kiri is stopped: press Start" and the bridge is not rebuilt
- Caused: #395 (open; items 1 and 4 addressed in #713), four leftovers in the Windows WSL restart path: bridge stays on an old engine for a session, a dead socket waits 25 s per start, back-off errors outlast their cause, and Start's retry loop can hold the engine thread (filed after #318)
- Caused by: -
- Check: none

### #298 Fix Linux container restart overlayfs EBUSY when rootfs mount stays pinned (0.2.2)
- Fixes: #230 Linux: container overlay mounts leak across a daemon restart — nothing can start until manually unmounted
- Caused: none known
- Caused by: -
- Check: `start-after-service-restart`

### #371 Security: seccomp profiles are applied, and the default filter matches Docker's (0.2.2)
- Fixes: #130 Container security: custom seccomp profiles without weakening Kiri host isolation; #327 Default seccomp filter denies read-only adjtimex (modes=0); #48 Gaps against OrbStack: engine doesn't restart after update, docker build fails (buildkit layer not unpacked), no inotify on bind mounts, no default seccomp
- Caused: #396, adding the seccomp field to Process broke compilation of Process::for_test from #341 (found running cargo test -p kiri-init on Linux)
- Caused by: -
- Check: `seccomp-info`, `seccomp-custom-profile`, `seccomp-custom-rest-allowed`, `seccomp-bad-profile-refused`, `seccomp-bad-profile-says-why`, `seccomp-vsock-custom`, `seccomp-exec-profile`, `seccomp-privileged-keeps-profile`, `seccomp-profile-denying-seccomp-runs`, `seccomp-profile-killing-seccomp-runs`, `seccomp-overlapping-rules-higher-index-first`, `seccomp-profile-late-under-no-new-privileges`, `seccomp-profile-early-without-no-new-privileges`

### #341 Engine: signals only reach running processes, and a failed start leaves no DNS name (0.2.2)
- Fixes: #324 Linux: a signal can reach a reused process ID after a container exits; #325 Linux: a failed start leaves the container's name in the embedded DNS
- Caused: #396, Process::for_test added here stopped compiling on Linux once #371 added the seccomp field to Process (found running cargo test -p kiri-init on Linux); #447, draining an exited process's pipes with a blocking read on PID reuse could hang the single-threaded agent if a leftover child still held the pipe open (found before 0.2.2 shipped)
- Caused by: -
- Check: `dns-failed-start-gone`, `failed-start-no-dns`

### #320 Bind mounts: saves made on the Mac reach file watchers in containers (0.2.2)
- Fixes: #310 Files changed on the Mac send no inotify events into containers (hot reload doesn't fire); #48 Gaps against OrbStack: engine doesn't restart after update, docker build fails (buildkit layer not unpacked), no inotify on bind mounts, no default seccomp
- Caused: none known
- Caused by: -
- Check: `bind-inotify`

### #321 One shared root mount per container, so docker cp never mounts it twice (0.2.2)
- Fixes: #227 Linux: every `docker build` fails — Kiri's internal builder container cannot start (mount rootfs: Resource busy)
- Caused: none known
- Caused by: -
- Check: `cp-during-start-one-mount`, `cp-during-restart`, `failed-start-frees-root`, `cp-stopped-unmounts`

### #312 Containers start and commit correctly on kernels with overlayfs index on (Arch, CachyOS) (0.2.2)
- Fixes: #227 Linux: every `docker build` fails — Kiri's internal builder container cannot start (mount rootfs: Resource busy); #246 buildx docker-container builder fails on first start: mount rootfs Resource busy (os error 16); #230 Linux: container overlay mounts leak across a daemon restart — nothing can start until manually unmounted
- Caused: #313, two concurrent first mounts of a fresh container could mark its layer plain and mount with kernel defaults (found reviewing the 0.2.2 merges)
- Caused by: -
- Check: `commit-renamed-dir`, `cp-then-start`

### #309 GET /distribution/{name}/json: image update checks (Watchtower, Arcane) work on Kiri (0.2.2)
- Fixes: #257 GET /distribution/{name}/json is missing, so image-update checks in Docker tools fail
- Caused: none known
- Caused by: -
- Check: `distribution`, `distribution-missing`

### #307 Opening Kiri from Finder no longer quits silently when a shell profile is a link to nothing (0.2.2)
- Fixes: #250 macOS: launching Kiri from Finder/Dock exits silently (open returns 0), and the log records command="" instead of what failed; #457 App exits with "Permission denied (os error 13)" when ~/.zshrc / ~/.zprofile are read-only
- Caused: #313, some setup steps still failed without naming the step, and unit tests wrote into ~/.kiri/logs (found reviewing the 0.2.2 merges)
- Caused by: -
- Check: none

### #306 kiri import: say plainly when OrbStack or Docker Desktop isn't running, and use whichever is (0.2.2)
- Fixes: #266 kiri import --list fails on a fresh machine when the default source context does not exist; #408 Kiri `import` command not working
- Caused: #313, kiri import --list with an item, unknown flags or --help ran a full import instead of showing usage (found reviewing the 0.2.2 merges)
- Caused by: -
- Check: none

### #273 docker inspect reports a container's port bindings and exposed ports (0.2.2)
- Fixes: #293 docker inspect returns HostConfig.PortBindings: null for published ports; #422 docker inspect omits HostConfig.PortBindings for published ports
- Caused: none known
- Caused by: -
- Check: `port-inspect`

### #270 Windows: Settings → Import brings images, volumes and containers over from Docker Desktop (0.2.2)
- Fixes: #268 [Bug] Docker image/container import fails on Windows
- Caused: none known
- Caused by: -
- Check: none

### #267 Engine: always and unless-stopped containers come back after the VM crashes (0.2.2)
- Fixes: #50 macOS: the VM stops several times a day under load (guest kernel BUG in skb_segment on ip_forward); --restart always containers stay down
- Caused: #313, putting the guest console log on the VM boot path blocked boot when the log was unwritable, and docker rm stopped deleting writable layers of crash-stopped, shutdown-stopped or never-started containers (found reviewing the 0.2.2 merges)
- Caused by: -
- Check: `crash-kill`, `crash-recovers`, `crash-restart-count`

### #264 Engine: restarts on the new version after every update (0.2.2)
- Fixes: #48 Gaps against OrbStack: engine doesn't restart after update, docker build fails (buildkit layer not unpacked), no inotify on bind mounts, no default seccomp
- Caused: none known
- Caused by: -
- Check: none

### #240 daemon: percent-decode the request path before routing (0.2.2)
- Fixes: #223 Docker API image inspect returns 404 when the repository slash is URL-encoded
- Caused: none known
- Caused by: -
- Check: `image-inspect-encoded-slash`, `image-inspect-plain-slash`

### #243 Engine: Testcontainers works — Docker engine version, kept-alive copies, the image's command for an empty Cmd (0.2.1)
- Fixes: #222 Testcontainers still unusable: /version reports 0.2.0, and wait strategies never see container logs; #83 fix(buildx): bootstrap can reset the container-start connection; #121 Command is ignored when starting a container from testcontainers (using http api)
- Caused: none known
- Caused by: -
- Check: `testcontainers-version`, `testcontainers-cmd`, `testcontainers-keepalive`, `testcontainers-follow`, `testcontainers-follow-created`, `testcontainers-timestamps`, `buildx-copy-then-start`, `buildx-bootstrap-loop`, `version-kiri-component`, `socket-mount-reaches-kiri`

### #238 UI: Sidebar — the Linux VM card fits in every language (0.2.1)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #234 Engine: Start and Stop no longer race; Stop is parallel; exit codes match Docker (0.2.1)
- Fixes: no issue
- Caused: none known
- Caused by: #181, #183
- Check: `exit-126-not-executable`, `not-executable-msg`, `exit-127-missing-path`, `engine-stop`, `engine-stop-all-down`, `engine-stop-then-docker-stop`, `engine-start`, `engine-start-brings-back`, `engine-start-then-stop`, `engine-start-then-stop-none-run`, `engine-start-then-stop-refused`, `engine-start-again`, `engine-start-again-brings-back`, `ss-stop`, `ss-stop-all-down`, `ss-docker-stop-while-stopped`, `ss-start`, `ss-start-brings-back`, `ss-stop-again`, `ss-start-then-stop`, `ss-start-then-stop-none-run`, `ss-start-then-stop-refused`, `ss-restarted-start`, `ss-restarted-brings-back`, `ss-restarted-all-always`, `exit-127-missing`, `dir-msg`, `exec-dir-msg`, `no-shebang`, `missing-interpreter`, `exec-no-shebang`, `init-no-shebang`, `init-missing-interpreter`, `exit-126-exec`

### #233 USB: devices Kiri waits for are listed, can be let go, and are never lost on a quick drop (0.2.1)
- Fixes: no issue
- Caused: none known
- Caused by: #212
- Check: none

### #232 Networks: disconnecting from two networks works, and the address is always given back (0.2.1)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `disconnect-first-then-second`, `connect-into-gap`, `connect-into-gap-addresses`, `disconnect-all-in-any-order`, `network-rm-after-disconnects`

### #231 Mounts: a linked bind folder follows its link again after a restart (Mac) (0.2.1)
- Fixes: no issue
- Caused: none known
- Caused by: #178
- Check: `bind-link-repointed`

### #216 Containers: a stop that cancels a pending restart wins over that restart (0.2.1)
- Fixes: no issue
- Caused: none known
- Caused by: #142
- Check: none

### #142 Containers: finish stopping before answering lifecycle requests (0.2.1)
- Fixes: no issue
- Caused: #216, making stop answer 304 when nothing is running left restarts held while Kiri was stopped uncancellable, and a stop racing a backoff restart still let the container start (found in follow-up testing)
- Caused by: -
- Check: `lifecycle-response-status`

### #212 USB: a device that drops off the Mac's bus is attached again when it comes back (0.2.1)
- Fixes: #202 USB device detaches by itself after ~8 minutes idle (ESP32-S3)
- Caused: #233, a USB device that returned and disconnected again before the watcher marked it back was lost from the wait list, and the wait list could not be seen or cancelled (found in review)
- Caused by: -
- Check: none

### #208 Guest kernel: amd64 containers start again under macOS 15's Rosetta (0.2.1)
- Fixes: #199 Every linux/amd64 container crashes with "rosetta error: unhandled auxillary vector type 29" (SIGTRAP) on Apple Silicon
- Caused: none known
- Caused by: -
- Check: `rosetta-no-auxv-29`

### #197 UI: Linux VM card — show the engine's real state after any Start or Stop (0.2.1)
- Fixes: #188 UI: the sidebar's VM card shows Off after Start from the main area's empty state
- Caused: none known
- Caused by: -
- Check: none

### #196 Give every container and exec a session of its own (0.2.1)
- Fixes: #191 Linux host: daemon gets SIGTERM and the whole engine stops on `docker compose stop` of containers restarted at boot
- Caused: none known
- Caused by: -
- Check: `session-own`, `exec-session-own`

### #186 Ports: say once why the VM's NAT network is unreachable (0.2.1)
- Fixes: #170 请看提交的报告
- Caused: none known
- Caused by: -
- Check: none

### #185 Terminal: a resize that macOS puts back is set again (0.2.1)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #184 Linux: stopping the engine removes its bridges and nftables table (0.2.1)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #183 Containers: a start failure names its real cause and gets Docker's exit code (0.2.1)
- Fixes: #170 请看提交的报告
- Caused: #234, failed-start exit codes still returned 127 instead of 126 for non-executable files and differed from Docker for directories and broken scripts
- Caused by: -
- Check: none

### #181 Stop: the daemon stays up, so launchd stops restarting it every 10 s and Start works (0.2.1)
- Fixes: #170 请看提交的报告
- Caused: #234, starting held containers in a background thread without locking against Stop let Start followed quickly by Stop leave containers running while Kiri reported stopped
- Caused by: -
- Check: none

### #178 Mounts: /etc paths work on a Mac, and a linked source is followed (0.2.1)
- Fixes: #170 请看提交的报告
- Caused: #231, resolving macOS bind-mount symlinks only at create meant repointing a link and restarting the container still mounted the old folder (regression from 0.2.0)
- Caused by: -
- Check: none

### #176 Ports: "already allocated" names the program that has the port (0.2.1)
- Fixes: #170 请看提交的报告
- Caused: none known
- Caused by: -
- Check: none

### #174 kiri on the PATH finds the guest kernel (0.2.1)
- Fixes: #170 请看提交的报告
- Caused: none known
- Caused by: -
- Check: none

### #161 CI: speed check rebuilds the change instead of keeping main's binary (0.2.1)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #120 A language picked from the menu shows everywhere at once (0.2.1)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #144 usb: don't poison PENDING when a device is already attached (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #52 Guest kernel: backport the upstream GRO frag_list fix behind the skb_segment BUG (0.2.0)
- Fixes: #50 macOS: the VM stops several times a day under load (guest kernel BUG in skb_segment on ip_forward); --restart always containers stay down
- Caused: none known
- Caused by: -
- Check: none

### #106 Non-root containers own their stdio, so php-fpm and nginx can open their logs (0.2.0)
- Fixes: #98 Non-root containers can't reopen stdout/stderr (/proc/self/fd/2, /dev/stderr → EACCES), which breaks php-fpm and nginx images
- Caused: none known
- Caused by: -
- Check: `stdio-reopen-nonroot`, `stdio-reopen-exec`, `stdio-dev-null-kept`

### #117 Windows: setup carries on after a failed engine step (0.2.0)
- Fixes: #92 `setup.json` `done:false` leaves Kiri silently dead — no retry, engine never starts
- Caused: none known
- Caused by: -
- Check: none

### #114 Start: send a container's layers again if the engine lost them (0.2.0)
- Fixes: #48 Gaps against OrbStack: engine doesn't restart after update, docker build fails (buildkit layer not unpacked), no inotify on bind mounts, no default seccomp
- Caused: none known
- Caused by: #2
- Check: `start-restores-layer`

### #113 docker system df: real sizes for images, containers and volumes (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `system-df-sizes`

### #111 kiri machine: shell works on Linux hosts and on Windows (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #110 Domain router: a container that publishes port 80 or 443 gets it (0.2.0)
- Fixes: #97 Domain router always binds ports 80/443, even with Domains turned off, and the app-started daemon ignores KIRI_HTTP_PORT
- Caused: none known
- Caused by: -
- Check: `domain-port-yield`, `domain-port-back`

### #109 CI: let runs on main finish instead of cancelling each other (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #76 Bind mounts: a new file without owner read can be created, as on Linux (0.2.0)
- Fixes: #72 Bind mounts (macOS): open(O_CREAT|O_WRONLY, 0200) fails with EACCES, breaking Node's native fs.cpSync
- Caused: none known
- Caused by: -
- Check: `bind-create-0200`

### #107 VM clock: keep it on the Mac's time after the Mac sleeps (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #108 machine shell: reach the same engine as the other machine commands (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #104 Copy into containers: accept gzip archives, so DDEV starts (0.2.0)
- Fixes: #99 Getting issue with DDEV
- Caused: none known
- Caused by: -
- Check: none

### #103 docker load: images saved by podman and older Docker load again (0.2.0)
- Fixes: #85 docker load / import always fail (400): "archive is missing <config>.json" though the file is in the tar — cannot ingest local images
- Caused: none known
- Caused by: -
- Check: none

### #102 Engine API: report the real kernel on Linux (0.2.0)
- Fixes: #79 fix(api): native Linux reports a hardcoded kernel version
- Caused: none known
- Caused by: -
- Check: none

### #101 Windows: setup reaches a proxy on Windows' loopback, and says why a pull failed (0.2.0)
- Fixes: #94 Setup failure is undiagnosable: "the test container did not run" hides the real cause; #91 Setup failure is undiagnosable: "the test container did not run" hides the real cause
- Caused: none known
- Caused by: -
- Check: none

### #96 USB passthrough (beta): USB devices in containers on macOS, Windows and Linux (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #43 docker run -i: see the end of stdin every time (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `stdin-end-every-time`

### #75 Mac: the Finder mount never covers your files or another mount at ~/Kiri (0.2.0)
- Fixes: #40 macOS: the Finder mount hides an existing ~/Kiri folder and force-unmounts other mounts
- Caused: none known
- Caused by: -
- Check: none

### #22 Linux: the window no longer flickers with WebKitGTK 2.54 (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #47 Linux packages install beside Docker's own Compose and buildx (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #67 docker push: RepoDigests names what the registry has, as with Docker (0.2.0)
- Fixes: #64 After `docker push`, RepoDigests holds the image ID instead of the registry's manifest digest
- Caused: none known
- Caused by: -
- Check: `push-repo-digest`, `push-failed-no-digest`

### #70 Builds: amd64 steps run through Rosetta on Apple silicon, not QEMU (0.2.0)
- Fixes: #66 bun install aborts under linux/amd64 emulation on Apple Silicon (QEMU SIGABRT), works on OrbStack
- Caused: none known
- Caused by: -
- Check: none

### #56 UI: keep Images Actions visible when a tag is long (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #63 Guest kernel: per-process I/O accounting, so Typesense starts (0.2.0)
- Fixes: #41 Crash on Typesense startup (SIGSEGV): kernel missing CONFIG_TASK_IO_ACCOUNTING (/proc/self/io)
- Caused: none known
- Caused by: -
- Check: none

### #51 Linux: revoke removed users' engine access (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #24 Views open at the top, not where the last page was scrolled to (0.2.0)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #37 Volumes over a bind get the image's files, as on Docker (0.1.18)
- Fixes: #30 bug: Sub-volumes under host bind mounts inherit host directory instead of base image layer
- Caused: none known
- Caused by: -
- Check: `vol-copyup-under-bind`

### #34 e2e: test the engine under test, never the installed Kiri (0.1.18)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #28 Linux: privileged containers get their own /dev, never the host's (0.1.18)
- Fixes: #26 Linux Host: Starting privileged container (kiri k8s) unlinks /dev/ptmx, breaking terminal creation
- Caused: none known
- Caused by: -
- Check: `privileged-host-ptmx`, `privileged-devices`, `privileged-tty`

### #21 e2e: wait for nginx on the internal network; ping without NET_RAW works, as on Docker (0.1.18)
- Fixes: no issue
- Caused: none known
- Caused by: #19
- Check: `cap-drop-net-raw`, `internal-same-net`, `cap-drop-net-raw-ping`

### #20 Guest kernel: the rest of netfilter, tc, socket diagnostics and the usual interfaces (0.1.18)
- Fixes: #14 Guest kernel: missing nftables expressions (reject, queue, ct label, socket, tproxy, log, limit, quota)
- Caused: none known
- Caused by: -
- Check: `kernel-features`

### #19 Containers can listen on any port and ping without root, as on Docker (0.1.18)
- Fixes: #18 Set `net.ipv4.ip_unprivileged_port_start` to 0 in containers
- Caused: #21, setting ping_group_range let ping work without NET_RAW, so the cap-drop-net-raw e2e check failed on main after #19 merged
- Caused by: -
- Check: `unpriv-port-start`, `unpriv-ping-range`, `unpriv-listen-80`, `unpriv-sysctl-wins`, `unpriv-port-host-net`

### #17 Containers' connections no longer break as others start and stop (0.1.18)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: `first-download-x8`, `download-while-others-start`

### #15 UI: Settings › Resources — panes beside the tabs, same sliders on every system, no needless restart on Windows (0.1.18)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #12 Security: Build steps keep the Mac's DNS; tighter limits on the DNS relay (0.1.18)
- Fixes: #27 Container DNS fails on Macs with Cisco Umbrella
- Caused: none known
- Caused by: -
- Check: `dns-default-bridge-gateway`, `dns-default-bridge-no-loopback`, `build-resolvconf`, `build-no-public-resolver`, `build-dns`

### #11 Container DNS survives the Mac's VM resolver going down; a deleted Kiri hands docker build back (0.1.18)
- Fixes: #27 Container DNS fails on Macs with Cisco Umbrella
- Caused: none known
- Caused by: -
- Check: none

### #9 Generated passwords: draw fresh unbiased random numbers for each choice (0.1.18)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #8 Crash reports go without your account and image names; redact more (0.1.17)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #5 Keep the update switch off, send only new crashes, redact more secrets (0.1.16)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #3 Commands end quietly when their output is closed, instead of crashing (0.1.15)
- Fixes: no issue
- Caused: none known
- Caused by: -
- Check: none

### #2 Keep unpacked layers whole across VM stops (0.1.15)
- Fixes: no issue
- Caused: #114, VM boot deleted unpacked layers without the new marker, so containers created earlier failed to start with 'layer ... is not unpacked' (found updating from 0.1.13 to main; also reported in #48)
- Caused by: -
- Check: none
