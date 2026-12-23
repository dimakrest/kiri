// parity: macos windows linux
// Settings > GPU (Beta) + Containers GPU filter: verifies GPU tab & Beta tag,
// status callout, devices & refresh, Test GPU, local inference detect/drafts,
// Kubernetes DRA commands, and the composable Containers GPU filter across
// macOS, Windows, and Linux.
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
const last = (cmd) => sent.filter((m) => m.type === cmd).at(-1);

show("settings");
const tab = document.querySelector('[data-stab="gpu"]');
t("GPU tab with Beta tag is present in Settings", () => {
  if (!tab) throw new Error("missing [data-stab=gpu]");
  if (!tab.querySelector(".tag.beta")) throw new Error("missing Beta tag on GPU tab");
  tab.click();
  if (!last("gpu")) throw new Error("opening GPU tab did not request gpu state");
});

const sampleGpu = () => (WIN
  ? { type: "gpu", backend: "wsl2", enabled: true, ready: true, devices: [{ name: "WSL2 DirectX / CUDA GPU (/dev/dxg)", vendor: "wsl", backend: "wsl2", cdi_name: "gpu.runkiri.com/wsl=all" }], cdi_specs: ["gpu.runkiri.com/wsl"] }
  : LINUX
    ? { type: "gpu", backend: "linux-cdi", enabled: true, ready: true, devices: [{ name: "nvidia.com/gpu=0", vendor: "nvidia", backend: "linux-cdi", cdi_name: "nvidia.com/gpu=0" }], cdi_specs: ["nvidia.com/gpu"], cdi_dirs: ["/etc/cdi", "/var/run/cdi"] }
    : { type: "gpu", backend: "apple-metal", enabled: true, ready: true, bridge_socket: "/Users/test/.kiri/run/gpu.sock", external_bridge: false, devices: [{ name: "Apple Silicon GPU", vendor: "apple", backend: "metal", memory_mib: 36864, unified_memory: true, cdi_name: "gpu.runkiri.com/apple=metal" }], cdi_specs: ["gpu.runkiri.com/apple"], inference: { configured: false, upstream: null, reachable: false, env: null } });

t("renders GPU Beta heading, devices, access row, check commands, and DRA commands", () => {
  kiri.on(sampleGpu());
  const pane = document.querySelector(".settings .pane");
  if (!pane) throw new Error("no settings pane");
  if (!pane.querySelector("h3 .tag.beta")) throw new Error("missing Beta tag in GPU heading");
  const text = pane.textContent;
  if (!/GPU passthrough/.test(text)) throw new Error("missing GPU passthrough row");
  if (!/Check from a container/.test(text)) throw new Error("missing Check from a container row");
  if (!/kiri gpu dra-plugin/.test(text) || !/kiri gpu dra-manifest/.test(text)) throw new Error("missing DRA commands");
  if (!pane.querySelector('[data-gputest]')) throw new Error("missing Test GPU button");
  if (!pane.querySelector('[data-gpurefresh]')) throw new Error("missing Refresh button");
  if (!pane.querySelector('[data-gpudetect]')) throw new Error("missing Detect button");
});

t("shows GPU isn't ready callout only for known kiri gpu remediation commands and refreshes cleanly", () => {
  kiri.on({ ...sampleGpu(), ready: false, devices: [], hint: "Host GPU needs setup; run `sudo kiri gpu setup`" });
  const box = document.querySelector(".settings .st-box.warn");
  if (!box) throw new Error("missing warning box");
  if (!box.querySelector(".sockhint code") || !/sudo kiri gpu setup/.test(box.querySelector(".sockhint code").textContent)) {
    throw new Error("missing copyable kiri gpu command in warning box");
  }
  // Arbitrary backtick text (e.g. a file path or error token) must NOT become a copyable command.
  kiri.on({ ...sampleGpu(), ready: false, devices: [], hint: "Unexpected failure in `/etc/cdi/bad.yaml`" });
  if (document.querySelector(".settings .st-box.warn .sockhint")) {
    throw new Error("non-kiri backtick text must not become a copyable command");
  }
  // Refresh button shows Checking… and marks Checked just now only on a clean non-error reply.
  document.querySelector('[data-gpurefresh]').click();
  if (!ui.gpuRefreshing) throw new Error("expected gpuRefreshing=true");
  kiri.on({ ...sampleGpu() });
  if (ui.gpuRefreshing || !document.querySelector("[data-gpuchecked]")) {
    throw new Error("expected [data-gpuchecked] after refresh");
  }
  // Expiry hides [data-gpuchecked] and reopening GPU tab clears gpuCheckedAt.
  ui.gpuCheckedAt = Date.now() - 61_000;
  render();
  if (document.querySelector("[data-gpuchecked]")) throw new Error("expired gpuCheckedAt should not render Checked just now");
  document.querySelector('[data-gpurefresh]').click();
  kiri.on({ ...sampleGpu() });
  document.querySelector('[data-stab="gpu"]').click();
  if (ui.gpuCheckedAt !== 0 || document.querySelector("[data-gpuchecked]")) {
    throw new Error("reopening GPU tab should clear gpuCheckedAt");
  }
  // Navigating away to Containers and back to Settings with GPU selected also clears gpuCheckedAt.
  document.querySelector('[data-gpurefresh]').click();
  kiri.on({ ...sampleGpu() });
  show("containers");
  show("settings");
  if (ui.gpuCheckedAt !== 0 || document.querySelector("[data-gpuchecked]")) {
    throw new Error("reopening Settings with GPU selected should clear gpuCheckedAt");
  }
  // Error reply clears spinner without showing Checked just now.
  document.querySelector('[data-gpurefresh]').click();
  kiri.on({ type: "gpu", error: "daemon offline" });
  if (ui.gpuRefreshing || ui.gpuCheckedAt !== 0) throw new Error("error reply should clear refresh without marking checked");
  kiri.on(sampleGpu());
});

t("handles unsupported backend (even with enabled:true), vendor commands, and env-locked settings cleanly", () => {
  kiri.on({ type: "gpu", backend: "unsupported", enabled: true, ready: false, devices: [], cdi_specs: [], hint: "Intel Macs do not support GPU passthrough" });
  const text = document.querySelector(".settings .pane").textContent;
  if (!/Unsupported/.test(text) || /nvidia-smi/.test(text) || /\/etc\/cdi/.test(text)) {
    throw new Error("unsupported backend fell into Linux CDI branch: " + text);
  }
  if (document.querySelector(".settings .st-box.warn")) {
    throw new Error("unsupported backend must not show GPU isn't ready warning box");
  }
  if (document.querySelector('[data-gpuon="1"]')?.getAttribute("aria-pressed") === "true") {
    throw new Error("unsupported backend toggle must not appear On");
  }
  if (!document.querySelector('[data-gputest]').disabled) {
    throw new Error("Test GPU should be disabled on unsupported backend");
  }
  if (LINUX) {
    kiri.on({ ...sampleGpu(), devices: [{ name: "amd.com/gpu=0", vendor: "amd", backend: "linux-cdi", cdi_name: "amd.com/gpu=0" }], cdi_specs: ["amd.com/gpu"] });
    const amdTxt = document.querySelector(".settings .pane").textContent;
    if (!/--device amd\.com\/gpu=0 ubuntu ls -l \/dev\/kfd \/dev\/dri/.test(amdTxt) || /shows them in use/.test(amdTxt)) {
      throw new Error("AMD check command or guidance mismatch: " + amdTxt);
    }
    kiri.on({ ...sampleGpu(), devices: [{ name: "intel.com/gpu=0", vendor: "intel", backend: "linux-cdi", cdi_name: "intel.com/gpu=0" }], cdi_specs: ["intel.com/gpu"] });
    const intelTxt = document.querySelector(".settings .pane").textContent;
    if (!/--device intel\.com\/gpu=0 ubuntu ls -l \/dev\/dri/.test(intelTxt) || /shows them in use/.test(intelTxt)) {
      throw new Error("Intel check command or guidance mismatch: " + intelTxt);
    }
    kiri.on({ ...sampleGpu(), cdi_dirs: ["/opt/cdi"], cdi_dirs_env: "KIRI_CDI_SPEC_DIRS" });
    if (!/KIRI_CDI_SPEC_DIRS/.test(document.querySelector(".settings .pane").textContent)) {
      throw new Error("missing KIRI_CDI_SPEC_DIRS note on Linux");
    }
  } else if (!WIN) {
    kiri.on({ ...sampleGpu(), inference: { configured: true, upstream: "http://127.0.0.1:11434", reachable: true, env: "KIRI_LLAMA_UPSTREAM" } });
    if (!/KIRI_LLAMA_UPSTREAM/.test(document.querySelector(".settings .pane").textContent) || !document.getElementById("gpu-inf").disabled) {
      throw new Error("missing KIRI_LLAMA_UPSTREAM lock on macOS");
    }
  }
  kiri.on(sampleGpu());
});

t("Test GPU sends gputest with small spinner and displays real duration_us / message schema", () => {
  const n = sent.length;
  document.querySelector('[data-gputest]').click();
  if (sent.length !== n + 1 || last("gputest").type !== "gputest") throw new Error("did not send gputest");
  if (!document.querySelector(".gpu-res .rspin.sm")) throw new Error("Test GPU spinner must use small rspin.sm");
  kiri.on({ type: "gputest", ok: true, backend: ui.gpu.backend, device: "Test GPU", duration_us: 950 });
  const res = document.querySelector(".gpu-res.ok");
  if (!res || !/950 us/.test(res.textContent)) throw new Error("missing duration_us result: " + res?.textContent);
});

t("Detect probes local inference servers and highlights pressed pill on all OSes", () => {
  const n = sent.length;
  document.querySelector('[data-gpudetect]').click();
  if (sent.length !== n + 1 || last("gpudetect").type !== "gpudetect") throw new Error("did not send gpudetect");
  kiri.on({ type: "gpudetect", servers: [{ name: "Ollama", url: "http://127.0.0.1:11434", models: ["llama3.2"] }] });
  const pill = document.querySelector('[data-gpuinfpick="http://127.0.0.1:11434"]');
  if (!pill) throw new Error("missing detected server pill");
  if (!/Ollama/.test(pill.textContent)) throw new Error("pill did not render server name: " + pill.textContent);
  pill.click();
  if (ui.gpu.backend === "apple-metal") {
    if (last("setgpu")?.value?.inference_url !== "http://127.0.0.1:11434") throw new Error("did not save inference URL on macOS");
    // Failed save must preserve the user's draft input.
    kiri.on({ ...sampleGpu(), saved: false });
    if (document.getElementById("gpu-inf")?.value !== "http://127.0.0.1:11434") throw new Error("failed save wiped draft");
    // Inference save clears gpuCheckedAt, and successful save clears draft and adopts saved upstream.
    ui.gpuCheckedAt = Date.now();
    document.querySelector('[data-gpuinfsave]').click();
    if (ui.gpuCheckedAt !== 0) throw new Error("inference save did not clear gpuCheckedAt");
    kiri.on({ ...sampleGpu(), saved: true, inference: { configured: true, upstream: "http://127.0.0.1:11434", reachable: true, env: null } });
    if (ui.gpuInfDraft !== null) throw new Error("successful save did not clear draft");
    // Unrelated passthrough toggle save must NOT clear a new unsaved inference draft.
    const inp = document.getElementById("gpu-inf");
    inp.value = "http://127.0.0.1:8080";
    inp.dispatchEvent(new Event("input"));
    document.querySelector('[data-gpuon="0"]').click();
    kiri.on({ ...sampleGpu(), saved: true, enabled: false, ready: false, inference: { configured: true, upstream: "http://127.0.0.1:11434", reachable: true, env: null } });
    if (document.getElementById("gpu-inf")?.value !== "http://127.0.0.1:8080") throw new Error("unrelated toggle wiped inference draft");
    document.querySelector('[data-gpuon="1"]').click();
    kiri.on({ ...sampleGpu(), saved: true, enabled: true, ready: true, inference: { configured: true, upstream: "http://127.0.0.1:11434", reachable: true, env: null } });
    // Clear clears gpuCheckedAt as well.
    ui.gpuCheckedAt = Date.now();
    document.querySelector('[data-gpuinfclear]').click();
    if (ui.gpuCheckedAt !== 0) throw new Error("inference clear did not clear gpuCheckedAt");
    kiri.on({ ...sampleGpu(), saved: true, inference: { configured: false, upstream: null, reachable: false, env: null } });
  } else {
    if (last("copy")?.name !== "http://host.docker.internal:11434") throw new Error("did not copy container inference URL");
    const pressed = document.querySelector('[data-gpuinfpick="http://127.0.0.1:11434"]')?.getAttribute("aria-pressed");
    if (pressed !== "true") throw new Error("clicked Linux/WSL inference pill should have aria-pressed=true, got " + pressed);
    // Repeated Detect clears previous picked URL.
    document.querySelector('[data-gpudetect]').click();
    if (ui.gpuPicked !== "") throw new Error("repeated Detect did not clear ui.gpuPicked");
    kiri.on({ type: "gpudetect", servers: [] });
  }
});

t("toggling GPU passthrough sends setgpu and shows accurate refusal guidance when off", () => {
  const off = document.querySelector('[data-gpuon="0"]');
  if (!off) throw new Error("missing Off button");
  off.click();
  if (last("setgpu")?.value?.enabled !== false) throw new Error("did not send enabled=false");
  kiri.on({ ...sampleGpu(), saved: true, enabled: false, ready: false });
  if (!document.querySelector('[data-gputest]').disabled) throw new Error("Test GPU should disable when GPU is off");
  if (!/are refused/.test(document.querySelector(".settings .pane").textContent)) {
    throw new Error("disabled state should state GPU requests are refused");
  }
});

const items = [
  ...[...document.querySelectorAll("#content .pref > .t")].map((el) => {
    const label = el.dataset.parity || el.querySelector("span")?.textContent || el.textContent;
    return "ITEM gpu " + label.trim();
  }),
  ...[...document.querySelectorAll("#content .st-acts button")].map((b) => "ITEM gpu action " + (b.getAttribute("aria-label") || b.textContent).trim()),
];

t("Containers GPU filter composes with state tabs, row badge, exact search, and auto-resets", () => {
  show("containers");
  kiri.on({ type: "lists", containers: [
    { Id: "g1", Names: ["/llama"], Image: "llama:latest", State: "running", Status: "Up 1m", Created: 1700000000, Ports: [], Labels: {}, KiriGpu: ["--gpus all"] },
    { Id: "g2", Names: ["/bench"], Image: "cuda:latest", State: "exited", Status: "Exited (0) 2m ago", Created: 1700000001, Ports: [], Labels: {}, KiriGpu: ["nvidia.com/gpu=0"] },
    { Id: "c1", Names: ["/redis"], Image: "redis:7", State: "running", Status: "Up 5m", Created: 1700000002, Ports: [], Labels: {} },
  ], images: [], volumes: [], networks: [] });
  const gpuBtn = document.querySelector("#ltabs [data-ltabgpu]");
  if (!gpuBtn) throw new Error("missing GPU filter pill in #ltabs");
  if (document.querySelectorAll("#content tr.row").length !== 3) throw new Error("expected 3 containers before GPU filter");
  const rowBadge = document.querySelector("#content [data-rowgpu]");
  if (!rowBadge || rowBadge.getAttribute("aria-pressed") !== "false" || !/Filter GPU containers/.test(rowBadge.getAttribute("aria-label") || "")) {
    throw new Error("expected inline GPU badge with aria-pressed=false and accessible aria-label");
  }
  // Clicking inline row badge toggles GPU filter on.
  rowBadge.click();
  if (document.querySelectorAll("#content tr.row").length !== 2) throw new Error("expected 2 containers after clicking row GPU badge");
  if (document.querySelector("#content [data-rowgpu]").getAttribute("aria-pressed") !== "true") throw new Error("row badge should reflect aria-pressed=true");
  // Compose with Running tab -> only llama remains.
  document.querySelector('#ltabs [data-ltab="running"]').click();
  if (document.querySelectorAll("#content tr.row").length !== 1) throw new Error("expected 1 running GPU container");
  // When active state tab has 0 GPU containers (only stopped GPU container exists while Running tab is active), tab resets to All.
  kiri.on({ type: "lists", containers: [
    { Id: "g2", Names: ["/bench"], Image: "cuda:latest", State: "exited", Status: "Exited (0) 2m ago", Created: 1700000001, Ports: [], Labels: {}, KiriGpu: ["nvidia.com/gpu=0"] },
    { Id: "c1", Names: ["/redis"], Image: "redis:7", State: "running", Status: "Up 5m", Created: 1700000002, Ports: [], Labels: {} },
  ], images: [], volumes: [], networks: [] });
  if (ui.tab.containers !== "all" || document.querySelectorAll("#content tr.row").length !== 1) {
    throw new Error("state tab should reset to all when GPU filter leaves active tab empty");
  }
  // Restore 3-container list for search assertions.
  kiri.on({ type: "lists", containers: [
    { Id: "g1", Names: ["/llama"], Image: "llama:latest", State: "running", Status: "Up 1m", Created: 1700000000, Ports: [], Labels: {}, KiriGpu: ["--gpus all"] },
    { Id: "g2", Names: ["/bench"], Image: "cuda:latest", State: "exited", Status: "Exited (0) 2m ago", Created: 1700000001, Ports: [], Labels: {}, KiriGpu: ["nvidia.com/gpu=0"] },
    { Id: "c1", Names: ["/redis"], Image: "redis:7", State: "running", Status: "Up 5m", Created: 1700000002, Ports: [], Labels: {} },
  ], images: [], volumes: [], networks: [] });
  // Single-letter search 'g' must NOT match llama via "gpu" substring.
  ui.gpuOnly.containers = false;
  ui.tab.containers = "all";
  ui.filter = "g";
  render();
  if (document.querySelectorAll("#content tr.row").length !== 0) throw new Error("search 'g' should not match containers via gpu keyword");
  ui.filter = "gpu";
  render();
  if (document.querySelectorAll("#content tr.row").length !== 2) throw new Error("exact search 'gpu' should match both GPU containers");
  ui.filter = "";
  render();
  // When no containers have a GPU, pill hides and resets.
  ui.gpuOnly.containers = true;
  kiri.on({ type: "lists", containers: [
    { Id: "c1", Names: ["/redis"], Image: "redis:7", State: "running", Status: "Up 5m", Created: 1700000002, Ports: [], Labels: {} },
  ], images: [], volumes: [], networks: [] });
  if (document.querySelector("#ltabs [data-ltabgpu]")) throw new Error("GPU pill should hide when 0 containers have a GPU");
  if (document.querySelectorAll("#content tr.row").length !== 1) throw new Error("expected redis visible after GPU auto-reset");
});

t("Compose GPU filter hides idle/unmade non-GPU projects and project page badge is non-interactive", () => {
  show("compose");
  kiri.on({ type: "lists", containers: [
    { Id: "cg1", Names: ["/ai-llm-1"], Image: "llama:latest", State: "running", Status: "Up 1m", Created: 1700000000, Ports: [], Labels: { "com.docker.compose.project": "ai", "com.docker.compose.service": "llm" }, KiriGpu: ["--gpus all"] },
    { Id: "cc1", Names: ["/web-app-1"], Image: "nginx:1", State: "running", Status: "Up 2m", Created: 1700000001, Ports: [], Labels: { "com.docker.compose.project": "web", "com.docker.compose.service": "app" } },
  ], images: [], volumes: [], networks: [] });
  kiri.on({ type: "composeprojects", logos: {}, projects: [
    { name: "ai", dir: "/tmp/ai", files: ["/tmp/ai/compose.yml"], readable: true, services: [{ name: "llm", image: "llama:latest", build: "", ports: [], volumes: [], depends: [], networks: ["default"], kinds: [] }, { name: "sidecar", image: "alpine:3", build: "", ports: [], volumes: [], depends: [], networks: ["default"], kinds: [] }], containers: [{ service: "llm", id: "cg1", name: "ai-llm-1", image: "llama:latest", state: "running", status: "Up 1m" }] },
    { name: "web", dir: "/tmp/web", files: ["/tmp/web/compose.yml"], readable: true, services: [{ name: "app", image: "nginx:1", build: "", ports: [], volumes: [], depends: [], networks: ["default"], kinds: [] }], containers: [{ service: "app", id: "cc1", name: "web-app-1", image: "nginx:1", state: "running", status: "Up 2m" }] },
    { name: "idleproj", dir: "/tmp/idle", files: ["/tmp/idle/compose.yml"], readable: true, fresh: true, services: [{ name: "db", image: "postgres:16", build: "", ports: [], volumes: [], depends: [], networks: ["default"], kinds: [] }], containers: [] },
  ] });
  document.querySelector("#ltabs [data-ltabgpu]").click();
  const txt = document.querySelector("#content").textContent;
  if (/idleproj/.test(txt) || /sidecar/.test(txt) || /web-app-1/.test(txt)) {
    throw new Error("Compose GPU filter leaked idle/unmade/non-GPU rows: " + txt);
  }
  if (!/ai-llm-1/.test(txt)) throw new Error("Compose GPU filter hid GPU service");
  // Inside a project's Services tab, GPU badge must be a non-interactive span and not flip ui.gpuOnly.compose.
  ui.gpuOnly.compose = false;
  cmpOpen("ai");
  cmp.tab = "services";
  render();
  if (document.querySelector("#content [data-rowgpu]")) throw new Error("project Services tab should render non-interactive span, not [data-rowgpu]");
  if (!document.querySelector("#content span.tag.gpu")) throw new Error("expected span.tag.gpu in project Services tab");
  cmp.open = null;
});

report([...R, ...items]);
