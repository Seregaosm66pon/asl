const PRESETS = [
  {
    id: "samsung-s24-ultra",
    theme: "samsung",
    name: "Samsung Galaxy S24 Ultra",
    brand: "samsung",
    model: "SM-S928B",
    device: "e3q",
    product: "e3qxxx",
    hardware: "qcom",
    soc: "Snapdragon 8 Gen 3 for Galaxy",
    gpu: "Adreno (TM) 750",
    release: "14",
    sdk: 34,
    buildId: "UP1A.231005.007",
    incremental: "S928BXXU4AXK4",
    tac8: "35982082",
    iin6: "890141",
    carrier: "T-Mobile",
  },
  {
    id: "google-pixel-9-pro",
    theme: "pixel",
    name: "Google Pixel 9 Pro",
    brand: "google",
    model: "Pixel 9 Pro",
    device: "caiman",
    product: "caiman",
    hardware: "caiman",
    soc: "Google Tensor G4",
    gpu: "Mali-G715",
    release: "15",
    sdk: 35,
    buildId: "AP3A.241105.008",
    incremental: "12485168",
    tac8: "35449118",
    iin6: "890126",
    carrier: "AT&T",
  },
  {
    id: "oneplus-13",
    theme: "oneplus",
    name: "OnePlus 13",
    brand: "OnePlus",
    model: "CPH2655",
    device: "OP5D0BL1",
    product: "CPH2655",
    hardware: "qcom",
    soc: "Snapdragon 8 Elite",
    gpu: "Adreno (TM) 830",
    release: "15",
    sdk: 35,
    buildId: "AP3A.240905.015.A2",
    incremental: "1731643778152",
    tac8: "86741907",
    iin6: "894430",
    carrier: "Vodafone UK",
  },
  {
    id: "asus-rog-phone-9-pro",
    theme: "rog",
    name: "ASUS ROG Phone 9 Pro",
    brand: "asus",
    model: "ASUS_AI2501",
    device: "ASUS_AI2501",
    product: "WW_AI2501",
    hardware: "qcom",
    soc: "Snapdragon 8 Elite",
    gpu: "Adreno (TM) 830",
    release: "15",
    sdk: 35,
    buildId: "AQ3A.240812.002",
    incremental: "35.1810.1810.149",
    tac8: "35512911",
    iin6: "890124",
    carrier: "T-Mobile",
  },
  {
    id: "xiaomi-15-pro",
    theme: "xiaomi",
    name: "Xiaomi 15 Pro",
    brand: "Xiaomi",
    model: "24101PNB7C",
    device: "haotian",
    product: "haotian",
    hardware: "qcom",
    soc: "Snapdragon 8 Elite",
    gpu: "Adreno (TM) 830",
    release: "15",
    sdk: 35,
    buildId: "AQ3A.240829.003",
    incremental: "OS2.0.21.0.VOBCNXM",
    tac8: "86392806",
    iin6: "898600",
    carrier: "China Mobile",
  },
  {
    id: "sony-xperia-1-vi",
    theme: "samsung",
    name: "Sony Xperia 1 VI",
    brand: "Sony",
    model: "XQ-EC54",
    device: "pdx245",
    product: "XQ-EC54_EEA",
    hardware: "qcom",
    soc: "Snapdragon 8 Gen 3",
    gpu: "Adreno (TM) 750",
    release: "14",
    sdk: 34,
    buildId: "69.0.A.2.50",
    incremental: "069000A00200500399911583",
    tac8: "35812490",
    iin6: "894901",
    carrier: "Telekom.de",
  },
  {
    id: "nothing-phone-2",
    theme: "pixel",
    name: "Nothing Phone (2)",
    brand: "Nothing",
    model: "A065",
    device: "Pong",
    product: "Pong",
    hardware: "qcom",
    soc: "Snapdragon 8+ Gen 1",
    gpu: "Adreno (TM) 730",
    release: "14",
    sdk: 34,
    buildId: "UP1A.231005.007",
    incremental: "2410161430",
    tac8: "35147820",
    iin6: "894410",
    carrier: "EE",
  },
  {
    id: "samsung-tab-s9-ultra",
    theme: "samsung",
    name: "Galaxy Tab S9 Ultra",
    brand: "samsung",
    model: "SM-X910",
    device: "gts9uwifi",
    product: "gts9uwifixx",
    hardware: "qcom",
    soc: "Snapdragon 8 Gen 2",
    gpu: "Adreno (TM) 740",
    release: "14",
    sdk: 34,
    buildId: "UP1A.231005.007",
    incremental: "X910XXU4BXJ2",
    tac8: "35660912",
    iin6: "890126",
    carrier: "Wi-Fi Tablet",
  },
];

const MODULES = [
  {
    id: "play-integrity-fix-asl",
    name: "PlayIntegrityFix (ASL Compat)",
    desc: "Verified boot & release prop sanitization",
    enabled: true,
    systemProps: {
      "ro.boot.verifiedbootstate": "green",
      "ro.boot.flash.locked": "1",
      "ro.boot.vbmeta.device_state": "locked",
    },
  },
  {
    id: "zygisk-next-asl",
    name: "Zygisk Next (ASL Runtime)",
    desc: "Zygisk API v4 native loader",
    enabled: true,
    systemProps: {
      "persist.asl.zygisk.api": "4",
    },
  },
  {
    id: "shamiko-hide-asl",
    name: "Shamiko Hide Rules",
    desc: "Mount namespace isolation for DenyList",
    enabled: true,
    systemProps: {
      "persist.asl.hide.mount_ns": "1",
    },
  },
  {
    id: "lsposed-compat-asl",
    name: "LSPosed Framework",
    desc: "Systemless ART/Java hook layer",
    enabled: false,
    systemProps: {
      "persist.asl.lsposed.enabled": "1",
    },
  },
  {
    id: "bindhosts-asl",
    name: "BindHosts AdBlock",
    desc: "/system/etc/hosts systemless overlay",
    enabled: false,
    systemProps: {},
  },
  {
    id: "gpu-unlock-120fps",
    name: "165 FPS & Vulkan Unlock",
    desc: "SurfaceFlinger high-refresh pacing",
    enabled: false,
    systemProps: {
      "debug.sf.latch_unsignaled": "1",
      "ro.surface_flinger.use_content_detection_for_refresh_rate": "false",
      "persist.sys.NV_FPSLIMIT": "165",
    },
  },
];

const HERO_TERMINAL_SNIPPETS = {
  doctor: `<span class="cmd">$</span> asl doctor
ASL Native:     asl-native/0.2.4-alpha (C++20 Zero-Emulation)
Host Arch:      x86_64 | aarch64 (native guest ABI match)
Namespaces:     NEWNS | NEWPID | NEWNET | NEWUSER
Binder IPC:     /dev/binderfs (binder, hwbinder, vndbinder RW)
Graphics:       Wayland DMA-BUF + Vulkan (/dev/dri/renderD128)
Emulator Leaks: <span class="ok">0 findings (goldfish/ranchu/qemu clean)</span>

<span class="cmd">$</span> asl settings root --instance s24-ultra --mode kernel-su-native
<span class="cmd">$</span> asl settings shizuku --instance s24-ultra --mode root-backed
<span class="cmd">$</span> asl-ui  <span class="muted"># Launches ASL desktop control studio</span>`,
  spoof: `<span class="cmd">$</span> asl instance create rog --name "ROG 9 Pro" --preset asus-rog-phone-9-pro
Created native container 'rog' (x86_64, Wayland DMA-BUF 165Hz)

<span class="cmd">$</span> asl spoof randomize rog --seed 2026
IMEI 1 (Luhn OK): 355129114820194
ICCID (Luhn OK):  8901247739104829104
Wi-Fi MAC:        02:8A:4C:91:F0:3B
Fingerprint:      asus/WW_AI2501/ASUS_AI2501:15/AQ3A.240812.002/35.1810.1810.149:user/release-keys

<span class="cmd">$</span> asl spoof audit rog
<span class="ok">PASS: 0 emulator leak tokens across props, cpuinfo, meminfo</span>`,
  launch: `<span class="cmd">$</span> asl module install-builtin play-integrity-fix-asl
<span class="cmd">$</span> asl module enable rog play-integrity-fix-asl
<span class="cmd">$</span> asl instance prepare rog
OverlayFS: /var/lib/asl/modules/play-integrity-fix-asl:/var/lib/asl/rootfs
Generated: init.asl.rc, su_policy.json, asl-spoof.prop

<span class="cmd">$</span> asl instance start rog
<span class="ok">[asl_native] unshare + binderfs ready -> native PID 4812</span>`,
};

const LEAK_TOKENS = [
  "goldfish", "ranchu", "qemu", "vbox", "bluestacks", "bstk", "nox", "ldplayer",
  "memu", "genymotion", "androvm", "ttvm", "microvirt", "waydroid", "sdk_gphone",
  "generic_x86", "test-keys", "ro.debuggable=1", "ro.kernel.qemu=1",
];

function containsNoxArtifact(lower) {
  let pos = 0;
  while ((pos = lower.indexOf("nox", pos)) !== -1) {
    if (pos > 0 && (lower[pos - 1] === "k" || lower[pos - 1] === "i")) {
      pos += 3;
      continue;
    }
    return true;
  }
  return false;
}

function scanEmulatorLeaks(propsText) {
  const found = [];
  for (const rawLine of propsText.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const lower = trimmed.toLowerCase();
    const compact = lower.replace(/\s+/g, "");
    const qemuDisabled = compact === "ro.kernel.qemu=0" || compact === "ro.boot.qemu=0";
    for (const tok of LEAK_TOKENS) {
      if (qemuDisabled && tok === "qemu") continue;
      const matched =
        tok === "nox"
          ? containsNoxArtifact(lower)
          : tok === "ro.debuggable=1" || tok === "ro.kernel.qemu=1"
            ? compact.includes(tok)
            : lower.includes(tok);
      if (matched && !found.includes(tok)) {
        found.push(tok);
      }
    }
  }
  return found;
}

function luhnCheckDigit(prefix) {
  let sum = 0;
  let dbl = true;
  for (let i = prefix.length - 1; i >= 0; i--) {
    let d = Number(prefix[i]);
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return String((10 - (sum % 10)) % 10);
}

function verifyLuhn(digits) {
  if (!/^\d+$/.test(digits) || digits.length < 2) return false;
  const expected = luhnCheckDigit(digits.slice(0, -1));
  return expected === digits[digits.length - 1];
}

function isValidImei(imei) {
  return /^\d{15}$/.test(imei) && verifyLuhn(imei);
}

function isValidIccid(iccid) {
  return /^\d{18,20}$/.test(iccid) && verifyLuhn(iccid);
}

function isValidUnicastMac(mac) {
  if (!/^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(mac)) return false;
  const bytes = mac.split(":").map((h) => Number.parseInt(h, 16));
  const allZero = bytes.every((b) => b === 0);
  return !allZero && (bytes[0] & 0x01) === 0;
}

function isValidAndroidId(aid) {
  return /^[0-9A-Fa-f]{16}$/.test(aid);
}

function validateStudioInputs(adbOn, rawPort) {
  const issues = [];
  const checkNonEmpty = (id, label, val) => {
    const el = document.getElementById(id);
    const bad = !val || /[\r\n]/.test(val);
    el.classList.toggle("input-invalid", bad);
    if (bad) issues.push(`${label} empty`);
  };
  checkNonEmpty("in-brand", "Brand", state.brand);
  checkNonEmpty("in-model", "Model", state.model);
  checkNonEmpty("in-device", "Device", state.device);
  checkNonEmpty("in-hardware", "Hardware", state.hardware);
  checkNonEmpty("in-soc", "SoC", state.soc);
  checkNonEmpty("in-gpu", "GPU", state.gpu);
  checkNonEmpty("in-release", "Release", state.release);
  checkNonEmpty("in-build-id", "Build ID", state.buildId);

  const imeiBad = !isValidImei(state.imei);
  document.getElementById("in-imei").classList.toggle("input-invalid", imeiBad);
  if (imeiBad) issues.push("IMEI1 Luhn invalid");

  const iccidBad = !isValidIccid(state.iccid);
  document.getElementById("in-iccid").classList.toggle("input-invalid", iccidBad);
  if (iccidBad) issues.push("ICCID Luhn invalid");

  const macBad = !isValidUnicastMac(state.mac);
  document.getElementById("in-mac").classList.toggle("input-invalid", macBad);
  if (macBad) issues.push("Wi-Fi MAC invalid");

  const aidBad = !isValidAndroidId(state.aid);
  document.getElementById("in-aid").classList.toggle("input-invalid", aidBad);
  if (aidBad) issues.push("Android ID must be 16 hex");

  const portEl = document.getElementById("in-adb-port");
  const portBad = adbOn && (!Number.isInteger(rawPort) || rawPort < 1024 || rawPort > 65535);
  portEl.classList.toggle("input-invalid", portBad);
  if (portBad) issues.push("ADB port must be 1024..65535");

  return issues;
}

function genDigits(len) {
  let out = "";
  for (let i = 0; i < len; i++) out += String(Math.floor(Math.random() * 10));
  return out;
}

function genImei(tac8) {
  const base = tac8 + genDigits(6);
  return base + luhnCheckDigit(base);
}

function genIccid(iin6) {
  const base = iin6 + genDigits(12);
  return base + luhnCheckDigit(base);
}

function genMac() {
  const bytes = Array.from({ length: 6 }, () => Math.floor(Math.random() * 256));
  bytes[0] = (bytes[0] & 0xfc) | 0x02;
  return bytes.map((b) => b.toString(16).padStart(2, "0").toUpperCase()).join(":");
}

function genHex(len) {
  return Array.from({ length: len }, () => Math.floor(Math.random() * 16).toString(16)).join("");
}

let state = {
  presetIdx: 0,
  brand: "",
  model: "",
  device: "",
  product: "",
  hardware: "",
  soc: "",
  gpu: "",
  release: "",
  sdk: 34,
  buildId: "",
  incremental: "",
  carrier: "",
  imei: "",
  iccid: "",
  mac: "",
  aid: "",
};

function switchStudioPane(paneId) {
  document.querySelectorAll(".rail-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.pane === paneId);
  });
  document.querySelectorAll(".pane").forEach((p) => {
    p.classList.toggle("active", p.id === `pane-${paneId}`);
  });
}

function loadPreset(idx) {
  state.presetIdx = idx;
  const p = PRESETS[idx];
  state.brand = p.brand;
  state.model = p.model;
  state.device = p.device;
  state.product = p.product;
  state.hardware = p.hardware;
  state.soc = p.soc;
  state.gpu = p.gpu;
  state.release = p.release;
  state.sdk = p.sdk;
  state.buildId = p.buildId;
  state.incremental = p.incremental;
  state.carrier = p.carrier;
  state.imei = genImei(p.tac8);
  state.iccid = genIccid(p.iin6);
  state.mac = genMac();
  state.aid = genHex(16);
  syncInputs();
  renderAll();
}

function syncInputs() {
  document.getElementById("in-brand").value = state.brand;
  document.getElementById("in-model").value = state.model;
  document.getElementById("in-device").value = state.device;
  document.getElementById("in-hardware").value = state.hardware;
  document.getElementById("in-soc").value = state.soc;
  document.getElementById("in-gpu").value = state.gpu;
  document.getElementById("in-release").value = state.release;
  document.getElementById("in-build-id").value = state.buildId;
  document.getElementById("in-imei").value = state.imei;
  document.getElementById("in-iccid").value = state.iccid;
  document.getElementById("in-mac").value = state.mac;
  document.getElementById("in-aid").value = state.aid;
}

function readInputs() {
  state.brand = document.getElementById("in-brand").value.trim();
  state.model = document.getElementById("in-model").value.trim();
  state.device = document.getElementById("in-device").value.trim();
  state.hardware = document.getElementById("in-hardware").value.trim();
  state.soc = document.getElementById("in-soc").value.trim();
  state.gpu = document.getElementById("in-gpu").value.trim();
  state.release = document.getElementById("in-release").value.trim();
  state.buildId = document.getElementById("in-build-id").value.trim();
  state.imei = document.getElementById("in-imei").value.trim();
  state.iccid = document.getElementById("in-iccid").value.trim();
  state.mac = document.getElementById("in-mac").value.trim();
  state.aid = document.getElementById("in-aid").value.trim();
}

function renderAll() {
  const preset = PRESETS[state.presetIdx];
  const fp = `${state.brand}/${state.product}/${state.device}:${state.release}/${state.buildId}/${state.incremental}:user/release-keys`;
  document.getElementById("out-fingerprint").textContent = fp;

  const enabledMods = MODULES.filter((m) => m.enabled);
  const propLines = [
    "# Generated by ASL Zero-Emulation Spoof Engine",
    `ro.product.brand=${state.brand}`,
    `ro.product.model=${state.model}`,
    `ro.product.device=${state.device}`,
    `ro.hardware=${state.hardware}`,
    `ro.soc.model=${state.soc}`,
    `ro.hardware.vulkan=${state.gpu}`,
    `ro.build.version.release=${state.release}`,
    `ro.build.id=${state.buildId}`,
    `ro.build.fingerprint=${fp}`,
    "ro.build.tags=release-keys",
    "ro.build.type=user",
    "ro.kernel.qemu=0",
    "ro.debuggable=0",
    "ro.secure=1",
    `persist.asl.spoof.imei1=${state.imei}`,
    `persist.asl.spoof.iccid=${state.iccid}`,
    `persist.asl.spoof.wifi_mac=${state.mac}`,
    `persist.asl.spoof.android_id=${state.aid}`,
  ];

  const mergedModProps = {};
  for (let i = enabledMods.length - 1; i >= 0; i--) {
    Object.assign(mergedModProps, enabledMods[i].systemProps || {});
  }
  const modEntries = Object.entries(mergedModProps);
  if (modEntries.length > 0) {
    propLines.push("", "# Enabled Module system.prop Overrides");
    for (const [k, v] of modEntries) {
      propLines.push(`${k}=${v}`);
    }
  }
  const props = propLines.join("\n");
  document.getElementById("out-props").textContent = props;

  // ADB / Root / Shizuku RC
  const adbOn = document.getElementById("chk-adb").checked;
  const rawPort = Number.parseInt(document.getElementById("in-adb-port").value, 10);
  const adbPort = Number.isFinite(rawPort) ? Math.min(65535, Math.max(1024, rawPort)) : 5555;
  const wireless = document.getElementById("chk-wireless").checked;
  const rootOn = document.getElementById("chk-root").checked;
  const rootMode = document.getElementById("sel-root-mode").value;
  const hideRoot = document.getElementById("chk-hide-root").checked;
  const shizukuOn = document.getElementById("chk-shizuku").checked;
  const shizukuMode = document.getElementById("sel-shizuku-mode").value;
  const shizukuAuto = document.getElementById("chk-shizuku-auto").checked;

  const leaks = scanEmulatorLeaks(props);
  const validationIssues = validateStudioInputs(adbOn, rawPort);
  const hasProblems = leaks.length > 0 || validationIssues.length > 0;

  let badgeMsg = "0 Emulator Leaks";
  if (leaks.length > 0) {
    badgeMsg = `${leaks.length} Leak(s): ${leaks.join(", ")}`;
  } else if (validationIssues.length > 0) {
    badgeMsg = `Check: ${validationIssues[0]}`;
  }
  document.getElementById("leak-badge-text").textContent = badgeMsg;
  const statusDot = document.querySelector(".rail-status .status-dot");
  if (statusDot) {
    statusDot.classList.toggle("warn", hasProblems);
  }
  const auditPill = document.getElementById("preview-audit-pill");
  auditPill.textContent = !hasProblems
    ? "PASS • 0 LEAKS"
    : leaks.length > 0
      ? `ALERT • ${leaks.length} LEAKS`
      : `WARN • ${validationIssues[0]}`;
  auditPill.className = !hasProblems ? "pill pill-green" : "pill pill-amber";
  const phLeak = document.getElementById("ph-leak-status");
  phLeak.textContent = !hasProblems
    ? "✓ 0% Emulation • Clean Fingerprint"
    : leaks.length > 0
      ? `⚠ Leak detected (${leaks[0]})`
      : `⚠ ${validationIssues[0]}`;
  phLeak.className = !hasProblems ? "ph-badge-clean" : "ph-badge-clean ph-badge-warn";

  // Modules
  const lowerdir = enabledMods.length
    ? enabledMods.map((m) => `/var/lib/asl/modules/${m.id}`).join(":") + ":/var/lib/asl/rootfs"
    : "/var/lib/asl/rootfs";
  document.getElementById("out-lowerdir").textContent = lowerdir;

  const shizukuBlock = !shizukuOn
    ? "    setprop persist.asl.shizuku.mode disabled\n    stop asl_shizuku"
    : shizukuMode === "adb_backed"
      ? `    setprop persist.asl.shizuku.mode adb_backed\n    # ADB trigger: adb -s 127.0.0.1:${adbPort} shell sh /sdcard/Android/data/moe.shizuku.privileged.api/start.sh${shizukuAuto ? "\n    start asl_shizuku" : ""}`
      : `    setprop persist.asl.shizuku.mode root_backed${!rootOn ? "\n    # Notice: Root su bridge disabled for apps; init starts asl_shizuku as container uid 0 (or switch to adb_backed)" : ""}\n${shizukuAuto ? "    start asl_shizuku" : "    # Shizuku manual root trigger"}`;

  const rc = [
    "# Generated init.asl.rc",
    "on early-init",
    "    exec_start asl_early_bind",
    "",
    "on property:sys.boot_completed=1",
    adbOn ? `    setprop service.adb.tcp.port ${adbPort}` : "    setprop service.adb.tcp.port -1",
    adbOn && wireless ? "    setprop persist.adb.tls_server.enable 1" : "    setprop persist.adb.tls_server.enable 0",
    adbOn ? "    start adbd" : "    stop adbd",
    rootOn
      ? `    setprop persist.asl.root.mode ${rootMode}\n    setprop persist.asl.hide.mount_ns ${hideRoot ? "1" : "0"}\n    start asl_sud`
      : "    stop asl_sud",
    shizukuBlock,
  ].join("\n");
  document.getElementById("out-init-rc").textContent = rc;

  // Phone mirror & window header
  const isCustomName = state.brand !== preset.brand || state.model !== preset.model;
  const displayTitle = isCustomName
    ? `${state.brand || "Custom"} ${state.model || "Device"}`.trim()
    : preset.name;
  const shizukuBadge = !shizukuOn ? "" : shizukuMode === "adb_backed" ? "SHZ(ADB) • " : "SHZ • ";
  document.getElementById("studio-active-preset").textContent = displayTitle;
  const phoneStage = document.getElementById("studio-phone-stage");
  if (phoneStage) {
    phoneStage.dataset.theme = preset.theme || "samsung";
  }
  document.getElementById("ph-carrier").textContent = `${state.carrier} 5G`;
  document.getElementById("ph-badges").textContent = `${rootOn ? (hideRoot ? "#SU(H) • " : "#SU • ") : ""}${shizukuBadge}86%`;
  document.getElementById("ph-device-name").textContent = displayTitle;
  document.getElementById("ph-soc").textContent = `${state.soc} • ${state.gpu}`;
  document.getElementById("ph-model").textContent = state.model;
  document.getElementById("ph-android").textContent = `${state.release} (SDK ${state.sdk})`;
  document.getElementById("ph-imei").textContent = state.imei;
  document.getElementById("ph-mac").textContent = state.mac;
  document.getElementById("ph-mods").textContent = `${enabledMods.length} Active`;
  document.getElementById("ph-adb").textContent = adbOn ? `127.0.0.1:${adbPort}` : "Disabled";

  updatePresetActiveClasses();
}

function updatePresetActiveClasses() {
  const buttons = document.querySelectorAll("#preset-grid .preset-btn");
  if (buttons.length !== PRESETS.length) {
    renderPresetButtons();
    return;
  }
  buttons.forEach((btn, idx) => {
    btn.classList.toggle("active", idx === state.presetIdx);
  });
}

function renderPresetButtons() {
  const grid = document.getElementById("preset-grid");
  grid.innerHTML = "";
  PRESETS.forEach((p, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "preset-btn" + (idx === state.presetIdx ? " active" : "");
    const title = document.createElement("strong");
    title.textContent = p.name;
    const sub = document.createElement("span");
    sub.textContent = `${p.soc} • Android ${p.release}`;
    btn.appendChild(title);
    btn.appendChild(sub);
    btn.onclick = () => loadPreset(idx);
    grid.appendChild(btn);
  });
}

function renderModuleList() {
  const list = document.getElementById("module-list");
  list.innerHTML = "";
  MODULES.forEach((m) => {
    const row = document.createElement("div");
    row.className = "mod-row";
    const left = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = m.name;
    const desc = document.createElement("small");
    desc.textContent = `${m.id} — ${m.desc}`;
    left.appendChild(title);
    left.appendChild(desc);
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.checked = m.enabled;
    chk.setAttribute("aria-label", `Toggle ${m.name}`);
    chk.onchange = () => {
      m.enabled = chk.checked;
      renderAll();
    };
    row.appendChild(left);
    row.appendChild(chk);
    list.appendChild(row);
  });
}

function fallbackCopyText(text) {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand("copy");
  } catch (_) {}
  document.body.removeChild(ta);
}

function copyTextWithFeedback(btn, text) {
  const finish = () => {
    const orig = btn.textContent;
    btn.textContent = "Copied!";
    btn.classList.add("copied");
    window.setTimeout(() => {
      btn.textContent = orig;
      btn.classList.remove("copied");
    }, 1500);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(finish).catch(() => {
      fallbackCopyText(text);
      finish();
    });
  } else {
    fallbackCopyText(text);
    finish();
  }
}

document.querySelectorAll(".rail-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchStudioPane(btn.dataset.pane));
});

document.querySelectorAll("[data-jump-pane]").forEach((btn) => {
  btn.addEventListener("click", () => switchStudioPane(btn.dataset.jumpPane));
});

function randomizeCurrentIdentifiers() {
  const p = PRESETS[state.presetIdx];
  state.imei = genImei(p.tac8);
  state.iccid = genIccid(p.iin6);
  state.mac = genMac();
  state.aid = genHex(16);
  syncInputs();
  renderAll();
}

document.getElementById("btn-randomize").addEventListener("click", randomizeCurrentIdentifiers);
const quickRandBtn = document.getElementById("ph-quick-rand");
if (quickRandBtn) {
  quickRandBtn.addEventListener("click", randomizeCurrentIdentifiers);
}

[
  "in-brand", "in-model", "in-device", "in-hardware", "in-soc", "in-gpu",
  "in-release", "in-build-id", "in-imei", "in-iccid", "in-mac", "in-aid",
  "chk-adb", "in-adb-port", "chk-wireless", "chk-root", "sel-root-mode",
  "chk-hide-root", "chk-shizuku", "sel-shizuku-mode", "chk-shizuku-auto",
].forEach((id) => {
  const el = document.getElementById(id);
  el.addEventListener("input", () => {
    readInputs();
    renderAll();
  });
  el.addEventListener("change", () => {
    readInputs();
    renderAll();
  });
});

// Hero terminal tabs
document.querySelectorAll(".term-tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".term-tab").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    const key = tab.dataset.term;
    const target = document.getElementById("hero-term-code");
    if (target && HERO_TERMINAL_SNIPPETS[key]) {
      target.innerHTML = HERO_TERMINAL_SNIPPETS[key];
    }
  });
});

// Copy buttons
document.querySelectorAll("[data-copy-target]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const el = document.getElementById(btn.dataset.copyTarget);
    if (el) {
      copyTextWithFeedback(btn, el.textContent || "");
    }
  });
});

const copyCliBtn = document.getElementById("btn-copy-cli");
if (copyCliBtn) {
  copyCliBtn.addEventListener("click", () => {
    const p = PRESETS[state.presetIdx];
    const adbPort = Number.parseInt(document.getElementById("in-adb-port").value, 10) || 5555;
    const rootMode = document.getElementById("sel-root-mode").value.replace(/_/g, "-");
    const shizukuMode = document.getElementById("sel-shizuku-mode").value.replace(/_/g, "-");
    const cmd = [
      `asl instance create my-device --name "${p.name}" --preset ${p.id}`,
      `asl spoof randomize my-device --seed 2026`,
      `asl settings adb --instance my-device --enabled ${document.getElementById("chk-adb").checked} --port ${adbPort}`,
      `asl settings root --instance my-device --enabled ${document.getElementById("chk-root").checked} --mode ${rootMode}`,
      `asl settings shizuku --instance my-device --enabled ${document.getElementById("chk-shizuku").checked} --mode ${shizukuMode}`,
      `asl instance prepare my-device`,
    ].join("\n");
    copyTextWithFeedback(copyCliBtn, cmd);
  });
}

// Mobile nav menu toggle
const navToggle = document.getElementById("nav-toggle");
const navMenu = document.getElementById("nav-menu");
if (navToggle && navMenu) {
  navToggle.addEventListener("click", () => {
    const open = navMenu.classList.toggle("open");
    navToggle.setAttribute("aria-expanded", String(open));
  });
  navMenu.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => {
      navMenu.classList.remove("open");
      navToggle.setAttribute("aria-expanded", "false");
    });
  });
}

renderPresetButtons();
renderModuleList();
loadPreset(0);
