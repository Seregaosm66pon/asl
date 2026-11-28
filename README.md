# ASL — Android Subsystem for Linux

**ASL (Android Subsystem for Linux)** is a zero-emulation, full Rust + C++20 native Android runtime and control suite with a BlueStacks-inspired desktop studio (`asl-ui`), complete hardware & build spoofing (`asl-spoof`), Magisk/KernelSU/Zygisk overlay module management (`asl-modules`), and built-in ADB, Root (`su` / KernelSU / Magisk), and Shizuku controls (`asl-adb-shizuku`).

> **0% Emulation Guarantee**: On Linux hosts, ASL runs architecture-matched Android userland directly on the host Linux kernel using PID/Mount/Net/IPC/UTS/User namespaces, `binderfs`, `memfd_create`, `cgroup v2`, OverlayFS, and Wayland DMA-BUF / Vulkan passthrough — never QEMU or CPU instruction translation.

---

## Workspace Architecture

| Layer | Language | Responsibility |
| --- | --- | --- |
| `cpp/` (`asl_native`) | C++20 | Linux namespace/binderfs/cgroup launcher (`asl_linux_container.cpp`), Luhn IMEI/ICCID & MAC validator + `/proc/{cpuinfo,meminfo}` synthesizer (`asl_spoof_engine.cpp`), build fingerprint & emulator-leak scanner (`asl_prop_parser.cpp`), real-time IMU/barometer/GPS simulator (`asl_sensor_sim.cpp`) |
| `crates/asl-ffi` | Rust | Safe idiomatic bindings and RAII memory wrappers over `asl_native` compiled via `cc` |
| `crates/asl-core` | Rust | Instance configs, architecture/display/graphics models, ADB/Root/Shizuku settings, path-traversal-safe workspace paths |
| `crates/asl-spoof` | Rust | 8 curated flagship/gaming/tablet presets + full custom device editor (Build, SoC, GPU, IMEI1/2, ICCID, IMSI, MACs, Android ID, Battery sysfs, Sensors) with leak verification |
| `crates/asl-modules` | Rust | Magisk / KernelSU / Zygisk `.zip` & directory importer (with ZipSlip protection), 6 built-in compat templates, priority ordering, OverlayFS `lowerdir` composition, conflict detector |
| `crates/asl-adb-shizuku` | Rust | ADB TCP bridge, Root policy/Allowlist/DenyList engine, Shizuku auto-starter, Android `init.asl.rc` & `su_policy.json` generator |
| `crates/asl-runtime` | Rust | Persistent multi-instance engine, runtime artifact materialization, preflight checks, APK staging & ADB install |
| `crates/asl-cli` | Rust | Full-featured `asl` CLI (`doctor`, `instance`, `spoof`, `module`, `settings`, `sensors`) |
| `crates/asl-ui` | Rust (`eframe`/`egui`) | BlueStacks-style dark desktop interface: Player viewport, Right Quick-Action toolbar, Multi-Instance manager, Device Spoofer, Modules, ADB/Root/Shizuku center, Kernel diagnostics |

---

## Build & Test

### C++20 Native Core
```bash
cmake -S . -B cpp/build
cmake --build cpp/build --config Release
ctest --test-dir cpp/build -C Release --output-on-failure
```

### Rust Workspace & Desktop UI
```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p asl-cli -- doctor
cargo run -p asl-ui
```

---

## License

Apache-2.0 — see [LICENSE](LICENSE).
