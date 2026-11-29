use std::path::PathBuf;
use std::process::ExitCode;

use asl_core::{HostArch, RootMode, ShizukuMode, SuPolicy};
use asl_runtime::{default_data_dir, AslEngine};
use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "asl",
    version,
    about = "ASL — Android Subsystem for Linux (0% Emulation Native Container Runtime)"
)]
struct Cli {
    /// Override ASL workspace data directory
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Probe host kernel namespaces, binderfs, memfd, DRM/Wayland, and ADB
    Doctor,
    /// Manage ASL native Android container instances
    Instance {
        #[command(subcommand)]
        action: InstanceCmd,
    },
    /// Inspect, apply, randomize, and audit device spoof profiles
    Spoof {
        #[command(subcommand)]
        action: SpoofCmd,
    },
    /// Manage Magisk / KernelSU / Zygisk / overlay modules
    Module {
        #[command(subcommand)]
        action: ModuleCmd,
    },
    /// Configure ADB, Root (su / KernelSU / Magisk), and Shizuku per instance
    Settings {
        #[command(subcommand)]
        action: SettingsCmd,
    },
    /// Step C++ hardware sensor & GPS telemetry
    Sensors {
        #[arg(long)]
        instance: String,
        #[arg(long, default_value_t = 1000)]
        tick_ms: u64,
        #[arg(long, default_value_t = false)]
        shake: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ArchArg {
    X86_64,
    Aarch64,
}

impl From<ArchArg> for HostArch {
    fn from(value: ArchArg) -> Self {
        match value {
            ArchArg::X86_64 => HostArch::X86_64,
            ArchArg::Aarch64 => HostArch::Aarch64,
        }
    }
}

#[derive(Subcommand)]
enum InstanceCmd {
    List,
    Create {
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long, value_enum)]
        arch: Option<ArchArg>,
        #[arg(long, default_value = "samsung-s24-ultra")]
        preset: String,
    },
    Inspect {
        id: String,
    },
    Prepare {
        id: String,
    },
    Preflight {
        id: String,
    },
    Start {
        id: String,
    },
    Stop {
        id: String,
    },
    Clone {
        source_id: String,
        new_id: String,
        #[arg(long)]
        name: String,
    },
    InstallApk {
        id: String,
        path: PathBuf,
    },
    Delete {
        id: String,
    },
    Logs {
        id: String,
    },
}

#[derive(Args)]
struct CreateCustomArgs {
    #[arg(long)]
    base: String,
    id: String,
    #[arg(long)]
    name: String,
    #[arg(long)]
    brand: Option<String>,
    #[arg(long)]
    model: Option<String>,
    #[arg(long)]
    device: Option<String>,
    #[arg(long)]
    product: Option<String>,
    #[arg(long)]
    hardware: Option<String>,
    #[arg(long)]
    soc: Option<String>,
    #[arg(long)]
    gpu: Option<String>,
    #[arg(long)]
    release: Option<String>,
    #[arg(long)]
    sdk: Option<u32>,
    #[arg(long)]
    build_id: Option<String>,
    #[arg(long)]
    incremental: Option<String>,
    #[arg(long)]
    imei1: Option<String>,
    #[arg(long)]
    imei2: Option<String>,
    #[arg(long)]
    iccid: Option<String>,
    #[arg(long)]
    carrier: Option<String>,
    #[arg(long)]
    mac: Option<String>,
    #[arg(long)]
    android_id: Option<String>,
    #[arg(long)]
    lat: Option<f64>,
    #[arg(long)]
    lon: Option<f64>,
}

#[derive(Subcommand)]
enum SpoofCmd {
    Presets,
    Show {
        id: String,
    },
    CreateCustom(Box<CreateCustomArgs>),
    Delete {
        id: String,
    },
    Apply {
        instance: String,
        profile: String,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        sync_hw: bool,
    },
    Randomize {
        instance: String,
        #[arg(long, default_value_t = 2026)]
        seed: u64,
    },
    Audit {
        instance: String,
    },
    Export {
        instance: String,
    },
}

#[derive(Subcommand)]
enum ModuleCmd {
    List,
    Catalog,
    InstallBuiltin {
        template_id: String,
    },
    ImportZip {
        path: PathBuf,
    },
    ImportDir {
        path: PathBuf,
    },
    Enable {
        instance: String,
        module_id: String,
    },
    Disable {
        instance: String,
        module_id: String,
    },
    Move {
        instance: String,
        module_id: String,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        up: bool,
        #[arg(long, default_value_t = false)]
        down: bool,
    },
    Conflicts {
        instance: String,
    },
    Remove {
        module_id: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum RootModeArg {
    KernelSuNative,
    MagiskDaemon,
    AslSuBridge,
}

impl From<RootModeArg> for RootMode {
    fn from(v: RootModeArg) -> Self {
        match v {
            RootModeArg::KernelSuNative => Self::KernelSuNative,
            RootModeArg::MagiskDaemon => Self::MagiskDaemon,
            RootModeArg::AslSuBridge => Self::AslSuBridge,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum SuPolicyArg {
    Prompt,
    AllowAll,
    Allowlist,
}

impl From<SuPolicyArg> for SuPolicy {
    fn from(v: SuPolicyArg) -> Self {
        match v {
            SuPolicyArg::Prompt => Self::Prompt,
            SuPolicyArg::AllowAll => Self::AllowAll,
            SuPolicyArg::Allowlist => Self::Allowlist,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ShizukuModeArg {
    RootBacked,
    AdbBacked,
}

impl From<ShizukuModeArg> for ShizukuMode {
    fn from(v: ShizukuModeArg) -> Self {
        match v {
            ShizukuModeArg::RootBacked => Self::RootBacked,
            ShizukuModeArg::AdbBacked => Self::AdbBacked,
        }
    }
}

#[derive(Args)]
struct AdbArgs {
    #[arg(long)]
    instance: String,
    #[arg(long)]
    enabled: Option<bool>,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long)]
    wireless: Option<bool>,
    #[arg(long)]
    auto_connect: Option<bool>,
}

#[derive(Args)]
struct RootArgs {
    #[arg(long)]
    instance: String,
    #[arg(long)]
    enabled: Option<bool>,
    #[arg(long, value_enum)]
    mode: Option<RootModeArg>,
    #[arg(long, value_enum)]
    policy: Option<SuPolicyArg>,
    #[arg(long)]
    mount_ns: Option<bool>,
    #[arg(long)]
    hide_root: Option<bool>,
    #[arg(long)]
    grant_package: Option<String>,
    #[arg(long)]
    revoke_package: Option<String>,
    #[arg(long)]
    deny_package: Option<String>,
    #[arg(long)]
    undeny_package: Option<String>,
}

#[derive(Args)]
struct ShizukuArgs {
    #[arg(long)]
    instance: String,
    #[arg(long)]
    enabled: Option<bool>,
    #[arg(long, value_enum)]
    mode: Option<ShizukuModeArg>,
    #[arg(long)]
    auto_start: Option<bool>,
    #[arg(long)]
    authorize_package: Option<String>,
    #[arg(long)]
    revoke_package: Option<String>,
}

#[derive(Subcommand)]
enum SettingsCmd {
    Adb(AdbArgs),
    Root(RootArgs),
    Shizuku(ShizukuArgs),
    Artifacts {
        instance: String,
    },
}

fn run(cli: Cli) -> Result<(), String> {
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);
    let engine = AslEngine::open(&data_dir).map_err(|e| e.to_string())?;

    match cli.command {
        Commands::Doctor => {
            let probe = engine.probe_host().map_err(|e| e.to_string())?;
            let adb = engine.probe_adb();
            if cli.json {
                let payload = serde_json::json!({
                    "native_version": asl_ffi::native_version(),
                    "host_probe": probe,
                    "adb_probe": adb,
                });
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                println!("ASL Native Runtime: {}", asl_ffi::native_version());
                println!("Host Arch:          {}", probe.host_arch);
                println!("Kernel Release:     {}", probe.kernel_release);
                println!("Linux Native Ready: {}", probe.zero_emulation_ready());
                println!("User NS:            {}", probe.user_namespaces_ok);
                println!("PID/MNT/NET NS:     {}", probe.pid_mount_net_ns_ok);
                println!("BinderFS:           {}", probe.binderfs_available);
                println!("Legacy Binder:      {}", probe.legacy_binder_available);
                println!("memfd_create:       {}", probe.memfd_available);
                println!("cgroup v2:          {}", probe.cgroup_v2_available);
                println!("DRI Render:         {} ({})", probe.dri_render_available, probe.dri_render_node);
                println!("ADB Binary:         {} ({})", adb.binary_found, adb.version_line);
                println!("Summary:            {}", probe.summary);
            }
        }
        Commands::Instance { action } => match action {
            InstanceCmd::List => {
                let list = engine.list_instances().map_err(|e| e.to_string())?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&list).unwrap());
                } else if list.is_empty() {
                    println!("No instances found in {}", engine.data_root().display());
                } else {
                    for inst in list {
                        println!(
                            "{:<20} | {:<24} | {:<7} | {:?} | ADB:{} ({}) | Root:{} | Shizuku:{} | Spoof:{}",
                            inst.id,
                            inst.name,
                            inst.arch.as_str(),
                            inst.state,
                            inst.adb.enabled,
                            inst.adb.port,
                            inst.root.enabled,
                            inst.shizuku.enabled,
                            inst.spoof_profile_id
                        );
                    }
                }
            }
            InstanceCmd::Create { id, name, arch, preset } => {
                let resolved_arch = match arch {
                    Some(a) => a.into(),
                    None => engine
                        .probe_host()
                        .ok()
                        .and_then(|p| HostArch::from_str_loose(&p.host_arch))
                        .unwrap_or(HostArch::X86_64),
                };
                let inst = engine
                    .create_instance(&id, &name, resolved_arch, &preset)
                    .map_err(|e| e.to_string())?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&inst).unwrap());
                } else {
                    println!("Created instance '{}' ({}) using preset '{}'", inst.id, inst.name, inst.spoof_profile_id);
                }
            }
            InstanceCmd::Inspect { id } => {
                let inst = engine.get_instance(&id).map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string_pretty(&inst).unwrap());
            }
            InstanceCmd::Prepare { id } => {
                let prep = engine.prepare_runtime(&id).map_err(|e| e.to_string())?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&prep).unwrap());
                } else {
                    println!("Prepared runtime for '{}'", prep.instance_id);
                    println!("  spoof.prop:  {}", prep.paths.spoof_props_path.display());
                    println!("  cpuinfo:     {}", prep.paths.cpuinfo_path.display());
                    println!("  meminfo:     {}", prep.paths.meminfo_path.display());
                    println!("  init.asl.rc: {}", prep.paths.init_rc_path.display());
                    println!("  lowerdirs:   {}", prep.lowerdirs.as_deref().unwrap_or("<none>"));
                    println!("  leaks:       {}", prep.leak_findings.len());
                    println!("  conflicts:   {}", prep.conflicts.len());
                }
            }
            InstanceCmd::Preflight { id } => {
                let res = engine.preflight_instance(&id).map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string_pretty(&res).unwrap());
            }
            InstanceCmd::Start { id } => {
                let res = engine.start_instance(&id).map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string_pretty(&res).unwrap());
            }
            InstanceCmd::Stop { id } => {
                let inst = engine.stop_instance(&id).map_err(|e| e.to_string())?;
                println!("Stopped '{}' (state={:?})", inst.id, inst.state);
            }
            InstanceCmd::Clone { source_id, new_id, name } => {
                let inst = engine.clone_instance(&source_id, &new_id, &name).map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string_pretty(&inst).unwrap());
            }
            InstanceCmd::InstallApk { id, path } => {
                let rep = engine.stage_or_install_apk(&id, &path).map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            }
            InstanceCmd::Delete { id } => {
                engine.delete_instance(&id).map_err(|e| e.to_string())?;
                println!("Deleted instance '{id}'");
            }
            InstanceCmd::Logs { id } => {
                let logs = engine.read_instance_logs(&id).map_err(|e| e.to_string())?;
                print!("{logs}");
            }
        },
        Commands::Spoof { action } => match action {
            SpoofCmd::Presets => {
                let list = engine.list_spoof_profiles().map_err(|e| e.to_string())?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&list).unwrap());
                } else {
                    for p in list {
                        println!(
                            "{:<22} | {:<28} | Android {} | {} | {}",
                            p.id, p.name, p.build.android_release, p.build.soc_model, p.gpu.gl_renderer
                        );
                    }
                }
            }
            SpoofCmd::Show { id } => {
                let p = engine.get_spoof_profile(&id).map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string_pretty(&p).unwrap());
            }
            SpoofCmd::CreateCustom(args) => {
                let CreateCustomArgs {
                    base,
                    id,
                    name,
                    brand,
                    model,
                    device,
                    product,
                    hardware,
                    soc,
                    gpu,
                    release,
                    sdk,
                    build_id,
                    incremental,
                    imei1,
                    imei2,
                    iccid,
                    carrier,
                    mac,
                    android_id,
                    lat,
                    lon,
                } = *args;
                let mut custom = engine
                    .get_spoof_profile(&base)
                    .map_err(|e| e.to_string())?
                    .to_custom(id, name);
                if let Some(v) = brand { custom.build.brand = v; }
                if let Some(v) = model { custom.build.model = v; }
                if let Some(v) = device { custom.build.device = v; }
                if let Some(v) = product { custom.build.product = v; }
                if let Some(v) = hardware { custom.build.hardware = v; }
                if let Some(v) = soc { custom.build.soc_model = v; }
                if let Some(v) = gpu {
                    custom.gpu.gl_renderer = v.clone();
                    custom.gpu.vulkan_device_name = v;
                }
                if let Some(v) = release { custom.build.android_release = v; }
                if let Some(v) = sdk { custom.build.sdk_int = v; }
                if let Some(v) = build_id { custom.build.build_id = v; }
                if let Some(v) = incremental { custom.build.incremental = v; }
                if let Some(v) = imei1 { custom.radio.imei1 = v; }
                if let Some(v) = imei2 { custom.radio.imei2 = v; }
                if let Some(v) = iccid { custom.radio.iccid = v; }
                if let Some(v) = carrier { custom.radio.carrier_name = v; }
                if let Some(v) = mac { custom.radio.wifi_mac = v; }
                if let Some(v) = android_id { custom.ids.android_id = v; }
                if let Some(v) = lat { custom.sensor.latitude_deg = v; }
                if let Some(v) = lon { custom.sensor.longitude_deg = v; }
                let saved = engine.save_custom_spoof_profile(custom).map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string_pretty(&saved).unwrap());
            }
            SpoofCmd::Delete { id } => {
                engine.delete_custom_spoof_profile(&id).map_err(|e| e.to_string())?;
                println!("Deleted custom spoof profile '{id}'");
            }
            SpoofCmd::Apply { instance, profile, sync_hw } => {
                let inst = engine
                    .apply_spoof_to_instance(&instance, &profile, sync_hw)
                    .map_err(|e| e.to_string())?;
                println!("Applied '{}' to '{}'", inst.spoof_profile_id, inst.id);
            }
            SpoofCmd::Randomize { instance, seed } => {
                let (_, profile) = engine
                    .randomize_instance_spoof_ids(&instance, seed)
                    .map_err(|e| e.to_string())?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&profile).unwrap());
                } else {
                    println!("Randomized IDs for '{instance}' -> profile '{}':", profile.id);
                    println!("  IMEI1:      {}", profile.radio.imei1);
                    println!("  IMEI2:      {}", profile.radio.imei2);
                    println!("  ICCID:      {}", profile.radio.iccid);
                    println!("  Wi-Fi MAC:  {}", profile.radio.wifi_mac);
                    println!("  Android ID: {}", profile.ids.android_id);
                }
            }
            SpoofCmd::Audit { instance } => {
                let prep = engine.prepare_runtime(&instance).map_err(|e| e.to_string())?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&prep.leak_findings).unwrap());
                } else if prep.leak_findings.is_empty() {
                    println!("0 emulator signature leaks detected for '{instance}'.");
                } else {
                    for f in prep.leak_findings {
                        println!("[{}] line {}: {} ({})", f.severity, f.line, f.token, f.raw);
                    }
                }
            }
            SpoofCmd::Export { instance } => {
                let prep = engine.prepare_runtime(&instance).map_err(|e| e.to_string())?;
                print!("{}", prep.combined_props);
            }
        },
        Commands::Module { action } => match action {
            ModuleCmd::List => {
                let mods = engine.list_modules().map_err(|e| e.to_string())?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&mods).unwrap());
                } else if mods.is_empty() {
                    println!("No modules installed.");
                } else {
                    for m in mods {
                        println!(
                            "{:<24} | {:<32} | {:<12} | {:?} | overlay_files={}",
                            m.meta.id, m.meta.name, m.meta.version, m.source, m.overlay_paths.len()
                        );
                    }
                }
            }
            ModuleCmd::Catalog => {
                let cat = engine.catalog_modules();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&cat).unwrap());
                } else {
                    for t in cat {
                        println!("{:<24} | {:<34} | {}", t.id, t.name, t.category);
                    }
                }
            }
            ModuleCmd::InstallBuiltin { template_id } => {
                let m = engine.install_builtin_module(&template_id).map_err(|e| e.to_string())?;
                println!("Installed built-in module '{}' ({})", m.meta.id, m.meta.version);
            }
            ModuleCmd::ImportZip { path } => {
                let m = engine.import_module_zip(&path).map_err(|e| e.to_string())?;
                println!("Imported ZIP module '{}' ({})", m.meta.id, m.meta.version);
            }
            ModuleCmd::ImportDir { path } => {
                let m = engine.import_module_dir(&path).map_err(|e| e.to_string())?;
                println!("Imported directory module '{}' ({})", m.meta.id, m.meta.version);
            }
            ModuleCmd::Enable { instance, module_id } => {
                engine
                    .set_instance_module_enabled(&instance, &module_id, true)
                    .map_err(|e| e.to_string())?;
                println!("Enabled '{module_id}' on '{instance}'");
            }
            ModuleCmd::Disable { instance, module_id } => {
                engine
                    .set_instance_module_enabled(&instance, &module_id, false)
                    .map_err(|e| e.to_string())?;
                println!("Disabled '{module_id}' on '{instance}'");
            }
            ModuleCmd::Move { instance, module_id, up, down } => {
                let move_up = if down { false } else { up };
                let inst = engine
                    .move_instance_module(&instance, &module_id, move_up)
                    .map_err(|e| e.to_string())?;
                println!("Updated module order: {:?}", inst.enabled_module_ids);
            }
            ModuleCmd::Conflicts { instance } => {
                let conflicts = engine
                    .check_instance_module_conflicts(&instance)
                    .map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string_pretty(&conflicts).unwrap());
            }
            ModuleCmd::Remove { module_id } => {
                engine.remove_module(&module_id).map_err(|e| e.to_string())?;
                println!("Removed module '{module_id}'");
            }
        },
        Commands::Settings { action } => match action {
            SettingsCmd::Adb(args) => {
                let mut inst = engine.get_instance(&args.instance).map_err(|e| e.to_string())?;
                if let Some(v) = args.enabled {
                    inst.adb.enabled = v;
                }
                if let Some(p) = args.port {
                    inst.adb.port = p;
                }
                if let Some(w) = args.wireless {
                    inst.adb.wireless_debugging = w;
                }
                if let Some(a) = args.auto_connect {
                    inst.adb.auto_connect = a;
                }
                let updated = engine
                    .update_adb_settings(&args.instance, inst.adb)
                    .map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string_pretty(&updated.adb).unwrap());
            }
            SettingsCmd::Root(args) => {
                let mut inst = engine.get_instance(&args.instance).map_err(|e| e.to_string())?;
                if let Some(v) = args.enabled {
                    inst.root.enabled = v;
                }
                if let Some(m) = args.mode {
                    inst.root.mode = m.into();
                }
                if let Some(p) = args.policy {
                    inst.root.policy = p.into();
                }
                if let Some(mns) = args.mount_ns {
                    inst.root.mount_namespace_isolation = mns;
                }
                if let Some(h) = args.hide_root {
                    inst.root.hide_root = h;
                }
                if let Some(pkg) = args.grant_package {
                    asl_adb_shizuku::grant_root_package(&mut inst.root, &pkg)
                        .map_err(|e| e.to_string())?;
                }
                if let Some(pkg) = args.revoke_package {
                    asl_adb_shizuku::revoke_root_package(&mut inst.root, &pkg);
                }
                if let Some(pkg) = args.deny_package {
                    asl_adb_shizuku::deny_root_package(&mut inst.root, &pkg)
                        .map_err(|e| e.to_string())?;
                }
                if let Some(pkg) = args.undeny_package {
                    asl_adb_shizuku::undeny_root_package(&mut inst.root, &pkg);
                }
                let updated = engine
                    .update_root_settings(&args.instance, inst.root)
                    .map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string_pretty(&updated.root).unwrap());
            }
            SettingsCmd::Shizuku(args) => {
                let mut inst = engine.get_instance(&args.instance).map_err(|e| e.to_string())?;
                if let Some(v) = args.enabled {
                    inst.shizuku.enabled = v;
                }
                if let Some(m) = args.mode {
                    inst.shizuku.mode = m.into();
                }
                if let Some(a) = args.auto_start {
                    inst.shizuku.auto_start = a;
                }
                if let Some(pkg) = args.authorize_package {
                    asl_adb_shizuku::authorize_shizuku_package(&mut inst.shizuku, &pkg)
                        .map_err(|e| e.to_string())?;
                }
                if let Some(pkg) = args.revoke_package {
                    asl_adb_shizuku::revoke_shizuku_package(&mut inst.shizuku, &pkg);
                }
                let updated = engine
                    .update_shizuku_settings(&args.instance, inst.shizuku)
                    .map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string_pretty(&updated.shizuku).unwrap());
            }
            SettingsCmd::Artifacts { instance } => {
                let prep = engine.prepare_runtime(&instance).map_err(|e| e.to_string())?;
                println!("{}", serde_json::to_string_pretty(&prep.scripts).unwrap());
            }
        },
        Commands::Sensors { instance, tick_ms, shake } => {
            let sample = engine
                .step_instance_sensors(&instance, tick_ms, shake)
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&sample).unwrap());
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn cli_end_to_end_commands() {
        let tmp = tempdir().unwrap();
        let data_dir = tmp.path().to_path_buf();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: true,
            command: Commands::Doctor,
        })
        .unwrap();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Instance {
                action: InstanceCmd::Create {
                    id: "cli-pixel".into(),
                    name: "CLI Pixel".into(),
                    arch: Some(ArchArg::X86_64),
                    preset: "google-pixel-9-pro".into(),
                },
            },
        })
        .unwrap();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Spoof {
                action: SpoofCmd::CreateCustom(Box::new(CreateCustomArgs {
                    base: "google-pixel-9-pro".into(),
                    id: "cli-custom-pixel".into(),
                    name: "CLI Custom Pixel".into(),
                    brand: Some("google".into()),
                    model: Some("Pixel 9 Pro XL".into()),
                    device: None,
                    product: None,
                    hardware: None,
                    soc: None,
                    gpu: None,
                    release: None,
                    sdk: None,
                    build_id: None,
                    incremental: None,
                    imei1: None,
                    imei2: None,
                    iccid: None,
                    carrier: None,
                    mac: None,
                    android_id: None,
                    lat: Some(51.5074),
                    lon: Some(-0.1278),
                })),
            },
        })
        .unwrap();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Spoof {
                action: SpoofCmd::Apply {
                    instance: "cli-pixel".into(),
                    profile: "cli-custom-pixel".into(),
                    sync_hw: false,
                },
            },
        })
        .unwrap();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Module {
                action: ModuleCmd::InstallBuiltin {
                    template_id: "play-integrity-fix-asl".into(),
                },
            },
        })
        .unwrap();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Module {
                action: ModuleCmd::Enable {
                    instance: "cli-pixel".into(),
                    module_id: "play-integrity-fix-asl".into(),
                },
            },
        })
        .unwrap();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Spoof {
                action: SpoofCmd::Audit {
                    instance: "cli-pixel".into(),
                },
            },
        })
        .unwrap();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Spoof {
                action: SpoofCmd::Randomize {
                    instance: "cli-pixel".into(),
                    seed: 777,
                },
            },
        })
        .unwrap();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Settings {
                action: SettingsCmd::Adb(AdbArgs {
                    instance: "cli-pixel".into(),
                    enabled: Some(true),
                    port: Some(5561),
                    wireless: Some(true),
                    auto_connect: Some(true),
                }),
            },
        })
        .unwrap();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Settings {
                action: SettingsCmd::Root(RootArgs {
                    instance: "cli-pixel".into(),
                    enabled: Some(true),
                    mode: Some(RootModeArg::MagiskDaemon),
                    policy: Some(SuPolicyArg::Allowlist),
                    mount_ns: Some(true),
                    hide_root: Some(true),
                    grant_package: Some("com.example.tool".into()),
                    revoke_package: None,
                    deny_package: Some("com.bank.app".into()),
                    undeny_package: None,
                }),
            },
        })
        .unwrap();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Settings {
                action: SettingsCmd::Shizuku(ShizukuArgs {
                    instance: "cli-pixel".into(),
                    enabled: Some(true),
                    mode: Some(ShizukuModeArg::AdbBacked),
                    auto_start: Some(false),
                    authorize_package: Some("com.example.shizuku".into()),
                    revoke_package: None,
                }),
            },
        })
        .unwrap();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Sensors {
                instance: "cli-pixel".into(),
                tick_ms: 2500,
                shake: true,
            },
        })
        .unwrap();

        run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Instance {
                action: InstanceCmd::Prepare {
                    id: "cli-pixel".into(),
                },
            },
        })
        .unwrap();

        let bad_port = run(Cli {
            data_dir: Some(data_dir.clone()),
            json: false,
            command: Commands::Settings {
                action: SettingsCmd::Adb(AdbArgs {
                    instance: "cli-pixel".into(),
                    enabled: Some(true),
                    port: Some(80),
                    wireless: None,
                    auto_connect: None,
                }),
            },
        });
        assert!(bad_port.is_err());

        run(Cli {
            data_dir: Some(data_dir),
            json: false,
            command: Commands::Instance {
                action: InstanceCmd::Delete {
                    id: "cli-pixel".into(),
                },
            },
        })
        .unwrap();

        // Boolean CLI flags --sync-hw false and --up false / --down must parse cleanly
        let parsed_apply = Cli::try_parse_from([
            "asl", "spoof", "apply", "cli-pixel", "samsung-s24-ultra", "--sync-hw", "false",
        ])
        .unwrap();
        match parsed_apply.command {
            Commands::Spoof { action: SpoofCmd::Apply { sync_hw, .. } } => assert!(!sync_hw),
            _ => panic!("unexpected command"),
        }

        let parsed_move_down = Cli::try_parse_from([
            "asl", "module", "move", "cli-pixel", "play-integrity-fix-asl", "--up", "false",
        ])
        .unwrap();
        match parsed_move_down.command {
            Commands::Module { action: ModuleCmd::Move { up, .. } } => assert!(!up),
            _ => panic!("unexpected command"),
        }

        let parsed_move_flag_down = Cli::try_parse_from([
            "asl", "module", "move", "cli-pixel", "play-integrity-fix-asl", "--down",
        ])
        .unwrap();
        match parsed_move_flag_down.command {
            Commands::Module { action: ModuleCmd::Move { down, .. } } => assert!(down),
            _ => panic!("unexpected command"),
        }
    }
}
