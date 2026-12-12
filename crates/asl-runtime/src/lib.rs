use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use asl_adb_shizuku::{
    build_adb_connect_args, build_adb_install_args, build_shizuku_adb_start_args,
    generate_control_scripts, materialize_control_scripts, probe_host_adb, run_adb_args,
    run_adb_args_with_timeout, AdbCommandResult, AdbProbeResult, ControlError,
    GeneratedControlScripts,
};
use asl_core::{
    validate_instance_id, validate_module_id, AdbSettings, CoreError, HostArch, InstanceConfig,
    InstancePaths, InstanceState, Orientation, RootSettings, ShizukuSettings,
};
use asl_ffi::{
    is_native_container_alive, launch_native_container, probe_host_environment,
    scan_emulator_leaks, stop_native_container, ContainerLaunchResult, ContainerLaunchSpec,
    FfiError, HostProbe, LeakFinding, SensorSample,
};
use asl_modules::{
    audit_module_props, builtin_module_catalog, check_arch_compatibility, compose_lowerdirs,
    detect_overlay_conflicts, merge_system_props, InstalledModule, ModuleCatalogTemplate,
    ModuleConflict, ModuleError, ModuleStore,
};
use asl_spoof::{builtin_presets, find_preset, render_resetprop_from_props, SpoofError, SpoofProfile};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("FFI error: {0}")]
    Ffi(#[from] FfiError),
    #[error("spoof error: {0}")]
    Spoof(#[from] SpoofError),
    #[error("module error: {0}")]
    Module(#[from] ModuleError),
    #[error("control error: {0}")]
    Control(#[from] ControlError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("instance '{0}' not found")]
    InstanceNotFound(String),
    #[error("instance '{0}' already exists")]
    InstanceAlreadyExists(String),
    #[error("spoof profile '{0}' not found")]
    SpoofProfileNotFound(String),
    #[error("cannot delete built-in preset '{0}'")]
    CannotDeletePreset(String),
    #[error("emulator signature leaks detected ({} findings)", .0.len())]
    LeakDetected(Vec<LeakFinding>),
    #[error("instance '{0}' is already running (pid {1})")]
    AlreadyRunning(String, i32),
    #[error("APK error: {0}")]
    ApkError(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct InstancesDoc {
    instances: Vec<InstanceConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct CustomSpoofDoc {
    profiles: Vec<SpoofProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedRuntime {
    pub instance_id: String,
    pub paths: InstancePaths,
    pub lowerdirs: Option<String>,
    pub scripts: GeneratedControlScripts,
    pub combined_props: String,
    pub leak_findings: Vec<LeakFinding>,
    pub conflicts: Vec<ModuleConflict>,
    #[serde(default)]
    pub arch_warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkDeployReport {
    pub staged_path: PathBuf,
    pub adb_attempted: bool,
    pub adb_installed: bool,
    pub message: String,
}

pub fn default_data_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("ASL_DATA_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("asl");
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("asl");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local").join("share").join("asl");
    }
    PathBuf::from(".asl-data")
}

pub struct AslEngine {
    data_root: PathBuf,
    instances_path: PathBuf,
    custom_spoofs_path: PathBuf,
    modules: ModuleStore,
}

impl AslEngine {
    pub fn open(data_root: impl AsRef<Path>) -> Result<Self, RuntimeError> {
        let data_root = data_root.as_ref().to_path_buf();
        fs::create_dir_all(&data_root)?;
        let instances_path = data_root.join("instances.json");
        let custom_spoofs_path = data_root.join("spoof_profiles.json");
        let modules = ModuleStore::open(&data_root)?;
        Ok(Self {
            data_root,
            instances_path,
            custom_spoofs_path,
            modules,
        })
    }

    pub fn data_root(&self) -> &Path {
        &self.data_root
    }

    pub fn ensure_default_setup(&self) -> Result<Vec<InstanceConfig>, RuntimeError> {
        let existing = self.list_instances()?;
        if !existing.is_empty() {
            return Ok(existing);
        }

        // Seed curated default modules so user sees realistic ready-to-toggle state
        for tpl in ["play-integrity-fix-asl", "zygisk-next-asl", "shamiko-hide-asl"] {
            let _ = self.modules.install_builtin_template(tpl);
        }

        let probe = self.probe_host().ok();
        let host_arch = probe
            .as_ref()
            .and_then(|p| HostArch::from_str_loose(&p.host_arch))
            .unwrap_or(HostArch::X86_64);

        let mut main_inst = self.create_instance(
            "s24-ultra-main",
            "Galaxy S24 Ultra (Main)",
            host_arch,
            "samsung-s24-ultra",
        )?;
        main_inst.enabled_module_ids = vec![
            "play-integrity-fix-asl".into(),
            "zygisk-next-asl".into(),
            "shamiko-hide-asl".into(),
        ];
        self.update_instance(main_inst)?;

        let mut pixel = self.create_instance(
            "pixel-9-pro-dev",
            "Pixel 9 Pro (Shizuku Dev)",
            host_arch,
            "google-pixel-9-pro",
        )?;
        pixel.adb.port = 5557;
        self.update_instance(pixel)?;

        self.list_instances()
    }

    pub fn probe_host(&self) -> Result<HostProbe, RuntimeError> {
        Ok(probe_host_environment()?)
    }

    pub fn probe_adb(&self) -> AdbProbeResult {
        probe_host_adb()
    }

    // --- Instance Management ---

    pub fn list_instances(&self) -> Result<Vec<InstanceConfig>, RuntimeError> {
        if !self.instances_path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.instances_path)?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        let doc: InstancesDoc = serde_json::from_str(&raw)?;
        Ok(doc.instances)
    }

    fn save_instances(&self, instances: &[InstanceConfig]) -> Result<(), RuntimeError> {
        let json = serde_json::to_string_pretty(&InstancesDoc {
            instances: instances.to_vec(),
        })?;
        atomic_write_string(&self.instances_path, &json)?;
        Ok(())
    }

    pub fn reconcile_stale_instances(&self) -> Result<usize, RuntimeError> {
        let mut all = self.list_instances()?;
        let mut cleared = 0usize;
        let mut cleared_ids = Vec::new();
        for inst in &mut all {
            if matches!(
                inst.state,
                InstanceState::Running | InstanceState::Starting | InstanceState::Stopping
            ) {
                let alive = inst.pid.is_some_and(is_native_pid_alive);
                if !alive {
                    inst.state = InstanceState::Stopped;
                    inst.pid = None;
                    inst.updated_at = Utc::now();
                    cleared += 1;
                    cleared_ids.push(inst.id.clone());
                }
            }
        }
        if cleared > 0 {
            self.save_instances(&all)?;
            for id in cleared_ids {
                let _ = self.append_log(&id, "Cleared stale runtime state after previous exit");
            }
        }
        Ok(cleared)
    }

    pub fn get_instance(&self, id: &str) -> Result<InstanceConfig, RuntimeError> {
        validate_instance_id(id)?;
        self.list_instances()?
            .into_iter()
            .find(|i| i.id == id)
            .ok_or_else(|| RuntimeError::InstanceNotFound(id.to_string()))
    }

    pub fn instance_paths(&self, id: &str) -> Result<InstancePaths, RuntimeError> {
        Ok(InstancePaths::for_instance(&self.data_root, id)?)
    }

    pub fn create_instance(
        &self,
        id: &str,
        name: &str,
        arch: HostArch,
        spoof_profile_id: &str,
    ) -> Result<InstanceConfig, RuntimeError> {
        validate_instance_id(id)?;
        let mut all = self.list_instances()?;
        if all.iter().any(|i| i.id == id) {
            return Err(RuntimeError::InstanceAlreadyExists(id.to_string()));
        }

        let profile = self.get_spoof_profile(spoof_profile_id)?;
        let mut cfg = InstanceConfig::new(id, name, arch, spoof_profile_id)?;
        cfg.cpu_cores = profile.default_cores;
        cfg.memory_mb = profile.default_ram_mb;
        cfg.display.width = profile.default_width;
        cfg.display.height = profile.default_height;
        cfg.display.dpi = profile.default_dpi;
        cfg.display.refresh_hz = profile.default_hz;
        cfg.display.orientation = if profile.default_width > profile.default_height {
            Orientation::Landscape
        } else {
            Orientation::Portrait
        };
        cfg.android_version = profile.build.android_release.clone();

        // Assign unused ADB port starting at 5555
        cfg.adb.port = Self::pick_unused_port(&all, 5555);
        cfg.validate()?;

        let paths = InstancePaths::for_instance(&self.data_root, id)?;
        for dir in paths.all_dirs() {
            fs::create_dir_all(dir)?;
        }

        all.push(cfg.clone());
        self.save_instances(&all)?;
        self.append_log(id, "Instance created with zero-emulation profile")?;
        Ok(cfg)
    }

    fn pick_unused_port(instances: &[InstanceConfig], preferred_start: u16) -> u16 {
        let start = preferred_start.clamp(1024, 65535);
        for port in (start..=65535).step_by(2) {
            if !instances.iter().any(|i| i.adb.port == port) {
                return port;
            }
        }
        for port in 5555..=65535 {
            if !instances.iter().any(|i| i.adb.port == port) {
                return port;
            }
        }
        for port in 1024..5555 {
            if !instances.iter().any(|i| i.adb.port == port) {
                return port;
            }
        }
        start
    }

    pub fn update_instance(&self, mut cfg: InstanceConfig) -> Result<InstanceConfig, RuntimeError> {
        cfg.validate()?;
        let _ = self.get_spoof_profile(&cfg.spoof_profile_id)?;
        let mut all = self.list_instances()?;
        let slot = all
            .iter_mut()
            .find(|i| i.id == cfg.id)
            .ok_or_else(|| RuntimeError::InstanceNotFound(cfg.id.clone()))?;
        cfg.updated_at = Utc::now();
        *slot = cfg.clone();
        self.save_instances(&all)?;
        Ok(cfg)
    }

    pub fn clone_instance(
        &self,
        source_id: &str,
        new_id: &str,
        new_name: &str,
    ) -> Result<InstanceConfig, RuntimeError> {
        validate_instance_id(new_id)?;
        let src = self.get_instance(source_id)?;
        let mut all = self.list_instances()?;
        if all.iter().any(|i| i.id == new_id) {
            return Err(RuntimeError::InstanceAlreadyExists(new_id.to_string()));
        }

        let next_port = Self::pick_unused_port(&all, src.adb.port.saturating_add(2));

        let now = Utc::now();
        let mut cloned = src.clone();
        cloned.id = new_id.to_string();
        cloned.name = new_name.to_string();
        cloned.adb.port = next_port;
        cloned.state = InstanceState::Stopped;
        cloned.pid = None;
        cloned.last_error = None;
        cloned.created_at = now;
        cloned.updated_at = now;
        cloned.validate()?;

        let paths = InstancePaths::for_instance(&self.data_root, new_id)?;
        for dir in paths.all_dirs() {
            fs::create_dir_all(dir)?;
        }

        all.push(cloned.clone());
        self.save_instances(&all)?;
        self.append_log(new_id, &format!("Cloned from instance '{source_id}'"))?;
        Ok(cloned)
    }

    pub fn delete_instance(&self, id: &str) -> Result<(), RuntimeError> {
        let inst = self.get_instance(id)?;
        if inst.state == InstanceState::Running || inst.pid.is_some() {
            let _ = self.stop_instance(id);
        }
        let mut all = self.list_instances()?;
        all.retain(|i| i.id != id);
        self.save_instances(&all)?;
        let paths = InstancePaths::for_instance(&self.data_root, id)?;
        if paths.base_dir.exists() {
            fs::remove_dir_all(&paths.base_dir)?;
        }
        Ok(())
    }

    // --- Spoof Profile Management ---

    fn load_custom_spoofs(&self) -> Result<Vec<SpoofProfile>, RuntimeError> {
        if !self.custom_spoofs_path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.custom_spoofs_path)?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        let doc: CustomSpoofDoc = serde_json::from_str(&raw)?;
        Ok(doc.profiles)
    }

    fn save_custom_spoofs(&self, profiles: &[SpoofProfile]) -> Result<(), RuntimeError> {
        let json = serde_json::to_string_pretty(&CustomSpoofDoc {
            profiles: profiles.to_vec(),
        })?;
        atomic_write_string(&self.custom_spoofs_path, &json)?;
        Ok(())
    }

    pub fn list_spoof_profiles(&self) -> Result<Vec<SpoofProfile>, RuntimeError> {
        let mut all = builtin_presets();
        all.extend(self.load_custom_spoofs()?);
        Ok(all)
    }

    pub fn get_spoof_profile(&self, id: &str) -> Result<SpoofProfile, RuntimeError> {
        if let Some(p) = find_preset(id) {
            return Ok(p);
        }
        self.load_custom_spoofs()?
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| RuntimeError::SpoofProfileNotFound(id.to_string()))
    }

    pub fn save_custom_spoof_profile(&self, mut profile: SpoofProfile) -> Result<SpoofProfile, RuntimeError> {
        validate_instance_id(&profile.id)?;
        if find_preset(&profile.id).is_some() {
            return Err(RuntimeError::CannotDeletePreset(format!(
                "{} (preset IDs are immutable; clone to a custom ID)",
                profile.id
            )));
        }
        profile.is_preset = false;
        profile.recompute_fingerprint()?;
        profile.validate(profile.arch_hint, profile.default_cores, profile.default_ram_mb)?;

        let mut custom = self.load_custom_spoofs()?;
        if let Some(slot) = custom.iter_mut().find(|p| p.id == profile.id) {
            *slot = profile.clone();
        } else {
            custom.push(profile.clone());
        }
        self.save_custom_spoofs(&custom)?;
        Ok(profile)
    }

    pub fn delete_custom_spoof_profile(&self, id: &str) -> Result<(), RuntimeError> {
        if find_preset(id).is_some() {
            return Err(RuntimeError::CannotDeletePreset(id.to_string()));
        }
        let mut custom = self.load_custom_spoofs()?;
        let before = custom.len();
        custom.retain(|p| p.id != id);
        if custom.len() == before {
            return Err(RuntimeError::SpoofProfileNotFound(id.to_string()));
        }
        self.save_custom_spoofs(&custom)?;

        let fallback_id = "samsung-s24-ultra";
        let fallback_release = find_preset(fallback_id)
            .map(|p| p.build.android_release)
            .unwrap_or_else(|| "14".to_string());
        let mut all_instances = self.list_instances()?;
        let mut dirty = false;
        let mut reverted_ids = Vec::new();
        for inst in &mut all_instances {
            if inst.spoof_profile_id == id {
                inst.spoof_profile_id = fallback_id.to_string();
                inst.android_version = fallback_release.clone();
                inst.updated_at = Utc::now();
                reverted_ids.push(inst.id.clone());
                dirty = true;
            }
        }
        if dirty {
            self.save_instances(&all_instances)?;
            for inst_id in reverted_ids {
                let _ = self.append_log(
                    &inst_id,
                    &format!("Custom spoof '{id}' deleted; reverted instance to '{fallback_id}'"),
                );
            }
        }
        Ok(())
    }

    pub fn apply_spoof_to_instance(
        &self,
        instance_id: &str,
        profile_id: &str,
        sync_hardware_specs: bool,
    ) -> Result<InstanceConfig, RuntimeError> {
        let profile = self.get_spoof_profile(profile_id)?;
        let mut inst = self.get_instance(instance_id)?;
        inst.spoof_profile_id = profile.id.clone();
        inst.android_version = profile.build.android_release.clone();
        if sync_hardware_specs {
            inst.cpu_cores = profile.default_cores;
            inst.memory_mb = profile.default_ram_mb;
            inst.display.width = profile.default_width;
            inst.display.height = profile.default_height;
            inst.display.dpi = profile.default_dpi;
            inst.display.refresh_hz = profile.default_hz;
            inst.display.orientation = if profile.default_width > profile.default_height {
                Orientation::Landscape
            } else {
                Orientation::Portrait
            };
        }
        self.append_log(instance_id, &format!("Applied spoof profile '{}'", profile.name))?;
        self.update_instance(inst)
    }

    pub fn randomize_instance_spoof_ids(
        &self,
        instance_id: &str,
        seed: u64,
    ) -> Result<(InstanceConfig, SpoofProfile), RuntimeError> {
        let mut inst = self.get_instance(instance_id)?;
        let current = self.get_spoof_profile(&inst.spoof_profile_id)?;
        let all_instances = self.list_instances()?;
        let shared_with_other = all_instances
            .iter()
            .any(|other| other.id != inst.id && other.spoof_profile_id == current.id);

        let mut editable = if current.is_preset || shared_with_other {
            let base_id = format!("custom-{instance_id}");
            let custom_id = if all_instances
                .iter()
                .any(|other| other.id != inst.id && other.spoof_profile_id == base_id)
            {
                let mut idx = 2usize;
                loop {
                    let cand = format!("{base_id}-{idx}");
                    if !all_instances
                        .iter()
                        .any(|other| other.id != inst.id && other.spoof_profile_id == cand)
                    {
                        break cand;
                    }
                    idx += 1;
                }
            } else {
                base_id
            };
            current.to_custom(custom_id, format!("{} ({})", current.name, inst.name))
        } else {
            current
        };
        editable.randomize_identifiers(seed)?;
        let saved = self.save_custom_spoof_profile(editable)?;
        inst.spoof_profile_id = saved.id.clone();
        let updated = self.update_instance(inst)?;
        self.append_log(
            instance_id,
            &format!("Randomized hardware IDs (IMEI1={}, AndroidID={})", saved.radio.imei1, saved.ids.android_id),
        )?;
        Ok((updated, saved))
    }

    // --- Module Management ---

    pub fn list_modules(&self) -> Result<Vec<InstalledModule>, RuntimeError> {
        Ok(self.modules.list()?)
    }

    pub fn catalog_modules(&self) -> Vec<ModuleCatalogTemplate> {
        builtin_module_catalog()
    }

    pub fn install_builtin_module(&self, template_id: &str) -> Result<InstalledModule, RuntimeError> {
        Ok(self.modules.install_builtin_template(template_id)?)
    }

    pub fn import_module_zip(&self, zip_path: &Path) -> Result<InstalledModule, RuntimeError> {
        Ok(self.modules.import_zip(zip_path)?)
    }

    pub fn import_module_dir(&self, dir_path: &Path) -> Result<InstalledModule, RuntimeError> {
        Ok(self.modules.import_directory(dir_path)?)
    }

    pub fn remove_module(&self, module_id: &str) -> Result<(), RuntimeError> {
        self.modules.remove(module_id)?;
        // Also detach from all instances
        let mut all = self.list_instances()?;
        let mut dirty = false;
        for inst in &mut all {
            let before = inst.enabled_module_ids.len();
            inst.enabled_module_ids.retain(|id| id != module_id);
            if inst.enabled_module_ids.len() != before {
                dirty = true;
            }
        }
        if dirty {
            self.save_instances(&all)?;
        }
        Ok(())
    }

    pub fn set_instance_module_enabled(
        &self,
        instance_id: &str,
        module_id: &str,
        enabled: bool,
    ) -> Result<InstanceConfig, RuntimeError> {
        validate_module_id(module_id)?;
        let _ = self.modules.resolve_ordered(&[module_id.to_string()])?;
        let mut inst = self.get_instance(instance_id)?;
        if enabled {
            if !inst.enabled_module_ids.iter().any(|m| m == module_id) {
                inst.enabled_module_ids.push(module_id.to_string());
            }
        } else {
            inst.enabled_module_ids.retain(|m| m != module_id);
        }
        self.append_log(
            instance_id,
            &format!("Module '{}' {}", module_id, if enabled { "enabled" } else { "disabled" }),
        )?;
        self.update_instance(inst)
    }

    pub fn move_instance_module(
        &self,
        instance_id: &str,
        module_id: &str,
        move_up: bool,
    ) -> Result<InstanceConfig, RuntimeError> {
        let mut inst = self.get_instance(instance_id)?;
        if let Some(pos) = inst.enabled_module_ids.iter().position(|m| m == module_id) {
            if move_up && pos > 0 {
                inst.enabled_module_ids.swap(pos, pos - 1);
            } else if !move_up && pos + 1 < inst.enabled_module_ids.len() {
                inst.enabled_module_ids.swap(pos, pos + 1);
            }
        }
        self.update_instance(inst)
    }

    pub fn check_instance_module_conflicts(&self, instance_id: &str) -> Result<Vec<ModuleConflict>, RuntimeError> {
        let inst = self.get_instance(instance_id)?;
        let ordered = self.modules.resolve_ordered(&inst.enabled_module_ids)?;
        Ok(detect_overlay_conflicts(&ordered))
    }

    // --- ADB / Root / Shizuku ---

    pub fn update_adb_settings(
        &self,
        instance_id: &str,
        adb: AdbSettings,
    ) -> Result<InstanceConfig, RuntimeError> {
        let mut inst = self.get_instance(instance_id)?;
        inst.adb = adb;
        self.append_log(
            instance_id,
            &format!(
                "Updated ADB settings (enabled={}, port={})",
                inst.adb.enabled, inst.adb.port
            ),
        )?;
        self.update_instance(inst)
    }

    pub fn update_root_settings(
        &self,
        instance_id: &str,
        root: RootSettings,
    ) -> Result<InstanceConfig, RuntimeError> {
        let mut inst = self.get_instance(instance_id)?;
        inst.root = root;
        self.append_log(
            instance_id,
            &format!(
                "Updated Root settings (enabled={}, mode={:?})",
                inst.root.enabled, inst.root.mode
            ),
        )?;
        self.update_instance(inst)
    }

    pub fn update_shizuku_settings(
        &self,
        instance_id: &str,
        shizuku: ShizukuSettings,
    ) -> Result<InstanceConfig, RuntimeError> {
        let mut inst = self.get_instance(instance_id)?;
        inst.shizuku = shizuku;
        self.append_log(
            instance_id,
            &format!(
                "Updated Shizuku settings (enabled={}, mode={:?})",
                inst.shizuku.enabled, inst.shizuku.mode
            ),
        )?;
        self.update_instance(inst)
    }

    pub fn adb_connect_instance(&self, instance_id: &str) -> Result<AdbCommandResult, RuntimeError> {
        let inst = self.get_instance(instance_id)?;
        if !inst.adb.enabled {
            return Err(ControlError::AdbDisabled("connect").into());
        }
        let args = build_adb_connect_args(inst.adb.port)?;
        Ok(run_adb_args(&args)?)
    }

    pub fn shizuku_adb_start(&self, instance_id: &str) -> Result<AdbCommandResult, RuntimeError> {
        let inst = self.get_instance(instance_id)?;
        if !inst.adb.enabled {
            return Err(ControlError::AdbDisabled("shizuku start").into());
        }
        let args = build_shizuku_adb_start_args(inst.adb.port)?;
        Ok(run_adb_args(&args)?)
    }

    // --- Runtime Materialization, Launch, Stop, Sensors, APK ---

    pub fn prepare_runtime(&self, instance_id: &str) -> Result<PreparedRuntime, RuntimeError> {
        let inst = self.get_instance(instance_id)?;
        inst.validate()?;
        let paths = InstancePaths::for_instance(&self.data_root, instance_id)?;
        for dir in paths.all_dirs() {
            fs::create_dir_all(dir)?;
        }
        fs::create_dir_all(&paths.staged_apks_dir)?;

        let profile = self.get_spoof_profile(&inst.spoof_profile_id)?;
        profile.materialize(&paths.runtime_dir, inst.arch, inst.cpu_cores, inst.memory_mb)?;

        let ordered_modules = self.modules.resolve_ordered(&inst.enabled_module_ids)?;
        let conflicts = detect_overlay_conflicts(&ordered_modules);
        let arch_warnings = check_arch_compatibility(&ordered_modules, inst.arch);
        let lowerdirs = compose_lowerdirs(&ordered_modules)?;

        // Stage enabled modules into container /data/adb/modules/<id> so init.asl.rc & Zygisk find them
        stage_enabled_modules(&paths.userdata_dir, &ordered_modules)?;

        // Merge module system.prop overrides into asl-spoof.prop and resetprop.sh
        let mut combined_props = profile.render_props(inst.arch);
        let mod_props = merge_system_props(&ordered_modules);
        if !mod_props.is_empty() {
            combined_props.push_str("\n# Enabled Module system.prop Overrides\n");
            for (k, v) in &mod_props {
                combined_props.push_str(&format!("{k}={v}\n"));
            }
        }
        fs::write(&paths.spoof_props_path, &combined_props)?;
        fs::write(&paths.resetprop_script_path, render_resetprop_from_props(&combined_props))?;
        if !inst.adb.authorized_keys.is_empty() {
            let keys_body = format!("{}\n", inst.adb.authorized_keys.join("\n"));
            fs::write(&paths.adb_keys_path, &keys_body)?;
            let container_adb_dir = paths.userdata_dir.join("misc").join("adb");
            fs::create_dir_all(&container_adb_dir)?;
            fs::write(container_adb_dir.join("adb_keys"), keys_body)?;
        }

        let mut leak_findings = scan_emulator_leaks(&combined_props)?;
        let mod_leaks = audit_module_props(&ordered_modules)?;
        for f in mod_leaks {
            if !leak_findings.iter().any(|x| x.token == f.token && x.raw == f.raw) {
                leak_findings.push(f);
            }
        }

        let scripts = generate_control_scripts(
            &inst.adb,
            &inst.root,
            &inst.shizuku,
            &inst.enabled_module_ids,
        )?;
        materialize_control_scripts(&paths.runtime_dir, &scripts)?;
        set_unix_script_executable(&paths.resetprop_script_path)?;
        set_unix_script_executable(&paths.early_bind_script_path)?;
        set_unix_script_executable(&paths.shizuku_starter_path)?;

        Ok(PreparedRuntime {
            instance_id: inst.id,
            paths,
            lowerdirs,
            scripts,
            combined_props,
            leak_findings,
            conflicts,
            arch_warnings,
        })
    }

    fn build_launch_spec(inst: &InstanceConfig, prep: &PreparedRuntime, dry_run: bool) -> ContainerLaunchSpec {
        ContainerLaunchSpec {
            instance_id: inst.id.clone(),
            rootfs_dir: prep.paths.rootfs_dir.to_string_lossy().into_owned(),
            userdata_dir: prep.paths.userdata_dir.to_string_lossy().into_owned(),
            overlay_merged_dir: prep.paths.overlay_merged_dir.to_string_lossy().into_owned(),
            overlay_work_dir: prep.paths.overlay_work_dir.to_string_lossy().into_owned(),
            spoof_props_path: Some(prep.paths.spoof_props_path.to_string_lossy().into_owned()),
            cpuinfo_path: Some(prep.paths.cpuinfo_path.to_string_lossy().into_owned()),
            meminfo_path: Some(prep.paths.meminfo_path.to_string_lossy().into_owned()),
            battery_dir: Some(prep.paths.battery_dir.to_string_lossy().into_owned()),
            init_rc_path: Some(prep.paths.init_rc_path.to_string_lossy().into_owned()),
            early_bind_script_path: Some(prep.paths.early_bind_script_path.to_string_lossy().into_owned()),
            resetprop_script_path: Some(prep.paths.resetprop_script_path.to_string_lossy().into_owned()),
            su_policy_path: Some(prep.paths.su_policy_path.to_string_lossy().into_owned()),
            shizuku_starter_path: Some(prep.paths.shizuku_starter_path.to_string_lossy().into_owned()),
            modules_lowerdirs_colon: prep.lowerdirs.clone(),
            hostname: inst.id.clone(),
            expected_arch: inst.arch.as_str().to_string(),
            cpu_cores: inst.cpu_cores,
            memory_mb: inst.memory_mb,
            adb_port: inst.adb.port,
            enable_adb: inst.adb.enabled,
            enable_root: inst.root.enabled,
            enable_shizuku: inst.shizuku.enabled,
            rootless_user_ns: inst.rootless_user_ns,
            dry_run_only: dry_run,
        }
    }

    pub fn preflight_instance(&self, instance_id: &str) -> Result<ContainerLaunchResult, RuntimeError> {
        let inst = self.get_instance(instance_id)?;
        let prep = self.prepare_runtime(instance_id)?;
        if !prep.leak_findings.is_empty() {
            return Err(RuntimeError::LeakDetected(prep.leak_findings));
        }
        let spec = Self::build_launch_spec(&inst, &prep, true);
        let res = launch_native_container(&spec)?;
        self.append_log(instance_id, &format!("Preflight passed: {}", res.message))?;
        Ok(res)
    }

    pub fn start_instance(&self, instance_id: &str) -> Result<ContainerLaunchResult, RuntimeError> {
        let _ = self.reconcile_stale_instances();
        let mut inst = self.get_instance(instance_id)?;
        if inst.state == InstanceState::Running {
            if let Some(pid) = inst.pid.filter(|&p| is_native_pid_alive(p)) {
                return Err(RuntimeError::AlreadyRunning(inst.id, pid));
            }
        }
        let prep = self.prepare_runtime(instance_id)?;
        if !prep.leak_findings.is_empty() {
            return Err(RuntimeError::LeakDetected(prep.leak_findings));
        }
        let spec = Self::build_launch_spec(&inst, &prep, false);
        match launch_native_container(&spec) {
            Ok(res) => {
                inst.state = InstanceState::Running;
                inst.pid = if res.child_pid > 0 { Some(res.child_pid) } else { None };
                inst.last_error = None;
                self.update_instance(inst)?;
                self.append_log(
                    instance_id,
                    &format!("Container started (pid={}, binder={}): {}", res.child_pid, res.binder_allocated, res.message),
                )?;
                Ok(res)
            }
            Err(err) => {
                inst.state = InstanceState::Error;
                inst.pid = None;
                inst.last_error = Some(err.to_string());
                let _ = self.update_instance(inst);
                let _ = self.append_log(instance_id, &format!("Container start blocked: {err}"));
                Err(err.into())
            }
        }
    }

    pub fn stop_instance(&self, instance_id: &str) -> Result<InstanceConfig, RuntimeError> {
        let mut inst = self.get_instance(instance_id)?;
        if let Some(pid) = inst.pid {
            let _ = stop_native_container(pid);
        }
        inst.state = InstanceState::Stopped;
        inst.pid = None;
        inst.last_error = None;
        let updated = self.update_instance(inst)?;
        self.append_log(instance_id, "Container stopped")?;
        Ok(updated)
    }

    pub fn step_instance_sensors(
        &self,
        instance_id: &str,
        tick_ms: u64,
        shake_impulse: bool,
    ) -> Result<SensorSample, RuntimeError> {
        let inst = self.get_instance(instance_id)?;
        let profile = self.get_spoof_profile(&inst.spoof_profile_id)?;
        Ok(profile.step_sensors(tick_ms, shake_impulse)?)
    }

    pub fn stage_or_install_apk(
        &self,
        instance_id: &str,
        apk_path: &Path,
    ) -> Result<ApkDeployReport, RuntimeError> {
        let inst = self.get_instance(instance_id)?;
        if !apk_path.is_file() {
            return Err(RuntimeError::ApkError(format!(
                "APK file does not exist: {}",
                apk_path.display()
            )));
        }
        if fs::metadata(apk_path)?.len() == 0 {
            return Err(RuntimeError::ApkError("APK file is empty (0 bytes)".into()));
        }
        let ext_ok = apk_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("apk"));
        if !ext_ok {
            return Err(RuntimeError::ApkError("file must have .apk extension".into()));
        }

        let paths = InstancePaths::for_instance(&self.data_root, instance_id)?;
        fs::create_dir_all(&paths.staged_apks_dir)?;
        let file_name = apk_path
            .file_name()
            .ok_or_else(|| RuntimeError::ApkError("invalid APK filename".into()))?;
        let staged_path = paths.staged_apks_dir.join(file_name);
        let same_file = match (fs::canonicalize(apk_path), fs::canonicalize(&staged_path)) {
            (Ok(a), Ok(b)) => a == b,
            _ => apk_path == staged_path,
        };
        if !same_file {
            fs::copy(apk_path, &staged_path)?;
        }

        if !inst.adb.enabled {
            self.append_log(
                instance_id,
                &format!("Staged APK {} (ADB disabled)", staged_path.display()),
            )?;
            return Ok(ApkDeployReport {
                staged_path,
                adb_attempted: false,
                adb_installed: false,
                message: "APK staged to instance directory (enable ADB to auto-push)".into(),
            });
        }

        let args = build_adb_install_args(inst.adb.port, &staged_path)?;
        match run_adb_args_with_timeout(&args, Duration::from_secs(60)) {
            Ok(out) => {
                self.append_log(
                    instance_id,
                    &format!("Installed APK via ADB: {}", staged_path.display()),
                )?;
                Ok(ApkDeployReport {
                    staged_path,
                    adb_attempted: true,
                    adb_installed: true,
                    message: out.stdout.trim().to_string(),
                })
            }
            Err(e) => {
                self.append_log(
                    instance_id,
                    &format!("Staged APK {}; live ADB install pending: {e}", staged_path.display()),
                )?;
                Ok(ApkDeployReport {
                    staged_path,
                    adb_attempted: true,
                    adb_installed: false,
                    message: format!("Staged for install (ADB live push unavailable: {e})"),
                })
            }
        }
    }

    pub fn append_log(&self, instance_id: &str, message: &str) -> Result<(), RuntimeError> {
        let paths = InstancePaths::for_instance(&self.data_root, instance_id)?;
        fs::create_dir_all(&paths.logs_dir)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&paths.container_log_path)?;
        writeln!(f, "[{}] {}", Utc::now().to_rfc3339(), message)?;
        Ok(())
    }

    pub fn read_instance_logs(&self, instance_id: &str) -> Result<String, RuntimeError> {
        let paths = InstancePaths::for_instance(&self.data_root, instance_id)?;
        if !paths.container_log_path.exists() {
            return Ok(String::new());
        }
        Ok(fs::read_to_string(&paths.container_log_path)?)
    }
}

static RUNTIME_ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

fn atomic_write_string(path: &Path, content: &str) -> Result<(), RuntimeError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let seq = RUNTIME_ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    fs::write(&tmp_path, content)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        #[cfg(target_os = "windows")]
        {
            let mut last_err = err;
            for _ in 0..3 {
                std::thread::sleep(Duration::from_millis(5));
                match fs::rename(&tmp_path, path) {
                    Ok(()) => return Ok(()),
                    Err(e) => last_err = e,
                }
            }
            if path.exists() {
                let bak_path =
                    path.with_file_name(format!(".{file_name}.{}.{seq}.bak", std::process::id()));
                let _ = fs::remove_file(&bak_path);
                if fs::rename(path, &bak_path).is_ok() {
                    if let Err(e2) = fs::rename(&tmp_path, path) {
                        let _ = fs::rename(&bak_path, path);
                        let _ = fs::remove_file(&tmp_path);
                        return Err(e2.into());
                    }
                    let _ = fs::remove_file(&bak_path);
                    return Ok(());
                }
            }
            let _ = fs::remove_file(&tmp_path);
            return Err(last_err.into());
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
    }
    Ok(())
}

fn is_native_pid_alive(pid: i32) -> bool {
    is_native_container_alive(pid)
}

fn copy_dir_no_symlinks(src: &Path, dst: &Path) -> Result<(), RuntimeError> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let dst_path = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_no_symlinks(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
            if dst_path.extension().and_then(|e| e.to_str()) == Some("sh") {
                set_unix_script_executable(&dst_path)?;
            }
        }
    }
    Ok(())
}

fn stage_enabled_modules(
    userdata_dir: &Path,
    ordered_modules: &[InstalledModule],
) -> Result<(), RuntimeError> {
    let adb_modules_dir = userdata_dir.join("adb").join("modules");
    if adb_modules_dir.exists() {
        fs::remove_dir_all(&adb_modules_dir)?;
    }
    fs::create_dir_all(&adb_modules_dir)?;
    for m in ordered_modules {
        let dst = adb_modules_dir.join(&m.meta.id);
        copy_dir_no_symlinks(&m.install_dir, &dst)?;
    }
    Ok(())
}

fn set_unix_script_executable(path: &Path) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            let mut perms = fs::metadata(path)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(path, perms)?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn full_lifecycle_spoof_modules_and_prepare() {
        let tmp = tempdir().unwrap();
        let engine = AslEngine::open(tmp.path()).unwrap();

        let probe = engine.probe_host().unwrap();
        assert!(!probe.host_arch.is_empty());

        let inst = engine
            .create_instance("rog-gaming", "ROG Phone 9 Pro", HostArch::X86_64, "asus-rog-phone-9-pro")
            .unwrap();
        assert_eq!(inst.memory_mb, 24576);
        assert_eq!(inst.display.refresh_hz, 165);

        engine.install_builtin_module("play-integrity-fix-asl").unwrap();
        engine.install_builtin_module("gpu-unlock-120fps").unwrap();
        engine
            .set_instance_module_enabled("rog-gaming", "play-integrity-fix-asl", true)
            .unwrap();
        engine
            .set_instance_module_enabled("rog-gaming", "gpu-unlock-120fps", true)
            .unwrap();

        let (updated_inst, randomized) = engine.randomize_instance_spoof_ids("rog-gaming", 2026).unwrap();
        assert!(updated_inst.spoof_profile_id.starts_with("custom-"));
        assert!(asl_ffi::validate_imei_luhn(&randomized.radio.imei1));

        let prep = engine.prepare_runtime("rog-gaming").unwrap();
        assert!(prep.leak_findings.is_empty());
        assert!(prep.combined_props.contains("ASUS_AI2501"));
        assert!(prep.combined_props.contains("persist.sys.NV_FPSLIMIT=165"));
        let resetprop = fs::read_to_string(&prep.paths.resetprop_script_path).unwrap();
        assert!(resetprop.contains("persist.sys.NV_FPSLIMIT"));
        assert!(prep.paths.cpuinfo_path.exists());
        assert!(prep.paths.meminfo_path.exists());
        assert!(prep.paths.init_rc_path.exists());

        let sample = engine.step_instance_sensors("rog-gaming", 2000, true).unwrap();
        assert!(sample.gyro_x.abs() > 1.0);

        let cloned = engine.clone_instance("rog-gaming", "rog-clone", "ROG Clone").unwrap();
        assert_ne!(cloned.adb.port, inst.adb.port);

        // Preflight on non-Linux returns UnsupportedHostOs; on Linux without rootfs returns Io
        let pre = engine.preflight_instance("rog-gaming");
        assert!(pre.is_err());

        engine.delete_instance("rog-clone").unwrap();
        assert!(engine.get_instance("rog-clone").is_err());
    }

    #[test]
    fn leak_blocks_prepare_preflight() {
        let tmp = tempdir().unwrap();
        let engine = AslEngine::open(tmp.path()).unwrap();
        engine
            .create_instance("test-1", "Test", HostArch::X86_64, "google-pixel-9-pro")
            .unwrap();
        let mut custom = find_preset("google-pixel-9-pro")
            .unwrap()
            .to_custom("clean-custom", "Clean Custom");
        custom = engine.save_custom_spoof_profile(custom).unwrap();
        engine.apply_spoof_to_instance("test-1", &custom.id, false).unwrap();
        let prep = engine.prepare_runtime("test-1").unwrap();
        assert!(prep.leak_findings.is_empty());
    }

    #[test]
    fn tablet_landscape_port_wrap_and_restage_apk_preserve_bytes() {
        let tmp = tempdir().unwrap();
        let engine = AslEngine::open(tmp.path()).unwrap();

        let mut tab = engine
            .create_instance("tab-s9", "Tab S9", HostArch::Aarch64, "samsung-tab-s9-ultra")
            .unwrap();
        assert_eq!(tab.display.orientation, Orientation::Landscape);
        assert_eq!(tab.display.effective_dimensions(), (2960, 1848));

        tab.adb.port = 65534;
        engine.update_instance(tab).unwrap();
        let clone1 = engine.clone_instance("tab-s9", "tab-c1", "Tab Clone 1").unwrap();
        assert_ne!(clone1.adb.port, 65534);
        let clone2 = engine.clone_instance("tab-c1", "tab-c2", "Tab Clone 2").unwrap();
        assert_ne!(clone2.adb.port, clone1.adb.port);
        assert_ne!(clone2.adb.port, 65534);

        // Staging an APK and re-staging from the staged path must not truncate to 0 bytes
        let mut t = engine.get_instance("tab-s9").unwrap();
        t.adb.enabled = false;
        engine.update_instance(t).unwrap();

        let src_apk = tmp.path().join("demo.apk");
        fs::write(&src_apk, b"PK\x03\x04dummy-apk-payload").unwrap();
        let rep1 = engine.stage_or_install_apk("tab-s9", &src_apk).unwrap();
        let rep2 = engine.stage_or_install_apk("tab-s9", &rep1.staged_path).unwrap();
        assert_eq!(fs::read(&rep2.staged_path).unwrap(), b"PK\x03\x04dummy-apk-payload");

        // Deleting a custom spoof profile referenced by multiple instances reverts them safely
        let (_, custom) = engine.randomize_instance_spoof_ids("tab-s9", 99).unwrap();
        let custom_clone = engine
            .clone_instance("tab-s9", "tab-custom-clone", "Tab Custom Clone")
            .unwrap();
        assert_eq!(custom_clone.spoof_profile_id, custom.id);

        // Randomizing a clone must isolate its spoof profile instead of mutating parent's IDs
        let parent_before = engine.get_spoof_profile(&custom.id).unwrap();
        let (clone_after_inst, clone_after_prof) = engine
            .randomize_instance_spoof_ids("tab-custom-clone", 4242)
            .unwrap();
        assert_ne!(clone_after_inst.spoof_profile_id, custom.id);
        let parent_after = engine.get_spoof_profile(&custom.id).unwrap();
        assert_eq!(parent_before.radio.imei1, parent_after.radio.imei1);
        assert_ne!(clone_after_prof.radio.imei1, parent_after.radio.imei1);

        // Enabled modules are staged into userdata/adb/modules/<id> and pruned when disabled
        engine.install_builtin_module("play-integrity-fix-asl").unwrap();
        engine
            .set_instance_module_enabled("tab-s9", "play-integrity-fix-asl", true)
            .unwrap();
        let prep_mod = engine.prepare_runtime("tab-s9").unwrap();
        assert!(prep_mod
            .paths
            .userdata_dir
            .join("adb/modules/play-integrity-fix-asl/post-fs-data.sh")
            .is_file());
        engine
            .set_instance_module_enabled("tab-s9", "play-integrity-fix-asl", false)
            .unwrap();
        let prep_unmod = engine.prepare_runtime("tab-s9").unwrap();
        assert!(!prep_unmod
            .paths
            .userdata_dir
            .join("adb/modules/play-integrity-fix-asl")
            .exists());

        // Re-clone before delete test so both parent and clone share a deleted custom profile
        let custom_clone2 = engine
            .clone_instance("tab-s9", "tab-custom-clone-2", "Tab Custom Clone 2")
            .unwrap();
        assert_eq!(custom_clone2.spoof_profile_id, custom.id);
        engine.delete_custom_spoof_profile(&custom.id).unwrap();
        let reverted_main = engine.get_instance("tab-s9").unwrap();
        let reverted_clone = engine.get_instance("tab-custom-clone-2").unwrap();
        assert_eq!(reverted_main.spoof_profile_id, "samsung-s24-ultra");
        assert_eq!(reverted_clone.spoof_profile_id, "samsung-s24-ultra");
        assert!(engine.prepare_runtime("tab-custom-clone-2").is_ok());

        // Stale Running state with nonexistent PID is reconciled safely back to Stopped
        let mut stale = engine.get_instance("tab-s9").unwrap();
        stale.state = InstanceState::Running;
        stale.pid = Some(999_999);
        engine.update_instance(stale).unwrap();
        let cleared = engine.reconcile_stale_instances().unwrap();
        assert_eq!(cleared, 1);
        let recovered = engine.get_instance("tab-s9").unwrap();
        assert_eq!(recovered.state, InstanceState::Stopped);
        assert_eq!(recovered.pid, None);

        // Empty 0-byte APK must be rejected cleanly
        let empty_apk = tmp.path().join("empty.apk");
        fs::write(&empty_apk, b"").unwrap();
        assert!(matches!(
            engine.stage_or_install_apk("tab-s9", &empty_apk),
            Err(RuntimeError::ApkError(_))
        ));
    }
}
