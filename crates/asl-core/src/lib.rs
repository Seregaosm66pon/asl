use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid identifier '{0}': {1}")]
    InvalidIdentifier(String, &'static str),
    #[error("invalid package name '{0}'")]
    InvalidPackageName(String),
    #[error("invalid port {0}: must be between 1024 and 65535")]
    InvalidPort(u16),
    #[error("invalid resources: {0}")]
    InvalidResources(String),
    #[error("invalid display config: {0}")]
    InvalidDisplay(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostArch {
    X86_64,
    Aarch64,
}

impl HostArch {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    pub fn from_str_loose(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "x86_64" | "amd64" | "x64" => Some(Self::X86_64),
            "aarch64" | "arm64" | "arm64-v8a" => Some(Self::Aarch64),
            _ => None,
        }
    }

    pub fn android_abi_list(&self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64,x86",
            Self::Aarch64 => "arm64-v8a,armeabi-v7a,armeabi",
        }
    }

    pub fn primary_abi(&self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "arm64-v8a",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphicsBackend {
    WaylandDmaBuf,
    VulkanHost,
    VirglNative,
}

impl GraphicsBackend {
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::WaylandDmaBuf => "Wayland DMA-BUF (Zero-Copy)",
            Self::VulkanHost => "Native Host Vulkan Passthrough",
            Self::VirglNative => "VirGL / Mesa DRM RenderNode",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Orientation {
    Portrait,
    Landscape,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayConfig {
    pub width: u32,
    pub height: u32,
    pub dpi: u32,
    pub refresh_hz: u32,
    pub orientation: Orientation,
}

impl Default for DisplayConfig {
    fn default() -> Self {
        Self {
            width: 1080,
            height: 2400,
            dpi: 420,
            refresh_hz: 120,
            orientation: Orientation::Portrait,
        }
    }
}

impl DisplayConfig {
    pub fn validate(&self) -> Result<(), CoreError> {
        if !(320..=7680).contains(&self.width) || !(320..=7680).contains(&self.height) {
            return Err(CoreError::InvalidDisplay(
                "width and height must be in 320..=7680".into(),
            ));
        }
        if !(120..=800).contains(&self.dpi) {
            return Err(CoreError::InvalidDisplay("dpi must be in 120..=800".into()));
        }
        if !(30..=240).contains(&self.refresh_hz) {
            return Err(CoreError::InvalidDisplay(
                "refresh_hz must be in 30..=240".into(),
            ));
        }
        Ok(())
    }

    pub fn effective_dimensions(&self) -> (u32, u32) {
        match self.orientation {
            Orientation::Portrait => (self.width.min(self.height), self.width.max(self.height)),
            Orientation::Landscape => (self.width.max(self.height), self.width.min(self.height)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Error,
}

impl InstanceState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Stopped => "Stopped",
            Self::Starting => "Starting",
            Self::Running => "Running",
            Self::Stopping => "Stopping",
            Self::Error => "Error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdbSettings {
    pub enabled: bool,
    pub port: u16,
    pub wireless_debugging: bool,
    pub auto_connect: bool,
    pub authorized_keys: Vec<String>,
}

impl Default for AdbSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            port: 5555,
            wireless_debugging: true,
            auto_connect: true,
            authorized_keys: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootMode {
    KernelSuNative,
    MagiskDaemon,
    AslSuBridge,
}

impl RootMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::KernelSuNative => "KernelSU Native",
            Self::MagiskDaemon => "Magisk Daemon (su)",
            Self::AslSuBridge => "ASL su Bridge",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuPolicy {
    Prompt,
    AllowAll,
    Allowlist,
}

impl SuPolicy {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Prompt => "Prompt per Request",
            Self::AllowAll => "Allow All (Dev)",
            Self::Allowlist => "Strict Package Allowlist",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootSettings {
    pub enabled: bool,
    pub mode: RootMode,
    pub policy: SuPolicy,
    pub mount_namespace_isolation: bool,
    pub hide_root: bool,
    pub allowlist_packages: Vec<String>,
    pub denylist_packages: Vec<String>,
}

impl Default for RootSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: RootMode::KernelSuNative,
            policy: SuPolicy::Allowlist,
            mount_namespace_isolation: true,
            hide_root: true,
            allowlist_packages: vec!["com.termux".into(), "moe.shizuku.privileged.api".into()],
            denylist_packages: vec![
                "com.google.android.gms".into(),
                "com.android.vending".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShizukuMode {
    RootBacked,
    AdbBacked,
}

impl ShizukuMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::RootBacked => "Root-Backed (Instant Boot)",
            Self::AdbBacked => "ADB-Backed (Non-Root Bridge)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShizukuSettings {
    pub enabled: bool,
    pub mode: ShizukuMode,
    pub auto_start: bool,
    pub authorized_packages: Vec<String>,
}

impl Default for ShizukuSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: ShizukuMode::RootBacked,
            auto_start: true,
            authorized_packages: vec![
                "com.termux".into(),
                "bin.mt.plus".into(),
                "com.aurora.store".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceConfig {
    pub id: String,
    pub name: String,
    pub arch: HostArch,
    pub android_version: String,
    pub cpu_cores: u32,
    pub memory_mb: u64,
    pub display: DisplayConfig,
    pub graphics: GraphicsBackend,
    pub rootless_user_ns: bool,
    pub spoof_profile_id: String,
    pub enabled_module_ids: Vec<String>,
    pub adb: AdbSettings,
    pub root: RootSettings,
    pub shizuku: ShizukuSettings,
    pub state: InstanceState,
    pub pid: Option<i32>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl InstanceConfig {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        arch: HostArch,
        spoof_profile_id: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let id = id.into();
        let name = name.into();
        validate_instance_id(&id)?;
        if name.trim().is_empty() {
            return Err(CoreError::InvalidIdentifier(
                name,
                "instance name must not be empty",
            ));
        }
        let now = Utc::now();
        Ok(Self {
            id,
            name,
            arch,
            android_version: "14".into(),
            cpu_cores: 8,
            memory_mb: 8192,
            display: DisplayConfig::default(),
            graphics: GraphicsBackend::WaylandDmaBuf,
            rootless_user_ns: false,
            spoof_profile_id: spoof_profile_id.into(),
            enabled_module_ids: Vec::new(),
            adb: AdbSettings::default(),
            root: RootSettings::default(),
            shizuku: ShizukuSettings::default(),
            state: InstanceState::Stopped,
            pid: None,
            last_error: None,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        validate_instance_id(&self.id)?;
        if self.name.trim().is_empty() || self.name.contains(['\n', '\r']) {
            return Err(CoreError::InvalidIdentifier(
                self.name.clone(),
                "instance name must be non-empty single-line text",
            ));
        }
        validate_instance_id(&self.spoof_profile_id)?;
        if self.android_version.trim().is_empty() || self.android_version.contains(['\n', '\r']) {
            return Err(CoreError::InvalidIdentifier(
                self.android_version.clone(),
                "android_version must be non-empty single-line text",
            ));
        }
        for key in &self.adb.authorized_keys {
            if key.trim().is_empty() || key.contains(['\n', '\r']) {
                return Err(CoreError::InvalidIdentifier(
                    "authorized_keys".into(),
                    "ADB public keys must be non-empty single-line text",
                ));
            }
        }
        validate_resources(self.cpu_cores, self.memory_mb)?;
        self.display.validate()?;
        if self.adb.enabled {
            validate_port(self.adb.port)?;
        }
        for pkg in &self.root.allowlist_packages {
            validate_package_name(pkg)?;
        }
        for pkg in &self.root.denylist_packages {
            validate_package_name(pkg)?;
        }
        for pkg in &self.shizuku.authorized_packages {
            validate_package_name(pkg)?;
        }
        for mod_id in &self.enabled_module_ids {
            validate_module_id(mod_id)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstancePaths {
    pub base_dir: PathBuf,
    pub rootfs_dir: PathBuf,
    pub userdata_dir: PathBuf,
    pub overlay_merged_dir: PathBuf,
    pub overlay_work_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub spoof_props_path: PathBuf,
    pub cpuinfo_path: PathBuf,
    pub meminfo_path: PathBuf,
    pub battery_dir: PathBuf,
    pub init_rc_path: PathBuf,
    pub su_policy_path: PathBuf,
    pub shizuku_starter_path: PathBuf,
    pub early_bind_script_path: PathBuf,
    pub resetprop_script_path: PathBuf,
    pub adb_keys_path: PathBuf,
    pub logs_dir: PathBuf,
    pub container_log_path: PathBuf,
    pub staged_apks_dir: PathBuf,
}

impl InstancePaths {
    pub fn for_instance(data_root: &Path, instance_id: &str) -> Result<Self, CoreError> {
        validate_instance_id(instance_id)?;
        let base_dir = data_root.join("instances").join(instance_id);
        let runtime_dir = base_dir.join("runtime");
        let logs_dir = base_dir.join("logs");
        Ok(Self {
            rootfs_dir: base_dir.join("rootfs"),
            userdata_dir: base_dir.join("userdata"),
            overlay_merged_dir: base_dir.join("overlay_merged"),
            overlay_work_dir: base_dir.join("overlay_work"),
            spoof_props_path: runtime_dir.join("asl-spoof.prop"),
            cpuinfo_path: runtime_dir.join("cpuinfo"),
            meminfo_path: runtime_dir.join("meminfo"),
            battery_dir: runtime_dir.join("battery"),
            init_rc_path: runtime_dir.join("init.asl.rc"),
            su_policy_path: runtime_dir.join("su_policy.json"),
            shizuku_starter_path: runtime_dir.join("shizuku_starter.sh"),
            early_bind_script_path: runtime_dir.join("asl-early-bind.sh"),
            resetprop_script_path: runtime_dir.join("resetprop.sh"),
            adb_keys_path: runtime_dir.join("adb_keys"),
            container_log_path: logs_dir.join("container.log"),
            staged_apks_dir: base_dir.join("staged_apks"),
            runtime_dir,
            logs_dir,
            base_dir,
        })
    }

    pub fn all_dirs(&self) -> [&Path; 9] {
        [
            &self.base_dir,
            &self.rootfs_dir,
            &self.userdata_dir,
            &self.overlay_merged_dir,
            &self.overlay_work_dir,
            &self.runtime_dir,
            &self.battery_dir,
            &self.logs_dir,
            &self.staged_apks_dir,
        ]
    }
}

pub fn validate_instance_id(id: &str) -> Result<(), CoreError> {
    if id.is_empty() || id.len() > 48 {
        return Err(CoreError::InvalidIdentifier(
            id.to_string(),
            "length must be 1..=48",
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CoreError::InvalidIdentifier(
            id.to_string(),
            "only [a-zA-Z0-9_-] allowed",
        ));
    }
    Ok(())
}

pub fn validate_module_id(id: &str) -> Result<(), CoreError> {
    if id.is_empty() || id.len() > 64 || id.contains("..") {
        return Err(CoreError::InvalidIdentifier(
            id.to_string(),
            "length must be 1..=64 without '..'",
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CoreError::InvalidIdentifier(
            id.to_string(),
            "only [a-zA-Z0-9._-] allowed",
        ));
    }
    Ok(())
}

pub fn validate_package_name(pkg: &str) -> Result<(), CoreError> {
    if pkg.is_empty() || pkg.len() > 128 || !pkg.contains('.') {
        return Err(CoreError::InvalidPackageName(pkg.to_string()));
    }
    for seg in pkg.split('.') {
        if seg.is_empty() {
            return Err(CoreError::InvalidPackageName(pkg.to_string()));
        }
        let mut bytes = seg.bytes();
        let Some(first) = bytes.next() else {
            return Err(CoreError::InvalidPackageName(pkg.to_string()));
        };
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return Err(CoreError::InvalidPackageName(pkg.to_string()));
        }
        if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(CoreError::InvalidPackageName(pkg.to_string()));
        }
    }
    Ok(())
}

pub fn validate_port(port: u16) -> Result<(), CoreError> {
    if port < 1024 {
        return Err(CoreError::InvalidPort(port));
    }
    Ok(())
}

pub fn validate_resources(cpu_cores: u32, memory_mb: u64) -> Result<(), CoreError> {
    if !(1..=128).contains(&cpu_cores) {
        return Err(CoreError::InvalidResources(
            "cpu_cores must be between 1 and 128".into(),
        ));
    }
    if !(512..=1_048_576).contains(&memory_mb) {
        return Err(CoreError::InvalidResources(
            "memory_mb must be between 512 and 1048576".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ids_and_paths() {
        assert!(validate_instance_id("pixel-9-pro").is_ok());
        assert!(validate_instance_id("../escape").is_err());
        assert!(validate_instance_id("bad space").is_err());
        assert!(validate_instance_id("").is_err());

        assert!(validate_module_id("play_integrity_fix.v2").is_ok());
        assert!(validate_module_id("a:b").is_err());
        assert!(validate_module_id("..").is_err());

        assert!(validate_package_name("com.termux").is_ok());
        assert!(validate_package_name("moe.shizuku.privileged.api").is_ok());
        assert!(validate_package_name("invalidpkg").is_err());
        assert!(validate_package_name("com..bad").is_err());
    }

    #[test]
    fn instance_validation_and_display_orientation() {
        let mut inst = InstanceConfig::new("s24-main", "Galaxy S24 Ultra", HostArch::Aarch64, "samsung-s24-ultra").unwrap();
        assert!(inst.validate().is_ok());
        assert_eq!(inst.display.effective_dimensions(), (1080, 2400));
        inst.display.orientation = Orientation::Landscape;
        assert_eq!(inst.display.effective_dimensions(), (2400, 1080));

        inst.adb.port = 80;
        assert!(inst.validate().is_err());
        inst.adb.port = 5555;
        inst.memory_mb = 256;
        assert!(inst.validate().is_err());

        inst.memory_mb = 4096;
        inst.name = "Bad\nName".into();
        assert!(inst.validate().is_err());
        inst.name = "Galaxy S24 Ultra".into();
        inst.spoof_profile_id = "../bad".into();
        assert!(inst.validate().is_err());
    }
}
