use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod sys {
    use std::os::raw::c_char;

    pub const ASL_OK: i32 = 0;
    pub const ASL_ERR_INVALID_ARG: i32 = 1;
    pub const ASL_ERR_BUFFER_TOO_SMALL: i32 = 2;
    pub const ASL_ERR_UNSUPPORTED_HOST_OS: i32 = 3;
    pub const ASL_ERR_PERMISSION_DENIED: i32 = 4;
    pub const ASL_ERR_KERNEL_PREREQ: i32 = 5;
    pub const ASL_ERR_IO: i32 = 6;
    pub const ASL_ERR_ARCH_MISMATCH: i32 = 7;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct AslHostProbe {
        pub is_linux: i32,
        pub user_namespaces_ok: i32,
        pub pid_mount_net_ns_ok: i32,
        pub binderfs_available: i32,
        pub legacy_binder_available: i32,
        pub ashmem_available: i32,
        pub memfd_available: i32,
        pub cgroup_v2_available: i32,
        pub dri_render_available: i32,
        pub wayland_socket_available: i32,
        pub euid: i32,
        pub host_arch: [c_char; 32],
        pub kernel_release: [c_char; 128],
        pub wayland_display: [c_char; 128],
        pub dri_render_node: [c_char; 128],
        pub summary: [c_char; 512],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct AslSensorConfig {
        pub seed: u64,
        pub accel_noise_std: f64,
        pub gyro_noise_std: f64,
        pub base_light_lux: f64,
        pub base_pressure_hpa: f64,
        pub latitude_deg: f64,
        pub longitude_deg: f64,
        pub altitude_m: f64,
        pub speed_mps: f64,
        pub bearing_deg: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    pub struct AslSensorSample {
        pub accel_x: f64,
        pub accel_y: f64,
        pub accel_z: f64,
        pub gyro_x: f64,
        pub gyro_y: f64,
        pub gyro_z: f64,
        pub mag_x: f64,
        pub mag_y: f64,
        pub mag_z: f64,
        pub light_lux: f64,
        pub proximity_cm: f64,
        pub pressure_hpa: f64,
        pub latitude_deg: f64,
        pub longitude_deg: f64,
        pub altitude_m: f64,
    }

    #[repr(C)]
    pub struct AslContainerLaunchSpec {
        pub instance_id: *const c_char,
        pub rootfs_dir: *const c_char,
        pub userdata_dir: *const c_char,
        pub overlay_merged_dir: *const c_char,
        pub overlay_work_dir: *const c_char,
        pub spoof_props_path: *const c_char,
        pub cpuinfo_path: *const c_char,
        pub meminfo_path: *const c_char,
        pub battery_dir: *const c_char,
        pub init_rc_path: *const c_char,
        pub early_bind_script_path: *const c_char,
        pub resetprop_script_path: *const c_char,
        pub su_policy_path: *const c_char,
        pub shizuku_starter_path: *const c_char,
        pub modules_lowerdirs_colon: *const c_char,
        pub hostname: *const c_char,
        pub expected_arch: *const c_char,
        pub cpu_cores: u32,
        pub memory_mb: u64,
        pub adb_port: u16,
        pub enable_adb: i32,
        pub enable_root: i32,
        pub enable_shizuku: i32,
        pub rootless_user_ns: i32,
        pub dry_run_only: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct AslContainerLaunchResult {
        pub status_code: i32,
        pub child_pid: i32,
        pub binder_allocated: i32,
        pub message: [c_char; 512],
    }

    extern "C" {
        pub fn asl_native_version() -> *const c_char;
        pub fn asl_is_linux_native_supported() -> i32;
        pub fn asl_probe_host_environment(out_probe: *mut AslHostProbe) -> i32;

        pub fn asl_validate_imei_luhn(imei: *const c_char) -> i32;
        pub fn asl_generate_imei_from_tac(
            tac8: *const c_char,
            seed: u64,
            out_buf: *mut c_char,
            out_cap: usize,
        ) -> i32;
        pub fn asl_validate_iccid_luhn(iccid: *const c_char) -> i32;
        pub fn asl_generate_iccid(
            iin6: *const c_char,
            seed: u64,
            out_buf: *mut c_char,
            out_cap: usize,
        ) -> i32;
        pub fn asl_validate_mac(mac: *const c_char, require_unicast: i32) -> i32;

        pub fn asl_build_fingerprint(
            brand: *const c_char,
            product: *const c_char,
            device: *const c_char,
            release: *const c_char,
            build_id: *const c_char,
            incremental: *const c_char,
            build_type: *const c_char,
            build_tags: *const c_char,
            out_buf: *mut c_char,
            out_cap: usize,
        ) -> i32;

        pub fn asl_scan_emulator_leaks(
            prop_text: *const c_char,
            out_findings_json: *mut *mut c_char,
        ) -> i32;

        pub fn asl_synthesize_cpuinfo(
            soc_model: *const c_char,
            hardware: *const c_char,
            arch: *const c_char,
            cores: u32,
            implementer_hex: *const c_char,
            part_hex: *const c_char,
            out_cpuinfo: *mut *mut c_char,
        ) -> i32;

        pub fn asl_synthesize_meminfo(ram_mb: u64, out_meminfo: *mut *mut c_char) -> i32;

        pub fn asl_step_sensors(
            cfg: *const AslSensorConfig,
            tick_ms: u64,
            shake_impulse: i32,
            out_sample: *mut AslSensorSample,
        ) -> i32;

        pub fn asl_launch_native_container(
            spec: *const AslContainerLaunchSpec,
            out_result: *mut AslContainerLaunchResult,
        ) -> i32;

        pub fn asl_is_native_container_alive(child_pid: i32) -> i32;
        pub fn asl_stop_native_container(child_pid: i32) -> i32;
        pub fn asl_free_string(ptr: *mut c_char);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AslStatus {
    Ok,
    InvalidArg,
    BufferTooSmall,
    UnsupportedHostOs,
    PermissionDenied,
    KernelPrereq,
    Io,
    ArchMismatch,
    Unknown(i32),
}

impl From<i32> for AslStatus {
    fn from(code: i32) -> Self {
        match code {
            sys::ASL_OK => Self::Ok,
            sys::ASL_ERR_INVALID_ARG => Self::InvalidArg,
            sys::ASL_ERR_BUFFER_TOO_SMALL => Self::BufferTooSmall,
            sys::ASL_ERR_UNSUPPORTED_HOST_OS => Self::UnsupportedHostOs,
            sys::ASL_ERR_PERMISSION_DENIED => Self::PermissionDenied,
            sys::ASL_ERR_KERNEL_PREREQ => Self::KernelPrereq,
            sys::ASL_ERR_IO => Self::Io,
            sys::ASL_ERR_ARCH_MISMATCH => Self::ArchMismatch,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Error)]
pub enum FfiError {
    #[error("invalid argument: {0}")]
    InvalidArg(String),
    #[error("buffer too small")]
    BufferTooSmall,
    #[error("unsupported host OS (native zero-emulation container requires Linux kernel): {0}")]
    UnsupportedHostOs(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("kernel prerequisite missing: {0}")]
    KernelPrereq(String),
    #[error("native I/O failure: {0}")]
    Io(String),
    #[error("architecture mismatch (0% emulation forbids cross-arch): {0}")]
    ArchMismatch(String),
    #[error("unexpected native status {0}: {1}")]
    Unknown(i32, String),
    #[error("JSON parse error from native output: {0}")]
    Json(#[from] serde_json::Error),
}

impl FfiError {
    fn from_status(code: i32, msg: impl Into<String>) -> Self {
        let msg = msg.into();
        match AslStatus::from(code) {
            AslStatus::InvalidArg => Self::InvalidArg(msg),
            AslStatus::BufferTooSmall => Self::BufferTooSmall,
            AslStatus::UnsupportedHostOs => Self::UnsupportedHostOs(msg),
            AslStatus::PermissionDenied => Self::PermissionDenied(msg),
            AslStatus::KernelPrereq => Self::KernelPrereq(msg),
            AslStatus::Io => Self::Io(msg),
            AslStatus::ArchMismatch => Self::ArchMismatch(msg),
            AslStatus::Ok => Self::Unknown(0, msg),
            AslStatus::Unknown(c) => Self::Unknown(c, msg),
        }
    }
}

struct OwnedNativeCString(*mut c_char);

impl Drop for OwnedNativeCString {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { sys::asl_free_string(self.0) };
            self.0 = ptr::null_mut();
        }
    }
}

impl OwnedNativeCString {
    fn to_string_lossy(&self) -> String {
        if self.0.is_null() {
            return String::new();
        }
        unsafe { CStr::from_ptr(self.0) }.to_string_lossy().into_owned()
    }
}

fn to_c_string(label: &str, value: &str) -> Result<CString, FfiError> {
    CString::new(value).map_err(|_| FfiError::InvalidArg(format!("{label} contains interior NUL byte")))
}

fn opt_to_c_string(label: &str, value: Option<&str>) -> Result<Option<CString>, FfiError> {
    match value {
        Some(v) => Ok(Some(to_c_string(label, v)?)),
        None => Ok(None),
    }
}

fn c_char_buf_to_string(buf: &[c_char]) -> String {
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let bytes: Vec<u8> = buf[..nul_pos].iter().map(|&b| b as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProbe {
    pub is_linux: bool,
    pub user_namespaces_ok: bool,
    pub pid_mount_net_ns_ok: bool,
    pub binderfs_available: bool,
    pub legacy_binder_available: bool,
    pub ashmem_available: bool,
    pub memfd_available: bool,
    pub cgroup_v2_available: bool,
    pub dri_render_available: bool,
    pub wayland_socket_available: bool,
    pub euid: i32,
    pub host_arch: String,
    pub kernel_release: String,
    pub wayland_display: String,
    pub dri_render_node: String,
    pub summary: String,
}

impl HostProbe {
    pub fn binder_ready(&self) -> bool {
        self.binderfs_available || self.legacy_binder_available
    }

    pub fn zero_emulation_ready(&self) -> bool {
        self.is_linux && self.pid_mount_net_ns_ok && self.binder_ready() && (self.memfd_available || self.ashmem_available)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakFinding {
    pub line: usize,
    pub token: String,
    pub severity: String,
    pub description: String,
    pub raw: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SensorConfig {
    pub seed: u64,
    pub accel_noise_std: f64,
    pub gyro_noise_std: f64,
    pub base_light_lux: f64,
    pub base_pressure_hpa: f64,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub altitude_m: f64,
    pub speed_mps: f64,
    pub bearing_deg: f64,
}

impl Default for SensorConfig {
    fn default() -> Self {
        Self {
            seed: 42,
            accel_noise_std: 0.02,
            gyro_noise_std: 0.004,
            base_light_lux: 300.0,
            base_pressure_hpa: 1013.25,
            latitude_deg: 37.7749,
            longitude_deg: -122.4194,
            altitude_m: 16.0,
            speed_mps: 0.0,
            bearing_deg: 0.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, Default)]
pub struct SensorSample {
    pub accel_x: f64,
    pub accel_y: f64,
    pub accel_z: f64,
    pub gyro_x: f64,
    pub gyro_y: f64,
    pub gyro_z: f64,
    pub mag_x: f64,
    pub mag_y: f64,
    pub mag_z: f64,
    pub light_lux: f64,
    pub proximity_cm: f64,
    pub pressure_hpa: f64,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub altitude_m: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerLaunchSpec {
    pub instance_id: String,
    pub rootfs_dir: String,
    pub userdata_dir: String,
    pub overlay_merged_dir: String,
    pub overlay_work_dir: String,
    pub spoof_props_path: Option<String>,
    pub cpuinfo_path: Option<String>,
    pub meminfo_path: Option<String>,
    pub battery_dir: Option<String>,
    pub init_rc_path: Option<String>,
    pub early_bind_script_path: Option<String>,
    pub resetprop_script_path: Option<String>,
    pub su_policy_path: Option<String>,
    pub shizuku_starter_path: Option<String>,
    pub modules_lowerdirs_colon: Option<String>,
    pub hostname: String,
    pub expected_arch: String,
    pub cpu_cores: u32,
    pub memory_mb: u64,
    pub adb_port: u16,
    pub enable_adb: bool,
    pub enable_root: bool,
    pub enable_shizuku: bool,
    pub rootless_user_ns: bool,
    pub dry_run_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerLaunchResult {
    pub status: AslStatus,
    pub child_pid: i32,
    pub binder_allocated: bool,
    pub message: String,
}

pub fn native_version() -> String {
    unsafe {
        let ptr = sys::asl_native_version();
        if ptr.is_null() {
            return String::from("unknown");
        }
        CStr::from_ptr(ptr).to_string_lossy().into_owned()
    }
}

pub fn is_linux_native_supported() -> bool {
    unsafe { sys::asl_is_linux_native_supported() != 0 }
}

pub fn probe_host_environment() -> Result<HostProbe, FfiError> {
    let mut raw = unsafe { std::mem::zeroed::<sys::AslHostProbe>() };
    let rc = unsafe { sys::asl_probe_host_environment(&mut raw) };
    if rc != sys::ASL_OK {
        return Err(FfiError::from_status(rc, "asl_probe_host_environment failed"));
    }
    Ok(HostProbe {
        is_linux: raw.is_linux != 0,
        user_namespaces_ok: raw.user_namespaces_ok != 0,
        pid_mount_net_ns_ok: raw.pid_mount_net_ns_ok != 0,
        binderfs_available: raw.binderfs_available != 0,
        legacy_binder_available: raw.legacy_binder_available != 0,
        ashmem_available: raw.ashmem_available != 0,
        memfd_available: raw.memfd_available != 0,
        cgroup_v2_available: raw.cgroup_v2_available != 0,
        dri_render_available: raw.dri_render_available != 0,
        wayland_socket_available: raw.wayland_socket_available != 0,
        euid: raw.euid,
        host_arch: c_char_buf_to_string(&raw.host_arch),
        kernel_release: c_char_buf_to_string(&raw.kernel_release),
        wayland_display: c_char_buf_to_string(&raw.wayland_display),
        dri_render_node: c_char_buf_to_string(&raw.dri_render_node),
        summary: c_char_buf_to_string(&raw.summary),
    })
}

pub fn validate_imei_luhn(imei: &str) -> bool {
    let Ok(c) = CString::new(imei) else {
        return false;
    };
    unsafe { sys::asl_validate_imei_luhn(c.as_ptr()) == 1 }
}

pub fn generate_imei_from_tac(tac8: &str, seed: u64) -> Result<String, FfiError> {
    let c_tac = to_c_string("tac8", tac8)?;
    let mut buf = [0 as c_char; 32];
    let rc = unsafe { sys::asl_generate_imei_from_tac(c_tac.as_ptr(), seed, buf.as_mut_ptr(), buf.len()) };
    if rc != sys::ASL_OK {
        return Err(FfiError::from_status(rc, "TAC must be 8 ASCII digits"));
    }
    Ok(c_char_buf_to_string(&buf))
}

pub fn validate_iccid_luhn(iccid: &str) -> bool {
    let Ok(c) = CString::new(iccid) else {
        return false;
    };
    unsafe { sys::asl_validate_iccid_luhn(c.as_ptr()) == 1 }
}

pub fn generate_iccid(iin6: &str, seed: u64) -> Result<String, FfiError> {
    let c_iin = to_c_string("iin6", iin6)?;
    let mut buf = [0 as c_char; 32];
    let rc = unsafe { sys::asl_generate_iccid(c_iin.as_ptr(), seed, buf.as_mut_ptr(), buf.len()) };
    if rc != sys::ASL_OK {
        return Err(FfiError::from_status(rc, "IIN must be 6 ASCII digits"));
    }
    Ok(c_char_buf_to_string(&buf))
}

pub fn validate_mac(mac: &str, require_unicast: bool) -> bool {
    let Ok(c) = CString::new(mac) else {
        return false;
    };
    unsafe { sys::asl_validate_mac(c.as_ptr(), i32::from(require_unicast)) == 1 }
}

#[allow(clippy::too_many_arguments)]
pub fn build_fingerprint(
    brand: &str,
    product: &str,
    device: &str,
    release: &str,
    build_id: &str,
    incremental: &str,
    build_type: &str,
    build_tags: &str,
) -> Result<String, FfiError> {
    let c_brand = to_c_string("brand", brand)?;
    let c_product = to_c_string("product", product)?;
    let c_device = to_c_string("device", device)?;
    let c_release = to_c_string("release", release)?;
    let c_build_id = to_c_string("build_id", build_id)?;
    let c_incremental = to_c_string("incremental", incremental)?;
    let c_build_type = to_c_string("build_type", build_type)?;
    let c_build_tags = to_c_string("build_tags", build_tags)?;

    let mut buf = [0 as c_char; 512];
    let rc = unsafe {
        sys::asl_build_fingerprint(
            c_brand.as_ptr(),
            c_product.as_ptr(),
            c_device.as_ptr(),
            c_release.as_ptr(),
            c_build_id.as_ptr(),
            c_incremental.as_ptr(),
            c_build_type.as_ptr(),
            c_build_tags.as_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    if rc != sys::ASL_OK {
        return Err(FfiError::from_status(rc, "invalid fingerprint component"));
    }
    Ok(c_char_buf_to_string(&buf))
}

pub fn scan_emulator_leaks(prop_text: &str) -> Result<Vec<LeakFinding>, FfiError> {
    let c_prop = to_c_string("prop_text", prop_text)?;
    let mut raw_ptr: *mut c_char = ptr::null_mut();
    let rc = unsafe { sys::asl_scan_emulator_leaks(c_prop.as_ptr(), &mut raw_ptr) };
    let owned = OwnedNativeCString(raw_ptr);
    if rc != sys::ASL_OK {
        return Err(FfiError::from_status(rc, "emulator leak scan failed"));
    }
    let json_text = owned.to_string_lossy();
    let findings: Vec<LeakFinding> = serde_json::from_str(&json_text)?;
    Ok(findings)
}

pub fn synthesize_cpuinfo(
    soc_model: &str,
    hardware: &str,
    arch: &str,
    cores: u32,
    implementer_hex: &str,
    part_hex: &str,
) -> Result<String, FfiError> {
    let c_soc = to_c_string("soc_model", soc_model)?;
    let c_hw = to_c_string("hardware", hardware)?;
    let c_arch = to_c_string("arch", arch)?;
    let c_impl = to_c_string("implementer_hex", implementer_hex)?;
    let c_part = to_c_string("part_hex", part_hex)?;

    let mut raw_ptr: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        sys::asl_synthesize_cpuinfo(
            c_soc.as_ptr(),
            c_hw.as_ptr(),
            c_arch.as_ptr(),
            cores,
            c_impl.as_ptr(),
            c_part.as_ptr(),
            &mut raw_ptr,
        )
    };
    let owned = OwnedNativeCString(raw_ptr);
    if rc != sys::ASL_OK {
        return Err(FfiError::from_status(rc, "cpuinfo synthesis failed (cores 1..=128)"));
    }
    Ok(owned.to_string_lossy())
}

pub fn synthesize_meminfo(ram_mb: u64) -> Result<String, FfiError> {
    let mut raw_ptr: *mut c_char = ptr::null_mut();
    let rc = unsafe { sys::asl_synthesize_meminfo(ram_mb, &mut raw_ptr) };
    let owned = OwnedNativeCString(raw_ptr);
    if rc != sys::ASL_OK {
        return Err(FfiError::from_status(rc, "meminfo synthesis failed (ram_mb 512..=1048576)"));
    }
    Ok(owned.to_string_lossy())
}

pub fn step_sensors(cfg: &SensorConfig, tick_ms: u64, shake_impulse: bool) -> Result<SensorSample, FfiError> {
    let raw_cfg = sys::AslSensorConfig {
        seed: cfg.seed,
        accel_noise_std: cfg.accel_noise_std,
        gyro_noise_std: cfg.gyro_noise_std,
        base_light_lux: cfg.base_light_lux,
        base_pressure_hpa: cfg.base_pressure_hpa,
        latitude_deg: cfg.latitude_deg,
        longitude_deg: cfg.longitude_deg,
        altitude_m: cfg.altitude_m,
        speed_mps: cfg.speed_mps,
        bearing_deg: cfg.bearing_deg,
    };
    let mut out = sys::AslSensorSample::default();
    let rc = unsafe { sys::asl_step_sensors(&raw_cfg, tick_ms, i32::from(shake_impulse), &mut out) };
    if rc != sys::ASL_OK {
        return Err(FfiError::from_status(rc, "sensor step failed"));
    }
    Ok(SensorSample {
        accel_x: out.accel_x,
        accel_y: out.accel_y,
        accel_z: out.accel_z,
        gyro_x: out.gyro_x,
        gyro_y: out.gyro_y,
        gyro_z: out.gyro_z,
        mag_x: out.mag_x,
        mag_y: out.mag_y,
        mag_z: out.mag_z,
        light_lux: out.light_lux,
        proximity_cm: out.proximity_cm,
        pressure_hpa: out.pressure_hpa,
        latitude_deg: out.latitude_deg,
        longitude_deg: out.longitude_deg,
        altitude_m: out.altitude_m,
    })
}

pub fn launch_native_container(spec: &ContainerLaunchSpec) -> Result<ContainerLaunchResult, FfiError> {
    let c_id = to_c_string("instance_id", &spec.instance_id)?;
    let c_rootfs = to_c_string("rootfs_dir", &spec.rootfs_dir)?;
    let c_userdata = to_c_string("userdata_dir", &spec.userdata_dir)?;
    let c_merged = to_c_string("overlay_merged_dir", &spec.overlay_merged_dir)?;
    let c_work = to_c_string("overlay_work_dir", &spec.overlay_work_dir)?;
    let c_spoof = opt_to_c_string("spoof_props_path", spec.spoof_props_path.as_deref())?;
    let c_cpu = opt_to_c_string("cpuinfo_path", spec.cpuinfo_path.as_deref())?;
    let c_mem = opt_to_c_string("meminfo_path", spec.meminfo_path.as_deref())?;
    let c_bat = opt_to_c_string("battery_dir", spec.battery_dir.as_deref())?;
    let c_init_rc = opt_to_c_string("init_rc_path", spec.init_rc_path.as_deref())?;
    let c_early_bind = opt_to_c_string("early_bind_script_path", spec.early_bind_script_path.as_deref())?;
    let c_resetprop = opt_to_c_string("resetprop_script_path", spec.resetprop_script_path.as_deref())?;
    let c_su_policy = opt_to_c_string("su_policy_path", spec.su_policy_path.as_deref())?;
    let c_shizuku = opt_to_c_string("shizuku_starter_path", spec.shizuku_starter_path.as_deref())?;
    let c_mods = opt_to_c_string("modules_lowerdirs_colon", spec.modules_lowerdirs_colon.as_deref())?;
    let c_host = to_c_string("hostname", &spec.hostname)?;
    let c_arch = to_c_string("expected_arch", &spec.expected_arch)?;

    let raw_spec = sys::AslContainerLaunchSpec {
        instance_id: c_id.as_ptr(),
        rootfs_dir: c_rootfs.as_ptr(),
        userdata_dir: c_userdata.as_ptr(),
        overlay_merged_dir: c_merged.as_ptr(),
        overlay_work_dir: c_work.as_ptr(),
        spoof_props_path: c_spoof.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        cpuinfo_path: c_cpu.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        meminfo_path: c_mem.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        battery_dir: c_bat.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        init_rc_path: c_init_rc.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        early_bind_script_path: c_early_bind.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        resetprop_script_path: c_resetprop.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        su_policy_path: c_su_policy.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        shizuku_starter_path: c_shizuku.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        modules_lowerdirs_colon: c_mods.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
        hostname: c_host.as_ptr(),
        expected_arch: c_arch.as_ptr(),
        cpu_cores: spec.cpu_cores,
        memory_mb: spec.memory_mb,
        adb_port: spec.adb_port,
        enable_adb: i32::from(spec.enable_adb),
        enable_root: i32::from(spec.enable_root),
        enable_shizuku: i32::from(spec.enable_shizuku),
        rootless_user_ns: i32::from(spec.rootless_user_ns),
        dry_run_only: i32::from(spec.dry_run_only),
    };

    let mut raw_res = unsafe { std::mem::zeroed::<sys::AslContainerLaunchResult>() };
    let rc = unsafe { sys::asl_launch_native_container(&raw_spec, &mut raw_res) };
    let message = c_char_buf_to_string(&raw_res.message);

    if rc != sys::ASL_OK {
        return Err(FfiError::from_status(rc, message));
    }

    Ok(ContainerLaunchResult {
        status: AslStatus::from(raw_res.status_code),
        child_pid: raw_res.child_pid,
        binder_allocated: raw_res.binder_allocated != 0,
        message,
    })
}

pub fn is_native_container_alive(child_pid: i32) -> bool {
    unsafe { sys::asl_is_native_container_alive(child_pid) != 0 }
}

pub fn stop_native_container(child_pid: i32) -> Result<(), FfiError> {
    let rc = unsafe { sys::asl_stop_native_container(child_pid) };
    if rc != sys::ASL_OK {
        return Err(FfiError::from_status(rc, "stop_native_container failed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_version_and_probe() {
        let ver = native_version();
        assert!(ver.contains("asl-native"));

        let probe = probe_host_environment().expect("probe must succeed");
        assert!(!probe.host_arch.is_empty());
        assert!(!probe.summary.is_empty());
        #[cfg(target_os = "linux")]
        assert!(probe.is_linux);
        #[cfg(not(target_os = "linux"))]
        assert!(!probe.is_linux);
    }

    #[test]
    fn imei_iccid_mac_and_fingerprint_roundtrip() {
        let imei = generate_imei_from_tac("35982082", 123).unwrap();
        assert_eq!(imei.len(), 15);
        assert!(validate_imei_luhn(&imei));

        let iccid = generate_iccid("890126", 456).unwrap();
        assert_eq!(iccid.len(), 19);
        assert!(validate_iccid_luhn(&iccid));

        assert!(validate_mac("02:4A:11:9B:C0:7F", true));
        assert!(!validate_mac("01:4A:11:9B:C0:7F", true));
        assert!(validate_mac("01:4A:11:9B:C0:7F", false));

        let fp = build_fingerprint(
            "samsung",
            "e3qxxx",
            "e3q",
            "14",
            "UP1A.231005.007",
            "S928BXXU4AXK4",
            "user",
            "release-keys",
        )
        .unwrap();
        assert_eq!(
            fp,
            "samsung/e3qxxx/e3q:14/UP1A.231005.007/S928BXXU4AXK4:user/release-keys"
        );
    }

    #[test]
    fn leak_scanner_and_hardware_synth() {
        let dirty = "ro.hardware=ranchu\nro.build.tags=test-keys\n# bluestacks comment\n";
        let findings = scan_emulator_leaks(dirty).unwrap();
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| f.token == "ranchu"));
        assert!(findings.iter().any(|f| f.token == "test-keys"));

        let clean = scan_emulator_leaks("ro.hardware=qcom\nro.build.tags=release-keys\n").unwrap();
        assert!(clean.is_empty());

        let cpu = synthesize_cpuinfo("Snapdragon 8 Gen 3", "qcom", "aarch64", 8, "0x41", "0xd81").unwrap();
        assert!(cpu.contains("processor\t: 7"));
        let mem = synthesize_meminfo(12288).unwrap();
        assert!(mem.contains("12582912 kB"));
    }

    #[test]
    fn sensor_step_and_container_guards() {
        let cfg = SensorConfig {
            speed_mps: 12.0,
            bearing_deg: 45.0,
            ..Default::default()
        };
        let s1 = step_sensors(&cfg, 1000, false).unwrap();
        let s2 = step_sensors(&cfg, 5000, true).unwrap();
        assert!(s2.latitude_deg > s1.latitude_deg);
        assert!(s2.longitude_deg > s1.longitude_deg);
        assert!(s2.gyro_x.abs() > 1.0);

        let err = launch_native_container(&ContainerLaunchSpec {
            instance_id: "../bad".into(),
            rootfs_dir: "/tmp/r".into(),
            userdata_dir: "/tmp/u".into(),
            overlay_merged_dir: "/tmp/m".into(),
            overlay_work_dir: "/tmp/w".into(),
            spoof_props_path: None,
            cpuinfo_path: None,
            meminfo_path: None,
            battery_dir: None,
            init_rc_path: None,
            early_bind_script_path: None,
            resetprop_script_path: None,
            su_policy_path: None,
            shizuku_starter_path: None,
            modules_lowerdirs_colon: None,
            hostname: "asl".into(),
            expected_arch: "x86_64".into(),
            cpu_cores: 4,
            memory_mb: 4096,
            adb_port: 5555,
            enable_adb: true,
            enable_root: true,
            enable_shizuku: true,
            rootless_user_ns: true,
            dry_run_only: true,
        })
        .unwrap_err();
        assert!(matches!(err, FfiError::InvalidArg(_)));
    }
}
