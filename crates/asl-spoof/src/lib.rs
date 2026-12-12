use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use asl_core::HostArch;
use asl_ffi::{
    build_fingerprint, generate_iccid, generate_imei_from_tac, scan_emulator_leaks, step_sensors,
    synthesize_cpuinfo, synthesize_meminfo, validate_iccid_luhn, validate_imei_luhn, validate_mac,
    FfiError, LeakFinding, SensorConfig, SensorSample,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SpoofError {
    #[error("FFI error: {0}")]
    Ffi(#[from] FfiError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("validation failed: {0}")]
    Validation(String),
    #[error("emulator signature leak detected ({} findings)", .0.len())]
    LeakDetected(Vec<LeakFinding>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceCategory {
    FlagshipPhone,
    GamingPhone,
    Tablet,
    Custom,
}

impl DeviceCategory {
    pub fn label(&self) -> &'static str {
        match self {
            Self::FlagshipPhone => "Flagship Phone",
            Self::GamingPhone => "Gaming Phone",
            Self::Tablet => "Tablet",
            Self::Custom => "Custom",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatteryStatus {
    Discharging,
    Charging,
    NotCharging,
    Full,
}

impl BatteryStatus {
    pub fn sysfs_str(&self) -> &'static str {
        match self {
            Self::Discharging => "Discharging",
            Self::Charging => "Charging",
            Self::NotCharging => "Not charging",
            Self::Full => "Full",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryConfig {
    pub level: u8,
    pub status: BatteryStatus,
    pub temperature_tenths_c: i32,
    pub voltage_mv: u32,
    pub health: String,
    pub technology: String,
    pub present: bool,
}

impl Default for BatteryConfig {
    fn default() -> Self {
        Self {
            level: 86,
            status: BatteryStatus::Discharging,
            temperature_tenths_c: 312,
            voltage_mv: 4215,
            health: "Good".into(),
            technology: "Li-ion".into(),
            present: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuProfile {
    pub gl_vendor: String,
    pub gl_renderer: String,
    pub gl_version: String,
    pub egl_vendor: String,
    pub vulkan_device_name: String,
    pub vulkan_driver_version: String,
    pub opengles_version_int: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioProfile {
    pub tac8: String,
    pub imei1: String,
    pub imei2: String,
    pub iin6: String,
    pub iccid: String,
    pub imsi: String,
    pub msisdn: String,
    pub carrier_name: String,
    pub mcc_mnc: String,
    pub country_iso: String,
    pub wifi_mac: String,
    pub bt_mac: String,
    pub wifi_ssid: String,
    pub wifi_bssid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildProfile {
    pub brand: String,
    pub manufacturer: String,
    pub model: String,
    pub device: String,
    pub board: String,
    pub product: String,
    pub hardware: String,
    pub platform: String,
    pub soc_model: String,
    pub cpu_implementer_hex: String,
    pub cpu_part_hex: String,
    pub android_release: String,
    pub sdk_int: u32,
    pub build_id: String,
    pub incremental: String,
    pub security_patch: String,
    pub build_type: String,
    pub build_tags: String,
    pub fingerprint: String,
    pub bootloader: String,
    pub radio_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityIds {
    pub android_id: String,
    pub gsf_id: String,
    pub advertising_id: String,
    pub serialno: String,
    pub boot_id: String,
    pub drm_widevine_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpoofProfile {
    pub id: String,
    pub name: String,
    pub category: DeviceCategory,
    pub is_preset: bool,
    pub arch_hint: HostArch,
    pub default_cores: u32,
    pub default_ram_mb: u64,
    pub default_width: u32,
    pub default_height: u32,
    pub default_dpi: u32,
    pub default_hz: u32,
    pub build: BuildProfile,
    pub gpu: GpuProfile,
    pub radio: RadioProfile,
    pub ids: IdentityIds,
    pub battery: BatteryConfig,
    pub sensor: SensorConfig,
    pub extra_props: BTreeMap<String, String>,
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn gen_unicast_mac(seed: u64) -> String {
    let mut s = seed ^ 0x4D41_435F_5345_4544;
    let mut b = [0u8; 6];
    for byte in &mut b {
        *byte = (splitmix64(&mut s) & 0xFF) as u8;
    }
    // Locally administered (bit 1 = 1), unicast (bit 0 = 0)
    b[0] = (b[0] & 0xFC) | 0x02;
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

fn gen_hex(seed: u64, len: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = seed ^ 0x4845_585F_4944;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = (splitmix64(&mut s) & 0xF) as usize;
        out.push(HEX[idx] as char);
    }
    out
}

fn gen_digits(seed: u64, len: usize, first_nonzero: bool) -> String {
    let mut s = seed ^ 0x4449_4749_5453;
    let mut out = String::with_capacity(len);
    for i in 0..len {
        let d = (splitmix64(&mut s) % 10) as u8;
        let d = if i == 0 && first_nonzero && d == 0 { 5 } else { d };
        out.push((b'0' + d) as char);
    }
    out
}

fn gen_alnum_upper(seed: u64, len: usize) -> String {
    const ALNUM: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut s = seed ^ 0x5345_5249_414C;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = (splitmix64(&mut s) % 36) as usize;
        out.push(ALNUM[idx] as char);
    }
    out
}

fn gen_safe_serialno(seed: u64, len: usize) -> String {
    const FORBIDDEN: [&str; 6] = ["NOX", "MEMU", "BSTK", "VBOX", "QEMU", "AVD"];
    let mut attempt = 0u64;
    loop {
        let candidate = gen_alnum_upper(seed.wrapping_add(attempt.wrapping_mul(0x9E37)), len);
        if !FORBIDDEN.iter().any(|tok| candidate.contains(tok)) {
            return candidate;
        }
        attempt = attempt.wrapping_add(1);
    }
}
fn gen_uuid_deterministic(seed: u64) -> String {
    let mut s = seed ^ 0x5555_4944_3434;
    let hi = splitmix64(&mut s);
    let lo = splitmix64(&mut s);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&hi.to_be_bytes());
    bytes[8..].copy_from_slice(&lo.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    uuid::Uuid::from_bytes(bytes).to_string()
}

fn build_ids_and_radio(
    tac8: &str,
    iin6: &str,
    mcc_mnc: &str,
    carrier_name: &str,
    country_iso: &str,
    seed: u64,
) -> (RadioProfile, IdentityIds) {
    let imei1 = generate_imei_from_tac(tac8, seed).expect("valid preset TAC8");
    let imei2 = generate_imei_from_tac(tac8, seed.wrapping_add(1337)).expect("valid preset TAC8");
    let iccid = generate_iccid(iin6, seed ^ 0x1122).expect("valid preset IIN6");
    let imsi = format!("{}{}", mcc_mnc, gen_digits(seed ^ 0x77, 15 - mcc_mnc.len().min(14), false));
    let msisdn = format!("+1{}", gen_digits(seed ^ 0x88, 10, true));

    let radio = RadioProfile {
        tac8: tac8.to_string(),
        imei1,
        imei2,
        iin6: iin6.to_string(),
        iccid,
        imsi,
        msisdn,
        carrier_name: carrier_name.to_string(),
        mcc_mnc: mcc_mnc.to_string(),
        country_iso: country_iso.to_string(),
        wifi_mac: gen_unicast_mac(seed ^ 0xAA01),
        bt_mac: gen_unicast_mac(seed ^ 0xBB02),
        wifi_ssid: format!("HomeNet-5G-{}", gen_hex(seed ^ 0xCC03, 4).to_ascii_uppercase()),
        wifi_bssid: gen_unicast_mac(seed ^ 0xDD04),
    };

    let ids = IdentityIds {
        android_id: gen_hex(seed ^ 0xE101, 16),
        gsf_id: gen_digits(seed ^ 0xE202, 19, true),
        advertising_id: gen_uuid_deterministic(seed ^ 0xE303),
        serialno: gen_safe_serialno(seed ^ 0xE404, 12),
        boot_id: gen_uuid_deterministic(seed ^ 0xE505),
        drm_widevine_id: gen_hex(seed ^ 0xE606, 32),
    };

    (radio, ids)
}

impl SpoofProfile {
    pub fn recompute_fingerprint(&mut self) -> Result<(), SpoofError> {
        let fp = build_fingerprint(
            &self.build.brand,
            &self.build.product,
            &self.build.device,
            &self.build.android_release,
            &self.build.build_id,
            &self.build.incremental,
            &self.build.build_type,
            &self.build.build_tags,
        )?;
        self.build.fingerprint = fp;
        Ok(())
    }

    pub fn randomize_identifiers(&mut self, seed: u64) -> Result<(), SpoofError> {
        if self.radio.tac8.len() != 8 || !self.radio.tac8.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SpoofError::Validation(
                "radio.tac8 must be exactly 8 ASCII digits".into(),
            ));
        }
        if self.radio.iin6.len() != 6 || !self.radio.iin6.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SpoofError::Validation(
                "radio.iin6 must be exactly 6 ASCII digits".into(),
            ));
        }
        if !(5..=6).contains(&self.radio.mcc_mnc.len())
            || !self.radio.mcc_mnc.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(SpoofError::Validation(
                "radio.mcc_mnc must be 5 or 6 ASCII digits".into(),
            ));
        }

        self.radio.imei1 = generate_imei_from_tac(&self.radio.tac8, seed)?;
        self.radio.imei2 = generate_imei_from_tac(&self.radio.tac8, seed.wrapping_add(7919))?;
        self.radio.iccid = generate_iccid(&self.radio.iin6, seed ^ 0x4433)?;
        let suffix_len = 15usize.saturating_sub(self.radio.mcc_mnc.len());
        self.radio.imsi = format!(
            "{}{}",
            self.radio.mcc_mnc,
            gen_digits(seed ^ 0x5521, suffix_len, false)
        );
        self.radio.wifi_mac = gen_unicast_mac(seed ^ 0x1001);
        self.radio.bt_mac = gen_unicast_mac(seed ^ 0x2002);
        self.radio.wifi_bssid = gen_unicast_mac(seed ^ 0x3003);

        self.ids.android_id = gen_hex(seed ^ 0x4004, 16);
        self.ids.gsf_id = gen_digits(seed ^ 0x5005, 19, true);
        self.ids.advertising_id = gen_uuid_deterministic(seed ^ 0x6006);
        self.ids.serialno = gen_safe_serialno(seed ^ 0x7007, 12);
        self.ids.boot_id = gen_uuid_deterministic(seed ^ 0x8008);
        self.ids.drm_widevine_id = gen_hex(seed ^ 0x9009, 32);
        self.sensor.seed = seed;
        Ok(())
    }

    pub fn to_custom(&self, new_id: impl Into<String>, new_name: impl Into<String>) -> Self {
        let mut cloned = self.clone();
        cloned.id = new_id.into();
        cloned.name = new_name.into();
        cloned.category = DeviceCategory::Custom;
        cloned.is_preset = false;
        cloned
    }

    pub fn render_props(&self, arch: HostArch) -> String {
        let mut lines = Vec::with_capacity(64);
        lines.push("# Generated by ASL Zero-Emulation Device Spoof Engine".to_string());
        lines.push(format!("ro.product.brand={}", self.build.brand));
        lines.push(format!("ro.product.manufacturer={}", self.build.manufacturer));
        lines.push(format!("ro.product.model={}", self.build.model));
        lines.push(format!("ro.product.device={}", self.build.device));
        lines.push(format!("ro.product.name={}", self.build.product));
        lines.push(format!("ro.product.board={}", self.build.board));
        lines.push(format!("ro.product.system.brand={}", self.build.brand));
        lines.push(format!("ro.product.system.manufacturer={}", self.build.manufacturer));
        lines.push(format!("ro.product.system.model={}", self.build.model));
        lines.push(format!("ro.product.system.device={}", self.build.device));
        lines.push(format!("ro.product.system.name={}", self.build.product));
        lines.push(format!("ro.product.vendor.brand={}", self.build.brand));
        lines.push(format!("ro.product.vendor.manufacturer={}", self.build.manufacturer));
        lines.push(format!("ro.product.vendor.model={}", self.build.model));
        lines.push(format!("ro.product.vendor.device={}", self.build.device));

        lines.push(format!("ro.hardware={}", self.build.hardware));
        lines.push(format!("ro.boot.hardware={}", self.build.hardware));
        lines.push(format!("ro.board.platform={}", self.build.platform));
        lines.push(format!("ro.soc.model={}", self.build.soc_model));
        lines.push(format!("ro.bootloader={}", self.build.bootloader));
        lines.push(format!("gsm.version.baseband={}", self.build.radio_version));

        lines.push(format!("ro.build.id={}", self.build.build_id));
        lines.push(format!("ro.build.display.id={}", self.build.build_id));
        lines.push(format!("ro.build.version.release={}", self.build.android_release));
        lines.push(format!("ro.build.version.sdk={}", self.build.sdk_int));
        lines.push(format!("ro.build.version.incremental={}", self.build.incremental));
        lines.push(format!("ro.build.version.security_patch={}", self.build.security_patch));
        lines.push(format!("ro.build.type={}", self.build.build_type));
        lines.push(format!("ro.build.tags={}", self.build.build_tags));
        lines.push(format!("ro.build.fingerprint={}", self.build.fingerprint));
        lines.push(format!("ro.system.build.fingerprint={}", self.build.fingerprint));
        lines.push(format!("ro.vendor.build.fingerprint={}", self.build.fingerprint));
        lines.push(format!("ro.bootimage.build.fingerprint={}", self.build.fingerprint));

        lines.push(format!("ro.product.cpu.abi={}", arch.primary_abi()));
        lines.push(format!("ro.product.cpu.abilist={}", arch.android_abi_list()));

        lines.push(format!("ro.serialno={}", self.ids.serialno));
        lines.push(format!("ro.boot.serialno={}", self.ids.serialno));
        lines.push("ro.kernel.qemu=0".to_string());
        lines.push("ro.debuggable=0".to_string());
        lines.push("ro.secure=1".to_string());
        lines.push("ro.build.selinux=1".to_string());
        lines.push("ro.boot.verifiedbootstate=green".to_string());
        lines.push("ro.boot.flash.locked=1".to_string());
        lines.push("ro.boot.vbmeta.device_state=locked".to_string());

        lines.push(format!("ro.opengles.version={}", self.gpu.opengles_version_int));
        lines.push(format!("ro.hardware.egl={}", self.gpu.egl_vendor));
        lines.push(format!("ro.hardware.vulkan={}", self.gpu.vulkan_device_name));

        lines.push(format!("gsm.sim.operator.alpha={}", self.radio.carrier_name));
        lines.push(format!("gsm.operator.alpha={}", self.radio.carrier_name));
        lines.push(format!("gsm.sim.operator.numeric={}", self.radio.mcc_mnc));
        lines.push(format!("gsm.operator.numeric={}", self.radio.mcc_mnc));
        lines.push(format!("gsm.sim.operator.iso-country={}", self.radio.country_iso));
        lines.push(format!("gsm.operator.iso-country={}", self.radio.country_iso));

        lines.push(format!("persist.asl.spoof.imei1={}", self.radio.imei1));
        lines.push(format!("persist.asl.spoof.imei2={}", self.radio.imei2));
        lines.push(format!("persist.asl.spoof.iccid={}", self.radio.iccid));
        lines.push(format!("persist.asl.spoof.imsi={}", self.radio.imsi));
        lines.push(format!("persist.asl.spoof.wifi_mac={}", self.radio.wifi_mac));
        lines.push(format!("persist.asl.spoof.bt_mac={}", self.radio.bt_mac));
        lines.push(format!("persist.asl.spoof.android_id={}", self.ids.android_id));
        lines.push(format!("persist.asl.spoof.ad_id={}", self.ids.advertising_id));

        for (k, v) in &self.extra_props {
            let kt = k.trim();
            if !kt.is_empty()
                && !kt.bytes().any(|b| b.is_ascii_whitespace())
                && !kt.contains(['\n', '\r', '=', '\'', '"', '\\', '$', ';'])
                && !v.contains(['\n', '\r'])
            {
                lines.push(format!("{kt}={v}"));
            }
        }
        lines.push(String::new());
        lines.join("\n")
    }

    pub fn render_resetprop_script(&self, arch: HostArch) -> String {
        render_resetprop_from_props(&self.render_props(arch))
    }

    pub fn render_cpuinfo(&self, arch: HostArch, cores: u32) -> Result<String, SpoofError> {
        Ok(synthesize_cpuinfo(
            &self.build.soc_model,
            &self.build.hardware,
            arch.as_str(),
            cores,
            &self.build.cpu_implementer_hex,
            &self.build.cpu_part_hex,
        )?)
    }

    pub fn render_meminfo(&self, ram_mb: u64) -> Result<String, SpoofError> {
        Ok(synthesize_meminfo(ram_mb)?)
    }

    pub fn audit_leaks(&self, arch: HostArch) -> Result<Vec<LeakFinding>, SpoofError> {
        let props = self.render_props(arch);
        Ok(scan_emulator_leaks(&props)?)
    }

    pub fn validate(&self, arch: HostArch, cores: u32, ram_mb: u64) -> Result<(), SpoofError> {
        let required_fields = [
            ("name", self.name.as_str()),
            ("build.brand", self.build.brand.as_str()),
            ("build.manufacturer", self.build.manufacturer.as_str()),
            ("build.model", self.build.model.as_str()),
            ("build.device", self.build.device.as_str()),
            ("build.board", self.build.board.as_str()),
            ("build.product", self.build.product.as_str()),
            ("build.hardware", self.build.hardware.as_str()),
            ("build.platform", self.build.platform.as_str()),
            ("build.soc_model", self.build.soc_model.as_str()),
            ("build.cpu_implementer_hex", self.build.cpu_implementer_hex.as_str()),
            ("build.cpu_part_hex", self.build.cpu_part_hex.as_str()),
            ("build.android_release", self.build.android_release.as_str()),
            ("build.build_id", self.build.build_id.as_str()),
            ("build.incremental", self.build.incremental.as_str()),
            ("build.security_patch", self.build.security_patch.as_str()),
            ("build.build_type", self.build.build_type.as_str()),
            ("build.build_tags", self.build.build_tags.as_str()),
            ("build.bootloader", self.build.bootloader.as_str()),
            ("build.radio_version", self.build.radio_version.as_str()),
            ("gpu.gl_vendor", self.gpu.gl_vendor.as_str()),
            ("gpu.gl_renderer", self.gpu.gl_renderer.as_str()),
            ("gpu.gl_version", self.gpu.gl_version.as_str()),
            ("gpu.egl_vendor", self.gpu.egl_vendor.as_str()),
            ("gpu.vulkan_device_name", self.gpu.vulkan_device_name.as_str()),
            ("gpu.vulkan_driver_version", self.gpu.vulkan_driver_version.as_str()),
            ("radio.carrier_name", self.radio.carrier_name.as_str()),
            ("radio.country_iso", self.radio.country_iso.as_str()),
            ("radio.wifi_ssid", self.radio.wifi_ssid.as_str()),
            ("ids.gsf_id", self.ids.gsf_id.as_str()),
            ("ids.advertising_id", self.ids.advertising_id.as_str()),
            ("ids.serialno", self.ids.serialno.as_str()),
            ("ids.boot_id", self.ids.boot_id.as_str()),
            ("ids.drm_widevine_id", self.ids.drm_widevine_id.as_str()),
            ("battery.health", self.battery.health.as_str()),
            ("battery.technology", self.battery.technology.as_str()),
        ];
        for (field, val) in required_fields {
            if val.trim().is_empty() || val.contains(['\n', '\r', '\0']) {
                return Err(SpoofError::Validation(format!(
                    "{field} must be non-empty single-line text"
                )));
            }
        }
        if self.build.fingerprint.contains(['\n', '\r', '\0']) {
            return Err(SpoofError::Validation(
                "build.fingerprint must be single-line text".into(),
            ));
        }
        if !(21..=99).contains(&self.build.sdk_int) {
            return Err(SpoofError::Validation("build.sdk_int must be in 21..=99".into()));
        }
        if self.radio.tac8.len() != 8 || !self.radio.tac8.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SpoofError::Validation("radio.tac8 must be exactly 8 ASCII digits".into()));
        }
        if self.radio.iin6.len() != 6 || !self.radio.iin6.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SpoofError::Validation("radio.iin6 must be exactly 6 ASCII digits".into()));
        }
        if !(5..=6).contains(&self.radio.mcc_mnc.len())
            || !self.radio.mcc_mnc.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(SpoofError::Validation("radio.mcc_mnc must be 5 or 6 ASCII digits".into()));
        }
        if !(14..=15).contains(&self.radio.imsi.len())
            || !self.radio.imsi.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(SpoofError::Validation("radio.imsi must be 14 or 15 ASCII digits".into()));
        }
        if !validate_imei_luhn(&self.radio.imei1) {
            return Err(SpoofError::Validation(format!("IMEI1 failed Luhn validation: {}", self.radio.imei1)));
        }
        if !validate_imei_luhn(&self.radio.imei2) {
            return Err(SpoofError::Validation(format!("IMEI2 failed Luhn validation: {}", self.radio.imei2)));
        }
        if !validate_iccid_luhn(&self.radio.iccid) {
            return Err(SpoofError::Validation(format!("ICCID failed Luhn validation: {}", self.radio.iccid)));
        }
        if !validate_mac(&self.radio.wifi_mac, true) {
            return Err(SpoofError::Validation(format!("Wi-Fi MAC must be valid unicast: {}", self.radio.wifi_mac)));
        }
        if !validate_mac(&self.radio.bt_mac, true) {
            return Err(SpoofError::Validation(format!("Bluetooth MAC must be valid unicast: {}", self.radio.bt_mac)));
        }
        if !validate_mac(&self.radio.wifi_bssid, true) {
            return Err(SpoofError::Validation(format!("Wi-Fi BSSID must be valid unicast: {}", self.radio.wifi_bssid)));
        }
        if self.ids.android_id.len() != 16 || !self.ids.android_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SpoofError::Validation("android_id must be 16 hex characters".into()));
        }
        if !(1..=100).contains(&self.battery.level) {
            return Err(SpoofError::Validation("battery.level must be in 1..=100".into()));
        }
        if !(2800..=5000).contains(&self.battery.voltage_mv) {
            return Err(SpoofError::Validation("battery.voltage_mv must be in 2800..=5000".into()));
        }
        if !self.sensor.latitude_deg.is_finite() || !(-90.0..=90.0).contains(&self.sensor.latitude_deg) {
            return Err(SpoofError::Validation("sensor.latitude_deg must be in -90..=90".into()));
        }
        if !self.sensor.longitude_deg.is_finite() || !(-180.0..=180.0).contains(&self.sensor.longitude_deg) {
            return Err(SpoofError::Validation("sensor.longitude_deg must be in -180..=180".into()));
        }
        if !self.sensor.altitude_m.is_finite()
            || !self.sensor.speed_mps.is_finite()
            || !self.sensor.bearing_deg.is_finite()
            || !self.sensor.accel_noise_std.is_finite()
            || !self.sensor.gyro_noise_std.is_finite()
            || !self.sensor.base_light_lux.is_finite()
            || !self.sensor.base_pressure_hpa.is_finite()
        {
            return Err(SpoofError::Validation("sensor numeric fields must be finite".into()));
        }
        if self.sensor.accel_noise_std < 0.0
            || self.sensor.gyro_noise_std < 0.0
            || self.sensor.base_light_lux < 0.0
            || self.sensor.speed_mps < 0.0
            || self.sensor.base_pressure_hpa <= 100.0
        {
            return Err(SpoofError::Validation(
                "sensor noise/light/speed must be >= 0 and base_pressure_hpa > 100".into(),
            ));
        }
        for (k, v) in &self.extra_props {
            let kt = k.trim();
            if kt.is_empty()
                || kt.bytes().any(|b| b.is_ascii_whitespace())
                || kt.contains(['\n', '\r', '\0', '=', '\'', '"', '\\', '$', ';'])
                || v.contains(['\n', '\r', '\0'])
            {
                return Err(SpoofError::Validation(format!("invalid extra_props entry '{k}'")));
            }
        }
        let _ = self.render_cpuinfo(arch, cores)?;
        let _ = self.render_meminfo(ram_mb)?;

        let findings = self.audit_leaks(arch)?;
        if !findings.is_empty() {
            return Err(SpoofError::LeakDetected(findings));
        }
        Ok(())
    }

    pub fn materialize(
        &self,
        runtime_dir: &Path,
        arch: HostArch,
        cores: u32,
        ram_mb: u64,
    ) -> Result<(), SpoofError> {
        self.validate(arch, cores, ram_mb)?;
        fs::create_dir_all(runtime_dir)?;
        let battery_dir = runtime_dir.join("battery");
        fs::create_dir_all(&battery_dir)?;

        fs::write(runtime_dir.join("asl-spoof.prop"), self.render_props(arch))?;
        fs::write(runtime_dir.join("cpuinfo"), self.render_cpuinfo(arch, cores)?)?;
        fs::write(runtime_dir.join("meminfo"), self.render_meminfo(ram_mb)?)?;
        fs::write(runtime_dir.join("resetprop.sh"), self.render_resetprop_script(arch))?;

        fs::write(battery_dir.join("capacity"), format!("{}\n", self.battery.level))?;
        fs::write(battery_dir.join("status"), format!("{}\n", self.battery.status.sysfs_str()))?;
        fs::write(battery_dir.join("temp"), format!("{}\n", self.battery.temperature_tenths_c))?;
        fs::write(
            battery_dir.join("voltage_now"),
            format!("{}\n", u64::from(self.battery.voltage_mv) * 1000),
        )?;
        fs::write(battery_dir.join("health"), format!("{}\n", self.battery.health))?;
        fs::write(
            battery_dir.join("present"),
            if self.battery.present { "1\n" } else { "0\n" },
        )?;
        fs::write(battery_dir.join("technology"), format!("{}\n", self.battery.technology))?;

        Ok(())
    }

    pub fn step_sensors(&self, tick_ms: u64, shake_impulse: bool) -> Result<SensorSample, SpoofError> {
        Ok(step_sensors(&self.sensor, tick_ms, shake_impulse)?)
    }
}

pub fn render_resetprop_from_props(props: &str) -> String {
    let mut out = String::from(
        "#!/system/bin/sh\n\
         # ASL post-fs-data resetprop injection\n\
         RESETPROP=\"$(command -v resetprop 2>/dev/null || true)\"\n\
         if [ -z \"$RESETPROP\" ]; then\n\
             for cand in /vendor/bin/resetprop /system/bin/resetprop /data/adb/ksu/bin/resetprop /data/adb/magisk/resetprop; do\n\
                 if [ -x \"$cand\" ]; then\n\
                     RESETPROP=\"$cand\"\n\
                     break\n\
                 fi\n\
             done\n\
         fi\n\
         apply_prop() {\n\
             if [ -n \"$RESETPROP\" ]; then\n\
                 \"$RESETPROP\" -n \"$1\" \"$2\" 2>/dev/null || true\n\
             else\n\
                 case \"$1\" in\n\
                     ro.*) ;;\n\
                     *) setprop \"$1\" \"$2\" 2>/dev/null || true ;;\n\
                 esac\n\
             fi\n\
         }\n",
    );
    for line in props.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k_clean = k.trim();
            if k_clean.is_empty() || k_clean.bytes().any(|b| b.is_ascii_whitespace()) {
                continue;
            }
            let escaped_k = k_clean.replace('\'', "'\\''");
            let escaped_v = v.replace('\'', "'\\''");
            out.push_str(&format!("apply_prop '{escaped_k}' '{escaped_v}'\n"));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn make_preset(
    id: &str,
    name: &str,
    category: DeviceCategory,
    arch_hint: HostArch,
    cores: u32,
    ram_mb: u64,
    width: u32,
    height: u32,
    dpi: u32,
    hz: u32,
    build: BuildProfile,
    gpu: GpuProfile,
    tac8: &str,
    iin6: &str,
    mcc_mnc: &str,
    carrier_name: &str,
    country_iso: &str,
    seed: u64,
) -> SpoofProfile {
    let (radio, ids) = build_ids_and_radio(tac8, iin6, mcc_mnc, carrier_name, country_iso, seed);
    let mut profile = SpoofProfile {
        id: id.into(),
        name: name.into(),
        category,
        is_preset: true,
        arch_hint,
        default_cores: cores,
        default_ram_mb: ram_mb,
        default_width: width,
        default_height: height,
        default_dpi: dpi,
        default_hz: hz,
        build,
        gpu,
        radio,
        ids,
        battery: BatteryConfig::default(),
        sensor: SensorConfig {
            seed,
            ..Default::default()
        },
        extra_props: BTreeMap::new(),
    };
    profile.recompute_fingerprint().expect("valid preset fingerprint");
    profile
}

pub fn builtin_presets() -> Vec<SpoofProfile> {
    vec![
        make_preset(
            "samsung-s24-ultra",
            "Samsung Galaxy S24 Ultra",
            DeviceCategory::FlagshipPhone,
            HostArch::Aarch64,
            8,
            12288,
            1440,
            3120,
            505,
            120,
            BuildProfile {
                brand: "samsung".into(),
                manufacturer: "samsung".into(),
                model: "SM-S928B".into(),
                device: "e3q".into(),
                board: "pineapple".into(),
                product: "e3qxxx".into(),
                hardware: "qcom".into(),
                platform: "pineapple".into(),
                soc_model: "Snapdragon 8 Gen 3 for Galaxy".into(),
                cpu_implementer_hex: "0x41".into(),
                cpu_part_hex: "0xd81".into(),
                android_release: "14".into(),
                sdk_int: 34,
                build_id: "UP1A.231005.007".into(),
                incremental: "S928BXXU4AXK4".into(),
                security_patch: "2024-11-01".into(),
                build_type: "user".into(),
                build_tags: "release-keys".into(),
                fingerprint: String::new(),
                bootloader: "S928BXXU4AXK4".into(),
                radio_version: "S928BXXU4AXK4".into(),
            },
            GpuProfile {
                gl_vendor: "Qualcomm".into(),
                gl_renderer: "Adreno (TM) 750".into(),
                gl_version: "OpenGL ES 3.2 V@0762.0".into(),
                egl_vendor: "adreno".into(),
                vulkan_device_name: "Adreno (TM) 750".into(),
                vulkan_driver_version: "512.762.0".into(),
                opengles_version_int: 196610,
            },
            "35982082",
            "890141",
            "310260",
            "T-Mobile",
            "us",
            1001,
        ),
        make_preset(
            "google-pixel-9-pro",
            "Google Pixel 9 Pro",
            DeviceCategory::FlagshipPhone,
            HostArch::Aarch64,
            8,
            16384,
            1280,
            2856,
            495,
            120,
            BuildProfile {
                brand: "google".into(),
                manufacturer: "Google".into(),
                model: "Pixel 9 Pro".into(),
                device: "caiman".into(),
                board: "caiman".into(),
                product: "caiman".into(),
                hardware: "caiman".into(),
                platform: "zumapro".into(),
                soc_model: "Google Tensor G4".into(),
                cpu_implementer_hex: "0x41".into(),
                cpu_part_hex: "0xd82".into(),
                android_release: "15".into(),
                sdk_int: 35,
                build_id: "AP3A.241105.008".into(),
                incremental: "12485168".into(),
                security_patch: "2024-11-05".into(),
                build_type: "user".into(),
                build_tags: "release-keys".into(),
                fingerprint: String::new(),
                bootloader: "caiman-15.1-12398404".into(),
                radio_version: "g5400q-240920-241016-B-12516601".into(),
            },
            GpuProfile {
                gl_vendor: "ARM".into(),
                gl_renderer: "Mali-G715".into(),
                gl_version: "OpenGL ES 3.2 v1.r49p1".into(),
                egl_vendor: "mali".into(),
                vulkan_device_name: "Mali-G715".into(),
                vulkan_driver_version: "49.1.0".into(),
                opengles_version_int: 196610,
            },
            "35449118",
            "890126",
            "310410",
            "AT&T",
            "us",
            2002,
        ),
        make_preset(
            "oneplus-13",
            "OnePlus 13",
            DeviceCategory::FlagshipPhone,
            HostArch::Aarch64,
            8,
            16384,
            1440,
            3168,
            510,
            120,
            BuildProfile {
                brand: "OnePlus".into(),
                manufacturer: "OnePlus".into(),
                model: "CPH2655".into(),
                device: "OP5D0BL1".into(),
                board: "sun".into(),
                product: "CPH2655".into(),
                hardware: "qcom".into(),
                platform: "sun".into(),
                soc_model: "Snapdragon 8 Elite".into(),
                cpu_implementer_hex: "0x51".into(),
                cpu_part_hex: "0x001".into(),
                android_release: "15".into(),
                sdk_int: 35,
                build_id: "AP3A.240905.015.A2".into(),
                incremental: "1731643778152".into(),
                security_patch: "2024-11-01".into(),
                build_type: "user".into(),
                build_tags: "release-keys".into(),
                fingerprint: String::new(),
                bootloader: "unknown".into(),
                radio_version: "Q_V1_P14".into(),
            },
            GpuProfile {
                gl_vendor: "Qualcomm".into(),
                gl_renderer: "Adreno (TM) 830".into(),
                gl_version: "OpenGL ES 3.2 V@0800.0".into(),
                egl_vendor: "adreno".into(),
                vulkan_device_name: "Adreno (TM) 830".into(),
                vulkan_driver_version: "512.800.0".into(),
                opengles_version_int: 196610,
            },
            "86741907",
            "894430",
            "23415",
            "Vodafone UK",
            "gb",
            3003,
        ),
        make_preset(
            "xiaomi-15-pro",
            "Xiaomi 15 Pro",
            DeviceCategory::FlagshipPhone,
            HostArch::Aarch64,
            8,
            16384,
            1440,
            3200,
            522,
            120,
            BuildProfile {
                brand: "Xiaomi".into(),
                manufacturer: "Xiaomi".into(),
                model: "24101PNB7C".into(),
                device: "haotian".into(),
                board: "sun".into(),
                product: "haotian".into(),
                hardware: "qcom".into(),
                platform: "sun".into(),
                soc_model: "Snapdragon 8 Elite".into(),
                cpu_implementer_hex: "0x51".into(),
                cpu_part_hex: "0x001".into(),
                android_release: "15".into(),
                sdk_int: 35,
                build_id: "AQ3A.240829.003".into(),
                incremental: "OS2.0.21.0.VOBCNXM".into(),
                security_patch: "2024-11-01".into(),
                build_type: "user".into(),
                build_tags: "release-keys".into(),
                fingerprint: String::new(),
                bootloader: "unknown".into(),
                radio_version: "MPSS.DE.7.0".into(),
            },
            GpuProfile {
                gl_vendor: "Qualcomm".into(),
                gl_renderer: "Adreno (TM) 830".into(),
                gl_version: "OpenGL ES 3.2 V@0800.0".into(),
                egl_vendor: "adreno".into(),
                vulkan_device_name: "Adreno (TM) 830".into(),
                vulkan_driver_version: "512.800.0".into(),
                opengles_version_int: 196610,
            },
            "86392806",
            "898600",
            "46000",
            "China Mobile",
            "cn",
            4004,
        ),
        make_preset(
            "asus-rog-phone-9-pro",
            "ASUS ROG Phone 9 Pro",
            DeviceCategory::GamingPhone,
            HostArch::Aarch64,
            8,
            24576,
            1080,
            2400,
            395,
            165,
            BuildProfile {
                brand: "asus".into(),
                manufacturer: "asus".into(),
                model: "ASUS_AI2501".into(),
                device: "ASUS_AI2501".into(),
                board: "sun".into(),
                product: "WW_AI2501".into(),
                hardware: "qcom".into(),
                platform: "sun".into(),
                soc_model: "Snapdragon 8 Elite".into(),
                cpu_implementer_hex: "0x51".into(),
                cpu_part_hex: "0x001".into(),
                android_release: "15".into(),
                sdk_int: 35,
                build_id: "AQ3A.240812.002".into(),
                incremental: "35.1810.1810.149".into(),
                security_patch: "2024-11-05".into(),
                build_type: "user".into(),
                build_tags: "release-keys".into(),
                fingerprint: String::new(),
                bootloader: "unknown".into(),
                radio_version: "M3.13.40".into(),
            },
            GpuProfile {
                gl_vendor: "Qualcomm".into(),
                gl_renderer: "Adreno (TM) 830".into(),
                gl_version: "OpenGL ES 3.2 V@0800.0".into(),
                egl_vendor: "adreno".into(),
                vulkan_device_name: "Adreno (TM) 830".into(),
                vulkan_driver_version: "512.800.0".into(),
                opengles_version_int: 196610,
            },
            "35512911",
            "890124",
            "310260",
            "T-Mobile",
            "us",
            5005,
        ),
        make_preset(
            "sony-xperia-1-vi",
            "Sony Xperia 1 VI",
            DeviceCategory::FlagshipPhone,
            HostArch::Aarch64,
            8,
            12288,
            1080,
            2340,
            396,
            120,
            BuildProfile {
                brand: "Sony".into(),
                manufacturer: "Sony".into(),
                model: "XQ-EC54".into(),
                device: "pdx245".into(),
                board: "pineapple".into(),
                product: "XQ-EC54_EEA".into(),
                hardware: "qcom".into(),
                platform: "pineapple".into(),
                soc_model: "Snapdragon 8 Gen 3".into(),
                cpu_implementer_hex: "0x41".into(),
                cpu_part_hex: "0xd81".into(),
                android_release: "14".into(),
                sdk_int: 34,
                build_id: "69.0.A.2.50".into(),
                incremental: "069000A00200500399911583".into(),
                security_patch: "2024-10-01".into(),
                build_type: "user".into(),
                build_tags: "release-keys".into(),
                fingerprint: String::new(),
                bootloader: "s1boot".into(),
                radio_version: "240715-01".into(),
            },
            GpuProfile {
                gl_vendor: "Qualcomm".into(),
                gl_renderer: "Adreno (TM) 750".into(),
                gl_version: "OpenGL ES 3.2 V@0762.0".into(),
                egl_vendor: "adreno".into(),
                vulkan_device_name: "Adreno (TM) 750".into(),
                vulkan_driver_version: "512.762.0".into(),
                opengles_version_int: 196610,
            },
            "35812490",
            "894901",
            "26201",
            "Telekom.de",
            "de",
            6006,
        ),
        make_preset(
            "nothing-phone-2",
            "Nothing Phone (2)",
            DeviceCategory::FlagshipPhone,
            HostArch::Aarch64,
            8,
            12288,
            1080,
            2412,
            394,
            120,
            BuildProfile {
                brand: "Nothing".into(),
                manufacturer: "Nothing".into(),
                model: "A065".into(),
                device: "Pong".into(),
                board: "taro".into(),
                product: "Pong".into(),
                hardware: "qcom".into(),
                platform: "taro".into(),
                soc_model: "Snapdragon 8+ Gen 1".into(),
                cpu_implementer_hex: "0x41".into(),
                cpu_part_hex: "0xd48".into(),
                android_release: "14".into(),
                sdk_int: 34,
                build_id: "UP1A.231005.007".into(),
                incremental: "2410161430".into(),
                security_patch: "2024-10-01".into(),
                build_type: "user".into(),
                build_tags: "release-keys".into(),
                fingerprint: String::new(),
                bootloader: "unknown".into(),
                radio_version: "MPSS.DE.2.0".into(),
            },
            GpuProfile {
                gl_vendor: "Qualcomm".into(),
                gl_renderer: "Adreno (TM) 730".into(),
                gl_version: "OpenGL ES 3.2 V@0615.0".into(),
                egl_vendor: "adreno".into(),
                vulkan_device_name: "Adreno (TM) 730".into(),
                vulkan_driver_version: "512.615.0".into(),
                opengles_version_int: 196610,
            },
            "35147820",
            "894410",
            "23430",
            "EE",
            "gb",
            7007,
        ),
        make_preset(
            "samsung-tab-s9-ultra",
            "Samsung Galaxy Tab S9 Ultra",
            DeviceCategory::Tablet,
            HostArch::Aarch64,
            8,
            16384,
            2960,
            1848,
            239,
            120,
            BuildProfile {
                brand: "samsung".into(),
                manufacturer: "samsung".into(),
                model: "SM-X910".into(),
                device: "gts9uwifi".into(),
                board: "kalama".into(),
                product: "gts9uwifixx".into(),
                hardware: "qcom".into(),
                platform: "kalama".into(),
                soc_model: "Snapdragon 8 Gen 2 for Galaxy".into(),
                cpu_implementer_hex: "0x41".into(),
                cpu_part_hex: "0xd4e".into(),
                android_release: "14".into(),
                sdk_int: 34,
                build_id: "UP1A.231005.007".into(),
                incremental: "X910XXU4BXJ2".into(),
                security_patch: "2024-10-01".into(),
                build_type: "user".into(),
                build_tags: "release-keys".into(),
                fingerprint: String::new(),
                bootloader: "X910XXU4BXJ2".into(),
                radio_version: "unknown".into(),
            },
            GpuProfile {
                gl_vendor: "Qualcomm".into(),
                gl_renderer: "Adreno (TM) 740".into(),
                gl_version: "OpenGL ES 3.2 V@0702.0".into(),
                egl_vendor: "adreno".into(),
                vulkan_device_name: "Adreno (TM) 740".into(),
                vulkan_driver_version: "512.702.0".into(),
                opengles_version_int: 196610,
            },
            "35660912",
            "890126",
            "310260",
            "Wi-Fi Tablet",
            "us",
            8008,
        ),
    ]
}

pub fn find_preset(id: &str) -> Option<SpoofProfile> {
    builtin_presets().into_iter().find(|p| p.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn all_presets_validate_with_zero_leaks() {
        let presets = builtin_presets();
        assert_eq!(presets.len(), 8);
        for p in &presets {
            p.validate(p.arch_hint, p.default_cores, p.default_ram_mb)
                .unwrap_or_else(|e| panic!("preset {} failed: {e}", p.id));
            // Also ensure x86_64 cpuinfo synthesis passes cleanly for native x86_64 hosts
            p.validate(HostArch::X86_64, 8, 8192)
                .unwrap_or_else(|e| panic!("preset {} x86_64 failed: {e}", p.id));
        }
    }

    #[test]
    fn randomize_and_materialize_writes_all_files() {
        let mut p = find_preset("google-pixel-9-pro").unwrap();
        let old_imei = p.radio.imei1.clone();
        let old_aid = p.ids.android_id.clone();
        p.randomize_identifiers(999_888).unwrap();
        assert_ne!(p.radio.imei1, old_imei);
        assert_ne!(p.ids.android_id, old_aid);
        p.validate(HostArch::X86_64, 8, 16384).unwrap();

        let tmp = tempdir().unwrap();
        p.materialize(tmp.path(), HostArch::Aarch64, 8, 16384).unwrap();
        assert!(tmp.path().join("asl-spoof.prop").exists());
        assert!(tmp.path().join("cpuinfo").exists());
        assert!(tmp.path().join("meminfo").exists());
        assert!(tmp.path().join("resetprop.sh").exists());
        assert_eq!(
            fs::read_to_string(tmp.path().join("battery/capacity")).unwrap().trim(),
            "86"
        );
    }

    #[test]
    fn leak_detection_blocks_emulator_props() {
        let mut custom = find_preset("samsung-s24-ultra").unwrap().to_custom("dirty", "Dirty");
        custom.extra_props.insert("ro.boot.qemu".into(), "1".into());
        custom.build.hardware = "ranchu".into();
        let err = custom.validate(HostArch::X86_64, 8, 8192).unwrap_err();
        assert!(matches!(err, SpoofError::LeakDetected(_)));
    }

    #[test]
    fn randomize_never_collides_with_leak_tokens_across_20000_seeds() {
        let mut p = find_preset("samsung-s24-ultra").unwrap().to_custom("stress", "Stress");
        p.extra_props.insert("ro.config.knox".into(), "v30".into());
        for seed in 0..20_000u64 {
            p.randomize_identifiers(seed).unwrap();
            p.validate(HostArch::X86_64, 8, 12288)
                .unwrap_or_else(|e| panic!("seed {seed} (serial {}) failed: {e}", p.ids.serialno));
        }

        // Invalid fields must be rejected cleanly
        let mut bad = p.clone();
        bad.radio.tac8 = "123".into();
        assert!(matches!(bad.validate(HostArch::X86_64, 8, 8192), Err(SpoofError::Validation(_))));
        let mut bad_lat = p.clone();
        bad_lat.sensor.latitude_deg = 95.0;
        assert!(matches!(bad_lat.validate(HostArch::X86_64, 8, 8192), Err(SpoofError::Validation(_))));
        let mut bad_name = p.clone();
        bad_name.name = "   ".into();
        assert!(matches!(bad_name.validate(HostArch::X86_64, 8, 8192), Err(SpoofError::Validation(_))));
        let mut bad_mac = p.clone();
        bad_mac.radio.wifi_mac = "00:00:00:00:00:00".into();
        assert!(matches!(bad_mac.validate(HostArch::X86_64, 8, 8192), Err(SpoofError::Validation(_))));

        let mut bad_inject = p.clone();
        bad_inject.radio.carrier_name = "Carrier\nro.debuggable=1".into();
        assert!(matches!(bad_inject.validate(HostArch::X86_64, 8, 8192), Err(SpoofError::Validation(_))));

        let mut bad_extra = p.clone();
        bad_extra.extra_props.insert("bad key".into(), "1".into());
        assert!(matches!(bad_extra.validate(HostArch::X86_64, 8, 8192), Err(SpoofError::Validation(_))));

        let mut bad_pressure = p.clone();
        bad_pressure.sensor.base_pressure_hpa = f64::NAN;
        assert!(matches!(bad_pressure.validate(HostArch::X86_64, 8, 8192), Err(SpoofError::Validation(_))));
    }
}
