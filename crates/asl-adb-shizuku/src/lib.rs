use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

use asl_core::{
    validate_package_name, validate_port, AdbSettings, CoreError, RootMode, RootSettings,
    ShizukuMode, ShizukuSettings,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("core validation error: {0}")]
    Core(#[from] CoreError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("adb binary not found on PATH; install Android platform-tools to use live ADB commands")]
    AdbBinaryMissing,
    #[error("adb command failed (exit {code:?}): {stderr}")]
    AdbCommandFailed { code: Option<i32>, stderr: String },
    #[error("ADB must be enabled in instance settings before running {0}")]
    AdbDisabled(&'static str),
    #[error("invalid APK path '{0}'")]
    InvalidApk(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedControlScripts {
    pub init_asl_rc: String,
    pub early_bind_sh: String,
    pub su_policy_json: String,
    pub shizuku_starter_sh: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdbProbeResult {
    pub binary_found: bool,
    pub version_line: String,
    pub devices_output: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdbCommandResult {
    pub args: Vec<String>,
    pub stdout: String,
    pub stderr: String,
    pub success: bool,
}

#[derive(Debug, Clone, Serialize)]
struct SuPolicyDoc<'a> {
    enabled: bool,
    mode: &'a str,
    policy: &'a str,
    mount_namespace_isolation: bool,
    hide_root: bool,
    allowlist_packages: &'a [String],
    denylist_packages: &'a [String],
}

pub fn generate_control_scripts(
    adb: &AdbSettings,
    root: &RootSettings,
    shizuku: &ShizukuSettings,
    module_ids: &[String],
) -> Result<GeneratedControlScripts, ControlError> {
    if adb.enabled {
        validate_port(adb.port)?;
    }
    for pkg in &root.allowlist_packages {
        validate_package_name(pkg)?;
    }
    for pkg in &root.denylist_packages {
        validate_package_name(pkg)?;
    }
    for pkg in &shizuku.authorized_packages {
        validate_package_name(pkg)?;
    }
    for mod_id in module_ids {
        asl_core::validate_module_id(mod_id)?;
    }

    let early_bind_sh = String::from(
        "#!/system/bin/sh\n\
         # ASL Zero-Emulation early bind script (post-proc/sys mount)\n\
         if [ -f /vendor/asl-cpuinfo ] && [ -e /proc/cpuinfo ]; then\n\
             mount -o bind,ro /vendor/asl-cpuinfo /proc/cpuinfo 2>/dev/null || true\n\
         fi\n\
         if [ -f /vendor/asl-meminfo ] && [ -e /proc/meminfo ]; then\n\
             mount -o bind,ro /vendor/asl-meminfo /proc/meminfo 2>/dev/null || true\n\
         fi\n\
         if [ -d /vendor/asl-battery ] && [ -d /sys/class/power_supply/battery ]; then\n\
             for node in capacity status temp voltage_now health present technology; do\n\
                 if [ -f \"/vendor/asl-battery/$node\" ] && [ -e \"/sys/class/power_supply/battery/$node\" ]; then\n\
                     mount -o bind,ro \"/vendor/asl-battery/$node\" \"/sys/class/power_supply/battery/$node\" 2>/dev/null || true\n\
                 fi\n\
             done\n\
         fi\n\
         if [ -f /vendor/bin/resetprop.sh ] && [ -f /vendor/asl-spoof.prop ]; then\n\
             sh /vendor/bin/resetprop.sh 2>/dev/null || true\n\
         fi\n",
    );

    let root_mode_str = match root.mode {
        RootMode::KernelSuNative => "kernelsu_native",
        RootMode::MagiskDaemon => "magisk_daemon",
        RootMode::AslSuBridge => "asl_su_bridge",
    };
    let su_policy_str = match root.policy {
        asl_core::SuPolicy::Prompt => "prompt",
        asl_core::SuPolicy::AllowAll => "allow_all",
        asl_core::SuPolicy::Allowlist => "allowlist",
    };

    let su_policy_json = serde_json::to_string_pretty(&SuPolicyDoc {
        enabled: root.enabled,
        mode: root_mode_str,
        policy: su_policy_str,
        mount_namespace_isolation: root.mount_namespace_isolation,
        hide_root: root.hide_root,
        allowlist_packages: &root.allowlist_packages,
        denylist_packages: &root.denylist_packages,
    })?;

    let auth_block = if shizuku.authorized_packages.is_empty() {
        String::from(": >/data/adb/asl/shizuku_authorized.txt\n")
    } else {
        format!(
            "cat <<'EOF' >/data/adb/asl/shizuku_authorized.txt\n{}\nEOF\n",
            shizuku.authorized_packages.join("\n")
        )
    };
    let shizuku_starter_sh = match (shizuku.enabled, shizuku.mode) {
        (false, _) => String::from("#!/system/bin/sh\n# Shizuku disabled in ASL settings\nexit 0\n"),
        (true, ShizukuMode::RootBacked) => format!(
            "#!/system/bin/sh\n\
             # ASL Shizuku Auto-Starter (Root-Backed)\n\
             mkdir -p /data/adb/asl\n\
             {auth_block}\
             if [ -f /sdcard/Android/data/moe.shizuku.privileged.api/start.sh ]; then\n\
                 sh /sdcard/Android/data/moe.shizuku.privileged.api/start.sh\n\
             elif [ -x /data/local/tmp/shizuku_server ]; then\n\
                 /data/local/tmp/shizuku_server &\n\
             fi\n"
        ),
        (true, ShizukuMode::AdbBacked) => format!(
            "#!/system/bin/sh\n\
             # ASL Shizuku Starter (ADB-Backed Bridge on port {port})\n\
             mkdir -p /data/adb/asl\n\
             {auth_block}\
             # Triggered from host via: adb -s 127.0.0.1:{port} shell sh /sdcard/Android/data/moe.shizuku.privileged.api/start.sh\n",
            port = adb.port
        ),
    };

    let mut rc = String::new();
    rc.push_str("# ASL Native Android Init Fragment (Zero-Emulation)\n\n");
    rc.push_str("on early-init\n");
    rc.push_str("    exec_start asl_early_bind\n\n");

    rc.push_str("on post-fs-data\n");
    rc.push_str("    mkdir /data/adb/asl 0700 root root\n");
    rc.push_str("    mkdir /data/adb/modules 0755 root root\n");
    for mod_id in module_ids {
        rc.push_str(&format!(
            "    exec - root root -- /system/bin/sh -c \"[ -f /data/adb/modules/{mod_id}/post-fs-data.sh ] && sh /data/adb/modules/{mod_id}/post-fs-data.sh || true\"\n"
        ));
    }
    rc.push('\n');

    rc.push_str("on property:sys.boot_completed=1\n");
    if adb.enabled {
        rc.push_str(&format!("    setprop service.adb.tcp.port {}\n", adb.port));
        rc.push_str(&format!("    setprop persist.adb.tcp.port {}\n", adb.port));
        rc.push_str(&format!(
            "    setprop persist.adb.tls_server.enable {}\n",
            if adb.wireless_debugging { "1" } else { "0" }
        ));
        rc.push_str("    start adbd\n");
    } else {
        rc.push_str("    setprop service.adb.tcp.port -1\n");
        rc.push_str("    setprop persist.adb.tls_server.enable 0\n");
        rc.push_str("    stop adbd\n");
    }

    if root.enabled {
        rc.push_str(&format!("    setprop persist.asl.root.mode {root_mode_str}\n"));
        rc.push_str(&format!(
            "    setprop persist.asl.hide.mount_ns {}\n",
            if root.hide_root { "1" } else { "0" }
        ));
        rc.push_str("    start asl_sud\n");
    } else {
        rc.push_str("    setprop persist.asl.root.mode disabled\n");
        rc.push_str("    setprop persist.asl.hide.mount_ns 0\n");
        rc.push_str("    stop asl_sud\n");
    }

    if shizuku.enabled {
        let shz_mode = match shizuku.mode {
            ShizukuMode::RootBacked => "root_backed",
            ShizukuMode::AdbBacked => "adb_backed",
        };
        rc.push_str(&format!("    setprop persist.asl.shizuku.mode {shz_mode}\n"));
        if shizuku.auto_start {
            rc.push_str("    start asl_shizuku\n");
        }
    } else {
        rc.push_str("    setprop persist.asl.shizuku.mode disabled\n");
        rc.push_str("    stop asl_shizuku\n");
    }
    for mod_id in module_ids {
        rc.push_str(&format!(
            "    exec - root root -- /system/bin/sh -c \"[ -f /data/adb/modules/{mod_id}/service.sh ] && sh /data/adb/modules/{mod_id}/service.sh || true\"\n"
        ));
    }
    rc.push('\n');

    rc.push_str("service asl_early_bind /system/bin/sh /vendor/bin/asl-early-bind.sh\n");
    rc.push_str("    user root\n    group root\n    oneshot\n    disabled\n\n");

    if root.enabled {
        rc.push_str("service asl_sud /vendor/bin/asl-sud --policy /data/adb/asl/su_policy.json\n");
        rc.push_str("    class main\n    user root\n    group root\n    seclabel u:r:su:s0\n\n");
    }
    if shizuku.enabled {
        rc.push_str("service asl_shizuku /system/bin/sh /vendor/bin/shizuku_starter.sh\n");
        rc.push_str("    class late_start\n    user root\n    group root\n    oneshot\n    disabled\n");
    }

    Ok(GeneratedControlScripts {
        init_asl_rc: rc,
        early_bind_sh,
        su_policy_json,
        shizuku_starter_sh,
    })
}

pub fn materialize_control_scripts(
    runtime_dir: &Path,
    scripts: &GeneratedControlScripts,
) -> Result<(), ControlError> {
    fs::create_dir_all(runtime_dir)?;
    fs::write(runtime_dir.join("init.asl.rc"), &scripts.init_asl_rc)?;
    fs::write(runtime_dir.join("asl-early-bind.sh"), &scripts.early_bind_sh)?;
    fs::write(runtime_dir.join("su_policy.json"), &scripts.su_policy_json)?;
    fs::write(runtime_dir.join("shizuku_starter.sh"), &scripts.shizuku_starter_sh)?;
    Ok(())
}

pub fn grant_root_package(root: &mut RootSettings, pkg: &str) -> Result<bool, ControlError> {
    validate_package_name(pkg)?;
    if !root.allowlist_packages.iter().any(|p| p == pkg) {
        root.allowlist_packages.push(pkg.to_string());
        root.denylist_packages.retain(|p| p != pkg);
        return Ok(true);
    }
    Ok(false)
}

pub fn revoke_root_package(root: &mut RootSettings, pkg: &str) -> bool {
    let before = root.allowlist_packages.len();
    root.allowlist_packages.retain(|p| p != pkg);
    root.allowlist_packages.len() != before
}

pub fn deny_root_package(root: &mut RootSettings, pkg: &str) -> Result<bool, ControlError> {
    validate_package_name(pkg)?;
    if !root.denylist_packages.iter().any(|p| p == pkg) {
        root.denylist_packages.push(pkg.to_string());
        root.allowlist_packages.retain(|p| p != pkg);
        return Ok(true);
    }
    Ok(false)
}

pub fn undeny_root_package(root: &mut RootSettings, pkg: &str) -> bool {
    let before = root.denylist_packages.len();
    root.denylist_packages.retain(|p| p != pkg);
    root.denylist_packages.len() != before
}

pub fn authorize_shizuku_package(shizuku: &mut ShizukuSettings, pkg: &str) -> Result<bool, ControlError> {
    validate_package_name(pkg)?;
    if !shizuku.authorized_packages.iter().any(|p| p == pkg) {
        shizuku.authorized_packages.push(pkg.to_string());
        return Ok(true);
    }
    Ok(false)
}

pub fn revoke_shizuku_package(shizuku: &mut ShizukuSettings, pkg: &str) -> bool {
    let before = shizuku.authorized_packages.len();
    shizuku.authorized_packages.retain(|p| p != pkg);
    shizuku.authorized_packages.len() != before
}

pub fn build_adb_connect_args(port: u16) -> Result<Vec<String>, ControlError> {
    validate_port(port)?;
    Ok(vec!["connect".into(), format!("127.0.0.1:{port}")])
}

pub fn build_adb_install_args(port: u16, apk_path: &Path) -> Result<Vec<String>, ControlError> {
    validate_port(port)?;
    let s = apk_path.to_string_lossy().into_owned();
    if s.trim().is_empty() {
        return Err(ControlError::InvalidApk(s));
    }
    Ok(vec![
        "-s".into(),
        format!("127.0.0.1:{port}"),
        "install".into(),
        "-r".into(),
        s,
    ])
}

pub fn build_shizuku_adb_start_args(port: u16) -> Result<Vec<String>, ControlError> {
    validate_port(port)?;
    Ok(vec![
        "-s".into(),
        format!("127.0.0.1:{port}"),
        "shell".into(),
        "sh".into(),
        "/sdcard/Android/data/moe.shizuku.privileged.api/start.sh".into(),
    ])
}

struct TimedCommandOutput {
    status: Option<ExitStatus>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
}

fn configure_hidden_window(cmd: &mut Command) {
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = cmd;
    }
}

fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
) -> Result<TimedCommandOutput, std::io::Error> {
    configure_hidden_window(cmd);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });

    let deadline = Instant::now() + timeout;
    let mut status: Option<ExitStatus> = None;
    let mut timed_out = false;
    loop {
        match child.try_wait()? {
            Some(st) => {
                status = Some(st);
                break;
            }
            None => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    let drain_wait = if timed_out {
        Duration::from_millis(150)
    } else {
        Duration::from_millis(500)
    };
    let stdout = out_rx.recv_timeout(drain_wait).unwrap_or_default();
    let stderr = err_rx.recv_timeout(drain_wait).unwrap_or_default();
    Ok(TimedCommandOutput {
        status,
        stdout,
        stderr,
        timed_out,
    })
}

pub fn probe_host_adb() -> AdbProbeResult {
    let mut ver_cmd = Command::new("adb");
    ver_cmd.arg("version");
    match run_command_with_timeout(&mut ver_cmd, Duration::from_secs(2)) {
        Ok(out) if !out.timed_out && out.status.is_some_and(|s| s.success()) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let version_line = stdout.lines().next().unwrap_or("adb available").trim().to_string();
            let mut dev_cmd = Command::new("adb");
            dev_cmd.args(["devices", "-l"]);
            let devices_output = run_command_with_timeout(&mut dev_cmd, Duration::from_secs(2))
                .ok()
                .filter(|d| !d.timed_out)
                .map(|d| String::from_utf8_lossy(&d.stdout).trim().to_string())
                .unwrap_or_default();
            AdbProbeResult {
                binary_found: true,
                version_line,
                devices_output,
            }
        }
        Ok(out) => AdbProbeResult {
            binary_found: true,
            version_line: if out.timed_out {
                "adb found on PATH, but `adb version` timed out".into()
            } else {
                format!(
                    "adb found on PATH, exited with {:?}",
                    out.status.and_then(|s| s.code())
                )
            },
            devices_output: String::new(),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => AdbProbeResult {
            binary_found: false,
            version_line: "adb not installed on host PATH".into(),
            devices_output: String::new(),
        },
        Err(e) => AdbProbeResult {
            binary_found: false,
            version_line: format!("adb probe failed: {e}"),
            devices_output: String::new(),
        },
    }
}

pub fn run_adb_args(args: &[String]) -> Result<AdbCommandResult, ControlError> {
    run_adb_args_with_timeout(args, Duration::from_secs(5))
}

pub fn run_adb_args_with_timeout(
    args: &[String],
    timeout: Duration,
) -> Result<AdbCommandResult, ControlError> {
    let mut cmd = Command::new("adb");
    cmd.args(args);
    let output = run_command_with_timeout(&mut cmd, timeout).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ControlError::AdbBinaryMissing
        } else {
            ControlError::Io(e)
        }
    })?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if output.timed_out {
        return Err(ControlError::AdbCommandFailed {
            code: None,
            stderr: format!("adb command timed out after {}s", timeout.as_secs().max(1)),
        });
    }
    let success = output.status.is_some_and(|s| s.success());
    if !success {
        return Err(ControlError::AdbCommandFailed {
            code: output.status.and_then(|s| s.code()),
            stderr: if stderr.trim().is_empty() { stdout } else { stderr },
        });
    }

    Ok(AdbCommandResult {
        args: args.to_vec(),
        stdout,
        stderr,
        success,
    })
}

pub fn connect_adb(adb: &AdbSettings) -> Result<AdbCommandResult, ControlError> {
    if !adb.enabled {
        return Err(ControlError::AdbDisabled("connect"));
    }
    let args = build_adb_connect_args(adb.port)?;
    run_adb_args(&args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generates_and_materializes_adb_root_shizuku_scripts() {
        let adb = AdbSettings {
            enabled: true,
            port: 5565,
            wireless_debugging: true,
            auto_connect: true,
            authorized_keys: vec![],
        };
        let mut root = RootSettings::default();
        assert!(grant_root_package(&mut root, "com.example.tool").unwrap());
        assert!(!root.denylist_packages.contains(&"com.example.tool".to_string()));
        assert!(revoke_root_package(&mut root, "com.example.tool"));

        let mut shizuku = ShizukuSettings::default();
        assert!(authorize_shizuku_package(&mut shizuku, "com.example.app").unwrap());
        assert!(revoke_shizuku_package(&mut shizuku, "com.example.app"));

        let scripts = generate_control_scripts(&adb, &root, &shizuku, &["play-integrity-fix-asl".into()]).unwrap();
        assert!(scripts.init_asl_rc.contains("service.adb.tcp.port 5565"));
        assert!(scripts.init_asl_rc.contains("start asl_sud"));
        assert!(scripts.init_asl_rc.contains("start asl_shizuku"));
        assert!(scripts.init_asl_rc.contains("play-integrity-fix-asl/post-fs-data.sh"));
        assert!(scripts.su_policy_json.contains("kernelsu_native"));
        assert!(scripts.shizuku_starter_sh.contains("com.termux"));

        let tmp = tempdir().unwrap();
        materialize_control_scripts(tmp.path(), &scripts).unwrap();
        assert!(tmp.path().join("init.asl.rc").exists());
        assert!(tmp.path().join("su_policy.json").exists());
        assert!(tmp.path().join("shizuku_starter.sh").exists());
    }

    #[test]
    fn disabled_adb_blocks_connect_and_args_validate() {
        let adb = AdbSettings {
            enabled: false,
            ..Default::default()
        };
        let err = connect_adb(&adb).unwrap_err();
        assert!(matches!(err, ControlError::AdbDisabled(_)));

        let args = build_adb_install_args(5555, Path::new("app.apk")).unwrap();
        assert_eq!(args, vec!["-s", "127.0.0.1:5555", "install", "-r", "app.apk"]);

        let adb_no_tls = AdbSettings {
            enabled: true,
            wireless_debugging: false,
            ..Default::default()
        };
        let scripts_no_tls = generate_control_scripts(
            &adb_no_tls,
            &RootSettings::default(),
            &ShizukuSettings::default(),
            &[],
        )
        .unwrap();
        assert!(scripts_no_tls
            .init_asl_rc
            .contains("setprop persist.adb.tls_server.enable 0"));
    }

    #[test]
    fn command_timeout_returns_promptly_on_stalled_subprocess() {
        #[cfg(target_os = "windows")]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "ping -n 10 127.0.0.1 >nul"]);
            c
        };
        #[cfg(not(target_os = "windows"))]
        let mut cmd = {
            let mut c = Command::new("sh");
            c.args(["-c", "sleep 10"]);
            c
        };

        let start = Instant::now();
        let out = run_command_with_timeout(&mut cmd, Duration::from_millis(180)).unwrap();
        assert!(out.timed_out);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "timed-out subprocess took too long: {:?}",
            start.elapsed()
        );
    }
}
