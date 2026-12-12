use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use asl_core::{validate_module_id, CoreError, HostArch};
use asl_ffi::{scan_emulator_leaks, FfiError, LeakFinding};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zip::ZipArchive;

#[derive(Debug, Error)]
pub enum ModuleError {
    #[error("core validation error: {0}")]
    Core(#[from] CoreError),
    #[error("FFI error: {0}")]
    Ffi(#[from] FfiError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("zip archive error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid module archive: {0}")]
    InvalidArchive(String),
    #[error("unsafe zip entry path '{0}'")]
    UnsafePath(String),
    #[error("module '{0}' not found")]
    NotFound(String),
    #[error("unknown built-in module template '{0}'")]
    UnknownTemplate(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleSource {
    ZipImport,
    LocalDirectory,
    BuiltInTemplate,
}

impl ModuleSource {
    pub fn label(&self) -> &'static str {
        match self {
            Self::ZipImport => "Imported ZIP",
            Self::LocalDirectory => "Local Directory",
            Self::BuiltInTemplate => "Built-in Template",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleMeta {
    pub id: String,
    pub name: String,
    pub version: String,
    pub version_code: u64,
    pub author: String,
    pub description: String,
    pub min_magisk: Option<String>,
    pub has_system_overlay: bool,
    pub has_zygisk: bool,
    pub has_post_fs_data: bool,
    pub has_service_sh: bool,
    pub has_system_prop: bool,
    pub has_sepolicy_rule: bool,
    #[serde(default)]
    pub native_abis: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledModule {
    pub meta: ModuleMeta,
    pub source: ModuleSource,
    pub install_dir: PathBuf,
    pub installed_at: DateTime<Utc>,
    pub overlay_paths: Vec<String>,
    pub system_props: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleConflict {
    pub relative_path: String,
    pub module_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleCatalogTemplate {
    pub id: String,
    pub name: String,
    pub version: String,
    pub version_code: u64,
    pub author: String,
    pub category: String,
    pub description: String,
    pub system_props: BTreeMap<String, String>,
}

pub fn builtin_module_catalog() -> Vec<ModuleCatalogTemplate> {
    vec![
        ModuleCatalogTemplate {
            id: "play-integrity-fix-asl".into(),
            name: "PlayIntegrityFix (ASL Compat)".into(),
            version: "v18.0-asl".into(),
            version_code: 18000,
            author: "ASL Community / chiteroman-compat".into(),
            category: "Attestation & Props".into(),
            description: "Applies verified release build props and blocks debug/bootloader indicators from leaking to Play Services.".into(),
            system_props: BTreeMap::from([
                ("ro.boot.verifiedbootstate".into(), "green".into()),
                ("ro.boot.flash.locked".into(), "1".into()),
                ("ro.boot.vbmeta.device_state".into(), "locked".into()),
            ]),
        },
        ModuleCatalogTemplate {
            id: "zygisk-next-asl".into(),
            name: "Zygisk Next (ASL Native Runtime)".into(),
            version: "v1.2.4-asl".into(),
            version_code: 124,
            author: "ASL / Dr-TSNG compat".into(),
            category: "Zygisk Loader".into(),
            description: "Standalone Zygisk API v4 injection bridge compatible with KernelSU Native and Magisk Daemon.".into(),
            system_props: BTreeMap::from([
                ("persist.asl.zygisk.api".into(), "4".into()),
            ]),
        },
        ModuleCatalogTemplate {
            id: "shamiko-hide-asl".into(),
            name: "Shamiko Hide Rules".into(),
            version: "v1.1.1-asl".into(),
            version_code: 111,
            author: "ASL / LSPosed-compat".into(),
            category: "Root Hiding".into(),
            description: "Unmount isolation and mount-namespace concealment rules for processes on the DenyList.".into(),
            system_props: BTreeMap::from([
                ("persist.asl.hide.mount_ns".into(), "1".into()),
            ]),
        },
        ModuleCatalogTemplate {
            id: "lsposed-compat-asl".into(),
            name: "LSPosed (Zygisk Framework)".into(),
            version: "v1.9.3-asl".into(),
            version_code: 1930,
            author: "ASL / LSPosed Team compat".into(),
            category: "Xposed Hooks".into(),
            description: "Systemless ART/Java hook framework over Zygisk for per-app Xposed modules.".into(),
            system_props: BTreeMap::from([
                ("persist.asl.lsposed.enabled".into(), "1".into()),
            ]),
        },
        ModuleCatalogTemplate {
            id: "bindhosts-asl".into(),
            name: "BindHosts Systemless AdBlock".into(),
            version: "v1.6.0-asl".into(),
            version_code: 160,
            author: "ASL / bindhosts".into(),
            category: "Network / Privacy".into(),
            description: "Systemless /system/etc/hosts overlay blocking known telemetry and ad domains without mutating rootfs.".into(),
            system_props: BTreeMap::new(),
        },
        ModuleCatalogTemplate {
            id: "gpu-unlock-120fps".into(),
            name: "120/165 FPS & Vulkan SurfaceFlinger Unlock".into(),
            version: "v2.0.0-asl".into(),
            version_code: 200,
            author: "ASL Graphics Team".into(),
            category: "Gaming & GPU".into(),
            description: "Unlocks high-refresh-rate SurfaceFlinger frame pacing and forces zero-copy Vulkan/DMA-BUF compositing.".into(),
            system_props: BTreeMap::from([
                ("debug.sf.latch_unsignaled".into(), "1".into()),
                ("ro.surface_flinger.use_content_detection_for_refresh_rate".into(), "false".into()),
                ("persist.sys.NV_FPSLIMIT".into(), "165".into()),
            ]),
        },
    ]
}

pub fn parse_module_prop(text: &str) -> Result<ModuleMeta, ModuleError> {
    let mut map = BTreeMap::new();
    for raw_line in text.trim_start_matches('\u{FEFF}').lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    let id = map
        .get("id")
        .cloned()
        .ok_or_else(|| ModuleError::InvalidArchive("module.prop missing required 'id'".into()))?;
    validate_module_id(&id)?;

    let name = map.get("name").cloned().unwrap_or_else(|| id.clone());
    let version = map.get("version").cloned().unwrap_or_else(|| "1.0".into());
    let version_code = map
        .get("versionCode")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1);
    let author = map.get("author").cloned().unwrap_or_else(|| "Unknown".into());
    let description = map.get("description").cloned().unwrap_or_default();
    let min_magisk = map.get("minMagisk").cloned();

    Ok(ModuleMeta {
        id,
        name,
        version,
        version_code,
        author,
        description,
        min_magisk,
        has_system_overlay: false,
        has_zygisk: false,
        has_post_fs_data: false,
        has_service_sh: false,
        has_system_prop: false,
        has_sepolicy_rule: false,
        native_abis: Vec::new(),
    })
}

pub fn parse_system_prop(text: &str) -> BTreeMap<String, String> {
    let mut props = BTreeMap::new();
    for raw in text.trim_start_matches('\u{FEFF}').lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            if !k.is_empty() {
                props.insert(k.to_string(), v.trim().to_string());
            }
        }
    }
    props
}

static MODULE_ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

fn read_capped_string(path: &Path, max_bytes: u64, label: &str) -> Result<String, ModuleError> {
    let f = fs::File::open(path)?;
    let mut text = String::new();
    f.take(max_bytes + 1).read_to_string(&mut text)?;
    if text.len() as u64 > max_bytes {
        return Err(ModuleError::InvalidArchive(format!(
            "{label} exceeds {max_bytes} bytes limit"
        )));
    }
    Ok(text)
}

fn atomic_write_string(path: &Path, content: &str) -> Result<(), ModuleError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let seq = MODULE_ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    fs::write(&tmp_path, content)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        #[cfg(target_os = "windows")]
        {
            let mut last_err = err;
            for _ in 0..3 {
                std::thread::sleep(std::time::Duration::from_millis(5));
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

fn swap_staged_dir(staging_dir: &Path, install_dir: &Path, module_id: &str) -> Result<(), ModuleError> {
    let seq = MODULE_ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let backup_dir = install_dir
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".backup-{module_id}-{}-{seq}", std::process::id()));
    if backup_dir.exists() {
        fs::remove_dir_all(&backup_dir)?;
    }
    let had_existing = install_dir.exists();
    if had_existing {
        fs::rename(install_dir, &backup_dir)?;
    }
    if let Err(err) = fs::rename(staging_dir, install_dir) {
        if had_existing && backup_dir.exists() {
            let _ = fs::rename(&backup_dir, install_dir);
        }
        return Err(err.into());
    }
    if had_existing && backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    Ok(())
}

fn sanitize_zip_rel_path(raw: &str) -> Result<PathBuf, ModuleError> {
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') || normalized.contains(':') {
        return Err(ModuleError::UnsafePath(raw.to_string()));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ModuleError::UnsafePath(raw.to_string()));
            }
        }
    }
    Ok(out)
}

fn collect_overlay_paths_rec(base: &Path, dir: &Path, out: &mut Vec<String>) -> io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_overlay_paths_rec(base, &path, out)?;
        } else if let Ok(rel) = path.strip_prefix(base) {
            let s = rel.to_string_lossy().replace('\\', "/");
            out.push(s);
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), ModuleError> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            return Err(ModuleError::UnsafePath(format!(
                "symlink not permitted in module directory: {}",
                src_path.display()
            )));
        }
        let dst_path = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn detect_native_abis(install_dir: &Path) -> Vec<String> {
    const KNOWN_ABIS: [&str; 5] = ["arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86"];
    let mut found = BTreeSet::new();

    let zygisk_dir = install_dir.join("zygisk");
    if let Ok(entries) = fs::read_dir(&zygisk_dir) {
        for entry in entries.flatten() {
            if let Some(stem) = entry.path().file_stem().and_then(|s| s.to_str()) {
                if KNOWN_ABIS.contains(&stem) {
                    found.insert(stem.to_string());
                }
            }
        }
    }

    for lib_root in [
        install_dir.join("lib"),
        install_dir.join("libs"),
        install_dir.join("system").join("lib"),
        install_dir.join("system").join("lib64"),
    ] {
        if let Ok(entries) = fs::read_dir(lib_root) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if KNOWN_ABIS.contains(&name) {
                        found.insert(name.to_string());
                    }
                }
            }
        }
    }

    found.into_iter().collect()
}

fn scan_installed_dir(install_dir: &Path, meta: &mut ModuleMeta) -> Result<(Vec<String>, BTreeMap<String, String>), ModuleError> {
    let zygisk_dir = install_dir.join("zygisk");

    meta.has_zygisk = zygisk_dir.is_dir();
    meta.has_post_fs_data = install_dir.join("post-fs-data.sh").is_file();
    meta.has_service_sh = install_dir.join("service.sh").is_file();
    meta.has_system_prop = install_dir.join("system.prop").is_file();
    meta.has_sepolicy_rule = install_dir.join("sepolicy.rule").is_file();
    meta.native_abis = detect_native_abis(install_dir);

    let mut overlay_paths = Vec::new();
    for partition in ["system", "vendor", "product", "system_ext", "odm"] {
        collect_overlay_paths_rec(install_dir, &install_dir.join(partition), &mut overlay_paths)?;
    }
    overlay_paths.sort();
    meta.has_system_overlay = !overlay_paths.is_empty();

    let system_props = if meta.has_system_prop {
        let txt = read_capped_string(&install_dir.join("system.prop"), 4 * 1024 * 1024, "system.prop")?;
        parse_system_prop(&txt)
    } else {
        BTreeMap::new()
    };

    Ok((overlay_paths, system_props))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct RegistryFile {
    modules: Vec<InstalledModule>,
}

pub struct ModuleStore {
    root_dir: PathBuf,
    registry_path: PathBuf,
}

impl ModuleStore {
    pub fn open(data_root: &Path) -> Result<Self, ModuleError> {
        let root_dir = data_root.join("modules");
        fs::create_dir_all(&root_dir)?;
        let registry_path = root_dir.join("registry.json");
        Ok(Self {
            root_dir,
            registry_path,
        })
    }

    pub fn list(&self) -> Result<Vec<InstalledModule>, ModuleError> {
        if !self.registry_path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.registry_path)?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        let reg: RegistryFile = serde_json::from_str(&raw)?;
        Ok(reg.modules)
    }

    fn save(&self, modules: &[InstalledModule]) -> Result<(), ModuleError> {
        let json = serde_json::to_string_pretty(&RegistryFile {
            modules: modules.to_vec(),
        })?;
        atomic_write_string(&self.registry_path, &json)?;
        Ok(())
    }

    fn upsert_module(&self, module: InstalledModule) -> Result<InstalledModule, ModuleError> {
        let mut all = self.list()?;
        if let Some(slot) = all.iter_mut().find(|m| m.meta.id == module.meta.id) {
            *slot = module.clone();
        } else {
            all.push(module.clone());
        }
        self.save(&all)?;
        Ok(module)
    }

    pub fn install_builtin_template(&self, template_id: &str) -> Result<InstalledModule, ModuleError> {
        let tpl = builtin_module_catalog()
            .into_iter()
            .find(|t| t.id == template_id)
            .ok_or_else(|| ModuleError::UnknownTemplate(template_id.to_string()))?;

        validate_module_id(&tpl.id)?;
        let install_dir = self.root_dir.join(&tpl.id);
        let seq = MODULE_ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
        let staging_dir = self
            .root_dir
            .join(format!(".staging-{}-{}-{seq}", tpl.id, std::process::id()));
        if staging_dir.exists() {
            fs::remove_dir_all(&staging_dir)?;
        }
        fs::create_dir_all(&staging_dir)?;

        let write_result: Result<String, ModuleError> = (|| {
            let module_prop = format!(
                "id={}\nname={}\nversion={}\nversionCode={}\nauthor={}\ndescription={}\nminMagisk=26000\n",
                tpl.id, tpl.name, tpl.version, tpl.version_code, tpl.author, tpl.description
            );
            fs::write(staging_dir.join("module.prop"), &module_prop)?;

            if !tpl.system_props.is_empty() {
                let mut prop_text = String::new();
                for (k, v) in &tpl.system_props {
                    prop_text.push_str(&format!("{k}={v}\n"));
                }
                fs::write(staging_dir.join("system.prop"), prop_text)?;
            }

            match tpl.id.as_str() {
                "bindhosts-asl" => {
                    let etc = staging_dir.join("system").join("etc");
                    fs::create_dir_all(&etc)?;
                    fs::write(
                        etc.join("hosts"),
                        "127.0.0.1 localhost\n::1 localhost\n0.0.0.0 doubleclick.net\n0.0.0.0 app-measurement.com\n",
                    )?;
                }
                "zygisk-next-asl" => {
                    let z = staging_dir.join("zygisk");
                    fs::create_dir_all(&z)?;
                    fs::write(z.join("asl_zygisk.conf"), "api=4\nnative_bridge=true\n")?;
                    fs::write(
                        staging_dir.join("service.sh"),
                        "#!/system/bin/sh\n# ASL Zygisk Next service hook\n",
                    )?;
                }
                "lsposed-compat-asl" => {
                    let z = staging_dir.join("zygisk");
                    fs::create_dir_all(&z)?;
                    fs::write(z.join("lsposed.conf"), "framework=lsposed\nscope=dynamic\n")?;
                    fs::write(
                        staging_dir.join("service.sh"),
                        "#!/system/bin/sh\n# ASL LSPosed compat startup\n",
                    )?;
                }
                "shamiko-hide-asl" => {
                    fs::write(
                        staging_dir.join("post-fs-data.sh"),
                        "#!/system/bin/sh\n# ASL Shamiko mount namespace isolation\n",
                    )?;
                    fs::write(
                        staging_dir.join("sepolicy.rule"),
                        "allow init su process transition\n",
                    )?;
                }
                "play-integrity-fix-asl" => {
                    fs::write(
                        staging_dir.join("post-fs-data.sh"),
                        "#!/system/bin/sh\n# ASL PlayIntegrityFix property sanitization\n",
                    )?;
                }
                _ => {}
            }
            Ok(module_prop)
        })();

        let module_prop = match write_result {
            Ok(mp) => mp,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }
        };

        if let Err(err) = swap_staged_dir(&staging_dir, &install_dir, &tpl.id) {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        let mut meta = parse_module_prop(&module_prop)?;
        let (overlay_paths, system_props) = scan_installed_dir(&install_dir, &mut meta)?;

        let installed = InstalledModule {
            meta,
            source: ModuleSource::BuiltInTemplate,
            install_dir,
            installed_at: Utc::now(),
            overlay_paths,
            system_props,
        };
        self.upsert_module(installed)
    }

    pub fn import_zip(&self, zip_path: &Path) -> Result<InstalledModule, ModuleError> {
        const MAX_ENTRIES: usize = 8192;
        const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
        const MAX_MODULE_PROP_BYTES: u64 = 1024 * 1024;

        let file = fs::File::open(zip_path)?;
        let mut archive = ZipArchive::new(file)?;
        if archive.len() > MAX_ENTRIES {
            return Err(ModuleError::InvalidArchive(format!(
                "zip exceeds maximum entry count ({MAX_ENTRIES})"
            )));
        }

        let mut prop_entry_rel: Option<PathBuf> = None;
        let mut prop_text = String::new();

        for idx in 0..archive.len() {
            let entry = archive.by_index(idx)?;
            if entry.is_symlink() {
                return Err(ModuleError::UnsafePath(format!("symlink not permitted: {}", entry.name())));
            }
            let safe_rel = sanitize_zip_rel_path(entry.name())?;
            if !entry.is_dir()
                && safe_rel.file_name().and_then(|s| s.to_str()) == Some("module.prop")
            {
                let depth = safe_rel.components().count();
                let prefer_shallower = prop_entry_rel
                    .as_ref()
                    .is_none_or(|prev| depth < prev.components().count());
                if depth <= 2 && prefer_shallower {
                    let mut candidate_text = String::new();
                    let mut limited = entry.take(MAX_MODULE_PROP_BYTES + 1);
                    limited.read_to_string(&mut candidate_text)?;
                    if candidate_text.len() as u64 > MAX_MODULE_PROP_BYTES {
                        return Err(ModuleError::InvalidArchive(
                            "module.prop exceeds 1 MiB maximum size".into(),
                        ));
                    }
                    prop_text = candidate_text;
                    prop_entry_rel = Some(safe_rel);
                }
            }
        }

        let prop_rel = prop_entry_rel.ok_or_else(|| {
            ModuleError::InvalidArchive("zip does not contain module.prop at root or top-level folder".into())
        })?;
        let strip_prefix: Option<PathBuf> = prop_rel.parent().and_then(|p| {
            if p.as_os_str().is_empty() {
                None
            } else {
                Some(p.to_path_buf())
            }
        });

        let mut meta = parse_module_prop(&prop_text)?;
        let install_dir = self.root_dir.join(&meta.id);
        let seq = MODULE_ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
        let staging_dir = self
            .root_dir
            .join(format!(".staging-{}-{}-{seq}", meta.id, std::process::id()));
        if staging_dir.exists() {
            fs::remove_dir_all(&staging_dir)?;
        }
        fs::create_dir_all(&staging_dir)?;

        let extract_result: Result<(), ModuleError> = (|| {
            let mut declared_total_bytes = 0u64;
            let mut actual_total_bytes = 0u64;
            for idx in 0..archive.len() {
                let entry = archive.by_index(idx)?;
                if entry.is_symlink() {
                    return Err(ModuleError::UnsafePath(format!("symlink not permitted: {}", entry.name())));
                }
                let safe_rel = sanitize_zip_rel_path(entry.name())?;
                let rel_stripped = if let Some(prefix) = &strip_prefix {
                    match safe_rel.strip_prefix(prefix) {
                        Ok(r) => r.to_path_buf(),
                        Err(_) => continue,
                    }
                } else {
                    safe_rel
                };
                if rel_stripped.as_os_str().is_empty() {
                    continue;
                }
                let target = staging_dir.join(&rel_stripped);
                if entry.is_dir() {
                    fs::create_dir_all(&target)?;
                } else {
                    declared_total_bytes = declared_total_bytes.saturating_add(entry.size());
                    if declared_total_bytes > MAX_TOTAL_BYTES {
                        return Err(ModuleError::InvalidArchive(
                            "module archive exceeds 256 MiB uncompressed limit".into(),
                        ));
                    }
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let remaining = MAX_TOTAL_BYTES.saturating_sub(actual_total_bytes);
                    let mut out_file = fs::File::create(&target)?;
                    let copied = io::copy(&mut entry.take(remaining + 1), &mut out_file)?;
                    actual_total_bytes = actual_total_bytes.saturating_add(copied);
                    if actual_total_bytes > MAX_TOTAL_BYTES {
                        return Err(ModuleError::InvalidArchive(
                            "module archive exceeds 256 MiB uncompressed limit".into(),
                        ));
                    }
                }
            }
            Ok(())
        })();

        if let Err(err) = extract_result {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        if let Err(err) = swap_staged_dir(&staging_dir, &install_dir, &meta.id) {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        let (overlay_paths, system_props) = scan_installed_dir(&install_dir, &mut meta)?;
        let installed = InstalledModule {
            meta,
            source: ModuleSource::ZipImport,
            install_dir,
            installed_at: Utc::now(),
            overlay_paths,
            system_props,
        };
        self.upsert_module(installed)
    }

    pub fn import_directory(&self, src_dir: &Path) -> Result<InstalledModule, ModuleError> {
        let prop_file = src_dir.join("module.prop");
        if !prop_file.is_file() {
            return Err(ModuleError::InvalidArchive(format!(
                "missing module.prop in {}",
                src_dir.display()
            )));
        }
        let prop_text = read_capped_string(&prop_file, 1024 * 1024, "module.prop")?;
        let mut meta = parse_module_prop(&prop_text)?;
        let install_dir = self.root_dir.join(&meta.id);
        let same_dir = match (fs::canonicalize(&install_dir), fs::canonicalize(src_dir)) {
            (Ok(a), Ok(b)) => a == b,
            _ => install_dir == src_dir,
        };
        if !same_dir {
            let seq = MODULE_ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
            let staging_dir = self
                .root_dir
                .join(format!(".staging-{}-{}-{seq}", meta.id, std::process::id()));
            if staging_dir.exists() {
                fs::remove_dir_all(&staging_dir)?;
            }
            if let Err(err) = copy_dir_recursive(src_dir, &staging_dir) {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }
            if let Err(err) = swap_staged_dir(&staging_dir, &install_dir, &meta.id) {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }
        }

        let (overlay_paths, system_props) = scan_installed_dir(&install_dir, &mut meta)?;
        let installed = InstalledModule {
            meta,
            source: ModuleSource::LocalDirectory,
            install_dir,
            installed_at: Utc::now(),
            overlay_paths,
            system_props,
        };
        self.upsert_module(installed)
    }

    pub fn remove(&self, module_id: &str) -> Result<(), ModuleError> {
        validate_module_id(module_id)?;
        let mut all = self.list()?;
        let before = all.len();
        all.retain(|m| m.meta.id != module_id);
        if all.len() == before {
            return Err(ModuleError::NotFound(module_id.to_string()));
        }
        let dir = self.root_dir.join(module_id);
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        self.save(&all)?;
        Ok(())
    }

    pub fn resolve_ordered(&self, ordered_enabled_ids: &[String]) -> Result<Vec<InstalledModule>, ModuleError> {
        let all = self.list()?;
        let mut resolved = Vec::new();
        for id in ordered_enabled_ids {
            let m = all
                .iter()
                .find(|item| &item.meta.id == id)
                .ok_or_else(|| ModuleError::NotFound(id.clone()))?;
            resolved.push(m.clone());
        }
        Ok(resolved)
    }
}

pub fn detect_overlay_conflicts(ordered_modules: &[InstalledModule]) -> Vec<ModuleConflict> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for m in ordered_modules {
        for path in &m.overlay_paths {
            map.entry(path.clone()).or_default().push(m.meta.id.clone());
        }
    }
    map.into_iter()
        .filter(|(_, mods)| mods.len() > 1)
        .map(|(relative_path, module_ids)| ModuleConflict {
            relative_path,
            module_ids,
        })
        .collect()
}

pub fn compose_lowerdirs(ordered_modules: &[InstalledModule]) -> Result<Option<String>, ModuleError> {
    let mut dirs = Vec::new();
    let mut seen = BTreeSet::new();
    for m in ordered_modules {
        if m.meta.has_system_overlay {
            let dir_str = m.install_dir.to_string_lossy().into_owned();
            if dir_str.contains(':') && cfg!(unix) {
                return Err(ModuleError::UnsafePath(dir_str));
            }
            if seen.insert(dir_str.clone()) {
                dirs.push(dir_str);
            }
        }
    }
    if dirs.is_empty() {
        Ok(None)
    } else {
        Ok(Some(dirs.join(":")))
    }
}

pub fn merge_system_props(ordered_modules: &[InstalledModule]) -> BTreeMap<String, String> {
    // Earlier modules in ordered_modules have higher overlay priority, so iterate in reverse when inserting.
    let mut merged = BTreeMap::new();
    for m in ordered_modules.iter().rev() {
        for (k, v) in &m.system_props {
            merged.insert(k.clone(), v.clone());
        }
    }
    merged
}

pub fn check_arch_compatibility(ordered_modules: &[InstalledModule], arch: HostArch) -> Vec<String> {
    let expected_abis: &[&str] = match arch {
        HostArch::X86_64 => &["x86_64", "x86"],
        HostArch::Aarch64 => &["arm64-v8a", "armeabi-v7a", "armeabi"],
    };
    let mut warnings = Vec::new();
    for m in ordered_modules {
        if !m.meta.native_abis.is_empty()
            && !m.meta.native_abis.iter().any(|abi| expected_abis.contains(&abi.as_str()))
        {
            warnings.push(format!(
                "Module '{}' ships native ABIs {:?} which do not match host arch '{}' (0% emulation forbids cross-ISA binaries)",
                m.meta.id, m.meta.native_abis, arch.as_str()
            ));
        }
    }
    warnings
}

pub fn audit_module_props(ordered_modules: &[InstalledModule]) -> Result<Vec<LeakFinding>, ModuleError> {
    let merged = merge_system_props(ordered_modules);
    let mut text = String::new();
    for (k, v) in merged {
        text.push_str(&format!("{k}={v}\n"));
    }
    Ok(scan_emulator_leaks(&text)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;
    use zip::write::SimpleFileOptions;

    fn create_test_zip(path: &Path, entries: &[(&str, &str)]) {
        let f = fs::File::create(path).unwrap();
        let mut w = zip::ZipWriter::new(f);
        let opts = SimpleFileOptions::default();
        for (name, content) in entries {
            w.start_file(name, opts).unwrap();
            w.write_all(content.as_bytes()).unwrap();
        }
        w.finish().unwrap();
    }

    #[test]
    fn install_builtin_and_compose_overlay() {
        let tmp = tempdir().unwrap();
        let store = ModuleStore::open(tmp.path()).unwrap();

        let pif = store.install_builtin_template("play-integrity-fix-asl").unwrap();
        assert_eq!(pif.meta.id, "play-integrity-fix-asl");
        assert!(pif.meta.has_system_prop);

        let hosts = store.install_builtin_template("bindhosts-asl").unwrap();
        assert!(hosts.meta.has_system_overlay);
        assert!(hosts.overlay_paths.contains(&"system/etc/hosts".to_string()));

        let ordered = store
            .resolve_ordered(&["bindhosts-asl".into(), "play-integrity-fix-asl".into()])
            .unwrap();
        let lowerdirs = compose_lowerdirs(&ordered).unwrap().unwrap();
        assert!(lowerdirs.contains("bindhosts-asl"));
        let leaks = audit_module_props(&ordered).unwrap();
        assert!(leaks.is_empty());
    }

    #[test]
    fn import_zip_nested_root_and_reject_zipslip() {
        let tmp = tempdir().unwrap();
        let store = ModuleStore::open(tmp.path()).unwrap();

        let good_zip = tmp.path().join("good.zip");
        create_test_zip(
            &good_zip,
            &[
                ("MyMod/module.prop", "id=my_custom_mod\nname=My Custom\nversion=v1.2\nversionCode=12\nauthor=Dev\ndescription=Test mod\n"),
                ("MyMod/system/etc/hosts", "127.0.0.1 localhost\n"),
                ("MyMod/system.prop", "ro.custom.tweak=1\n"),
            ],
        );

        let mod_installed = store.import_zip(&good_zip).unwrap();
        assert_eq!(mod_installed.meta.id, "my_custom_mod");
        assert!(mod_installed.meta.has_system_overlay);
        assert_eq!(mod_installed.system_props.get("ro.custom.tweak").unwrap(), "1");

        // Conflict test with bindhosts-asl on system/etc/hosts
        let hosts = store.install_builtin_template("bindhosts-asl").unwrap();
        let conflicts = detect_overlay_conflicts(&[mod_installed, hosts]);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].relative_path, "system/etc/hosts");

        // ZipSlip rejection
        let evil_zip = tmp.path().join("evil.zip");
        create_test_zip(
            &evil_zip,
            &[
                ("module.prop", "id=evil\nname=Evil\n"),
                ("../escape.txt", "pwn"),
            ],
        );
        let err = store.import_zip(&evil_zip).unwrap_err();
        assert!(matches!(err, ModuleError::UnsafePath(_)));

        // Re-importing already-installed module via relative path must not delete its own files
        let prev_cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(tmp.path().join("modules")).unwrap();
        let reimported = store.import_directory(Path::new("bindhosts-asl"));
        std::env::set_current_dir(prev_cwd).unwrap();
        let reimported = reimported.unwrap();
        assert_eq!(reimported.meta.id, "bindhosts-asl");
        assert!(reimported.install_dir.join("system/etc/hosts").is_file());

        // UTF-8 BOM in module.prop + product/ overlay + native ABI warning
        let bom_zip = tmp.path().join("bom_zygisk.zip");
        create_test_zip(
            &bom_zip,
            &[
                ("module.prop", "\u{FEFF}id=bom_mod\nname=BOM Mod\nversion=v1\n"),
                ("product/etc/sysconfig/custom.xml", "<config/>\n"),
                ("zygisk/arm64-v8a.so", "ELF"),
            ],
        );
        let bom_mod = store.import_zip(&bom_zip).unwrap();
        assert_eq!(bom_mod.meta.id, "bom_mod");
        assert!(bom_mod.overlay_paths.contains(&"product/etc/sysconfig/custom.xml".to_string()));
        assert_eq!(bom_mod.meta.native_abis, vec!["arm64-v8a".to_string()]);
        assert!(!check_arch_compatibility(std::slice::from_ref(&bom_mod), HostArch::X86_64).is_empty());
        assert!(check_arch_compatibility(&[bom_mod], HostArch::Aarch64).is_empty());

        // Atomic ZIP overwrite: failing ZIP must not destroy existing installed module
        let bad_overwrite = tmp.path().join("bad_overwrite.zip");
        create_test_zip(
            &bad_overwrite,
            &[
                ("module.prop", "id=bom_mod\nname=BOM Mod Bad\n"),
                ("../pwn", "bad"),
            ],
        );
        assert!(store.import_zip(&bad_overwrite).is_err());
        let preserved = store.list().unwrap().into_iter().find(|m| m.meta.id == "bom_mod").unwrap();
        assert!(preserved.install_dir.join("product/etc/sysconfig/custom.xml").is_file());

        // Oversized module.prop (>1 MiB) must be rejected cleanly without OOM
        let huge_prop_zip = tmp.path().join("huge_prop.zip");
        let huge_desc = "A".repeat(1_200_000);
        let huge_prop = format!("id=huge_mod\nname=Huge\ndescription={huge_desc}\n");
        create_test_zip(&huge_prop_zip, &[("module.prop", &huge_prop)]);
        assert!(matches!(
            store.import_zip(&huge_prop_zip),
            Err(ModuleError::InvalidArchive(_))
        ));

        // Root module.prop (depth 1) must win over nested example/module.prop (depth 2) appearing earlier
        let nested_first_zip = tmp.path().join("nested_first.zip");
        create_test_zip(
            &nested_first_zip,
            &[
                ("example/module.prop", "id=wrong_example\nname=Wrong\n"),
                ("module.prop", "id=real_root_mod\nname=Real Root\n"),
                ("system/etc/custom.conf", "ok=1\n"),
            ],
        );
        let real_root = store.import_zip(&nested_first_zip).unwrap();
        assert_eq!(real_root.meta.id, "real_root_mod");
        assert!(real_root.overlay_paths.contains(&"system/etc/custom.conf".to_string()));

        // Multi-entry >256 MiB deflate ZIP bomb must be stopped cleanly and staging cleaned up
        let seed_zip = tmp.path().join("seed_64m.zip");
        {
            let f = fs::File::create(&seed_zip).unwrap();
            let mut w = zip::ZipWriter::new(f);
            let opts = SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .compression_level(Some(1));
            w.start_file("blob.bin", opts).unwrap();
            let zeros = vec![0u8; 64 * 1024 * 1024];
            w.write_all(&zeros).unwrap();
            w.finish().unwrap();
        }
        let bomb_zip = tmp.path().join("bomb.zip");
        {
            let mut seed_arch = ZipArchive::new(fs::File::open(&seed_zip).unwrap()).unwrap();
            let f = fs::File::create(&bomb_zip).unwrap();
            let mut w = zip::ZipWriter::new(f);
            let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            w.start_file("module.prop", opts).unwrap();
            w.write_all(b"id=bomb_mod\nname=Bomb\n").unwrap();
            for i in 0..5 {
                let entry = seed_arch.by_index(0).unwrap();
                w.raw_copy_file_rename(entry, format!("system/blob_{i}.bin")).unwrap();
            }
            w.finish().unwrap();
        }
        assert!(matches!(
            store.import_zip(&bomb_zip),
            Err(ModuleError::InvalidArchive(_))
        ));
        assert!(store.list().unwrap().iter().all(|m| m.meta.id != "bomb_mod"));

        // Forged-header >256 MiB ZIP bomb (declared size patched to 10 bytes) must still be rejected by actual_total_bytes
        let forged_bomb_zip = tmp.path().join("forged_bomb.zip");
        {
            let mut raw = Vec::new();
            {
                let cursor = std::io::Cursor::new(&mut raw);
                let mut w = zip::ZipWriter::new(cursor);
                let opts = SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated)
                    .compression_level(Some(1));
                w.start_file("module.prop", opts).unwrap();
                w.write_all(b"id=forged_bomb_mod\nname=Forged\n").unwrap();
                w.start_file("system/payload.bin", opts).unwrap();
                let chunk = vec![0u8; 1024 * 1024];
                for _ in 0..257 {
                    w.write_all(&chunk).unwrap();
                }
                w.finish().unwrap();
            }
            let target_sz = (257u32 * 1024 * 1024).to_le_bytes();
            let forged_sz = 10u32.to_le_bytes();
            let mut patched = 0usize;
            for i in 0..raw.len().saturating_sub(30) {
                if &raw[i..i + 4] == b"PK\x03\x04" && raw[i + 22..i + 26] == target_sz {
                    raw[i + 22..i + 26].copy_from_slice(&forged_sz);
                    patched += 1;
                } else if &raw[i..i + 4] == b"PK\x01\x02" && raw[i + 24..i + 28] == target_sz {
                    raw[i + 24..i + 28].copy_from_slice(&forged_sz);
                    patched += 1;
                }
            }
            assert!(patched >= 2, "expected local and central headers patched, got {patched}");
            fs::write(&forged_bomb_zip, &raw).unwrap();
        }
        {
            let mut arch = ZipArchive::new(fs::File::open(&forged_bomb_zip).unwrap()).unwrap();
            assert_eq!(arch.by_name("system/payload.bin").unwrap().size(), 10);
        }
        assert!(matches!(
            store.import_zip(&forged_bomb_zip),
            Err(ModuleError::InvalidArchive(_))
        ));
        assert!(store.list().unwrap().iter().all(|m| m.meta.id != "forged_bomb_mod"));
    }
}
