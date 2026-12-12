use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};

use asl_adb_shizuku::{
    authorize_shizuku_package, deny_root_package, grant_root_package, probe_host_adb,
    revoke_root_package, revoke_shizuku_package, undeny_root_package, AdbProbeResult,
};
use asl_core::{
    GraphicsBackend, HostArch, InstanceConfig, InstanceState, Orientation, RootMode, ShizukuMode,
    SuPolicy,
};
use asl_ffi::{HostProbe, LeakFinding, SensorSample};
use asl_modules::{InstalledModule, ModuleCatalogTemplate, ModuleConflict};
use asl_runtime::{AslEngine, PreparedRuntime};
use asl_spoof::{BatteryStatus, DeviceCategory, SpoofProfile};
use eframe::egui::{
    self, Align, Color32, FontId, Layout, Margin, Pos2, Rect, RichText, Rounding, Sense, Stroke,
    UiBuilder, Vec2,
};

use crate::paint::{
    paint_app_squircle, paint_meter_bar, paint_nav_icon, paint_phone_status_icons,
    paint_phone_wallpaper, paint_pill_badge, paint_radial_glow, paint_toolbar_icon,
    rounded_rect_diagonal_gradient, rounded_rect_gradient, with_alpha, AppIconKind, NavIconKind,
    ToolbarIconKind, ACCENT_BLUE, ACCENT_BLUE_DEEP, ACCENT_CYAN, ACCENT_INDIGO, BG_CARD,
    BG_CARD_ALT, BG_CHROME, BG_INPUT, BG_OBSIDIAN, BORDER_GLASS, BORDER_HIGHLIGHT, STATUS_AMBER, STATUS_GREEN, STATUS_RED, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavTab {
    Player,
    Instances,
    Spoofer,
    Modules,
    Control,
    KernelLogs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhoneScreenApp {
    Home,
    DeviceInfoHw,
    RootManager,
    ShizukuApp,
    Terminal,
    Sensors,
    ApkInstaller,
}

pub fn configure_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_OBSIDIAN;
    visuals.window_fill = BG_CARD;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.faint_bg_color = BG_CARD_ALT;
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_GLASS);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = BG_CARD_ALT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_GLASS);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_SECONDARY);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(31, 44, 68);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER_HIGHLIGHT);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.2_f32, Color32::WHITE);
    visuals.widgets.active.bg_fill = ACCENT_BLUE_DEEP;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_CYAN);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5_f32, Color32::WHITE);
    visuals.selection.bg_fill = with_alpha(ACCENT_BLUE, 110);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_CYAN);
    visuals.window_rounding = Rounding::same(14.0);
    visuals.widgets.noninteractive.rounding = Rounding::same(9.0);
    visuals.widgets.inactive.rounding = Rounding::same(8.0);
    visuals.widgets.hovered.rounding = Rounding::same(8.0);
    visuals.widgets.active.rounding = Rounding::same(8.0);
    ctx.set_visuals(visuals);

    ctx.style_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 7.0);
        style.spacing.button_padding = Vec2::new(11.0, 6.0);
        style.spacing.scroll = egui::style::ScrollStyle {
            floating: true,
            bar_width: 6.0,
            handle_min_length: 28.0,
            ..Default::default()
        };
    });
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct PlayerLayoutRects {
    pub stage: Rect,
    pub toolbar: Rect,
    pub toolbar_frame: Rect,
    pub telemetry: Rect,
    pub telemetry_frame: Rect,
    pub bezel: Rect,
    pub phone_screen: Rect,
    pub phone_nav: Rect,
}

enum BgEvent {
    AdbProbe(AdbProbeResult),
    Status {
        ok: bool,
        msg: String,
        refresh: bool,
    },
}

fn allocate_unique_custom_profile_id(
    instances: &[InstanceConfig],
    inst_id: &str,
) -> String {
    let base_id = format!("custom-{inst_id}");
    if !instances
        .iter()
        .any(|other| other.id != inst_id && other.spoof_profile_id == base_id)
    {
        return base_id;
    }
    let mut idx = 2usize;
    loop {
        let cand = format!("{base_id}-{idx}");
        if !instances
            .iter()
            .any(|other| other.id != inst_id && other.spoof_profile_id == cand)
        {
            return cand;
        }
        idx += 1;
    }
}

pub struct AslDesktopApp {
    engine: AslEngine,
    pub tab: NavTab,
    pub phone_app: PhoneScreenApp,
    host_probe: HostProbe,
    adb_probe: AdbProbeResult,
    pub instances: Vec<InstanceConfig>,
    selected_instance_id: String,
    pub profiles: Vec<SpoofProfile>,
    pub spoof_draft: Option<SpoofProfile>,
    spoof_preview_props: String,
    spoof_preview_cpuinfo: String,
    spoof_preview_meminfo: String,
    pub spoof_leaks: Vec<LeakFinding>,
    modules: Vec<InstalledModule>,
    catalog: Vec<ModuleCatalogTemplate>,
    conflicts: Vec<ModuleConflict>,
    pub prepared: Option<PreparedRuntime>,
    logs_text: String,

    // Interactive state & inputs
    status_banner: (bool, String),
    new_inst_id: String,
    new_inst_name: String,
    new_inst_preset: String,
    new_inst_arch: HostArch,
    clone_new_id: String,
    clone_new_name: String,
    custom_profile_id: String,
    custom_profile_name: String,
    extra_prop_key: String,
    extra_prop_val: String,
    import_zip_path: String,
    import_dir_path: String,
    apk_install_path: String,
    root_pkg_input: String,
    deny_pkg_input: String,
    shizuku_pkg_input: String,

    // Player HUD state
    tick_ms: u64,
    volume_level: u8,
    pub sensor_sample: SensorSample,
    pub show_gps_popup: bool,
    terminal_view_idx: usize,
    bg_tx: Sender<BgEvent>,
    bg_rx: Receiver<BgEvent>,
    bg_busy: Option<String>,
    drag_inst_draft: Option<InstanceConfig>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) last_player_rects: Option<PlayerLayoutRects>,
}

impl AslDesktopApp {
    pub fn new(engine: AslEngine) -> Self {
        let host_probe = engine.probe_host().unwrap_or(HostProbe {
            is_linux: false,
            user_namespaces_ok: false,
            pid_mount_net_ns_ok: false,
            binderfs_available: false,
            legacy_binder_available: false,
            ashmem_available: false,
            memfd_available: false,
            cgroup_v2_available: false,
            dri_render_available: false,
            wayland_socket_available: false,
            euid: -1,
            host_arch: "x86_64".into(),
            kernel_release: "unknown".into(),
            wayland_display: String::new(),
            dri_render_node: String::new(),
            summary: "Host probe unavailable".into(),
        });
        let adb_probe = AdbProbeResult {
            binary_found: false,
            version_line: "Checking host adb...".into(),
            devices_output: String::new(),
        };
        let default_arch = HostArch::from_str_loose(&host_probe.host_arch).unwrap_or(HostArch::X86_64);
        let (bg_tx, bg_rx) = mpsc::channel();

        let mut app = Self {
            engine,
            tab: NavTab::Player,
            phone_app: PhoneScreenApp::Home,
            host_probe,
            adb_probe,
            instances: Vec::new(),
            selected_instance_id: String::new(),
            profiles: Vec::new(),
            spoof_draft: None,
            spoof_preview_props: String::new(),
            spoof_preview_cpuinfo: String::new(),
            spoof_preview_meminfo: String::new(),
            spoof_leaks: Vec::new(),
            modules: Vec::new(),
            catalog: Vec::new(),
            conflicts: Vec::new(),
            prepared: None,
            logs_text: String::new(),
            status_banner: (true, "ASL Zero-Emulation Runtime ready.".into()),
            new_inst_id: "pixel-gaming".into(),
            new_inst_name: "Pixel 9 Pro Gaming".into(),
            new_inst_preset: "google-pixel-9-pro".into(),
            new_inst_arch: default_arch,
            clone_new_id: "s24-clone".into(),
            clone_new_name: "S24 Ultra Clone".into(),
            custom_profile_id: "custom-stealth-1".into(),
            custom_profile_name: "Custom Stealth Device".into(),
            extra_prop_key: String::new(),
            extra_prop_val: String::new(),
            import_zip_path: String::new(),
            import_dir_path: String::new(),
            apk_install_path: String::new(),
            root_pkg_input: "com.example.tool".into(),
            deny_pkg_input: "com.example.bank".into(),
            shizuku_pkg_input: "com.example.shizukuapp".into(),
            tick_ms: 1000,
            volume_level: 65,
            sensor_sample: SensorSample::default(),
            show_gps_popup: false,
            terminal_view_idx: 0,
            bg_tx,
            bg_rx,
            bg_busy: None,
            drag_inst_draft: None,
            last_player_rects: None,
        };
        app.refresh_all();
        app.spawn_adb_probe(None);
        app
    }

    pub fn set_startup_warning(&mut self, msg: String) {
        self.set_err(msg);
    }

    fn poll_bg_events(&mut self) {
        while let Ok(ev) = self.bg_rx.try_recv() {
            match ev {
                BgEvent::AdbProbe(probe) => {
                    self.adb_probe = probe;
                }
                BgEvent::Status { ok, msg, refresh } => {
                    self.bg_busy = None;
                    if refresh {
                        self.refresh_all();
                    }
                    if ok {
                        self.set_ok(msg);
                    } else {
                        self.set_err(msg);
                    }
                }
            }
        }
    }

    fn spawn_adb_probe(&self, ctx: Option<egui::Context>) {
        let tx = self.bg_tx.clone();
        std::thread::spawn(move || {
            let probe = probe_host_adb();
            let _ = tx.send(BgEvent::AdbProbe(probe));
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    fn spawn_bg_task(
        &mut self,
        ctx: egui::Context,
        busy_label: &str,
        work: impl FnOnce(AslEngine) -> Result<(String, bool), String> + Send + 'static,
    ) {
        if self.bg_busy.is_some() {
            self.set_err("Another host ADB task is still running; please wait.");
            return;
        }
        self.bg_busy = Some(busy_label.to_string());
        self.set_ok(busy_label);
        let data_root = self.engine.data_root().to_path_buf();
        let tx = self.bg_tx.clone();
        std::thread::spawn(move || {
            let res = match AslEngine::open(&data_root) {
                Ok(eng) => work(eng),
                Err(e) => Err(e.to_string()),
            };
            let ev = match res {
                Ok((msg, refresh)) => BgEvent::Status {
                    ok: true,
                    msg,
                    refresh,
                },
                Err(msg) => BgEvent::Status {
                    ok: false,
                    msg,
                    refresh: true,
                },
            };
            let _ = tx.send(ev);
            ctx.request_repaint();
        });
    }

    pub fn refresh_all(&mut self) {
        match self.engine.list_instances() {
            Ok(list) => self.instances = list,
            Err(e) => {
                self.instances.clear();
                self.set_err(format!("Failed to load instances.json: {e}"));
            }
        }
        if self.selected_instance_id.is_empty()
            || !self.instances.iter().any(|i| i.id == self.selected_instance_id)
        {
            self.selected_instance_id = self
                .instances
                .first()
                .map(|i| i.id.clone())
                .unwrap_or_default();
        }
        match self.engine.list_spoof_profiles() {
            Ok(profs) => self.profiles = profs,
            Err(e) => {
                self.profiles = asl_spoof::builtin_presets();
                self.set_err(format!("Failed to load custom spoof profiles: {e}"));
            }
        }
        if !self.profiles.iter().any(|p| p.id == self.new_inst_preset) {
            self.new_inst_preset = self
                .profiles
                .first()
                .map(|p| p.id.clone())
                .unwrap_or_else(|| "samsung-s24-ultra".into());
        }
        match self.engine.list_modules() {
            Ok(mods) => self.modules = mods,
            Err(e) => {
                self.modules.clear();
                self.set_err(format!("Failed to load module registry: {e}"));
            }
        }
        self.catalog = self.engine.catalog_modules();
        self.sync_selected_instance_views();
    }

    pub fn sync_selected_instance_views(&mut self) {
        let Some(inst) = self.current_instance().cloned() else {
            self.spoof_draft = self.profiles.first().cloned();
            self.prepared = None;
            self.conflicts.clear();
            self.logs_text.clear();
            return;
        };

        if let Ok(p) = self.engine.get_spoof_profile(&inst.spoof_profile_id) {
            self.spoof_draft = Some(p);
        }
        self.refresh_spoof_preview();
        self.conflicts = self
            .engine
            .check_instance_module_conflicts(&inst.id)
            .unwrap_or_default();
        self.prepared = self.engine.prepare_runtime(&inst.id).ok();
        self.logs_text = self.engine.read_instance_logs(&inst.id).unwrap_or_default();
        if let Ok(s) = self.engine.step_instance_sensors(&inst.id, self.tick_ms, false) {
            self.sensor_sample = s;
        }
    }

    fn refresh_spoof_preview(&mut self) {
        let Some((arch, cores, memory_mb)) = self
            .current_instance()
            .map(|inst| (inst.arch, inst.cpu_cores, inst.memory_mb))
        else {
            return;
        };
        let Some(draft) = &self.spoof_draft else {
            return;
        };
        self.spoof_preview_props = draft.render_props(arch);
        self.spoof_preview_cpuinfo = draft
            .render_cpuinfo(arch, cores)
            .unwrap_or_else(|e| format!("cpuinfo error: {e}"));
        self.spoof_preview_meminfo = draft
            .render_meminfo(memory_mb)
            .unwrap_or_else(|e| format!("meminfo error: {e}"));
        self.spoof_leaks = draft.audit_leaks(arch).unwrap_or_default();
    }

    pub fn current_instance(&self) -> Option<&InstanceConfig> {
        self.instances.iter().find(|i| i.id == self.selected_instance_id)
    }

    fn active_instance_profile(&self) -> Option<SpoofProfile> {
        let inst = self.current_instance()?;
        self.profiles
            .iter()
            .find(|p| p.id == inst.spoof_profile_id)
            .cloned()
            .or_else(|| self.engine.get_spoof_profile(&inst.spoof_profile_id).ok())
    }

    fn set_ok(&mut self, msg: impl Into<String>) {
        self.status_banner = (true, msg.into());
    }

    fn set_err(&mut self, msg: impl Into<String>) {
        self.status_banner = (false, msg.into());
    }

    pub fn randomize_draft_and_apply(&mut self, inst: &InstanceConfig) {
        if let Some(mut draft) = self.spoof_draft.clone() {
            let shared_with_other = self
                .instances
                .iter()
                .any(|other| other.id != inst.id && other.spoof_profile_id == draft.id);
            if draft.is_preset || shared_with_other {
                let unique_id = allocate_unique_custom_profile_id(&self.instances, &inst.id);
                draft = draft.to_custom(unique_id, format!("{} ({})", draft.name, inst.name));
            }
            if let Err(e) = draft.randomize_identifiers(self.tick_ms) {
                self.set_err(e.to_string());
                return;
            }
            let _ = draft.recompute_fingerprint();
            self.spoof_draft = Some(draft.clone());
            self.refresh_spoof_preview();
            match self.engine.save_custom_spoof_profile(draft) {
                Ok(saved) => {
                    if let Err(e) = self.engine.apply_spoof_to_instance(&inst.id, &saved.id, false) {
                        self.set_err(e.to_string());
                    } else {
                        self.refresh_all();
                        self.set_ok(format!(
                            "Randomized IDs -> IMEI1 {}, MAC {}",
                            saved.radio.imei1, saved.radio.wifi_mac
                        ));
                    }
                }
                Err(e) => self.set_err(e.to_string()),
            }
        } else {
            match self.engine.randomize_instance_spoof_ids(&inst.id, self.tick_ms) {
                Ok((_, p)) => {
                    self.refresh_all();
                    self.set_ok(format!(
                        "Randomized IDs -> IMEI1 {}, MAC {}",
                        p.radio.imei1, p.radio.wifi_mac
                    ));
                }
                Err(e) => self.set_err(e.to_string()),
            }
        }
    }

    pub fn select_instance(&mut self, id: &str) {
        self.selected_instance_id = id.to_string();
        self.sync_selected_instance_views();
    }

    pub fn step_sensors_now(&mut self, shake: bool) {
        let Some(inst_id) = self.current_instance().map(|i| i.id.clone()) else {
            return;
        };
        self.tick_ms = self.tick_ms.saturating_add(500);
        match self.engine.step_instance_sensors(&inst_id, self.tick_ms, shake) {
            Ok(sample) => {
                self.sensor_sample = sample;
                if shake {
                    self.set_ok(format!(
                        "Shake impulse injected! Gyro=({:.2}, {:.2}, {:.2}) rad/s",
                        sample.gyro_x, sample.gyro_y, sample.gyro_z
                    ));
                }
            }
            Err(e) => self.set_err(e.to_string()),
        }
    }

    pub fn toggle_orientation(&mut self) {
        let Some(mut inst) = self.current_instance().cloned() else {
            return;
        };
        inst.display.orientation = match inst.display.orientation {
            Orientation::Portrait => Orientation::Landscape,
            Orientation::Landscape => Orientation::Portrait,
        };
        match self.engine.update_instance(inst) {
            Ok(updated) => {
                self.refresh_all();
                self.set_ok(format!("Display rotated to {:?}", updated.display.orientation));
            }
            Err(e) => self.set_err(e.to_string()),
        }
    }

    fn run_start_instance(&mut self) {
        let Some(id) = self.current_instance().map(|i| i.id.clone()) else {
            return;
        };
        match self.engine.start_instance(&id) {
            Ok(res) => {
                self.refresh_all();
                self.set_ok(format!("Started '{id}' (PID {}): {}", res.child_pid, res.message));
            }
            Err(e) => {
                self.refresh_all();
                self.set_err(format!("Native launch check: {e}"));
            }
        }
    }

    fn run_preflight(&mut self) {
        let Some(id) = self.current_instance().map(|i| i.id.clone()) else {
            return;
        };
        match self.engine.preflight_instance(&id) {
            Ok(res) => {
                self.refresh_all();
                self.set_ok(format!("Preflight OK: {}", res.message));
            }
            Err(e) => {
                self.refresh_all();
                self.set_err(format!("Preflight: {e}"));
            }
        }
    }

    fn run_stop_instance(&mut self) {
        let Some(id) = self.current_instance().map(|i| i.id.clone()) else {
            return;
        };
        match self.engine.stop_instance(&id) {
            Ok(_) => {
                self.refresh_all();
                self.set_ok(format!("Stopped '{id}'"));
            }
            Err(e) => self.set_err(e.to_string()),
        }
    }

    fn draw_top_bar(&mut self, ctx: &egui::Context) {
        let screen_w = ctx.screen_rect().width();
        let wide = screen_w >= 1320.0;
        let medium = screen_w >= 1180.0;

        egui::TopBottomPanel::top("asl_top_bar")
            .exact_height(58.0)
            .frame(
                egui::Frame::none()
                    .fill(BG_CHROME)
                    .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
                    .inner_margin(Margin::symmetric(14.0, 9.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    // Custom gradient ASL emblem
                    let (logo_rect, _) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
                    rounded_rect_diagonal_gradient(
                        ui.painter(),
                        logo_rect,
                        9.0,
                        ACCENT_BLUE_DEEP,
                        ACCENT_CYAN,
                    );
                    ui.painter().rect_stroke(
                        logo_rect,
                        9.0,
                        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 70)),
                    );
                    ui.painter().text(
                        logo_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "ASL",
                        FontId::proportional(11.5),
                        Color32::WHITE,
                    );

                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(
                            RichText::new(if medium {
                                "Android Subsystem for Linux"
                            } else {
                                "ASL Studio"
                            })
                            .strong()
                            .size(13.5)
                            .color(TEXT_PRIMARY),
                        );
                        if wide {
                            ui.label(
                                RichText::new("0% EMULATION  •  NAMESPACES + BINDERFS + WAYLAND")
                                    .size(9.5)
                                    .color(ACCENT_CYAN),
                            );
                        }
                    });

                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(4.0);

                    if wide {
                        ui.label(RichText::new("Instance").color(TEXT_MUTED).size(11.5));
                    }
                    let current_label = self
                        .current_instance()
                        .map(|i| format!("{} ({})", i.name, i.arch.as_str()))
                        .unwrap_or_else(|| "None".into());
                    let mut newly_selected: Option<String> = None;
                    egui::ComboBox::from_id_salt("top_inst_select")
                        .selected_text(current_label)
                        .width(if wide { 205.0 } else { 155.0 })
                        .show_ui(ui, |ui| {
                            for inst in &self.instances {
                                if ui
                                    .selectable_label(
                                        inst.id == self.selected_instance_id,
                                        format!("{} [{}]", inst.name, inst.id),
                                    )
                                    .clicked()
                                {
                                    newly_selected = Some(inst.id.clone());
                                }
                            }
                        });
                    if let Some(id) = newly_selected {
                        self.select_instance(&id);
                    }

                    if let Some(inst) = self.current_instance().cloned() {
                        ui.add_space(4.0);
                        let (state_col, state_txt) = match inst.state {
                            InstanceState::Running => (STATUS_GREEN, "RUNNING"),
                            InstanceState::Starting => (STATUS_AMBER, "BOOTING"),
                            InstanceState::Stopping => (STATUS_AMBER, "STOPPING"),
                            InstanceState::Error => (STATUS_RED, "KERNEL GUARD"),
                            InstanceState::Stopped => (ACCENT_BLUE, "READY"),
                        };
                        paint_pill_badge(ui, state_txt, state_col, true);
                        if wide {
                            paint_pill_badge(
                                ui,
                                &format!("{}C · {}GB", inst.cpu_cores, inst.memory_mb / 1024),
                                TEXT_MUTED,
                                false,
                            );
                        }
                        if screen_w >= 1040.0 {
                            if inst.adb.enabled {
                                paint_pill_badge(ui, &format!("ADB :{}", inst.adb.port), ACCENT_BLUE, false);
                            }
                            if inst.root.enabled {
                                paint_pill_badge(ui, "ROOT", STATUS_GREEN, false);
                            }
                            if inst.shizuku.enabled {
                                paint_pill_badge(
                                    ui,
                                    if wide { "SHIZUKU" } else { "SHZ" },
                                    ACCENT_CYAN,
                                    false,
                                );
                            }
                        }
                        if self.bg_busy.is_some() {
                            paint_pill_badge(ui, "ADB BUSY", STATUS_AMBER, true);
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(RichText::new("Refresh").size(12.0).color(TEXT_SECONDARY))
                                    .fill(BG_CARD)
                                    .stroke(Stroke::new(1.0_f32, BORDER_GLASS)),
                            )
                            .clicked()
                        {
                            self.host_probe = self.engine.probe_host().unwrap_or(self.host_probe.clone());
                            let _ = self.engine.reconcile_stale_instances();
                            self.spawn_adb_probe(Some(ctx.clone()));
                            self.refresh_all();
                            self.set_ok("Refreshed host probe & instance state.");
                        }

                        if let Some(inst) = self.current_instance() {
                            if inst.state == InstanceState::Running {
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("■ Stop Container")
                                                .strong()
                                                .size(12.0)
                                                .color(Color32::WHITE),
                                        )
                                        .fill(Color32::from_rgb(190, 35, 65))
                                        .stroke(Stroke::new(1.0_f32, with_alpha(STATUS_RED, 190))),
                                    )
                                    .clicked()
                                {
                                    self.run_stop_instance();
                                }
                            } else {
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("▶ Launch Native")
                                                .strong()
                                                .size(12.0)
                                                .color(Color32::WHITE),
                                        )
                                        .fill(Color32::from_rgb(13, 148, 106))
                                        .stroke(Stroke::new(1.0_f32, with_alpha(STATUS_GREEN, 200))),
                                    )
                                    .clicked()
                                {
                                    self.run_start_instance();
                                }
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("Preflight").size(12.0).color(TEXT_SECONDARY),
                                        )
                                        .fill(BG_CARD)
                                        .stroke(Stroke::new(1.0_f32, BORDER_GLASS)),
                                    )
                                    .clicked()
                                {
                                    self.run_preflight();
                                }
                            }
                        }
                    });
                });
            });
    }

    fn draw_nav_rail(&mut self, ctx: &egui::Context) {
        let rail_w = if ctx.screen_rect().width() >= 1240.0 {
            202.0
        } else {
            178.0
        };

        egui::SidePanel::left("asl_nav_rail")
            .exact_width(rail_w)
            .resizable(false)
            .frame(
                egui::Frame::none()
                    .fill(BG_CHROME)
                    .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
                    .inner_margin(Margin::symmetric(10.0, 12.0)),
            )
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("WORKSPACE")
                        .size(10.0)
                        .strong()
                        .color(TEXT_MUTED),
                );
                ui.add_space(4.0);

                let items = [
                    (NavTab::Player, NavIconKind::Player, "Player Viewport", "Live screen & toolbar"),
                    (NavTab::Instances, NavIconKind::Instances, "Multi-Instance", "Clone, CPU/RAM, GPU"),
                    (NavTab::Spoofer, NavIconKind::Spoofer, "Device Spoofer", "Presets + custom IDs"),
                    (NavTab::Modules, NavIconKind::Modules, "Modules", "Magisk / KSU / Zygisk"),
                    (NavTab::Control, NavIconKind::Control, "ADB / Root / Shizuku", "Services & ACLs"),
                    (NavTab::KernelLogs, NavIconKind::KernelLogs, "Kernel & Logs", "Host probe & logs"),
                ];

                for (tab, icon_kind, title, subtitle) in items {
                    let active = self.tab == tab;
                    let card_w = ui.available_width();
                    let (item_rect, resp) = ui.allocate_exact_size(
                        Vec2::new(card_w, 50.0),
                        Sense::click(),
                    );
                    let hovered = resp.hovered();

                    if active {
                        rounded_rect_diagonal_gradient(
                            ui.painter(),
                            item_rect,
                            10.0,
                            Color32::from_rgba_unmultiplied(37, 99, 235, 65),
                            Color32::from_rgba_unmultiplied(6, 182, 212, 34),
                        );
                        ui.painter().rect_stroke(
                            item_rect,
                            10.0,
                            Stroke::new(1.0_f32, with_alpha(ACCENT_BLUE, 165)),
                        );
                        let accent_bar = Rect::from_min_max(
                            Pos2::new(item_rect.left() + 2.0, item_rect.top() + 9.0),
                            Pos2::new(item_rect.left() + 5.0, item_rect.bottom() - 9.0),
                        );
                        ui.painter().rect_filled(accent_bar, 2.0, ACCENT_CYAN);
                    } else if hovered {
                        ui.painter().rect_filled(
                            item_rect,
                            10.0,
                            Color32::from_rgba_unmultiplied(30, 41, 64, 160),
                        );
                        ui.painter().rect_stroke(
                            item_rect,
                            10.0,
                            Stroke::new(1.0_f32, BORDER_GLASS),
                        );
                    }

                    // Icon chip
                    let icon_box = Rect::from_center_size(
                        Pos2::new(item_rect.left() + 24.0, item_rect.center().y),
                        Vec2::splat(28.0),
                    );
                    ui.painter().rect_filled(
                        icon_box,
                        7.5,
                        if active {
                            with_alpha(ACCENT_CYAN, 38)
                        } else {
                            Color32::from_rgb(20, 29, 46)
                        },
                    );
                    paint_nav_icon(
                        ui.painter(),
                        icon_box.center(),
                        17.0,
                        icon_kind,
                        if active { ACCENT_CYAN } else { TEXT_SECONDARY },
                    );

                    // Title & subtitle positioned deterministically inside item_rect
                    let text_left = icon_box.right() + 10.0;
                    let text_clip = ui.painter().with_clip_rect(
                        Rect::from_min_max(
                            Pos2::new(text_left, item_rect.top()),
                            Pos2::new(item_rect.right() - 6.0, item_rect.bottom()),
                        ),
                    );
                    text_clip.text(
                        Pos2::new(text_left, item_rect.top() + 16.0),
                        egui::Align2::LEFT_CENTER,
                        title,
                        FontId::proportional(12.5),
                        if active { Color32::WHITE } else { TEXT_PRIMARY },
                    );
                    text_clip.text(
                        Pos2::new(text_left, item_rect.top() + 33.5),
                        egui::Align2::LEFT_CENTER,
                        subtitle,
                        FontId::proportional(10.0),
                        if active { TEXT_SECONDARY } else { TEXT_MUTED },
                    );

                    if resp.clicked() {
                        self.tab = tab;
                    }
                    ui.add_space(4.0);
                }

                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    let ready = self.host_probe.zero_emulation_ready();
                    let accent = if ready { STATUS_GREEN } else { STATUS_AMBER };
                    let label = if ready {
                        "Linux Kernel Ready"
                    } else if self.host_probe.is_linux {
                        "Kernel Prereq Missing"
                    } else {
                        "Non-Linux Control Plane"
                    };

                    egui::Frame::none()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0_f32, with_alpha(accent, 90)))
                        .rounding(10.0)
                        .inner_margin(Margin::same(10.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                                ui.painter().circle_filled(dot_r.center(), 3.5, accent);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(label).strong().size(11.0).color(accent),
                                    )
                                    .truncate(),
                                );
                            });
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "{} • {}",
                                        self.host_probe.kernel_release, self.host_probe.host_arch
                                    ))
                                    .size(10.0)
                                    .monospace()
                                    .color(TEXT_MUTED),
                                )
                                .truncate(),
                            );
                        });
                });
            });
    }

    fn draw_status_footer(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("asl_status_footer")
            .exact_height(32.0)
            .frame(
                egui::Frame::none()
                    .fill(BG_CHROME)
                    .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
                    .inner_margin(Margin::symmetric(14.0, 5.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let busy_msg = self.bg_busy.as_deref();
                    let (ok, msg) = &self.status_banner;
                    let col = if busy_msg.is_some() {
                        STATUS_AMBER
                    } else if *ok {
                        STATUS_GREEN
                    } else {
                        STATUS_AMBER
                    };
                    let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                    ui.painter().circle_filled(dot_rect.center(), 3.5, col);
                    ui.add(
                        egui::Label::new(
                            RichText::new(busy_msg.unwrap_or(msg.as_str()))
                                .size(11.5)
                                .color(TEXT_PRIMARY),
                        )
                        .truncate(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(asl_ffi::native_version())
                                .size(10.5)
                                .monospace()
                                .color(TEXT_MUTED),
                        );
                    });
                });
            });
    }

    fn draw_player_tab(&mut self, ui: &mut egui::Ui) {
        let Some(inst) = self.current_instance().cloned() else {
            ui.centered_and_justified(|ui| {
                ui.label("Create an instance in Multi-Instance tab to begin.");
            });
            return;
        };
        let profile = self
            .active_instance_profile()
            .or_else(|| self.profiles.first().cloned());
        let active_leaks = profile
            .as_ref()
            .and_then(|p| p.audit_leaks(inst.arch).ok())
            .unwrap_or_default();

        let full_rect = ui.available_rect_before_wrap();
        let avail = full_rect.size();
        let gap = if avail.x >= 960.0 { 12.0_f32 } else { 8.0_f32 };
        let toolbar_w = if avail.x >= 1120.0 { 132.0_f32 } else { 112.0_f32 };
        let min_stage = 190.0_f32.min((avail.x - toolbar_w - gap * 2.0 - 150.0).max(120.0));
        let max_tel = (avail.x - toolbar_w - gap * 2.0 - min_stage).max(150.0);
        let telemetry_w = (avail.x * 0.28).clamp(150.0_f32.min(max_tel), max_tel.min(356.0));
        let stage_w = (avail.x - toolbar_w - telemetry_w - gap * 2.0).max(min_stage);
        let stage_h = avail.y.max(200.0);

        let stage_rect = Rect::from_min_size(full_rect.min, Vec2::new(stage_w, stage_h));
        let toolbar_rect = Rect::from_min_size(
            Pos2::new(stage_rect.right() + gap, full_rect.top()),
            Vec2::new(toolbar_w, stage_h),
        );
        let telemetry_rect = Rect::from_min_size(
            Pos2::new(toolbar_rect.right() + gap, full_rect.top()),
            Vec2::new(telemetry_w, stage_h),
        );

        let mut bezel_rect_recorded = stage_rect;
        let mut phone_screen_recorded = stage_rect;
        let mut phone_nav_recorded = stage_rect;
        let mut toolbar_frame_recorded = toolbar_rect;
        let mut telemetry_frame_recorded = telemetry_rect;

        // 1. BlueStacks-Inspired Device Stage
        ui.allocate_new_ui(
            UiBuilder::new()
                .max_rect(stage_rect)
                .layout(Layout::top_down(Align::Center)),
            |ui| {
                // Stage backdrop card + ambient lighting
                rounded_rect_gradient(
                    ui.painter(),
                    stage_rect,
                    16.0,
                    Color32::from_rgb(12, 18, 30),
                    Color32::from_rgb(8, 12, 20),
                );
                ui.painter().rect_stroke(stage_rect, 16.0, Stroke::new(1.0_f32, BORDER_GLASS));

                let stage_clip = ui.painter().with_clip_rect(stage_rect.shrink(1.0));
                paint_radial_glow(
                    &stage_clip,
                    stage_rect.center() + Vec2::new(-stage_rect.width() * 0.12, -stage_rect.height() * 0.14),
                    stage_rect.width().min(stage_rect.height()) * 0.56,
                    Color32::from_rgba_unmultiplied(37, 99, 235, 38),
                    12,
                );
                paint_radial_glow(
                    &stage_clip,
                    stage_rect.center() + Vec2::new(stage_rect.width() * 0.16, stage_rect.height() * 0.18),
                    stage_rect.width().min(stage_rect.height()) * 0.48,
                    Color32::from_rgba_unmultiplied(6, 182, 212, 30),
                    12,
                );

                // Stage micro header pill
                ui.add_space(10.0);
                let device_title = profile
                    .as_ref()
                    .map(|p| p.name.as_str())
                    .unwrap_or(inst.name.as_str());
                let (w_px, h_px) = inst.display.effective_dimensions();
                let header_pill = if stage_rect.width() >= 440.0 {
                    format!(
                        "{device_title}  •  {w_px}×{h_px} @ {}Hz  •  {}",
                        inst.display.refresh_hz,
                        inst.graphics.display_name()
                    )
                } else {
                    format!("{device_title} • {w_px}×{h_px} @ {}Hz", inst.display.refresh_hz)
                };
                ui.allocate_ui(Vec2::new((stage_rect.width() - 20.0).max(140.0), 24.0), |ui| {
                    paint_pill_badge(ui, &header_pill, ACCENT_CYAN, true);
                });
                ui.add_space(6.0);

                let aspect = (w_px as f32) / (h_px as f32).max(1.0);
                let bezel_pad = 26.0_f32;
                let max_h = (ui.available_height() - 10.0 - bezel_pad).max(120.0);
                let max_w = (stage_rect.width() - 20.0 - bezel_pad).max(120.0);
                let (mut frame_w, mut frame_h) = if max_w / max_h > aspect {
                    (max_h * aspect, max_h)
                } else {
                    (max_w, max_w / aspect)
                };
                if aspect < 1.0 {
                    frame_w = frame_w.clamp(220.0_f32.min(max_w), max_w);
                    frame_h = frame_h.clamp(320.0_f32.min(max_h), max_h);
                } else {
                    frame_w = frame_w.clamp(280.0_f32.min(max_w), max_w);
                    frame_h = frame_h.clamp(220.0_f32.min(max_h), max_h);
                }

                // Center phone vertically inside remaining stage space
                let v_pad = ((ui.available_height() - (frame_h + bezel_pad) - 8.0) * 0.45).max(0.0);
                if v_pad > 2.0 {
                    ui.add_space(v_pad);
                }

                let bezel_resp = egui::Frame::none()
                    .fill(Color32::from_rgb(5, 8, 14))
                    .stroke(Stroke::new(2.0_f32, Color32::from_rgb(56, 73, 102)))
                    .rounding(28.0)
                    .inner_margin(Margin::same(11.0))
                    .show(ui, |ui| {
                        ui.set_min_size(Vec2::new(frame_w, frame_h));
                        ui.set_max_size(Vec2::new(frame_w, frame_h));

                        let screen_rect = ui.available_rect_before_wrap();
                        phone_screen_recorded = screen_rect;
                        let profile_id = profile.as_ref().map(|p| p.id.as_str()).unwrap_or("");
                        paint_phone_wallpaper(ui.painter(), screen_rect, 19.0, profile_id);
                        ui.painter().rect_stroke(
                            screen_rect,
                            19.0,
                            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 24)),
                        );

                        // Inner bezel highlight & dynamic island / speaker
                        let cx = screen_rect.center().x;
                        let cy = screen_rect.top() - 4.5;
                        ui.painter().rect_filled(
                            Rect::from_center_size(Pos2::new(cx, cy), Vec2::new(54.0, 6.0)),
                            3.0,
                            Color32::from_rgb(24, 34, 52),
                        );
                        ui.painter().circle_filled(
                            Pos2::new(cx + 18.0, cy),
                            2.4,
                            Color32::from_rgb(12, 22, 42),
                        );
                        ui.painter().circle_filled(
                            Pos2::new(cx + 17.4, cy - 0.6),
                            0.8,
                            with_alpha(ACCENT_CYAN, 170),
                        );

                        ui.allocate_new_ui(
                            UiBuilder::new()
                                .max_rect(screen_rect.shrink2(Vec2::new(10.0, 8.0)))
                                .layout(Layout::top_down(Align::Min)),
                            |ui| {
                                // Android Status Bar
                                ui.horizontal(|ui| {
                                    let carrier = profile
                                        .as_ref()
                                        .map(|p| p.radio.carrier_name.as_str())
                                        .unwrap_or("5G");
                                    let bat = profile.as_ref().map(|p| p.battery.level).unwrap_or(86);
                                    let charging = profile
                                        .as_ref()
                                        .map(|p| p.battery.status == BatteryStatus::Charging)
                                        .unwrap_or(false);

                                    ui.label(
                                        RichText::new(format!("16:20  {carrier}"))
                                            .size(10.5)
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let (icon_slot, _) =
                                            ui.allocate_exact_size(Vec2::new(40.0, 14.0), Sense::hover());
                                        paint_phone_status_icons(
                                            ui.painter(),
                                            Pos2::new(icon_slot.right(), icon_slot.center().y),
                                            bat,
                                            charging,
                                        );
                                        ui.label(
                                            RichText::new(format!("{bat}%"))
                                                .size(10.0)
                                                .monospace()
                                                .color(STATUS_GREEN),
                                        );
                                        if inst.shizuku.enabled {
                                            ui.label(
                                                RichText::new("SHZ")
                                                    .size(9.5)
                                                    .strong()
                                                    .color(ACCENT_CYAN),
                                            );
                                        }
                                        if inst.root.enabled {
                                            ui.label(
                                                RichText::new("#SU")
                                                    .size(9.5)
                                                    .strong()
                                                    .color(STATUS_GREEN),
                                            );
                                        }
                                    });
                                });

                                ui.add_space(4.0);

                                if !self.host_probe.is_linux {
                                    let compact_banner = screen_rect.height() < 235.0;
                                    egui::Frame::none()
                                        .fill(Color32::from_rgba_unmultiplied(245, 158, 11, 22))
                                        .stroke(Stroke::new(1.0_f32, with_alpha(STATUS_AMBER, 130)))
                                        .rounding(8.0)
                                        .inner_margin(Margin::symmetric(8.0, if compact_banner { 3.0 } else { 5.0 }))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(if compact_banner {
                                                        "Preview mode (Windows) • Wayland DMA-BUF runs on Linux"
                                                    } else {
                                                        "Surface preview mode (Windows host) • Wayland DMA-BUF binds natively on Linux"
                                                    })
                                                    .size(if compact_banner { 9.2 } else { 9.8 })
                                                    .color(Color32::from_rgb(252, 211, 77)),
                                                )
                                                .truncate(),
                                            );
                                        });
                                    ui.add_space(if compact_banner { 3.0 } else { 5.0 });
                                }

                                let nav_h = 30.0_f32;
                                let content_h = (ui.available_height() - nav_h).max(40.0);
                                let landscape_mode = screen_rect.width() > screen_rect.height() * 1.15;

                                ui.allocate_ui(Vec2::new(ui.available_width(), content_h), |ui| {
                                    egui::ScrollArea::vertical()
                                        .id_salt("phone_screen_scroll")
                                        .show(ui, |ui| match self.phone_app {
                                            PhoneScreenApp::Home => {
                                                self.draw_android_home(
                                                    ui,
                                                    &inst,
                                                    profile.as_ref(),
                                                    &active_leaks,
                                                    landscape_mode,
                                                );
                                            }
                                            PhoneScreenApp::DeviceInfoHw => {
                                                let active_app = self.phone_app;
                                                let mut next_app = active_app;
                                                android_app_shell(ui, &mut next_app, "Device Info HW", |ui| {
                                                    self.draw_android_device_info(
                                                        ui,
                                                        &inst,
                                                        profile.as_ref(),
                                                        &active_leaks,
                                                    );
                                                });
                                                self.phone_app = next_app;
                                            }
                                            PhoneScreenApp::RootManager => {
                                                let mut next_app = self.phone_app;
                                                android_app_shell(ui, &mut next_app, "Root Manager", |ui| {
                                                    self.draw_android_root_app(ui, &inst);
                                                });
                                                self.phone_app = next_app;
                                            }
                                            PhoneScreenApp::ShizukuApp => {
                                                let mut next_app = self.phone_app;
                                                android_app_shell(ui, &mut next_app, "Shizuku Bridge", |ui| {
                                                    self.draw_android_shizuku_app(ui, &inst);
                                                });
                                                self.phone_app = next_app;
                                            }
                                            PhoneScreenApp::Terminal => {
                                                let mut next_app = self.phone_app;
                                                let mut go_home = false;
                                                android_app_shell_frame(ui, "Native Shell", &mut go_home, |ui| {
                                                    self.draw_android_terminal(
                                                        ui,
                                                        &inst,
                                                        profile.as_ref(),
                                                    );
                                                });
                                                if go_home {
                                                    next_app = PhoneScreenApp::Home;
                                                }
                                                self.phone_app = next_app;
                                            }
                                            PhoneScreenApp::Sensors => {
                                                let mut go_home = false;
                                                android_app_shell_frame(ui, "Hardware Sensors", &mut go_home, |ui| {
                                                    self.draw_android_sensors_app(ui);
                                                });
                                                if go_home {
                                                    self.phone_app = PhoneScreenApp::Home;
                                                }
                                            }
                                            PhoneScreenApp::ApkInstaller => {
                                                let mut go_home = false;
                                                android_app_shell_frame(ui, "APK Installer", &mut go_home, |ui| {
                                                    self.draw_android_apk_app(ui, &inst);
                                                });
                                                if go_home {
                                                    self.phone_app = PhoneScreenApp::Home;
                                                }
                                            }
                                        });
                                });

                                // Bottom Android Navigation Pill
                                ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
                                    let nav_frame = egui::Frame::none()
                                        .fill(Color32::from_rgba_unmultiplied(10, 15, 26, 205))
                                        .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
                                        .rounding(99.0)
                                        .inner_margin(Margin::symmetric(10.0, 3.0))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 12.0;
                                                if ui
                                                    .add(
                                                        egui::Button::new(RichText::new("◀ Back").size(10.5))
                                                            .frame(false),
                                                    )
                                                    .clicked()
                                                {
                                                    self.phone_app = PhoneScreenApp::Home;
                                                }
                                                if ui
                                                    .add(
                                                        egui::Button::new(RichText::new("● Home").size(10.5).strong())
                                                            .frame(false),
                                                    )
                                                    .clicked()
                                                {
                                                    self.phone_app = PhoneScreenApp::Home;
                                                }
                                                if ui
                                                    .add(
                                                        egui::Button::new(RichText::new("■ Audit").size(10.5))
                                                            .frame(false),
                                                    )
                                                    .clicked()
                                                {
                                                    self.phone_app = PhoneScreenApp::DeviceInfoHw;
                                                }
                                            });
                                        });
                                    phone_nav_recorded = nav_frame.response.rect;
                                });
                            },
                        );
                    });

                bezel_rect_recorded = bezel_resp.response.rect;
            },
        );

        // 2. BlueStacks 5 Floating Quick Action Toolbar (custom vector icons, zero clipping)
        ui.allocate_new_ui(
            UiBuilder::new()
                .max_rect(toolbar_rect)
                .layout(Layout::top_down(Align::Min)),
            |ui| {
                let toolbar_resp = egui::Frame::none()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
                    .rounding(14.0)
                    .inner_margin(Margin::same(8.0))
                    .show(ui, |ui| {
                        let inner_w = (toolbar_rect.width() - 16.0).max(1.0);
                        ui.set_width(inner_w);
                        ui.set_max_width(inner_w);
                        ui.set_max_height((toolbar_rect.height() - 16.0).max(1.0));
                        ui.label(
                            RichText::new("CONTROLS")
                                .size(10.0)
                                .strong()
                                .color(ACCENT_CYAN),
                        );
                        ui.add_space(4.0);
                        ui.separator();
                        ui.add_space(2.0);

                        egui::ScrollArea::vertical()
                            .id_salt("quick_toolbar_scroll")
                            .show(ui, |ui| {
                                let btn_w = ui.available_width();
                                let actions = [
                                    (ToolbarIconKind::Home, "Home", self.phone_app == PhoneScreenApp::Home, "Return to Android home screen"),
                                    (ToolbarIconKind::Rotate, "Rotate", inst.display.orientation == Orientation::Landscape, "Toggle Portrait / Landscape"),
                                    (ToolbarIconKind::VolUp, "Vol +", false, "Increase simulated media volume"),
                                    (ToolbarIconKind::VolDown, "Vol -", false, "Decrease simulated media volume"),
                                    (ToolbarIconKind::Shake, "Shake", false, "Inject IMU gyro shake impulse"),
                                    (ToolbarIconKind::Gps, "GPS", self.show_gps_popup, "Toggle quick GPS teleport panel"),
                                    (ToolbarIconKind::Apk, "Install APK", self.phone_app == PhoneScreenApp::ApkInstaller, "Stage or install .apk package"),
                                    (ToolbarIconKind::Adb, "ADB Link", false, "Connect host ADB bridge"),
                                    (ToolbarIconKind::Audit, "HW Audit", self.phone_app == PhoneScreenApp::DeviceInfoHw, "Open live Device Info HW"),
                                    (ToolbarIconKind::Props, "Props", false, "Copy asl-spoof.prop & open Spoofer"),
                                ];

                                for (idx, (icon, label, active, tip)) in actions.into_iter().enumerate() {
                                    let (r, resp) = ui.allocate_exact_size(
                                        Vec2::new(btn_w, 33.0),
                                        Sense::click(),
                                    );
                                    let hovered = resp.hovered();
                                    let fill = if active {
                                        with_alpha(ACCENT_BLUE, 44)
                                    } else if hovered {
                                        Color32::from_rgb(29, 41, 63)
                                    } else {
                                        BG_CARD_ALT
                                    };
                                    let stroke = if active {
                                        Stroke::new(1.0_f32, ACCENT_CYAN)
                                    } else if hovered {
                                        Stroke::new(1.0_f32, BORDER_HIGHLIGHT)
                                    } else {
                                        Stroke::new(1.0_f32, BORDER_GLASS)
                                    };
                                    ui.painter().rect_filled(r, 8.0, fill);
                                    ui.painter().rect_stroke(r, 8.0, stroke);

                                    let ic = Pos2::new(r.left() + 17.0, r.center().y);
                                    paint_toolbar_icon(
                                        ui.painter(),
                                        ic,
                                        15.0,
                                        icon,
                                        if active { ACCENT_CYAN } else { TEXT_SECONDARY },
                                    );
                                    let label_clip = ui.painter().with_clip_rect(
                                        Rect::from_min_max(
                                            Pos2::new(r.left() + 30.0, r.top()),
                                            Pos2::new(r.right() - 4.0, r.bottom()),
                                        ),
                                    );
                                    label_clip.text(
                                        Pos2::new(r.left() + 32.0, r.center().y),
                                        egui::Align2::LEFT_CENTER,
                                        label,
                                        FontId::proportional(11.5),
                                        if active { Color32::WHITE } else { TEXT_PRIMARY },
                                    );

                                    if resp.on_hover_text(tip).clicked() {
                                        match idx {
                                            0 => self.phone_app = PhoneScreenApp::Home,
                                            1 => self.toggle_orientation(),
                                            2 => {
                                                self.volume_level = (self.volume_level + 10).min(100);
                                                self.set_ok(format!("Media Volume: {}%", self.volume_level));
                                            }
                                            3 => {
                                                self.volume_level = self.volume_level.saturating_sub(10);
                                                self.set_ok(format!("Media Volume: {}%", self.volume_level));
                                            }
                                            4 => self.step_sensors_now(true),
                                            5 => self.show_gps_popup = !self.show_gps_popup,
                                            6 => self.phone_app = PhoneScreenApp::ApkInstaller,
                                            7 => {
                                                let inst_id = inst.id.clone();
                                                self.spawn_bg_task(
                                                    ui.ctx().clone(),
                                                    &format!("Connecting ADB for '{inst_id}'..."),
                                                    move |eng| match eng.adb_connect_instance(&inst_id) {
                                                        Ok(res) => Ok((format!("ADB: {}", res.stdout.trim()), false)),
                                                        Err(e) => Err(format!("ADB Connect: {e}")),
                                                    },
                                                );
                                            }
                                            8 => self.phone_app = PhoneScreenApp::DeviceInfoHw,
                                            _ => {
                                                if let Some(p) = &profile {
                                                    ui.ctx().copy_text(p.render_props(inst.arch));
                                                }
                                                self.tab = NavTab::Spoofer;
                                                self.set_ok("Copied asl-spoof.prop to clipboard and opened Spoofer.");
                                            }
                                        }
                                    }
                                    ui.add_space(4.0);
                                }
                            });
                    });
                toolbar_frame_recorded = toolbar_resp.response.rect;
            },
        );

        // 3. Right Telemetry & Spoof Inspector
        ui.allocate_new_ui(
            UiBuilder::new()
                .max_rect(telemetry_rect)
                .layout(Layout::top_down(Align::Min)),
            |ui| {
                let telemetry_resp = egui::Frame::none()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
                    .rounding(14.0)
                    .inner_margin(Margin::same(12.0))
                    .show(ui, |ui| {
                        let inner_w = (telemetry_rect.width() - 24.0).max(1.0);
                        ui.set_width(inner_w);
                        ui.set_max_width(inner_w);
                        ui.set_max_height((telemetry_rect.height() - 24.0).max(1.0));
                        egui::ScrollArea::vertical()
                            .id_salt("live_telemetry_scroll")
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                ui.set_max_width(inner_w);
                                ui.horizontal(|ui| {
                                    let title = if telemetry_rect.width() >= 245.0 {
                                        "Live Container Telemetry"
                                    } else {
                                        "Telemetry"
                                    };
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if active_leaks.is_empty() {
                                            paint_pill_badge(ui, "0 LEAKS", STATUS_GREEN, true);
                                        } else {
                                            paint_pill_badge(
                                                ui,
                                                &format!("{} LEAKS", active_leaks.len()),
                                                STATUS_RED,
                                                true,
                                            );
                                        }
                                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(title)
                                                        .strong()
                                                        .size(13.0)
                                                        .color(TEXT_PRIMARY),
                                                )
                                                .truncate(),
                                            );
                                        });
                                    });
                                });
                                ui.add_space(6.0);

                                // Resource & Performance Meters
                                egui::Frame::none()
                                    .fill(BG_CARD_ALT)
                                    .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
                                    .rounding(10.0)
                                    .inner_margin(Margin::same(10.0))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        paint_meter_bar(
                                            ui,
                                            "vCPU Allocation",
                                            &format!("{} Cores", inst.cpu_cores),
                                            (inst.cpu_cores as f32 / 16.0).clamp(0.12, 1.0),
                                            ACCENT_BLUE_DEEP,
                                            ACCENT_CYAN,
                                        );
                                        ui.add_space(6.0);
                                        paint_meter_bar(
                                            ui,
                                            "Memory Budget",
                                            &format!("{:.1} GB", inst.memory_mb as f32 / 1024.0),
                                            (inst.memory_mb as f32 / 16384.0).clamp(0.15, 1.0),
                                            ACCENT_INDIGO,
                                            ACCENT_BLUE,
                                        );
                                        ui.add_space(6.0);
                                        paint_meter_bar(
                                            ui,
                                            "Display Target",
                                            &format!("{} Hz", inst.display.refresh_hz),
                                            (inst.display.refresh_hz as f32 / 165.0).clamp(0.25, 1.0),
                                            STATUS_GREEN,
                                            ACCENT_CYAN,
                                        );
                                        ui.add_space(6.0);
                                        paint_meter_bar(
                                            ui,
                                            "Media Volume",
                                            &format!("{}%", self.volume_level),
                                            f32::from(self.volume_level) / 100.0,
                                            ACCENT_CYAN,
                                            ACCENT_BLUE,
                                        );
                                    });

                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new("SPOOF IDENTITY")
                                        .size(10.5)
                                        .strong()
                                        .color(ACCENT_CYAN),
                                );
                                ui.separator();
                                if let Some(p) = &profile {
                                    kv_row(ui, "Model", &format!("{} {}", p.build.brand, p.build.model));
                                    kv_row(ui, "SoC", &p.build.soc_model);
                                    kv_row(ui, "GPU", &p.gpu.gl_renderer);
                                    kv_row(ui, "Android", &format!("{} (SDK {})", p.build.android_release, p.build.sdk_int));
                                    kv_row(ui, "Display", &format!("{}×{} @ {}Hz", inst.display.width, inst.display.height, inst.display.refresh_hz));
                                    kv_row(ui, "IMEI 1", &p.radio.imei1);
                                    kv_row(ui, "Wi-Fi MAC", &p.radio.wifi_mac);
                                }

                                ui.add_space(10.0);
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("SENSORS & GPS")
                                            .size(10.5)
                                            .strong()
                                            .color(ACCENT_CYAN),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.small_button("+500ms").clicked() {
                                            self.step_sensors_now(false);
                                        }
                                    });
                                });
                                ui.separator();
                                kv_row(ui, "Accel Z", &format!("{:.3} m/s²", self.sensor_sample.accel_z));
                                kv_row(
                                    ui,
                                    "Gyro X/Y/Z",
                                    &format!(
                                        "{:.2} / {:.2} / {:.2}",
                                        self.sensor_sample.gyro_x,
                                        self.sensor_sample.gyro_y,
                                        self.sensor_sample.gyro_z
                                    ),
                                );
                                kv_row(ui, "Pressure", &format!("{:.2} hPa", self.sensor_sample.pressure_hpa));
                                kv_row(ui, "Light", &format!("{:.1} lux", self.sensor_sample.light_lux));
                                kv_row(ui, "GPS Lat", &format!("{:.5}", self.sensor_sample.latitude_deg));
                                kv_row(ui, "GPS Lon", &format!("{:.5}", self.sensor_sample.longitude_deg));

                                if self.show_gps_popup {
                                    ui.add_space(8.0);
                                    egui::Frame::none()
                                        .fill(with_alpha(STATUS_GREEN, 20))
                                        .stroke(Stroke::new(1.0_f32, with_alpha(STATUS_GREEN, 95)))
                                        .rounding(10.0)
                                        .inner_margin(Margin::same(8.0))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.label(
                                                RichText::new("Quick GPS Teleport")
                                                    .strong()
                                                    .size(11.0)
                                                    .color(STATUS_GREEN),
                                            );
                                            ui.add_space(4.0);
                                            ui.horizontal_wrapped(|ui| {
                                                for (city, lat, lon) in [
                                                    ("Tokyo", 35.6762, 139.6503),
                                                    ("London", 51.5074, -0.1278),
                                                    ("New York", 40.7128, -74.0060),
                                                    ("San Francisco", 37.7749, -122.4194),
                                                ] {
                                                    if ui.small_button(city).clicked() {
                                                        self.teleport_gps(lat, lon);
                                                    }
                                                }
                                            });
                                        });
                                }

                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new("ACTIVE OVERLAY MODULES")
                                        .size(10.5)
                                        .strong()
                                        .color(ACCENT_CYAN),
                                );
                                ui.separator();
                                if inst.enabled_module_ids.is_empty() {
                                    ui.label(
                                        RichText::new("No active modules")
                                            .color(TEXT_MUTED)
                                            .size(11.5),
                                    );
                                } else {
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 4.0;
                                        for (idx, m) in inst.enabled_module_ids.iter().enumerate() {
                                            paint_pill_badge(
                                                ui,
                                                &format!("#{} {m}", idx + 1),
                                                STATUS_GREEN,
                                                true,
                                            );
                                        }
                                    });
                                }
                            });
                    });
                telemetry_frame_recorded = telemetry_resp.response.rect;
            },
        );

        ui.advance_cursor_after_rect(Rect::from_min_size(
            full_rect.min,
            Vec2::new(avail.x, stage_h),
        ));

        self.last_player_rects = Some(PlayerLayoutRects {
            stage: stage_rect,
            toolbar: toolbar_rect,
            toolbar_frame: toolbar_frame_recorded,
            telemetry: telemetry_rect,
            telemetry_frame: telemetry_frame_recorded,
            bezel: bezel_rect_recorded,
            phone_screen: phone_screen_recorded,
            phone_nav: phone_nav_recorded,
        });
    }

    pub fn teleport_gps(&mut self, lat: f64, lon: f64) {
        let Some(inst) = self.current_instance().cloned() else {
            return;
        };
        let current = match self.engine.get_spoof_profile(&inst.spoof_profile_id) {
            Ok(p) => p,
            Err(e) => {
                self.set_err(e.to_string());
                return;
            }
        };
        let shared_with_other = self
            .instances
            .iter()
            .any(|other| other.id != inst.id && other.spoof_profile_id == current.id);
        let mut editable = if current.is_preset || shared_with_other {
            let unique_id = allocate_unique_custom_profile_id(&self.instances, &inst.id);
            current.to_custom(unique_id, format!("{} ({})", current.name, inst.name))
        } else {
            current
        };
        editable.sensor.latitude_deg = lat;
        editable.sensor.longitude_deg = lon;
        match self.engine.save_custom_spoof_profile(editable) {
            Ok(saved) => {
                if let Err(e) = self.engine.apply_spoof_to_instance(&inst.id, &saved.id, false) {
                    self.set_err(e.to_string());
                    return;
                }
                self.refresh_all();
                self.step_sensors_now(false);
                self.set_ok(format!("GPS spoofed to {lat:.4}, {lon:.4}"));
            }
            Err(e) => self.set_err(e.to_string()),
        }
    }

    fn draw_android_home(
        &mut self,
        ui: &mut egui::Ui,
        inst: &InstanceConfig,
        profile: Option<&SpoofProfile>,
        leaks: &[LeakFinding],
        landscape_mode: bool,
    ) {
        let draw_clock_card = |ui: &mut egui::Ui| {
            egui::Frame::none()
                .fill(Color32::from_rgba_unmultiplied(13, 21, 38, 212))
                .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(148, 163, 184, 48)))
                .rounding(14.0)
                .inner_margin(Margin::same(11.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("16:20")
                                .size(28.0)
                                .strong()
                                .color(Color32::WHITE),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if leaks.is_empty() {
                                paint_pill_badge(ui, "CLEAN", STATUS_GREEN, true);
                            } else {
                                paint_pill_badge(ui, "LEAK", STATUS_RED, true);
                            }
                        });
                    });
                    if let Some(p) = profile {
                        ui.label(
                            RichText::new(format!("{} • Android {}", p.name, p.build.android_release))
                                .size(11.5)
                                .strong()
                                .color(ACCENT_CYAN),
                        );
                        ui.label(
                            RichText::new(&p.build.soc_model)
                                .size(10.0)
                                .color(TEXT_SECONDARY),
                        );
                    }
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "GPS {:.4}, {:.4}  •  Vol {}%",
                            self.sensor_sample.latitude_deg,
                            self.sensor_sample.longitude_deg,
                            self.volume_level
                        ))
                        .size(10.0)
                        .monospace()
                        .color(TEXT_MUTED),
                    );
                });
        };

        let draw_app_grid = |ui: &mut egui::Ui, app_target: &mut PhoneScreenApp| {
            let apps = [
                ("Device Info", AppIconKind::DeviceInfo, PhoneScreenApp::DeviceInfoHw),
                ("Root / KSU", AppIconKind::RootManager, PhoneScreenApp::RootManager),
                ("Shizuku", AppIconKind::Shizuku, PhoneScreenApp::ShizukuApp),
                ("Terminal", AppIconKind::Terminal, PhoneScreenApp::Terminal),
                ("Sensors", AppIconKind::Sensors, PhoneScreenApp::Sensors),
                ("Install APK", AppIconKind::ApkInstaller, PhoneScreenApp::ApkInstaller),
            ];
            let spacing_x = 8.0_f32;
            let tile_w = ((ui.available_width() - spacing_x * 2.0) / 3.0).clamp(58.0, 96.0);
            let tile_h = 68.0_f32;

            egui::Grid::new("android_home_icons")
                .num_columns(3)
                .spacing([spacing_x, 10.0])
                .show(ui, |ui| {
                    for (idx, (label, kind, target)) in apps.into_iter().enumerate() {
                        let (tile_rect, resp) = ui.allocate_exact_size(
                            Vec2::new(tile_w, tile_h),
                            Sense::click(),
                        );
                        if resp.hovered() {
                            ui.painter().rect_filled(
                                tile_rect,
                                12.0,
                                Color32::from_rgba_unmultiplied(255, 255, 255, 16),
                            );
                        }
                        let squircle_size = 40.0_f32;
                        let sq_rect = Rect::from_center_size(
                            Pos2::new(tile_rect.center().x, tile_rect.top() + 24.0),
                            Vec2::splat(squircle_size),
                        );
                        paint_app_squircle(ui.painter(), sq_rect, kind);
                        ui.painter().text(
                            Pos2::new(tile_rect.center().x, sq_rect.bottom() + 12.0),
                            egui::Align2::CENTER_CENTER,
                            label,
                            FontId::proportional(10.5),
                            TEXT_PRIMARY,
                        );
                        if resp.clicked() {
                            *app_target = target;
                        }
                        if idx % 3 == 2 {
                            ui.end_row();
                        }
                    }
                });
        };

        if landscape_mode {
            ui.add_space(4.0);
            ui.columns(2, |cols| {
                draw_clock_card(&mut cols[0]);
                cols[0].add_space(6.0);
                egui::Frame::none()
                    .fill(Color32::from_rgba_unmultiplied(13, 21, 38, 185))
                    .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
                    .rounding(10.0)
                    .inner_margin(Margin::same(8.0))
                    .show(&mut cols[0], |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!(
                                "{}  •  {} Modules Active",
                                inst.graphics.display_name(),
                                inst.enabled_module_ids.len()
                            ))
                            .size(10.5)
                            .color(TEXT_SECONDARY),
                        );
                    });
                draw_app_grid(&mut cols[1], &mut self.phone_app);
            });
        } else {
            ui.add_space(6.0);
            draw_clock_card(ui);
            ui.add_space(12.0);
            draw_app_grid(ui, &mut self.phone_app);
            ui.add_space(12.0);
            egui::Frame::none()
                .fill(Color32::from_rgba_unmultiplied(13, 21, 38, 175))
                .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
                .rounding(10.0)
                .inner_margin(Margin::symmetric(10.0, 7.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(inst.graphics.display_name())
                                .size(10.0)
                                .color(ACCENT_CYAN),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} Modules",
                                    inst.enabled_module_ids.len()
                                ))
                                .size(10.0)
                                .color(TEXT_SECONDARY),
                            );
                        });
                    });
                });
        }
    }

    fn draw_android_device_info(
        &self,
        ui: &mut egui::Ui,
        inst: &InstanceConfig,
        profile: Option<&SpoofProfile>,
        leaks: &[LeakFinding],
    ) {
        if let Some(p) = profile {
            kv_row(ui, "Brand", &p.build.brand);
            kv_row(ui, "Model", &p.build.model);
            kv_row(ui, "Hardware", &p.build.hardware);
            kv_row(ui, "SoC", &p.build.soc_model);
            kv_row(ui, "GPU", &p.gpu.gl_renderer);
            kv_row(ui, "RAM", &format!("{} MB", inst.memory_mb));
            kv_row(ui, "IMEI 1", &p.radio.imei1);
            kv_row(ui, "ICCID", &p.radio.iccid);
            kv_row(ui, "Wi-Fi MAC", &p.radio.wifi_mac);
            kv_row(ui, "Android ID", &p.ids.android_id);
            kv_row(ui, "Fingerprint", &p.build.fingerprint);
            kv_row(
                ui,
                "Emulator Leaks",
                if leaks.is_empty() {
                    "PASS (0 signatures)"
                } else {
                    "FAIL (leaks found)"
                },
            );
        }
    }

    fn draw_android_root_app(&self, ui: &mut egui::Ui, inst: &InstanceConfig) {
        kv_row(ui, "Status", if inst.root.enabled { "Active" } else { "Disabled" });
        kv_row(ui, "Engine", inst.root.mode.label());
        kv_row(ui, "Policy", inst.root.policy.label());
        kv_row(ui, "Hide Root", if inst.root.hide_root { "Enabled" } else { "Off" });
        ui.add_space(6.0);
        ui.label(RichText::new("Enabled Overlay Modules:").strong().size(11.0));
        for m in &inst.enabled_module_ids {
            ui.label(RichText::new(format!("• {m}")).size(10.5).color(STATUS_GREEN));
        }
    }

    fn draw_android_shizuku_app(&self, ui: &mut egui::Ui, inst: &InstanceConfig) {
        kv_row(ui, "Service", if inst.shizuku.enabled { "Running on Boot" } else { "Disabled" });
        kv_row(ui, "Mode", inst.shizuku.mode.label());
        ui.add_space(6.0);
        ui.label(RichText::new("Authorized Apps:").strong().size(11.0));
        for pkg in &inst.shizuku.authorized_packages {
            ui.label(RichText::new(format!("✓ {pkg}")).size(10.5).color(ACCENT_CYAN));
        }
    }

    fn draw_android_terminal(
        &mut self,
        ui: &mut egui::Ui,
        inst: &InstanceConfig,
        profile: Option<&SpoofProfile>,
    ) {
        ui.horizontal_wrapped(|ui| {
            for (idx, cmd) in ["getprop", "cpuinfo", "meminfo", "init.rc", "id/su"].iter().enumerate() {
                if ui.selectable_label(self.terminal_view_idx == idx, *cmd).clicked() {
                    self.terminal_view_idx = idx;
                }
            }
        });
        ui.separator();
        let body = match self.terminal_view_idx {
            0 => profile
                .map(|p| p.render_props(inst.arch))
                .unwrap_or_else(|| self.spoof_preview_props.clone()),
            1 => profile
                .and_then(|p| p.render_cpuinfo(inst.arch, inst.cpu_cores).ok())
                .unwrap_or_else(|| self.spoof_preview_cpuinfo.clone()),
            2 => profile
                .and_then(|p| p.render_meminfo(inst.memory_mb).ok())
                .unwrap_or_else(|| self.spoof_preview_meminfo.clone()),
            3 => self
                .prepared
                .as_ref()
                .map(|p| p.scripts.init_asl_rc.clone())
                .unwrap_or_else(|| "# prepare runtime to view init.asl.rc".into()),
            _ => format!(
                "$ uname -m\n{}\n$ getenforce\nEnforcing\n$ su -v\n{} ({})\n$ adb-port\n{} ({})\n$ shizuku\n{} ({})\n",
                inst.arch.as_str(),
                if inst.root.enabled { inst.root.mode.label() } else { "disabled" },
                inst.root.policy.label(),
                inst.adb.port,
                if inst.adb.enabled { "enabled" } else { "disabled" },
                if inst.shizuku.enabled { inst.shizuku.mode.label() } else { "disabled" },
                inst.shizuku.authorized_packages.len()
            ),
        };
        if ui.small_button("Copy Output").clicked() {
            ui.ctx().copy_text(body.clone());
            self.set_ok("Copied terminal output to clipboard.");
        }
        let scroll_h = (ui.available_height() - 6.0).max(72.0);
        egui::ScrollArea::vertical().max_height(scroll_h).show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut body.as_str())
                    .font(FontId::monospace(9.8))
                    .desired_width(f32::INFINITY),
            );
        });
    }

    fn draw_android_sensors_app(&mut self, ui: &mut egui::Ui) {
        kv_row(
            ui,
            "Accel X/Y/Z",
            &format!(
                "{:.2}, {:.2}, {:.2}",
                self.sensor_sample.accel_x, self.sensor_sample.accel_y, self.sensor_sample.accel_z
            ),
        );
        kv_row(
            ui,
            "Gyro X/Y/Z",
            &format!(
                "{:.3}, {:.3}, {:.3}",
                self.sensor_sample.gyro_x, self.sensor_sample.gyro_y, self.sensor_sample.gyro_z
            ),
        );
        kv_row(
            ui,
            "Mag uT",
            &format!(
                "{:.1}, {:.1}, {:.1}",
                self.sensor_sample.mag_x, self.sensor_sample.mag_y, self.sensor_sample.mag_z
            ),
        );
        kv_row(ui, "Barometer", &format!("{:.2} hPa", self.sensor_sample.pressure_hpa));
        kv_row(ui, "Light / Prox", &format!("{:.1} lx / {:.1} cm", self.sensor_sample.light_lux, self.sensor_sample.proximity_cm));
        kv_row(
            ui,
            "GPS",
            &format!(
                "{:.5}, {:.5}",
                self.sensor_sample.latitude_deg, self.sensor_sample.longitude_deg
            ),
        );
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button("Inject Shake Impulse").clicked() {
                self.step_sensors_now(true);
            }
            if ui.button("+500ms Step").clicked() {
                self.step_sensors_now(false);
            }
        });
    }

    fn draw_android_apk_app(&mut self, ui: &mut egui::Ui, inst: &InstanceConfig) {
        ui.label(RichText::new("Path to .apk file:").size(11.0).color(TEXT_MUTED));
        ui.add(egui::TextEdit::singleline(&mut self.apk_install_path).desired_width(f32::INFINITY));
        ui.add_space(6.0);
        if ui.button("Install / Stage APK").clicked() {
            let trimmed = self.apk_install_path.trim().to_string();
            if trimmed.is_empty() {
                self.set_err("Enter a path to an .apk file first.");
                return;
            }
            let path = PathBuf::from(trimmed);
            let inst_id = inst.id.clone();
            if inst.adb.enabled {
                self.spawn_bg_task(
                    ui.ctx().clone(),
                    &format!("Staging & installing APK on '{inst_id}'..."),
                    move |eng| match eng.stage_or_install_apk(&inst_id, &path) {
                        Ok(rep) => Ok((rep.message, true)),
                        Err(e) => Err(e.to_string()),
                    },
                );
            } else {
                match self.engine.stage_or_install_apk(&inst.id, &path) {
                    Ok(rep) => {
                        self.refresh_all();
                        self.set_ok(rep.message);
                    }
                    Err(e) => self.set_err(e.to_string()),
                }
            }
        }
    }

    fn draw_instances_tab(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            section_header(
                ui,
                "Multi-Instance Manager",
                "Zero-emulation native Linux namespaces — architecture matches host ISA for bare-metal speed.",
            );
            ui.add_space(10.0);

            card(ui, "Create New Native Instance", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("ID").size(11.5).color(TEXT_MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.new_inst_id).desired_width(125.0));
                    ui.label(RichText::new("Name").size(11.5).color(TEXT_MUTED));
                    ui.add(egui::TextEdit::singleline(&mut self.new_inst_name).desired_width(175.0));
                    ui.label(RichText::new("Arch").size(11.5).color(TEXT_MUTED));
                    egui::ComboBox::from_id_salt("new_inst_arch")
                        .selected_text(self.new_inst_arch.as_str())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.new_inst_arch, HostArch::X86_64, "x86_64");
                            ui.selectable_value(&mut self.new_inst_arch, HostArch::Aarch64, "aarch64");
                        });
                    ui.label(RichText::new("Preset").size(11.5).color(TEXT_MUTED));
                    egui::ComboBox::from_id_salt("new_inst_preset")
                        .selected_text(&self.new_inst_preset)
                        .show_ui(ui, |ui| {
                            for p in &self.profiles {
                                ui.selectable_value(&mut self.new_inst_preset, p.id.clone(), &p.name);
                            }
                        });
                    if ui
                        .add(
                            egui::Button::new(RichText::new("+ Create Instance").strong().color(Color32::WHITE))
                                .fill(ACCENT_BLUE_DEEP),
                        )
                        .clicked()
                    {
                        let id = self.new_inst_id.trim().to_string();
                        let name = self.new_inst_name.trim().to_string();
                        let preset = self.new_inst_preset.clone();
                        match self.engine.create_instance(&id, &name, self.new_inst_arch, &preset) {
                            Ok(inst) => {
                                self.selected_instance_id = inst.id.clone();
                                self.refresh_all();
                                self.set_ok(format!("Created instance '{}'", inst.id));
                            }
                            Err(e) => self.set_err(e.to_string()),
                        }
                    }
                });
            });

            ui.add_space(10.0);

            let insts = self.instances.clone();
            for stored_inst in insts {
                let mut inst = if self
                    .drag_inst_draft
                    .as_ref()
                    .is_some_and(|d| d.id == stored_inst.id)
                {
                    self.drag_inst_draft.clone().unwrap_or(stored_inst)
                } else {
                    stored_inst
                };
                let selected = inst.id == self.selected_instance_id;
                let border = if selected {
                    with_alpha(ACCENT_CYAN, 175)
                } else {
                    BORDER_GLASS
                };
                egui::Frame::none()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(if selected { 1.4_f32 } else { 1.0_f32 }, border))
                    .rounding(12.0)
                    .inner_margin(Margin::same(14.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let mut deleted = false;
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&inst.name).strong().size(14.5).color(TEXT_PRIMARY));
                            paint_pill_badge(ui, &inst.id, TEXT_MUTED, false);
                            paint_pill_badge(ui, inst.arch.as_str(), ACCENT_BLUE, false);
                            paint_pill_badge(
                                ui,
                                &format!(":{}", inst.adb.port),
                                if inst.adb.enabled { ACCENT_CYAN } else { TEXT_MUTED },
                                false,
                            );
                            paint_pill_badge(
                                ui,
                                inst.state.label(),
                                if inst.state == InstanceState::Running {
                                    STATUS_GREEN
                                } else {
                                    TEXT_MUTED
                                },
                                inst.state == InstanceState::Running,
                            );

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new("Delete").color(STATUS_RED))
                                            .fill(with_alpha(STATUS_RED, 22))
                                            .stroke(Stroke::new(1.0_f32, with_alpha(STATUS_RED, 85))),
                                    )
                                    .clicked()
                                {
                                    if let Err(e) = self.engine.delete_instance(&inst.id) {
                                        self.set_err(e.to_string());
                                    } else {
                                        self.refresh_all();
                                        self.set_ok(format!("Deleted '{}'", inst.id));
                                        deleted = true;
                                    }
                                    return;
                                }
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("Select & Open").strong().color(Color32::WHITE),
                                        )
                                        .fill(ACCENT_BLUE_DEEP),
                                    )
                                    .clicked()
                                {
                                    self.select_instance(&inst.id);
                                    self.tab = NavTab::Player;
                                }
                            });
                        });

                        if deleted {
                            return;
                        }

                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);
                        let mut changed = false;
                        let mut any_dragged = false;
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("CPU Cores").size(11.5).color(TEXT_MUTED));
                            let r = ui.add(egui::DragValue::new(&mut inst.cpu_cores).range(1..=128));
                            changed |= r.changed() || r.drag_stopped();
                            any_dragged |= r.dragged();
                            ui.label(RichText::new("RAM (MB)").size(11.5).color(TEXT_MUTED));
                            let r = ui.add(egui::DragValue::new(&mut inst.memory_mb).speed(256).range(512..=131072));
                            changed |= r.changed() || r.drag_stopped();
                            any_dragged |= r.dragged();
                            ui.label(RichText::new("Width").size(11.5).color(TEXT_MUTED));
                            let r = ui.add(egui::DragValue::new(&mut inst.display.width).range(320..=7680));
                            changed |= r.changed() || r.drag_stopped();
                            any_dragged |= r.dragged();
                            ui.label(RichText::new("Height").size(11.5).color(TEXT_MUTED));
                            let r = ui.add(egui::DragValue::new(&mut inst.display.height).range(320..=7680));
                            changed |= r.changed() || r.drag_stopped();
                            any_dragged |= r.dragged();
                            ui.label(RichText::new("DPI").size(11.5).color(TEXT_MUTED));
                            let r = ui.add(egui::DragValue::new(&mut inst.display.dpi).range(120..=800));
                            changed |= r.changed() || r.drag_stopped();
                            any_dragged |= r.dragged();
                            ui.label(RichText::new("Hz").size(11.5).color(TEXT_MUTED));
                            let r = ui.add(egui::DragValue::new(&mut inst.display.refresh_hz).range(30..=240));
                            changed |= r.changed() || r.drag_stopped();
                            any_dragged |= r.dragged();
                            egui::ComboBox::from_id_salt(format!("orient_{}", inst.id))
                                .selected_text(match inst.display.orientation {
                                    Orientation::Portrait => "Portrait",
                                    Orientation::Landscape => "Landscape",
                                })
                                .show_ui(ui, |ui| {
                                    changed |= ui.selectable_value(&mut inst.display.orientation, Orientation::Portrait, "Portrait").changed();
                                    changed |= ui.selectable_value(&mut inst.display.orientation, Orientation::Landscape, "Landscape").changed();
                                });
                            ui.label(RichText::new("Graphics").size(11.5).color(TEXT_MUTED));
                            egui::ComboBox::from_id_salt(format!("gfx_{}", inst.id))
                                .selected_text(inst.graphics.display_name())
                                .show_ui(ui, |ui| {
                                    changed |= ui.selectable_value(&mut inst.graphics, GraphicsBackend::WaylandDmaBuf, GraphicsBackend::WaylandDmaBuf.display_name()).changed();
                                    changed |= ui.selectable_value(&mut inst.graphics, GraphicsBackend::VulkanHost, GraphicsBackend::VulkanHost.display_name()).changed();
                                    changed |= ui.selectable_value(&mut inst.graphics, GraphicsBackend::VirglNative, GraphicsBackend::VirglNative.display_name()).changed();
                                });
                            changed |= ui.checkbox(&mut inst.rootless_user_ns, "Rootless user_ns").changed();
                        });

                        if any_dragged {
                            self.drag_inst_draft = Some(inst.clone());
                        } else if changed {
                            self.drag_inst_draft = None;
                            if let Err(e) = self.engine.update_instance(inst.clone()) {
                                self.set_err(e.to_string());
                            } else {
                                self.refresh_all();
                                self.set_ok(format!("Saved hardware config for '{}'", inst.id));
                            }
                        }

                        if let Some(err) = &inst.last_error {
                            ui.add_space(4.0);
                            ui.label(RichText::new(format!("Last notice: {err}")).size(11.0).color(STATUS_AMBER));
                        }
                    });
                ui.add_space(8.0);
            }

            if let Some(sel) = self.current_instance().cloned() {
                card(ui, &format!("Clone Active Instance ('{}')", sel.id), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("New ID").size(11.5).color(TEXT_MUTED));
                        ui.add(egui::TextEdit::singleline(&mut self.clone_new_id).desired_width(145.0));
                        ui.label(RichText::new("New Name").size(11.5).color(TEXT_MUTED));
                        ui.add(egui::TextEdit::singleline(&mut self.clone_new_name).desired_width(185.0));
                        if ui
                            .add(
                                egui::Button::new(RichText::new("Clone Instance").strong().color(Color32::WHITE))
                                    .fill(ACCENT_INDIGO),
                            )
                            .clicked()
                        {
                            match self.engine.clone_instance(&sel.id, self.clone_new_id.trim(), self.clone_new_name.trim()) {
                                Ok(c) => {
                                    self.selected_instance_id = c.id.clone();
                                    self.refresh_all();
                                    self.set_ok(format!("Cloned to '{}'", c.id));
                                }
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                    });
                });
            }
        });
    }

    fn draw_spoofer_tab(&mut self, ui: &mut egui::Ui) {
        let Some(inst) = self.current_instance().cloned() else {
            ui.label("No active instance selected.");
            return;
        };

        egui::ScrollArea::vertical().show(ui, |ui| {
            section_header(
                ui,
                "Device Spoofer — Presets & Full Hardware Synthesis",
                "Select an OEM flagship preset or customize Build, SoC, GPU, IMEI, ICCID, MAC, Battery, and Sensors with C++ leak verification.",
            );
            ui.add_space(10.0);

            card(ui, "1. Device Presets & Quick Actions", |ui| {
                let mut clicked_preset: Option<(String, String)> = None;
                let cols = if ui.available_width() >= 900.0 { 4 } else { 2 };
                let spacing = 8.0_f32;
                let tile_w = ((ui.available_width() - spacing * (cols as f32 - 1.0)) / cols as f32).max(165.0);

                egui::Grid::new("spoofer_preset_grid")
                    .num_columns(cols)
                    .spacing([spacing, spacing])
                    .show(ui, |ui| {
                        for (idx, p) in self.profiles.iter().enumerate() {
                            let active = inst.spoof_profile_id == p.id;
                            let (r, resp) = ui.allocate_exact_size(Vec2::new(tile_w, 54.0), Sense::click());
                            if active {
                                rounded_rect_diagonal_gradient(
                                    ui.painter(),
                                    r,
                                    10.0,
                                    Color32::from_rgba_unmultiplied(37, 99, 235, 92),
                                    Color32::from_rgba_unmultiplied(6, 182, 212, 46),
                                );
                                ui.painter().rect_stroke(r, 10.0, Stroke::new(1.2_f32, ACCENT_CYAN));
                            } else {
                                ui.painter().rect_filled(
                                    r,
                                    10.0,
                                    if resp.hovered() {
                                        Color32::from_rgb(29, 41, 63)
                                    } else {
                                        BG_CARD_ALT
                                    },
                                );
                                ui.painter().rect_stroke(r, 10.0, Stroke::new(1.0_f32, BORDER_GLASS));
                            }
                            let tile_clip = ui.painter().with_clip_rect(r.shrink2(Vec2::new(8.0, 2.0)));
                            tile_clip.text(
                                Pos2::new(r.left() + 11.0, r.top() + 18.0),
                                egui::Align2::LEFT_CENTER,
                                &p.name,
                                FontId::proportional(12.0),
                                if active { Color32::WHITE } else { TEXT_PRIMARY },
                            );
                            tile_clip.text(
                                Pos2::new(r.left() + 11.0, r.top() + 37.0),
                                egui::Align2::LEFT_CENTER,
                                format!("{} • Android {}", p.build.soc_model, p.build.android_release),
                                FontId::proportional(10.0),
                                if active { ACCENT_CYAN } else { TEXT_MUTED },
                            );
                            if resp.clicked() {
                                clicked_preset = Some((p.id.clone(), p.name.clone()));
                            }
                            if idx % cols == cols - 1 {
                                ui.end_row();
                            }
                        }
                    });

                if let Some((profile_id, profile_name)) = clicked_preset {
                    match self.engine.apply_spoof_to_instance(&inst.id, &profile_id, true) {
                        Ok(_) => {
                            self.refresh_all();
                            self.set_ok(format!("Applied preset '{}' to '{}'", profile_name, inst.id));
                        }
                        Err(e) => self.set_err(e.to_string()),
                    }
                }

                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Randomize IMEI / ICCID / MAC / Android ID")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(ACCENT_BLUE_DEEP),
                        )
                        .clicked()
                    {
                        self.tick_ms = self.tick_ms.wrapping_add(1337);
                        self.randomize_draft_and_apply(&inst);
                    }
                    if ui.button("Run C++ Leak Scan").clicked() {
                        self.refresh_spoof_preview();
                        if self.spoof_leaks.is_empty() {
                            self.set_ok("C++ leak scanner: 0 emulator signatures detected!");
                        } else {
                            self.set_err(format!("Detected {} leak(s)!", self.spoof_leaks.len()));
                        }
                    }
                    if ui.button("Copy asl-spoof.prop").clicked() {
                        ui.ctx().copy_text(self.spoof_preview_props.clone());
                        self.set_ok("Copied asl-spoof.prop to clipboard.");
                    }
                    if let Some(active_prof) = self.active_instance_profile() {
                        if !active_prof.is_preset
                            && ui
                                .add(
                                    egui::Button::new(RichText::new("Delete Custom Profile").color(STATUS_RED))
                                        .fill(with_alpha(STATUS_RED, 20))
                                        .stroke(Stroke::new(1.0_f32, with_alpha(STATUS_RED, 85))),
                                )
                                .clicked()
                        {
                            match self.engine.delete_custom_spoof_profile(&active_prof.id) {
                                Ok(()) => {
                                    self.refresh_all();
                                    self.set_ok(format!(
                                        "Deleted custom profile '{}'; reverted to samsung-s24-ultra",
                                        active_prof.id
                                    ));
                                }
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                    }
                });
            });

            ui.add_space(10.0);

            if let Some(mut draft) = self.spoof_draft.clone() {
                let mut edited = false;
                card(ui, "2. Custom Hardware / Radio / Identity / Sensor Editor", |ui| {
                    ui.columns(2, |cols| {
                        cols[0].label(RichText::new("BUILD & SOC PROPERTIES").size(10.5).strong().color(ACCENT_CYAN));
                        cols[0].add_space(4.0);
                        edited |= prop_input(&mut cols[0], "Brand", &mut draft.build.brand);
                        edited |= prop_input(&mut cols[0], "Manufacturer", &mut draft.build.manufacturer);
                        edited |= prop_input(&mut cols[0], "Model", &mut draft.build.model);
                        edited |= prop_input(&mut cols[0], "Device", &mut draft.build.device);
                        edited |= prop_input(&mut cols[0], "Product", &mut draft.build.product);
                        edited |= prop_input(&mut cols[0], "Board", &mut draft.build.board);
                        edited |= prop_input(&mut cols[0], "Hardware", &mut draft.build.hardware);
                        edited |= prop_input(&mut cols[0], "Platform", &mut draft.build.platform);
                        edited |= prop_input(&mut cols[0], "SoC Model", &mut draft.build.soc_model);
                        edited |= prop_input(&mut cols[0], "CPU Impl Hex", &mut draft.build.cpu_implementer_hex);
                        edited |= prop_input(&mut cols[0], "CPU Part Hex", &mut draft.build.cpu_part_hex);
                        edited |= prop_input(&mut cols[0], "Android Release", &mut draft.build.android_release);
                        cols[0].horizontal(|ui| {
                            ui.add_sized([115.0, 20.0], egui::Label::new(RichText::new("SDK Int").size(11.5).color(TEXT_MUTED)));
                            edited |= ui.add(egui::DragValue::new(&mut draft.build.sdk_int).range(21..=99)).changed();
                        });
                        edited |= prop_input(&mut cols[0], "Build ID", &mut draft.build.build_id);
                        edited |= prop_input(&mut cols[0], "Incremental", &mut draft.build.incremental);
                        edited |= prop_input(&mut cols[0], "Security Patch", &mut draft.build.security_patch);
                        edited |= prop_input(&mut cols[0], "Build Type", &mut draft.build.build_type);
                        edited |= prop_input(&mut cols[0], "Build Tags", &mut draft.build.build_tags);
                        edited |= prop_input(&mut cols[0], "Bootloader", &mut draft.build.bootloader);
                        edited |= prop_input(&mut cols[0], "Radio Version", &mut draft.build.radio_version);

                        cols[0].add_space(8.0);
                        cols[0].label(RichText::new("GPU & GRAPHICS DRIVER").size(10.5).strong().color(ACCENT_CYAN));
                        cols[0].add_space(4.0);
                        edited |= prop_input(&mut cols[0], "GL Vendor", &mut draft.gpu.gl_vendor);
                        edited |= prop_input(&mut cols[0], "GL Renderer", &mut draft.gpu.gl_renderer);
                        edited |= prop_input(&mut cols[0], "GL Version", &mut draft.gpu.gl_version);
                        edited |= prop_input(&mut cols[0], "EGL Vendor", &mut draft.gpu.egl_vendor);
                        edited |= prop_input(&mut cols[0], "Vulkan Device", &mut draft.gpu.vulkan_device_name);
                        edited |= prop_input(&mut cols[0], "Vulkan Driver", &mut draft.gpu.vulkan_driver_version);

                        cols[1].label(RichText::new("RADIO, SIM, NETWORK & IDS").size(10.5).strong().color(ACCENT_CYAN));
                        cols[1].add_space(4.0);
                        edited |= prop_input(&mut cols[1], "TAC8", &mut draft.radio.tac8);
                        edited |= prop_input(&mut cols[1], "IMEI 1", &mut draft.radio.imei1);
                        edited |= prop_input(&mut cols[1], "IMEI 2", &mut draft.radio.imei2);
                        edited |= prop_input(&mut cols[1], "IIN6", &mut draft.radio.iin6);
                        edited |= prop_input(&mut cols[1], "ICCID", &mut draft.radio.iccid);
                        edited |= prop_input(&mut cols[1], "IMSI", &mut draft.radio.imsi);
                        edited |= prop_input(&mut cols[1], "MSISDN", &mut draft.radio.msisdn);
                        edited |= prop_input(&mut cols[1], "Carrier", &mut draft.radio.carrier_name);
                        edited |= prop_input(&mut cols[1], "MCC+MNC", &mut draft.radio.mcc_mnc);
                        edited |= prop_input(&mut cols[1], "Country ISO", &mut draft.radio.country_iso);
                        edited |= prop_input(&mut cols[1], "Wi-Fi MAC", &mut draft.radio.wifi_mac);
                        edited |= prop_input(&mut cols[1], "BT MAC", &mut draft.radio.bt_mac);
                        edited |= prop_input(&mut cols[1], "Wi-Fi SSID", &mut draft.radio.wifi_ssid);
                        edited |= prop_input(&mut cols[1], "Wi-Fi BSSID", &mut draft.radio.wifi_bssid);
                        edited |= prop_input(&mut cols[1], "Android ID", &mut draft.ids.android_id);
                        edited |= prop_input(&mut cols[1], "GSF ID", &mut draft.ids.gsf_id);
                        edited |= prop_input(&mut cols[1], "Ad ID (AAID)", &mut draft.ids.advertising_id);
                        edited |= prop_input(&mut cols[1], "Serialno", &mut draft.ids.serialno);
                        edited |= prop_input(&mut cols[1], "Boot ID", &mut draft.ids.boot_id);
                        edited |= prop_input(&mut cols[1], "Widevine ID", &mut draft.ids.drm_widevine_id);

                        cols[1].add_space(8.0);
                        cols[1].label(RichText::new("BATTERY & SENSORS / GPS").size(10.5).strong().color(ACCENT_CYAN));
                        cols[1].add_space(4.0);
                        cols[1].horizontal(|ui| {
                            ui.label("Bat %:");
                            let mut lvl = i32::from(draft.battery.level);
                            if ui.add(egui::Slider::new(&mut lvl, 1..=100)).changed() {
                                draft.battery.level = lvl as u8;
                                edited = true;
                            }
                            egui::ComboBox::from_id_salt("bat_status")
                                .selected_text(draft.battery.status.sysfs_str())
                                .show_ui(ui, |ui| {
                                    edited |= ui.selectable_value(&mut draft.battery.status, BatteryStatus::Discharging, "Discharging").changed();
                                    edited |= ui.selectable_value(&mut draft.battery.status, BatteryStatus::Charging, "Charging").changed();
                                    edited |= ui.selectable_value(&mut draft.battery.status, BatteryStatus::NotCharging, "Not charging").changed();
                                    edited |= ui.selectable_value(&mut draft.battery.status, BatteryStatus::Full, "Full").changed();
                                });
                        });
                        cols[1].horizontal_wrapped(|ui| {
                            ui.label("mV:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.battery.voltage_mv).range(2800..=5000)).changed();
                            ui.label("Temp (0.1°C):");
                            edited |= ui.add(egui::DragValue::new(&mut draft.battery.temperature_tenths_c).range(0..=650)).changed();
                        });
                        edited |= prop_input(&mut cols[1], "Bat Health", &mut draft.battery.health);
                        edited |= prop_input(&mut cols[1], "Bat Tech", &mut draft.battery.technology);
                        cols[1].horizontal_wrapped(|ui| {
                            ui.label("GPS Lat:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.sensor.latitude_deg).speed(0.01).range(-90.0..=90.0)).changed();
                            ui.label("Lon:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.sensor.longitude_deg).speed(0.01).range(-180.0..=180.0)).changed();
                            ui.label("Alt:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.sensor.altitude_m).speed(1.0).range(-400.0..=20000.0)).changed();
                        });
                        cols[1].horizontal_wrapped(|ui| {
                            ui.label("Speed m/s:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.sensor.speed_mps).speed(0.2).range(0.0..=300.0)).changed();
                            ui.label("Lux:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.sensor.base_light_lux).speed(5.0).range(0.0..=100000.0)).changed();
                            ui.label("hPa:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.sensor.base_pressure_hpa).speed(0.5).range(300.0..=1100.0)).changed();
                        });
                    });

                    ui.add_space(8.0);
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Extra Prop:");
                        ui.add(egui::TextEdit::singleline(&mut self.extra_prop_key).hint_text("ro.custom.key").desired_width(150.0));
                        ui.add(egui::TextEdit::singleline(&mut self.extra_prop_val).hint_text("value").desired_width(150.0));
                        if ui.button("Add Extra Prop").clicked() {
                            let k = self.extra_prop_key.trim();
                            let v = self.extra_prop_val.trim();
                            if k.is_empty()
                                || k.bytes().any(|b| b.is_ascii_whitespace())
                                || k.contains(['\n', '\r', '=', '\'', '"', '\\', '$', ';'])
                                || v.contains(['\n', '\r'])
                            {
                                self.set_err("Invalid extra prop: key must be non-empty without spaces, '=', quotes, '$', ';', or newlines.");
                            } else {
                                draft.extra_props.insert(k.to_string(), v.to_string());
                                self.extra_prop_key.clear();
                                self.extra_prop_val.clear();
                                edited = true;
                            }
                        }
                    });
                    if !draft.extra_props.is_empty() {
                        let mut remove_key: Option<String> = None;
                        ui.horizontal_wrapped(|ui| {
                            for (k, v) in &draft.extra_props {
                                if ui.small_button(format!("✕ {k}={v}")).clicked() {
                                    remove_key = Some(k.clone());
                                }
                            }
                        });
                        if let Some(k) = remove_key {
                            draft.extra_props.remove(&k);
                            edited = true;
                        }
                    }

                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Save as Custom ID:");
                        ui.add(egui::TextEdit::singleline(&mut self.custom_profile_id).desired_width(145.0));
                        ui.label("Name:");
                        ui.add(egui::TextEdit::singleline(&mut self.custom_profile_name).desired_width(175.0));
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Save & Apply Custom Spoof")
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(Color32::from_rgb(13, 148, 106)),
                            )
                            .clicked()
                        {
                            let mut to_save = draft.to_custom(
                                self.custom_profile_id.trim(),
                                self.custom_profile_name.trim(),
                            );
                            to_save.category = DeviceCategory::Custom;
                            match self.engine.save_custom_spoof_profile(to_save) {
                                Ok(saved) => {
                                    match self.engine.apply_spoof_to_instance(&inst.id, &saved.id, false) {
                                        Ok(_) => {
                                            self.refresh_all();
                                            self.set_ok(format!("Saved & applied custom spoof '{}'", saved.id));
                                        }
                                        Err(e) => self.set_err(e.to_string()),
                                    }
                                }
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                    });
                });

                if edited {
                    let _ = draft.recompute_fingerprint();
                    self.spoof_draft = Some(draft);
                    self.refresh_spoof_preview();
                }
            }

            ui.add_space(10.0);
            card(ui, "3. Generated Hardware & Prop Previews (C++ Synthesized)", |ui| {
                ui.horizontal_wrapped(|ui| {
                    if self.spoof_leaks.is_empty() {
                        paint_pill_badge(ui, "0 EMULATOR LEAKS DETECTED", STATUS_GREEN, true);
                    } else {
                        paint_pill_badge(ui, "EMULATOR LEAK WARNING", STATUS_RED, true);
                    }
                    if let Some(draft) = &self.spoof_draft {
                        match draft.validate(inst.arch, inst.cpu_cores, inst.memory_mb) {
                            Ok(()) => paint_pill_badge(ui, "DRAFT VALID", STATUS_GREEN, false),
                            Err(asl_spoof::SpoofError::LeakDetected(_)) => {}
                            Err(e) => paint_pill_badge(ui, &format!("CHECK: {e}"), STATUS_AMBER, false),
                        }
                    }
                });
                for f in &self.spoof_leaks {
                    ui.label(
                        RichText::new(format!("[{}] line {}: {} -> {}", f.severity, f.line, f.token, f.raw))
                            .color(STATUS_RED),
                    );
                }
                ui.add_space(6.0);

                ui.columns(2, |cols| {
                    cols[0].label(RichText::new("asl-spoof.prop").strong().color(ACCENT_CYAN));
                    egui::ScrollArea::vertical()
                        .id_salt("scroll_props")
                        .max_height(230.0)
                        .show(&mut cols[0], |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut self.spoof_preview_props.as_str())
                                    .font(FontId::monospace(10.5))
                                    .desired_width(f32::INFINITY),
                            );
                        });

                    cols[1].label(RichText::new("/proc/cpuinfo + /proc/meminfo").strong().color(ACCENT_CYAN));
                    let combined = format!("{}\n---\n{}", self.spoof_preview_cpuinfo, self.spoof_preview_meminfo);
                    egui::ScrollArea::vertical()
                        .id_salt("scroll_cpu")
                        .max_height(230.0)
                        .show(&mut cols[1], |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut combined.as_str())
                                    .font(FontId::monospace(10.5))
                                    .desired_width(f32::INFINITY),
                            );
                        });
                });
            });
        });
    }

    fn draw_modules_tab(&mut self, ui: &mut egui::Ui) {
        let Some(inst) = self.current_instance().cloned() else {
            ui.label("Select an instance first.");
            return;
        };

        egui::ScrollArea::vertical().show(ui, |ui| {
            section_header(
                ui,
                "Modules — Magisk / KernelSU / Zygisk / OverlayFS",
                "Import any Magisk/KernelSU .zip module or directory, or install built-in templates. Enabled modules stack as OverlayFS lowerdirs.",
            );
            ui.add_space(10.0);

            card(ui, "Import External Module (.zip / Directory)", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Module ZIP:").size(11.5).color(TEXT_MUTED));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.import_zip_path)
                            .desired_width(320.0)
                            .hint_text("C:\\path\\to\\PlayIntegrityFix.zip"),
                    );
                    if ui.button("Import ZIP").clicked() {
                        let p = PathBuf::from(self.import_zip_path.trim());
                        match self.engine.import_module_zip(&p) {
                            Ok(m) => {
                                self.refresh_all();
                                self.set_ok(format!("Imported ZIP module '{}' ({})", m.meta.id, m.meta.version));
                            }
                            Err(e) => self.set_err(e.to_string()),
                        }
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Module Dir:").size(11.5).color(TEXT_MUTED));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.import_dir_path)
                            .desired_width(320.0)
                            .hint_text("C:\\path\\to\\unpacked_module"),
                    );
                    if ui.button("Import Folder").clicked() {
                        let p = PathBuf::from(self.import_dir_path.trim());
                        match self.engine.import_module_dir(&p) {
                            Ok(m) => {
                                self.refresh_all();
                                self.set_ok(format!("Imported folder module '{}'", m.meta.id));
                            }
                            Err(e) => self.set_err(e.to_string()),
                        }
                    }
                });
            });

            ui.add_space(10.0);
            card(ui, "Built-in Compatibility Catalog (1-Click Install)", |ui| {
                let installed_ids: Vec<String> = self.modules.iter().map(|m| m.meta.id.clone()).collect();
                for tpl in self.catalog.clone() {
                    let already = installed_ids.contains(&tpl.id);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&tpl.name).strong().color(TEXT_PRIMARY));
                        paint_pill_badge(ui, &tpl.category, TEXT_MUTED, false);
                        paint_pill_badge(ui, &tpl.version, ACCENT_BLUE, false);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(if already { "Reinstall" } else { "Install" })
                                        .fill(if already { BG_CARD_ALT } else { ACCENT_BLUE_DEEP }),
                                )
                                .clicked()
                            {
                                match self.engine.install_builtin_module(&tpl.id) {
                                    Ok(m) => {
                                        self.refresh_all();
                                        self.set_ok(format!("Installed '{}'", m.meta.id));
                                    }
                                    Err(e) => self.set_err(e.to_string()),
                                }
                            }
                        });
                    });
                    ui.label(RichText::new(&tpl.description).size(11.5).color(TEXT_MUTED));
                    ui.separator();
                }
            });

            ui.add_space(10.0);
            card(ui, &format!("Installed Modules & Priority for '{}'", inst.id), |ui| {
                if !self.conflicts.is_empty() {
                    for c in &self.conflicts {
                        ui.label(
                            RichText::new(format!(
                                "⚠ Overlay Conflict on '{}': {:?}",
                                c.relative_path, c.module_ids
                            ))
                            .color(STATUS_AMBER),
                        );
                    }
                    ui.separator();
                }
                if let Some(prep) = &self.prepared {
                    if !prep.arch_warnings.is_empty() {
                        for warn in &prep.arch_warnings {
                            ui.label(RichText::new(format!("⚠ {warn}")).color(STATUS_AMBER));
                        }
                        ui.separator();
                    }
                }

                for m in self.modules.clone() {
                    let priority_pos = inst.enabled_module_ids.iter().position(|id| id == &m.meta.id);
                    let enabled = priority_pos.is_some();
                    ui.horizontal(|ui| {
                        let mut chk = enabled;
                        if ui.checkbox(&mut chk, "").changed() {
                            match self.engine.set_instance_module_enabled(&inst.id, &m.meta.id, chk) {
                                Ok(_) => {
                                    self.refresh_all();
                                    self.set_ok(format!(
                                        "Module '{}' {}",
                                        m.meta.id,
                                        if chk { "enabled" } else { "disabled" }
                                    ));
                                }
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                        if let Some(idx) = priority_pos {
                            paint_pill_badge(ui, &format!("#{}", idx + 1), ACCENT_CYAN, false);
                        }
                        ui.label(RichText::new(&m.meta.name).strong().color(TEXT_PRIMARY));
                        paint_pill_badge(ui, &m.meta.id, TEXT_MUTED, false);
                        paint_pill_badge(ui, m.source.label(), ACCENT_BLUE, false);
                        if m.meta.has_zygisk {
                            paint_pill_badge(ui, "ZYGISK", ACCENT_CYAN, false);
                        }
                        if m.meta.has_system_overlay {
                            paint_pill_badge(
                                ui,
                                &format!("{} overlay files", m.overlay_paths.len()),
                                STATUS_GREEN,
                                false,
                            );
                        }

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("Uninstall").color(STATUS_RED))
                                        .fill(with_alpha(STATUS_RED, 20))
                                        .stroke(Stroke::new(1.0_f32, with_alpha(STATUS_RED, 85))),
                                )
                                .clicked()
                            {
                                if let Err(e) = self.engine.remove_module(&m.meta.id) {
                                    self.set_err(e.to_string());
                                } else {
                                    self.refresh_all();
                                    self.set_ok(format!("Removed '{}'", m.meta.id));
                                }
                            }
                            if enabled {
                                if ui.button("↓").clicked() {
                                    let _ = self.engine.move_instance_module(&inst.id, &m.meta.id, false);
                                    self.refresh_all();
                                }
                                if ui.button("↑").clicked() {
                                    let _ = self.engine.move_instance_module(&inst.id, &m.meta.id, true);
                                    self.refresh_all();
                                }
                            }
                        });
                    });
                    ui.label(
                        RichText::new(format!("by {} — {}", m.meta.author, m.meta.description))
                            .size(11.0)
                            .color(TEXT_MUTED),
                    );
                    ui.separator();
                }
            });
        });
    }

    fn draw_control_tab(&mut self, ui: &mut egui::Ui) {
        let Some(mut inst) = self.current_instance().cloned() else {
            ui.label("Select an instance first.");
            return;
        };

        egui::ScrollArea::vertical().show(ui, |ui| {
            section_header(
                ui,
                "ADB, Root & Shizuku Control Matrix",
                "Configure TCP/TLS debugging, KernelSU/Magisk superuser rules, and instant Shizuku privilege orchestration.",
            );
            ui.add_space(10.0);

            ui.columns(3, |cols| {
                // ADB Card
                card(&mut cols[0], "ADB Bridge", |ui| {
                    paint_pill_badge(
                        ui,
                        if inst.adb.enabled { "ENABLED" } else { "DISABLED" },
                        if inst.adb.enabled { ACCENT_BLUE } else { TEXT_MUTED },
                        inst.adb.enabled,
                    );
                    ui.add_space(6.0);
                    let mut changed = false;
                    changed |= ui.checkbox(&mut inst.adb.enabled, "Enable ADB TCP Bridge").changed();
                    ui.horizontal(|ui| {
                        ui.label("TCP Port:");
                        changed |= ui.add(egui::DragValue::new(&mut inst.adb.port).range(1024..=65535)).changed();
                    });
                    changed |= ui.checkbox(&mut inst.adb.wireless_debugging, "Wireless Debugging (TLS)").changed();
                    changed |= ui.checkbox(&mut inst.adb.auto_connect, "Auto-connect on boot").changed();
                    ui.separator();
                    kv_row(ui, "Host adb CLI", if self.adb_probe.binary_found { "Installed" } else { "Not on PATH" });
                    ui.add_space(6.0);
                    if ui.button("Connect 127.0.0.1").clicked() {
                        let inst_id = inst.id.clone();
                        self.spawn_bg_task(
                            ui.ctx().clone(),
                            &format!("Connecting ADB for '{inst_id}'..."),
                            move |eng| match eng.adb_connect_instance(&inst_id) {
                                Ok(res) => Ok((format!("ADB: {}", res.stdout.trim()), false)),
                                Err(e) => Err(e.to_string()),
                            },
                        );
                    }
                    if changed {
                        match self.engine.update_adb_settings(&inst.id, inst.adb.clone()) {
                            Ok(_) => {
                                self.refresh_all();
                                self.set_ok("Saved ADB settings.");
                            }
                            Err(e) => self.set_err(e.to_string()),
                        }
                    }
                });

                // Root Card
                card(&mut cols[1], "Root Access (su / KSU / Magisk)", |ui| {
                    paint_pill_badge(
                        ui,
                        if inst.root.enabled { "ACTIVE" } else { "OFF" },
                        if inst.root.enabled { STATUS_GREEN } else { TEXT_MUTED },
                        inst.root.enabled,
                    );
                    ui.add_space(6.0);
                    let mut changed = false;
                    changed |= ui.checkbox(&mut inst.root.enabled, "Enable Root Access").changed();
                    ui.label("Root Engine:");
                    egui::ComboBox::from_id_salt("root_mode_cb")
                        .width(ui.available_width())
                        .selected_text(inst.root.mode.label())
                        .show_ui(ui, |ui| {
                            changed |= ui.selectable_value(&mut inst.root.mode, RootMode::KernelSuNative, RootMode::KernelSuNative.label()).changed();
                            changed |= ui.selectable_value(&mut inst.root.mode, RootMode::MagiskDaemon, RootMode::MagiskDaemon.label()).changed();
                            changed |= ui.selectable_value(&mut inst.root.mode, RootMode::AslSuBridge, RootMode::AslSuBridge.label()).changed();
                        });
                    ui.label("Superuser Policy:");
                    egui::ComboBox::from_id_salt("su_policy_cb")
                        .width(ui.available_width())
                        .selected_text(inst.root.policy.label())
                        .show_ui(ui, |ui| {
                            changed |= ui.selectable_value(&mut inst.root.policy, SuPolicy::Allowlist, SuPolicy::Allowlist.label()).changed();
                            changed |= ui.selectable_value(&mut inst.root.policy, SuPolicy::Prompt, SuPolicy::Prompt.label()).changed();
                            changed |= ui.selectable_value(&mut inst.root.policy, SuPolicy::AllowAll, SuPolicy::AllowAll.label()).changed();
                        });
                    changed |= ui.checkbox(&mut inst.root.mount_namespace_isolation, "Mount Namespace Isolation").changed();
                    changed |= ui.checkbox(&mut inst.root.hide_root, "Hide Root (DenyList / Shamiko)").changed();

                    ui.separator();
                    ui.label(RichText::new("Root Allowlist:").strong().size(11.5));
                    for pkg in inst.root.allowlist_packages.clone() {
                        ui.horizontal(|ui| {
                            ui.add(egui::Label::new(RichText::new(&pkg).size(11.0)).truncate());
                            if ui.small_button("Revoke").clicked() {
                                revoke_root_package(&mut inst.root, &pkg);
                                changed = true;
                            }
                        });
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.root_pkg_input).desired_width(140.0));
                        if ui.button("Grant").clicked() {
                            match grant_root_package(&mut inst.root, self.root_pkg_input.trim()) {
                                Ok(_) => changed = true,
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                    });
                    ui.separator();
                    ui.label(RichText::new("Root DenyList:").strong().size(11.5));
                    for pkg in inst.root.denylist_packages.clone() {
                        ui.horizontal(|ui| {
                            ui.add(egui::Label::new(RichText::new(&pkg).size(11.0).color(TEXT_MUTED)).truncate());
                            if ui.small_button("Remove").clicked() {
                                undeny_root_package(&mut inst.root, &pkg);
                                changed = true;
                            }
                        });
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.deny_pkg_input).desired_width(140.0));
                        if ui.button("Add Deny").clicked() {
                            match deny_root_package(&mut inst.root, self.deny_pkg_input.trim()) {
                                Ok(_) => changed = true,
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                    });
                    if changed {
                        match self.engine.update_root_settings(&inst.id, inst.root.clone()) {
                            Ok(_) => {
                                self.refresh_all();
                                self.set_ok("Saved Root settings.");
                            }
                            Err(e) => self.set_err(e.to_string()),
                        }
                    }
                });

                // Shizuku Card
                card(&mut cols[2], "Shizuku Service Bridge", |ui| {
                    paint_pill_badge(
                        ui,
                        if inst.shizuku.enabled { "READY" } else { "OFF" },
                        if inst.shizuku.enabled { ACCENT_CYAN } else { TEXT_MUTED },
                        inst.shizuku.enabled,
                    );
                    ui.add_space(6.0);
                    let mut changed = false;
                    changed |= ui.checkbox(&mut inst.shizuku.enabled, "Enable Shizuku Service").changed();
                    ui.label("Shizuku Backend Mode:");
                    egui::ComboBox::from_id_salt("shizuku_mode_cb")
                        .width(ui.available_width())
                        .selected_text(inst.shizuku.mode.label())
                        .show_ui(ui, |ui| {
                            changed |= ui.selectable_value(&mut inst.shizuku.mode, ShizukuMode::RootBacked, ShizukuMode::RootBacked.label()).changed();
                            changed |= ui.selectable_value(&mut inst.shizuku.mode, ShizukuMode::AdbBacked, ShizukuMode::AdbBacked.label()).changed();
                        });
                    changed |= ui.checkbox(&mut inst.shizuku.auto_start, "Auto-start on Android boot").changed();
                    if ui.button("Trigger Shizuku via ADB").clicked() {
                        let inst_id = inst.id.clone();
                        self.spawn_bg_task(
                            ui.ctx().clone(),
                            &format!("Triggering Shizuku via ADB for '{inst_id}'..."),
                            move |eng| match eng.shizuku_adb_start(&inst_id) {
                                Ok(res) => Ok((format!("Shizuku triggered: {}", res.stdout.trim()), false)),
                                Err(e) => Err(e.to_string()),
                            },
                        );
                    }

                    ui.separator();
                    ui.label(RichText::new("Authorized Packages:").strong().size(11.5));
                    for pkg in inst.shizuku.authorized_packages.clone() {
                        ui.horizontal(|ui| {
                            ui.add(egui::Label::new(RichText::new(&pkg).size(11.0)).truncate());
                            if ui.small_button("Revoke").clicked() {
                                revoke_shizuku_package(&mut inst.shizuku, &pkg);
                                changed = true;
                            }
                        });
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.shizuku_pkg_input).desired_width(140.0));
                        if ui.button("Authorize").clicked() {
                            match authorize_shizuku_package(&mut inst.shizuku, self.shizuku_pkg_input.trim()) {
                                Ok(_) => changed = true,
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                    });
                    if changed {
                        match self.engine.update_shizuku_settings(&inst.id, inst.shizuku.clone()) {
                            Ok(_) => {
                                self.refresh_all();
                                self.set_ok("Saved Shizuku settings.");
                            }
                            Err(e) => self.set_err(e.to_string()),
                        }
                    }
                });
            });

            ui.add_space(10.0);
            if let Some(prep) = &self.prepared {
                card(ui, "Generated Android Runtime Control Scripts (init.asl.rc & su_policy.json)", |ui| {
                    ui.columns(2, |cols| {
                        cols[0].label(RichText::new("init.asl.rc").strong().color(ACCENT_CYAN));
                        egui::ScrollArea::vertical()
                            .id_salt("init_rc_scroll")
                            .max_height(240.0)
                            .show(&mut cols[0], |ui| {
                                ui.add(
                                    egui::TextEdit::multiline(&mut prep.scripts.init_asl_rc.as_str())
                                        .font(FontId::monospace(10.5))
                                        .desired_width(f32::INFINITY),
                                );
                            });
                        cols[1].label(
                            RichText::new("su_policy.json + shizuku_starter.sh + asl-early-bind.sh")
                                .strong()
                                .color(ACCENT_CYAN),
                        );
                        let right = format!(
                            "{}\n\n{}\n\n{}",
                            prep.scripts.su_policy_json,
                            prep.scripts.shizuku_starter_sh,
                            prep.scripts.early_bind_sh
                        );
                        egui::ScrollArea::vertical()
                            .id_salt("su_pol_scroll")
                            .max_height(240.0)
                            .show(&mut cols[1], |ui| {
                                ui.add(
                                    egui::TextEdit::multiline(&mut right.as_str())
                                        .font(FontId::monospace(10.5))
                                        .desired_width(f32::INFINITY),
                                );
                            });
                    });
                });
            }
        });
    }

    fn draw_kernel_logs_tab(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            section_header(
                ui,
                "Host Kernel & Zero-Emulation Diagnostics",
                "Real-time Linux namespace, binderfs, DRM/Wayland, and cgroup v2 readiness telemetry.",
            );
            ui.add_space(10.0);

            card(ui, "AslHostProbe (C++20 Native Kernel Prober)", |ui| {
                let p = &self.host_probe;
                let checks = [
                    p.is_linux,
                    p.user_namespaces_ok,
                    p.pid_mount_net_ns_ok,
                    p.binderfs_available,
                    p.legacy_binder_available,
                    p.memfd_available,
                    p.ashmem_available,
                    p.cgroup_v2_available,
                    p.dri_render_available,
                    p.wayland_socket_available,
                ];
                let ready_count = checks.iter().filter(|&&b| b).count();

                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(&p.summary)
                            .strong()
                            .color(if p.zero_emulation_ready() { STATUS_GREEN } else { STATUS_AMBER }),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        paint_pill_badge(
                            ui,
                            &format!("{ready_count} / {} CAPABILITIES", checks.len()),
                            if p.zero_emulation_ready() { STATUS_GREEN } else { STATUS_AMBER },
                            true,
                        );
                    });
                });
                ui.add_space(6.0);
                paint_meter_bar(
                    ui,
                    "Zero-Emulation Readiness",
                    &format!("{}%", ready_count * 10),
                    ready_count as f32 / checks.len() as f32,
                    if p.zero_emulation_ready() { STATUS_GREEN } else { STATUS_AMBER },
                    ACCENT_CYAN,
                );
                ui.add_space(8.0);
                ui.separator();
                ui.columns(2, |cols| {
                    probe_row(&mut cols[0], "Linux Host Kernel", p.is_linux);
                    probe_row(&mut cols[0], "User Namespaces (CLONE_NEWUSER)", p.user_namespaces_ok);
                    probe_row(&mut cols[0], "PID / Mount / Net Namespaces", p.pid_mount_net_ns_ok);
                    probe_row(&mut cols[0], "BinderFS (/dev/binderfs)", p.binderfs_available);
                    probe_row(&mut cols[0], "Legacy Binder (/dev/binder)", p.legacy_binder_available);
                    probe_row(&mut cols[1], "memfd_create syscall", p.memfd_available);
                    probe_row(&mut cols[1], "ashmem (/dev/ashmem)", p.ashmem_available);
                    probe_row(&mut cols[1], "cgroup v2 controllers", p.cgroup_v2_available);
                    probe_row(&mut cols[1], "DRM Render Node (/dev/dri)", p.dri_render_available);
                    probe_row(&mut cols[1], "Wayland Socket", p.wayland_socket_available);
                });
            });

            ui.add_space(10.0);
            card(ui, "Instance Runtime Event Log", |ui| {
                if let Some(prep) = &self.prepared {
                    ui.label(
                        RichText::new(format!("Workspace Rootfs Path: {}", prep.paths.rootfs_dir.display()))
                            .size(11.5)
                            .monospace()
                            .color(TEXT_SECONDARY),
                    );
                    ui.label(
                        RichText::new("Place an architecture-matched Android system image (with /init) into Rootfs Path on Linux to boot.")
                            .size(11.5)
                            .color(TEXT_MUTED),
                    );
                }
                ui.separator();
                egui::ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut self.logs_text.as_str())
                            .font(FontId::monospace(11.0))
                            .desired_width(f32::INFINITY),
                    );
                });
            });
        });
    }
}

impl AslDesktopApp {
    pub fn ui_frame(&mut self, ctx: &egui::Context) {
        self.poll_bg_events();
        self.draw_top_bar(ctx);
        self.draw_nav_rail(ctx);
        self.draw_status_footer(ctx);

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG_OBSIDIAN).inner_margin(Margin::same(14.0)))
            .show(ctx, |ui| match self.tab {
                NavTab::Player => self.draw_player_tab(ui),
                NavTab::Instances => self.draw_instances_tab(ui),
                NavTab::Spoofer => self.draw_spoofer_tab(ui),
                NavTab::Modules => self.draw_modules_tab(ui),
                NavTab::Control => self.draw_control_tab(ui),
                NavTab::KernelLogs => self.draw_kernel_logs_tab(ui),
            });
    }
}

impl eframe::App for AslDesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.ui_frame(ctx);
    }
}

fn android_app_shell(
    ui: &mut egui::Ui,
    phone_app: &mut PhoneScreenApp,
    title: &str,
    body: impl FnOnce(&mut egui::Ui),
) {
    let mut go_home = false;
    android_app_shell_frame(ui, title, &mut go_home, body);
    if go_home {
        *phone_app = PhoneScreenApp::Home;
    }
}

fn android_app_shell_frame(
    ui: &mut egui::Ui,
    title: &str,
    go_home: &mut bool,
    body: impl FnOnce(&mut egui::Ui),
) {
    egui::Frame::none()
        .fill(Color32::from_rgba_unmultiplied(11, 16, 28, 225))
        .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
        .rounding(12.0)
        .inner_margin(Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                if ui.small_button("← Home").clicked() {
                    *go_home = true;
                }
                ui.label(RichText::new(title).strong().size(12.5).color(ACCENT_CYAN));
            });
            ui.separator();
            body(ui);
        });
}

fn section_header(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).strong().size(18.0).color(TEXT_PRIMARY));
    ui.label(RichText::new(subtitle).size(12.0).color(TEXT_MUTED));
}

fn card(ui: &mut egui::Ui, title: &str, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
        .rounding(12.0)
        .inner_margin(Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).strong().size(13.5).color(TEXT_PRIMARY));
            ui.add_space(6.0);
            add_contents(ui);
        });
}

fn kv_row(ui: &mut egui::Ui, k: &str, v: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(k).size(11.2).color(TEXT_MUTED));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(v)
                        .size(11.2)
                        .monospace()
                        .color(TEXT_PRIMARY),
                )
                .truncate(),
            );
        });
    });
}

fn prop_input(ui: &mut egui::Ui, label: &str, value: &mut String) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.add_sized(
            [110.0, 20.0],
            egui::Label::new(RichText::new(label).size(11.2).color(TEXT_MUTED)),
        );
        changed = ui
            .add(egui::TextEdit::singleline(value).desired_width(ui.available_width()))
            .changed();
    });
    changed
}

fn probe_row(ui: &mut egui::Ui, label: &str, ok: bool) {
    ui.horizontal(|ui| {
        let (sym, col) = if ok { ("✓", STATUS_GREEN) } else { ("✕", STATUS_RED) };
        ui.label(RichText::new(sym).strong().color(col));
        ui.label(RichText::new(label).size(12.0).color(TEXT_PRIMARY));
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn desktop_app_state_actions_work_without_window() {
        let tmp = tempdir().unwrap();
        let engine = AslEngine::open(tmp.path()).unwrap();
        engine.ensure_default_setup().unwrap();

        let mut app = AslDesktopApp::new(engine);
        assert_eq!(app.instances.len(), 2);
        assert!(!app.profiles.is_empty());
        assert!(app.prepared.is_some());
        assert!(app.spoof_leaks.is_empty());

        app.step_sensors_now(true);
        assert!(app.sensor_sample.gyro_x.abs() > 1.0);

        let before_orient = app.current_instance().unwrap().display.orientation;
        app.toggle_orientation();
        let after_orient = app.current_instance().unwrap().display.orientation;
        assert_ne!(before_orient, after_orient);

        app.teleport_gps(35.6762, 139.6503);
        assert!((app.sensor_sample.latitude_deg - 35.6762).abs() < 0.01);
    }

    #[test]
    fn headless_egui_renders_all_tabs_and_phone_apps_without_panic_or_overlap() {
        let tmp = tempdir().unwrap();
        let engine = AslEngine::open(tmp.path()).unwrap();
        engine.ensure_default_setup().unwrap();

        let mut app = AslDesktopApp::new(engine);
        let ctx = egui::Context::default();
        configure_theme(&ctx);

        let tabs = [
            NavTab::Player,
            NavTab::Instances,
            NavTab::Spoofer,
            NavTab::Modules,
            NavTab::Control,
            NavTab::KernelLogs,
        ];
        let phone_apps = [
            PhoneScreenApp::Home,
            PhoneScreenApp::DeviceInfoHw,
            PhoneScreenApp::RootManager,
            PhoneScreenApp::ShizukuApp,
            PhoneScreenApp::Terminal,
            PhoneScreenApp::Sensors,
            PhoneScreenApp::ApkInstaller,
        ];

        for (w, h) in [
            (860.0_f32, 560.0_f32),
            (920.0_f32, 620.0_f32),
            (1100.0_f32, 720.0_f32),
            (1420.0_f32, 880.0_f32),
            (1920.0_f32, 1080.0_f32),
        ] {
            for tab in tabs {
                app.tab = tab;
                let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(w, h));
                let raw_input = egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                let _ = ctx.run(raw_input, |ctx| {
                    app.ui_frame(ctx);
                });

                if tab == NavTab::Player {
                    let rects = app.last_player_rects.expect("player layout rects recorded");
                    assert!(
                        rects.stage.right() < rects.toolbar.left(),
                        "stage overlaps toolbar at {w}x{h}: {:?} vs {:?}",
                        rects.stage,
                        rects.toolbar
                    );
                    assert!(
                        rects.toolbar_frame.right() <= rects.telemetry_frame.left() + 1.0,
                        "toolbar frame overlaps telemetry frame at {w}x{h}: {:?} vs {:?}",
                        rects.toolbar_frame,
                        rects.telemetry_frame
                    );
                    assert!(
                        rects.telemetry_frame.right() <= w + 1.0
                            && rects.telemetry_frame.width() <= rects.telemetry.width() + 1.0,
                        "telemetry frame overflows viewport at {w}x{h}: {:?} vs {:?}",
                        rects.telemetry_frame,
                        rects.telemetry
                    );
                    assert!(
                        rects.telemetry_frame.bottom() <= h + 1.0 && rects.stage.bottom() <= h + 1.0,
                        "player panels overflow viewport height at {w}x{h}: {:?} / {:?}",
                        rects.stage,
                        rects.telemetry_frame
                    );
                    assert!(
                        rects.bezel.width() >= 180.0
                            && rects.bezel.right() <= rects.stage.right() + 1.0
                            && rects.bezel.bottom() <= rects.stage.bottom() + 1.0,
                        "bezel bounds invalid at {w}x{h}: {:?} inside {:?}",
                        rects.bezel,
                        rects.stage
                    );
                    assert!(
                        rects.phone_nav.bottom() <= rects.phone_screen.bottom() + 1.0,
                        "phone nav bar overflows phone screen at {w}x{h}: {:?} vs {:?}",
                        rects.phone_nav,
                        rects.phone_screen
                    );
                }
            }
        }

        // Unsaved draft edits in Spoofer must survive randomize_draft_and_apply
        if let Some(mut draft) = app.spoof_draft.clone() {
            draft.build.model = "Custom-Draft-99".into();
            app.spoof_draft = Some(draft);
        }
        let inst = app.current_instance().unwrap().clone();
        app.randomize_draft_and_apply(&inst);
        assert_eq!(app.spoof_draft.as_ref().unwrap().build.model, "Custom-Draft-99");

        // Teleporting GPS on a clone sharing a custom profile must isolate the clone's profile
        app.teleport_gps(48.8566, 2.3522);
        let after_tp = app.current_instance().unwrap().clone();
        let prof_before_clone = app.engine.get_spoof_profile(&after_tp.spoof_profile_id).unwrap();
        let cloned = app.engine.clone_instance(&after_tp.id, "gps-clone", "GPS Clone").unwrap();
        app.refresh_all();
        app.select_instance(&cloned.id);
        app.teleport_gps(35.6762, 139.6503);
        let parent_after_clone_tp = app.engine.get_spoof_profile(&prof_before_clone.id).unwrap();
        assert!((parent_after_clone_tp.sensor.latitude_deg - 48.8566).abs() < 0.001);

        // Test both portrait and landscape phone apps on Player Viewport (including narrow 920x620)
        app.tab = NavTab::Player;
        app.show_gps_popup = true;
        for (w, h) in [(920.0_f32, 620.0_f32), (1420.0_f32, 880.0_f32)] {
            for _ in 0..2 {
                for phone_app in phone_apps {
                    app.phone_app = phone_app;
                    let raw_input = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(w, h),
                        )),
                        ..Default::default()
                    };
                    let _ = ctx.run(raw_input, |ctx| {
                        app.ui_frame(ctx);
                    });
                    let rects = app.last_player_rects.expect("player layout rects recorded");
                    assert!(
                        rects.telemetry_frame.right() <= w + 1.0,
                        "telemetry frame overflows {w}x{h} on {phone_app:?}: {:?}",
                        rects.telemetry_frame
                    );
                    assert!(
                        rects.phone_nav.bottom() <= rects.phone_screen.bottom() + 1.0,
                        "phone nav overflows phone screen at {w}x{h} on {phone_app:?}: {:?} vs {:?}",
                        rects.phone_nav,
                        rects.phone_screen
                    );
                }
                app.toggle_orientation();
            }
        }
    }
}
