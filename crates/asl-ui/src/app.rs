use std::path::PathBuf;

use asl_adb_shizuku::{
    authorize_shizuku_package, deny_root_package, grant_root_package, revoke_root_package,
    revoke_shizuku_package, undeny_root_package, AdbProbeResult,
};
use asl_core::{
    GraphicsBackend, HostArch, InstanceConfig, InstanceState, Orientation, RootMode, ShizukuMode,
    SuPolicy,
};
use asl_ffi::{HostProbe, LeakFinding, SensorSample};
use asl_modules::{InstalledModule, ModuleCatalogTemplate, ModuleConflict};
use asl_runtime::{AslEngine, PreparedRuntime};
use asl_spoof::{BatteryStatus, DeviceCategory, SpoofProfile};
use eframe::egui::{self, Align, Color32, FontId, Layout, Margin, RichText, Rounding, Stroke, Vec2};

const BG_OBSIDIAN: Color32 = Color32::from_rgb(8, 11, 18);
const BG_RAIL: Color32 = Color32::from_rgb(13, 18, 29);
const BG_CARD: Color32 = Color32::from_rgb(18, 25, 39);
const BG_CARD_ALT: Color32 = Color32::from_rgb(24, 34, 52);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(36, 50, 75);
const ACCENT_BLUE: Color32 = Color32::from_rgb(59, 130, 246);
const ACCENT_CYAN: Color32 = Color32::from_rgb(6, 214, 255);
const STATUS_GREEN: Color32 = Color32::from_rgb(16, 185, 129);
const STATUS_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
const STATUS_RED: Color32 = Color32::from_rgb(239, 68, 68);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 252);
const TEXT_MUTED: Color32 = Color32::from_rgb(142, 160, 186);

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
    visuals.extreme_bg_color = BG_OBSIDIAN;
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = BG_CARD_ALT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(35, 50, 76);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.widgets.active.bg_fill = ACCENT_BLUE;
    visuals.widgets.active.fg_stroke = Stroke::new(1.5_f32, Color32::WHITE);
    visuals.selection.bg_fill = ACCENT_BLUE.linear_multiply(0.45);
    visuals.window_rounding = Rounding::same(12.0);
    visuals.widgets.noninteractive.rounding = Rounding::same(8.0);
    visuals.widgets.inactive.rounding = Rounding::same(8.0);
    visuals.widgets.hovered.rounding = Rounding::same(8.0);
    visuals.widgets.active.rounding = Rounding::same(8.0);
    ctx.set_visuals(visuals);

    ctx.style_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 7.0);
        style.spacing.button_padding = Vec2::new(10.0, 5.0);
        style.spacing.scroll = egui::style::ScrollStyle {
            floating: true,
            bar_width: 6.0,
            handle_min_length: 24.0,
            ..Default::default()
        };
    });
}

pub struct AslDesktopApp {
    engine: AslEngine,
    tab: NavTab,
    phone_app: PhoneScreenApp,
    host_probe: HostProbe,
    adb_probe: AdbProbeResult,
    instances: Vec<InstanceConfig>,
    selected_instance_id: String,
    profiles: Vec<SpoofProfile>,
    spoof_draft: Option<SpoofProfile>,
    spoof_preview_props: String,
    spoof_preview_cpuinfo: String,
    spoof_preview_meminfo: String,
    spoof_leaks: Vec<LeakFinding>,
    modules: Vec<InstalledModule>,
    catalog: Vec<ModuleCatalogTemplate>,
    conflicts: Vec<ModuleConflict>,
    prepared: Option<PreparedRuntime>,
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
    sensor_sample: SensorSample,
    show_gps_popup: bool,
    terminal_view_idx: usize,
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
        let adb_probe = engine.probe_adb();
        let default_arch = HostArch::from_str_loose(&host_probe.host_arch).unwrap_or(HostArch::X86_64);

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
        };
        app.refresh_all();
        app
    }

    pub fn refresh_all(&mut self) {
        self.instances = self.engine.list_instances().unwrap_or_default();
        if self.selected_instance_id.is_empty()
            || !self.instances.iter().any(|i| i.id == self.selected_instance_id)
        {
            self.selected_instance_id = self
                .instances
                .first()
                .map(|i| i.id.clone())
                .unwrap_or_default();
        }
        self.profiles = self.engine.list_spoof_profiles().unwrap_or_default();
        if !self.profiles.iter().any(|p| p.id == self.new_inst_preset) {
            self.new_inst_preset = self
                .profiles
                .first()
                .map(|p| p.id.clone())
                .unwrap_or_else(|| "samsung-s24-ultra".into());
        }
        self.modules = self.engine.list_modules().unwrap_or_default();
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

    fn current_instance(&self) -> Option<&InstanceConfig> {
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

    fn randomize_draft_and_apply(&mut self, inst: &InstanceConfig) {
        if let Some(mut draft) = self.spoof_draft.clone() {
            let shared_with_other = self
                .instances
                .iter()
                .any(|other| other.id != inst.id && other.spoof_profile_id == draft.id);
            if draft.is_preset || shared_with_other {
                let base_id = format!("custom-{}", inst.id);
                let unique_id = if self
                    .instances
                    .iter()
                    .any(|other| other.id != inst.id && other.spoof_profile_id == base_id)
                {
                    let mut idx = 2usize;
                    loop {
                        let cand = format!("{base_id}-{idx}");
                        if !self
                            .instances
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

    fn toggle_orientation(&mut self) {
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
        egui::TopBottomPanel::top("asl_top_bar")
            .exact_height(56.0)
            .frame(egui::Frame::none().fill(BG_RAIL).inner_margin(Margin::symmetric(14.0, 8.0)))
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    // BlueStacks-style brand badge
                    egui::Frame::none()
                        .fill(ACCENT_BLUE)
                        .rounding(6.0)
                        .inner_margin(Margin::symmetric(9.0, 4.0))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("ASL")
                                    .strong()
                                    .size(15.0)
                                    .color(Color32::WHITE),
                            );
                        });
                    ui.add_space(6.0);
                    let wide = ctx.screen_rect().width() >= 1260.0;
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(if wide {
                                "Android Subsystem for Linux"
                            } else {
                                "ASL Native"
                            })
                            .strong()
                            .size(13.5)
                            .color(TEXT_PRIMARY),
                        );
                        if wide {
                            ui.label(
                                RichText::new("0% EMULATION • LINUX NAMESPACES + BINDERFS + WAYLAND")
                                    .size(10.0)
                                    .color(ACCENT_CYAN),
                            );
                        }
                    });

                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(6.0);

                    // Active instance dropdown
                    if wide {
                        ui.label(RichText::new("Instance:").color(TEXT_MUTED).size(12.0));
                    }
                    let current_label = self
                        .current_instance()
                        .map(|i| format!("{} ({})", i.name, i.arch.as_str()))
                        .unwrap_or_else(|| "None".into());
                    let mut newly_selected: Option<String> = None;
                    egui::ComboBox::from_id_salt("top_inst_select")
                        .selected_text(current_label)
                        .width(if wide { 210.0 } else { 155.0 })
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
                        ui.add_space(6.0);
                        let (dot_col, state_txt) = match inst.state {
                            InstanceState::Running => (STATUS_GREEN, "RUNNING"),
                            InstanceState::Starting => (STATUS_AMBER, "BOOTING"),
                            InstanceState::Stopping => (STATUS_AMBER, "STOPPING"),
                            InstanceState::Error => (STATUS_RED, "KERNEL GUARD"),
                            InstanceState::Stopped => (TEXT_MUTED, "READY"),
                        };
                        badge(ui, state_txt, dot_col);
                        if wide {
                            badge(
                                ui,
                                &format!("{}C / {}GB", inst.cpu_cores, inst.memory_mb / 1024),
                                BG_CARD_ALT,
                            );
                        }
                        if inst.adb.enabled {
                            badge(ui, &format!("ADB :{}", inst.adb.port), ACCENT_BLUE);
                        }
                        if inst.root.enabled {
                            badge(ui, "ROOT", STATUS_GREEN);
                        }
                        if inst.shizuku.enabled {
                            badge(ui, if wide { "SHIZUKU" } else { "SHZ" }, ACCENT_CYAN);
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Refresh").clicked() {
                            self.host_probe = self.engine.probe_host().unwrap_or(self.host_probe.clone());
                            self.adb_probe = self.engine.probe_adb();
                            self.refresh_all();
                            self.set_ok("Refreshed host probe & instance state.");
                        }
                        if let Some(inst) = self.current_instance() {
                            if inst.state == InstanceState::Running {
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new("Stop Container").color(Color32::WHITE))
                                            .fill(STATUS_RED),
                                    )
                                    .clicked()
                                {
                                    self.run_stop_instance();
                                }
                            } else {
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new("▶ Launch Native").strong().color(Color32::WHITE))
                                            .fill(STATUS_GREEN),
                                    )
                                    .clicked()
                                {
                                    self.run_start_instance();
                                }
                                if ui.button("Preflight").clicked() {
                                    self.run_preflight();
                                }
                            }
                        }
                    });
                });
            });
    }

    fn draw_nav_rail(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("asl_nav_rail")
            .exact_width(185.0)
            .resizable(false)
            .frame(egui::Frame::none().fill(BG_RAIL).inner_margin(Margin::symmetric(10.0, 12.0)))
            .show(ctx, |ui| {
                let items = [
                    (NavTab::Player, "📱  Player Viewport", "Live screen & toolbar"),
                    (NavTab::Instances, "🗂  Multi-Instance", "Clone, CPU/RAM, GPU"),
                    (NavTab::Spoofer, "🛡  Device Spoofer", "Presets + custom IDs"),
                    (NavTab::Modules, "🧩  Modules", "Magisk / KSU / Zygisk"),
                    (NavTab::Control, "⚙  ADB / Root / Shizuku", "Services & ACLs"),
                    (NavTab::KernelLogs, "🐧  Kernel & Logs", "Host probe & logs"),
                ];

                for (tab, title, subtitle) in items {
                    let active = self.tab == tab;
                    let fill = if active {
                        ACCENT_BLUE.linear_multiply(0.28)
                    } else {
                        Color32::TRANSPARENT
                    };
                    let stroke = if active {
                        Stroke::new(1.0_f32, ACCENT_BLUE)
                    } else {
                        Stroke::new(1.0_f32, Color32::TRANSPARENT)
                    };

                    let resp = egui::Frame::none()
                        .fill(fill)
                        .stroke(stroke)
                        .rounding(8.0)
                        .inner_margin(Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(title)
                                        .size(13.0)
                                        .strong()
                                        .color(if active { Color32::WHITE } else { TEXT_PRIMARY }),
                                );
                                ui.label(RichText::new(subtitle).size(10.5).color(TEXT_MUTED));
                            });
                        });
                    if active {
                        let rect = resp.response.rect;
                        let bar_rect = egui::Rect::from_min_max(
                            egui::pos2(rect.left() + 1.0, rect.top() + 7.0),
                            egui::pos2(rect.left() + 4.0, rect.bottom() - 7.0),
                        );
                        ui.painter().rect_filled(bar_rect, 2.0, ACCENT_CYAN);
                    }
                    if resp.response.interact(egui::Sense::click()).clicked() {
                        self.tab = tab;
                    }
                    ui.add_space(6.0);
                }

                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    egui::Frame::none()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .rounding(8.0)
                        .inner_margin(Margin::same(8.0))
                        .show(ui, |ui| {
                            let ready = self.host_probe.zero_emulation_ready();
                            let color = if ready { STATUS_GREEN } else { STATUS_AMBER };
                            let label = if ready {
                                "Linux Kernel Ready"
                            } else if self.host_probe.is_linux {
                                "Kernel Prereq Missing"
                            } else {
                                "Non-Linux Control Plane"
                            };
                            ui.label(RichText::new(label).strong().size(11.5).color(color));
                            ui.label(
                                RichText::new(format!(
                                    "{} • {}",
                                    self.host_probe.kernel_release, self.host_probe.host_arch
                                ))
                                .size(10.0)
                                .color(TEXT_MUTED),
                            );
                        });
                });
            });
    }

    fn draw_status_footer(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("asl_status_footer")
            .exact_height(32.0)
            .frame(egui::Frame::none().fill(BG_RAIL).inner_margin(Margin::symmetric(14.0, 6.0)))
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let (ok, msg) = &self.status_banner;
                    let col = if *ok { ACCENT_CYAN } else { STATUS_AMBER };
                    ui.label(RichText::new(if *ok { "●" } else { "▲" }).color(col));
                    ui.label(RichText::new(msg).size(12.0).color(TEXT_PRIMARY));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(asl_ffi::native_version())
                                .size(11.0)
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

        ui.horizontal_top(|ui| {
            // Left: Device Bezel + Android Home / App Canvas
            let avail = ui.available_size();
            let toolbar_w = 172.0_f32;
            let telemetry_w = (avail.x * 0.28).clamp(260.0, 340.0);
            let canvas_w = (avail.x - toolbar_w - telemetry_w - 24.0).max(280.0);
            let canvas_h = (avail.y - 8.0).max(420.0);

            ui.allocate_ui_with_layout(
                Vec2::new(canvas_w, canvas_h),
                Layout::top_down(Align::Center),
                |ui| {
                    let (w_px, h_px) = inst.display.effective_dimensions();
                    let aspect = (w_px as f32) / (h_px as f32).max(1.0);
                    let max_h = (canvas_h - 18.0).max(360.0);
                    let max_w = (canvas_w - 20.0).max(260.0);
                    let (frame_w, frame_h) = if max_w / max_h > aspect {
                        (max_h * aspect, max_h)
                    } else {
                        (max_w, max_w / aspect)
                    };

                    egui::Frame::none()
                        .fill(Color32::from_rgb(7, 10, 16))
                        .stroke(Stroke::new(2.5_f32, Color32::from_rgb(56, 74, 105)))
                        .rounding(26.0)
                        .inner_margin(Margin::same(14.0))
                        .show(ui, |ui| {
                            ui.set_min_size(Vec2::new(frame_w.max(250.0), frame_h.max(400.0)));
                            ui.set_max_size(Vec2::new(frame_w.max(250.0), frame_h.max(400.0)));

                            // Top camera punch-hole + speaker pill
                            let top_rect = ui.available_rect_before_wrap();
                            let cx = top_rect.center().x;
                            let cy = top_rect.top() - 4.0;
                            ui.painter().rect_filled(
                                egui::Rect::from_center_size(egui::pos2(cx, cy), Vec2::new(44.0, 5.0)),
                                2.5,
                                Color32::from_rgb(36, 48, 70),
                            );
                            ui.painter().circle_filled(
                                egui::pos2(cx + 30.0, cy),
                                3.0,
                                Color32::from_rgb(20, 32, 54),
                            );

                            // Android Status Bar
                            ui.horizontal(|ui| {
                                let carrier = profile
                                    .as_ref()
                                    .map(|p| p.radio.carrier_name.as_str())
                                    .unwrap_or("5G");
                                let bat = profile.as_ref().map(|p| p.battery.level).unwrap_or(86);
                                ui.label(RichText::new(format!("16:20  {carrier} 5G")).size(11.0).color(TEXT_PRIMARY));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(RichText::new(format!("🔋 {bat}%")).size(11.0).color(STATUS_GREEN));
                                    if inst.shizuku.enabled {
                                        ui.label(RichText::new("SHZ").size(10.0).strong().color(ACCENT_CYAN));
                                    }
                                    if inst.root.enabled {
                                        ui.label(RichText::new("#SU").size(10.0).strong().color(STATUS_GREEN));
                                    }
                                });
                            });
                            ui.separator();

                            if !self.host_probe.is_linux {
                                egui::Frame::none()
                                    .fill(Color32::from_rgba_unmultiplied(245, 158, 11, 24))
                                    .stroke(Stroke::new(1.0_f32, STATUS_AMBER))
                                    .rounding(6.0)
                                    .inner_margin(Margin::same(6.0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(
                                                "Surface preview mode (Windows host). Zero-emulation Wayland DMA-BUF surface attaches automatically on Linux kernel hosts.",
                                            )
                                            .size(10.5)
                                            .color(STATUS_AMBER),
                                        );
                                    });
                                ui.add_space(6.0);
                            }

                            // Android Screen Content (bounded & scrollable so bottom nav bar never overflows bezel)
                            let content_h = (ui.available_height() - 34.0).max(160.0);
                            ui.allocate_ui(Vec2::new(ui.available_width(), content_h), |ui| {
                                egui::ScrollArea::vertical().id_salt("phone_screen_scroll").show(ui, |ui| {
                                    match self.phone_app {
                                        PhoneScreenApp::Home => {
                                            self.draw_android_home(ui, &inst, profile.as_ref());
                                        }
                                        PhoneScreenApp::DeviceInfoHw => {
                                            self.draw_android_device_info(ui, &inst, profile.as_ref(), &active_leaks);
                                        }
                                        PhoneScreenApp::RootManager => {
                                            self.draw_android_root_app(ui, &inst);
                                        }
                                        PhoneScreenApp::ShizukuApp => {
                                            self.draw_android_shizuku_app(ui, &inst);
                                        }
                                        PhoneScreenApp::Terminal => {
                                            self.draw_android_terminal(ui, &inst, profile.as_ref());
                                        }
                                        PhoneScreenApp::Sensors => {
                                            self.draw_android_sensors_app(ui);
                                        }
                                        PhoneScreenApp::ApkInstaller => {
                                            self.draw_android_apk_app(ui, &inst);
                                        }
                                    }
                                });
                            });

                            // Android Bottom Nav Pill
                            ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
                                ui.horizontal(|ui| {
                                    if ui.button("◀ Back").clicked() {
                                        self.phone_app = PhoneScreenApp::Home;
                                    }
                                    if ui.button("● Home").clicked() {
                                        self.phone_app = PhoneScreenApp::Home;
                                    }
                                    if ui.button("■ Recents").clicked() {
                                        self.phone_app = PhoneScreenApp::DeviceInfoHw;
                                    }
                                });
                            });
                        });
                },
            );

            ui.add_space(8.0);

            // Middle: BlueStacks-style Right Quick-Action Floating Sidebar
            ui.allocate_ui_with_layout(
                Vec2::new(toolbar_w, canvas_h),
                Layout::top_down(Align::Min),
                |ui| {
                    egui::Frame::none()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .rounding(12.0)
                        .inner_margin(Margin::same(8.0))
                        .show(ui, |ui| {
                            ui.set_width((toolbar_w - 16.0).max(120.0));
                            ui.vertical(|ui| {
                                ui.label(RichText::new("Quick Toolbar").strong().size(12.0).color(ACCENT_CYAN));
                                ui.separator();
                                egui::ScrollArea::vertical()
                                    .id_salt("quick_toolbar_scroll")
                                    .show(ui, |ui| {
                                        let btn_w = ui.available_width();

                                        if ui.add_sized([btn_w, 28.0], egui::Button::new("🏠 Home")).clicked() {
                                            self.phone_app = PhoneScreenApp::Home;
                                        }
                                        if ui.add_sized([btn_w, 28.0], egui::Button::new("🔄 Rotate Screen")).clicked() {
                                            self.toggle_orientation();
                                        }
                                        if ui.add_sized([btn_w, 28.0], egui::Button::new("🔊 Volume +")).clicked() {
                                            self.volume_level = (self.volume_level + 10).min(100);
                                            self.set_ok(format!("Media Volume: {}%", self.volume_level));
                                        }
                                        if ui.add_sized([btn_w, 28.0], egui::Button::new("🔉 Volume -")).clicked() {
                                            self.volume_level = self.volume_level.saturating_sub(10);
                                            self.set_ok(format!("Media Volume: {}%", self.volume_level));
                                        }
                                        if ui.add_sized([btn_w, 28.0], egui::Button::new("📳 Shake Device")).clicked() {
                                            self.step_sensors_now(true);
                                        }
                                        if ui.add_sized([btn_w, 28.0], egui::Button::new("📍 GPS Location")).clicked() {
                                            self.show_gps_popup = !self.show_gps_popup;
                                        }
                                        if ui.add_sized([btn_w, 28.0], egui::Button::new("📦 Install APK")).clicked() {
                                            self.phone_app = PhoneScreenApp::ApkInstaller;
                                        }
                                        if ui.add_sized([btn_w, 28.0], egui::Button::new("🔌 ADB Connect")).clicked() {
                                            match self.engine.adb_connect_instance(&inst.id) {
                                                Ok(res) => self.set_ok(format!("ADB: {}", res.stdout.trim())),
                                                Err(e) => self.set_err(format!("ADB Connect: {e}")),
                                            }
                                        }
                                        if ui.add_sized([btn_w, 28.0], egui::Button::new("🛡 Device Audit")).clicked() {
                                            self.phone_app = PhoneScreenApp::DeviceInfoHw;
                                        }
                                        if ui.add_sized([btn_w, 28.0], egui::Button::new("📋 Export Props")).clicked() {
                                            if let Some(p) = &profile {
                                                ui.ctx().copy_text(p.render_props(inst.arch));
                                            }
                                            self.tab = NavTab::Spoofer;
                                            self.set_ok("Copied asl-spoof.prop to clipboard and opened Spoofer.");
                                        }
                                    });
                            });
                        });
                },
            );

            ui.add_space(8.0);

            // Right: Live Hardware / Spoof / GPS Inspector Panel
            ui.allocate_ui_with_layout(
                Vec2::new(telemetry_w, canvas_h),
                Layout::top_down(Align::Min),
                |ui| {
                    egui::Frame::none()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .rounding(12.0)
                        .inner_margin(Margin::same(10.0))
                        .show(ui, |ui| {
                            ui.set_width((telemetry_w - 20.0).max(200.0));
                            ui.set_max_height((canvas_h - 20.0).max(360.0));
                            ui.vertical(|ui| {
                                egui::ScrollArea::vertical()
                                    .id_salt("live_telemetry_scroll")
                                    .show(ui, |ui| {
                                        ui.label(RichText::new("Live Container Telemetry").strong().color(ACCENT_CYAN));
                                        ui.separator();

                                        if let Some(p) = &profile {
                                            kv_row(ui, "Spoofed Model", &format!("{} {}", p.build.brand, p.build.model));
                                            kv_row(ui, "SoC", &p.build.soc_model);
                                            kv_row(ui, "GPU", &p.gpu.gl_renderer);
                                            kv_row(ui, "Android", &format!("{} (SDK {})", p.build.android_release, p.build.sdk_int));
                                            kv_row(ui, "Display", &format!("{}x{} @ {}Hz", inst.display.width, inst.display.height, inst.display.refresh_hz));
                                            kv_row(ui, "IMEI 1", &p.radio.imei1);
                                            kv_row(ui, "Wi-Fi MAC", &p.radio.wifi_mac);
                                            kv_row(ui, "Leaks", if active_leaks.is_empty() { "0 (Clean)" } else { "FOUND!" });
                                        }

                                        ui.add_space(10.0);
                                        ui.label(RichText::new("Sensor & GPS Telemetry").strong().color(ACCENT_CYAN));
                                        ui.separator();
                                        kv_row(ui, "Accel Z", &format!("{:.3} m/s²", self.sensor_sample.accel_z));
                                        kv_row(ui, "Gyro X/Y/Z", &format!("{:.2} / {:.2} / {:.2}", self.sensor_sample.gyro_x, self.sensor_sample.gyro_y, self.sensor_sample.gyro_z));
                                        kv_row(ui, "Pressure", &format!("{:.2} hPa", self.sensor_sample.pressure_hpa));
                                        kv_row(ui, "Light", &format!("{:.1} lux", self.sensor_sample.light_lux));
                                        kv_row(ui, "GPS Lat", &format!("{:.5}", self.sensor_sample.latitude_deg));
                                        kv_row(ui, "GPS Lon", &format!("{:.5}", self.sensor_sample.longitude_deg));

                                        if ui.button("Step Sensors (+500ms)").clicked() {
                                            self.step_sensors_now(false);
                                        }

                                        if self.show_gps_popup {
                                            ui.add_space(10.0);
                                            ui.label(RichText::new("Quick GPS Teleport").strong().color(STATUS_GREEN));
                                            for (city, lat, lon) in [
                                                ("Tokyo", 35.6762, 139.6503),
                                                ("London", 51.5074, -0.1278),
                                                ("New York", 40.7128, -74.0060),
                                                ("San Francisco", 37.7749, -122.4194),
                                            ] {
                                                if ui.button(format!("📍 {city}")).clicked() {
                                                    self.teleport_gps(lat, lon);
                                                }
                                            }
                                        }

                                        ui.add_space(10.0);
                                        ui.label(RichText::new("Active Modules").strong().color(ACCENT_CYAN));
                                        ui.separator();
                                        if inst.enabled_module_ids.is_empty() {
                                            ui.label(RichText::new("No active modules").color(TEXT_MUTED).size(11.5));
                                        } else {
                                            for m in &inst.enabled_module_ids {
                                                ui.label(RichText::new(format!("✓ {m}")).size(11.5).color(STATUS_GREEN));
                                            }
                                        }
                                    });
                            });
                        });
                },
            );
        });
    }

    fn teleport_gps(&mut self, lat: f64, lon: f64) {
        let Some(inst) = self.current_instance().cloned() else {
            return;
        };
        let Ok(current) = self.engine.get_spoof_profile(&inst.spoof_profile_id) else {
            return;
        };
        let mut editable = if current.is_preset {
            current.to_custom(
                format!("custom-{}", inst.id),
                format!("{} ({})", current.name, inst.name),
            )
        } else {
            current
        };
        editable.sensor.latitude_deg = lat;
        editable.sensor.longitude_deg = lon;
        if let Ok(saved) = self.engine.save_custom_spoof_profile(editable) {
            let _ = self.engine.apply_spoof_to_instance(&inst.id, &saved.id, false);
            self.refresh_all();
            self.step_sensors_now(false);
            self.set_ok(format!("GPS spoofed to {lat:.4}, {lon:.4}"));
        }
    }

    fn draw_android_home(
        &mut self,
        ui: &mut egui::Ui,
        inst: &InstanceConfig,
        profile: Option<&SpoofProfile>,
    ) {
        ui.add_space(8.0);
        egui::Frame::none()
            .fill(Color32::from_rgb(18, 28, 46))
            .rounding(12.0)
            .inner_margin(Margin::same(10.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("16:20").size(26.0).strong().color(Color32::WHITE));
                if let Some(p) = profile {
                    ui.label(
                        RichText::new(format!("{} • Android {}", p.name, p.build.android_release))
                            .size(11.5)
                            .color(ACCENT_CYAN),
                    );
                }
                ui.label(
                    RichText::new(format!(
                        "GPS {:.4}, {:.4} • Vol {}%",
                        self.sensor_sample.latitude_deg, self.sensor_sample.longitude_deg, self.volume_level
                    ))
                    .size(10.5)
                    .color(TEXT_MUTED),
                );
            });

        ui.add_space(10.0);
        let icon_w = ((ui.available_width() - 24.0) / 3.0).clamp(62.0, 96.0);
        egui::Grid::new("android_home_icons")
            .num_columns(3)
            .spacing([10.0, 10.0])
            .show(ui, |ui| {
                let apps = [
                    ("🛡\nDevice Info", PhoneScreenApp::DeviceInfoHw),
                    ("🦊\nRoot / KSU", PhoneScreenApp::RootManager),
                    ("⚡\nShizuku", PhoneScreenApp::ShizukuApp),
                    ("💻\nTerminal", PhoneScreenApp::Terminal),
                    ("📡\nSensors", PhoneScreenApp::Sensors),
                    ("📦\nInstall APK", PhoneScreenApp::ApkInstaller),
                ];
                for (idx, (label, target)) in apps.into_iter().enumerate() {
                    if ui
                        .add_sized(
                            [icon_w, 56.0],
                            egui::Button::new(RichText::new(label).size(10.5))
                                .fill(BG_CARD_ALT)
                                .rounding(12.0),
                        )
                        .clicked()
                    {
                        self.phone_app = target;
                    }
                    if idx % 3 == 2 {
                        ui.end_row();
                    }
                }
            });

        ui.add_space(10.0);
        ui.label(
            RichText::new(format!(
                "Graphics: {} | Modules: {}",
                inst.graphics.display_name(),
                inst.enabled_module_ids.len()
            ))
            .size(10.5)
            .color(TEXT_MUTED),
        );
    }

    fn draw_android_device_info(
        &self,
        ui: &mut egui::Ui,
        inst: &InstanceConfig,
        profile: Option<&SpoofProfile>,
        leaks: &[LeakFinding],
    ) {
        ui.label(RichText::new("Device Info HW (Live Verification)").strong().color(ACCENT_CYAN));
        ui.separator();
        let scroll_h = (ui.available_height() - 6.0).max(120.0);
        egui::ScrollArea::vertical().max_height(scroll_h).show(ui, |ui| {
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
        });
    }

    fn draw_android_root_app(&self, ui: &mut egui::Ui, inst: &InstanceConfig) {
        ui.label(RichText::new("Root Manager (su / KernelSU / Magisk)").strong().color(STATUS_GREEN));
        ui.separator();
        kv_row(ui, "Status", if inst.root.enabled { "Active" } else { "Disabled" });
        kv_row(ui, "Engine", inst.root.mode.label());
        kv_row(ui, "Policy", inst.root.policy.label());
        kv_row(ui, "Hide Root", if inst.root.hide_root { "Enabled" } else { "Off" });
        ui.add_space(6.0);
        ui.label(RichText::new("Enabled Overlay Modules:").strong().size(11.5));
        for m in &inst.enabled_module_ids {
            ui.label(RichText::new(format!("• {m}")).size(11.0).color(STATUS_GREEN));
        }
    }

    fn draw_android_shizuku_app(&self, ui: &mut egui::Ui, inst: &InstanceConfig) {
        ui.label(RichText::new("Shizuku Privileged API").strong().color(ACCENT_CYAN));
        ui.separator();
        kv_row(ui, "Service", if inst.shizuku.enabled { "Running on Boot" } else { "Disabled" });
        kv_row(ui, "Mode", inst.shizuku.mode.label());
        ui.add_space(6.0);
        ui.label(RichText::new("Authorized Apps:").strong().size(11.5));
        for pkg in &inst.shizuku.authorized_packages {
            ui.label(RichText::new(format!("✓ {pkg}")).size(11.0).color(ACCENT_CYAN));
        }
    }

    fn draw_android_terminal(
        &mut self,
        ui: &mut egui::Ui,
        inst: &InstanceConfig,
        profile: Option<&SpoofProfile>,
    ) {
        ui.label(RichText::new("ASL Native Shell").strong().color(ACCENT_CYAN));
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
        let scroll_h = (ui.available_height() - 6.0).max(110.0);
        egui::ScrollArea::vertical().max_height(scroll_h).show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut body.as_str())
                    .font(FontId::monospace(10.0))
                    .desired_width(f32::INFINITY),
            );
        });
    }

    fn draw_android_sensors_app(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Hardware Sensor Stream (C++20)").strong().color(ACCENT_CYAN));
        ui.separator();
        kv_row(ui, "Accel X/Y/Z", &format!("{:.2}, {:.2}, {:.2}", self.sensor_sample.accel_x, self.sensor_sample.accel_y, self.sensor_sample.accel_z));
        kv_row(ui, "Gyro X/Y/Z", &format!("{:.3}, {:.3}, {:.3}", self.sensor_sample.gyro_x, self.sensor_sample.gyro_y, self.sensor_sample.gyro_z));
        kv_row(ui, "Mag uT", &format!("{:.1}, {:.1}, {:.1}", self.sensor_sample.mag_x, self.sensor_sample.mag_y, self.sensor_sample.mag_z));
        kv_row(ui, "Barometer", &format!("{:.2} hPa", self.sensor_sample.pressure_hpa));
        kv_row(ui, "GPS", &format!("{:.5}, {:.5}", self.sensor_sample.latitude_deg, self.sensor_sample.longitude_deg));
        if ui.button("Inject Shake Impulse").clicked() {
            self.step_sensors_now(true);
        }
    }

    fn draw_android_apk_app(&mut self, ui: &mut egui::Ui, inst: &InstanceConfig) {
        ui.label(RichText::new("APK Drag / Stage / ADB Install").strong().color(ACCENT_CYAN));
        ui.separator();
        ui.label(RichText::new("Path to .apk file:").size(11.5));
        ui.text_edit_singleline(&mut self.apk_install_path);
        ui.add_space(6.0);
        if ui.button("Install / Stage APK").clicked() {
            let path = PathBuf::from(self.apk_install_path.trim());
            match self.engine.stage_or_install_apk(&inst.id, &path) {
                Ok(rep) => {
                    self.refresh_all();
                    self.set_ok(rep.message);
                }
                Err(e) => self.set_err(e.to_string()),
            }
        }
    }

    fn draw_instances_tab(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading(RichText::new("Multi-Instance Manager").color(TEXT_PRIMARY));
            ui.label(RichText::new("Zero-emulation native Linux namespaces — architecture must match host for 0% emulation.").color(TEXT_MUTED));
            ui.add_space(10.0);

            // Create new instance card
            card(ui, "Create New Native Instance", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label("ID:");
                    ui.add(egui::TextEdit::singleline(&mut self.new_inst_id).desired_width(130.0));
                    ui.label("Name:");
                    ui.add(egui::TextEdit::singleline(&mut self.new_inst_name).desired_width(180.0));
                    ui.label("Arch:");
                    egui::ComboBox::from_id_salt("new_inst_arch")
                        .selected_text(self.new_inst_arch.as_str())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.new_inst_arch, HostArch::X86_64, "x86_64");
                            ui.selectable_value(&mut self.new_inst_arch, HostArch::Aarch64, "aarch64");
                        });
                    ui.label("Device Preset:");
                    egui::ComboBox::from_id_salt("new_inst_preset")
                        .selected_text(&self.new_inst_preset)
                        .show_ui(ui, |ui| {
                            for p in &self.profiles {
                                ui.selectable_value(&mut self.new_inst_preset, p.id.clone(), &p.name);
                            }
                        });
                    if ui
                        .add(egui::Button::new(RichText::new("+ Create Instance").color(Color32::WHITE)).fill(ACCENT_BLUE))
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

            // Instance cards
            let insts = self.instances.clone();
            for mut inst in insts {
                let selected = inst.id == self.selected_instance_id;
                let border = if selected { ACCENT_BLUE } else { BORDER_SUBTLE };
                egui::Frame::none()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(if selected { 1.5_f32 } else { 1.0_f32 }, border))
                    .rounding(10.0)
                    .inner_margin(Margin::same(12.0))
                    .show(ui, |ui| {
                        let mut deleted = false;
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&inst.name).strong().size(15.0).color(TEXT_PRIMARY));
                            badge(ui, &inst.id, BG_CARD_ALT);
                            badge(ui, inst.arch.as_str(), ACCENT_BLUE);
                            badge(ui, inst.state.label(), if inst.state == InstanceState::Running { STATUS_GREEN } else { BG_CARD_ALT });

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button("Delete").clicked() {
                                    if let Err(e) = self.engine.delete_instance(&inst.id) {
                                        self.set_err(e.to_string());
                                    } else {
                                        self.refresh_all();
                                        self.set_ok(format!("Deleted '{}'", inst.id));
                                        deleted = true;
                                    }
                                    return;
                                }
                                if ui.button("Select & Open").clicked() {
                                    self.select_instance(&inst.id);
                                    self.tab = NavTab::Player;
                                }
                            });
                        });

                        if deleted {
                            return;
                        }

                        ui.add_space(6.0);
                        let mut changed = false;
                        ui.horizontal_wrapped(|ui| {
                            ui.label("CPU Cores:");
                            changed |= ui.add(egui::DragValue::new(&mut inst.cpu_cores).range(1..=64)).changed();
                            ui.label("RAM (MB):");
                            changed |= ui.add(egui::DragValue::new(&mut inst.memory_mb).speed(256).range(512..=131072)).changed();
                            ui.label("W:");
                            changed |= ui.add(egui::DragValue::new(&mut inst.display.width).range(320..=7680)).changed();
                            ui.label("H:");
                            changed |= ui.add(egui::DragValue::new(&mut inst.display.height).range(320..=7680)).changed();
                            ui.label("DPI:");
                            changed |= ui.add(egui::DragValue::new(&mut inst.display.dpi).range(120..=800)).changed();
                            ui.label("Hz:");
                            changed |= ui.add(egui::DragValue::new(&mut inst.display.refresh_hz).range(30..=240)).changed();
                            egui::ComboBox::from_id_salt(format!("orient_{}", inst.id))
                                .selected_text(match inst.display.orientation {
                                    Orientation::Portrait => "Portrait",
                                    Orientation::Landscape => "Landscape",
                                })
                                .show_ui(ui, |ui| {
                                    changed |= ui.selectable_value(&mut inst.display.orientation, Orientation::Portrait, "Portrait").changed();
                                    changed |= ui.selectable_value(&mut inst.display.orientation, Orientation::Landscape, "Landscape").changed();
                                });
                            ui.label("Graphics:");
                            egui::ComboBox::from_id_salt(format!("gfx_{}", inst.id))
                                .selected_text(inst.graphics.display_name())
                                .show_ui(ui, |ui| {
                                    changed |= ui.selectable_value(&mut inst.graphics, GraphicsBackend::WaylandDmaBuf, GraphicsBackend::WaylandDmaBuf.display_name()).changed();
                                    changed |= ui.selectable_value(&mut inst.graphics, GraphicsBackend::VulkanHost, GraphicsBackend::VulkanHost.display_name()).changed();
                                    changed |= ui.selectable_value(&mut inst.graphics, GraphicsBackend::VirglNative, GraphicsBackend::VirglNative.display_name()).changed();
                                });
                            changed |= ui.checkbox(&mut inst.rootless_user_ns, "Rootless user_ns").changed();
                        });

                        if changed {
                            if let Err(e) = self.engine.update_instance(inst.clone()) {
                                self.set_err(e.to_string());
                            } else {
                                self.refresh_all();
                                self.set_ok(format!("Saved hardware config for '{}'", inst.id));
                            }
                        }

                        if let Some(err) = &inst.last_error {
                            ui.label(RichText::new(format!("Last notice: {err}")).size(11.0).color(STATUS_AMBER));
                        }
                    });
                ui.add_space(8.0);
            }

            if let Some(sel) = self.current_instance().cloned() {
                card(ui, &format!("Clone Active Instance ('{}')", sel.id), |ui| {
                    ui.horizontal(|ui| {
                        ui.label("New ID:");
                        ui.add(egui::TextEdit::singleline(&mut self.clone_new_id).desired_width(140.0));
                        ui.label("New Name:");
                        ui.add(egui::TextEdit::singleline(&mut self.clone_new_name).desired_width(180.0));
                        if ui.button("Clone Instance").clicked() {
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
            ui.heading(RichText::new("Full Device Spoofer (Presets + Custom Hardware/Radio/IDs)").color(TEXT_PRIMARY));
            ui.label(RichText::new("Choose a verified OEM flagship preset OR customize every single Build, SoC, GPU, IMEI, ICCID, MAC, Battery, and Sensor value with live C++ emulator-leak verification.").color(TEXT_MUTED));
            ui.add_space(8.0);

            // Preset selector grid
            card(ui, "1. Device Presets & Quick Actions", |ui| {
                let mut clicked_preset: Option<(String, String)> = None;
                ui.horizontal_wrapped(|ui| {
                    for p in &self.profiles {
                        let active = inst.spoof_profile_id == p.id;
                        let fill = if active { ACCENT_BLUE } else { BG_CARD_ALT };
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(format!("{}\n{} • Android {}", p.name, p.build.soc_model, p.build.android_release))
                                        .size(11.5)
                                        .color(if active { Color32::WHITE } else { TEXT_PRIMARY }),
                                )
                                .fill(fill)
                                .min_size(Vec2::new(205.0, 44.0)),
                            )
                            .clicked()
                        {
                            clicked_preset = Some((p.id.clone(), p.name.clone()));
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

                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(egui::Button::new("🎲 Randomize IMEI / ICCID / MACs / Android ID").fill(ACCENT_BLUE))
                        .clicked()
                    {
                        self.tick_ms = self.tick_ms.wrapping_add(1337);
                        self.randomize_draft_and_apply(&inst);
                    }
                    if ui.button("🔍 Run C++ Leak Scan").clicked() {
                        self.refresh_spoof_preview();
                        if self.spoof_leaks.is_empty() {
                            self.set_ok("C++ leak scanner: 0 emulator signatures detected!");
                        } else {
                            self.set_err(format!("Detected {} leak(s)!", self.spoof_leaks.len()));
                        }
                    }
                    if ui.button("📋 Copy asl-spoof.prop").clicked() {
                        ui.ctx().copy_text(self.spoof_preview_props.clone());
                        self.set_ok("Copied asl-spoof.prop to clipboard.");
                    }
                    if let Some(active_prof) = self.active_instance_profile() {
                        if !active_prof.is_preset && ui.button("🗑 Delete Custom Profile").clicked() {
                            match self.engine.delete_custom_spoof_profile(&active_prof.id) {
                                Ok(()) => {
                                    self.refresh_all();
                                    self.set_ok(format!("Deleted custom profile '{}'; reverted to samsung-s24-ultra", active_prof.id));
                                }
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                    }
                });
            });

            ui.add_space(10.0);

            // Full Custom Editor
            if let Some(mut draft) = self.spoof_draft.clone() {
                let mut edited = false;
                card(ui, "2. Custom Full Hardware / Radio / Identity / Sensor Editor", |ui| {
                    ui.columns(2, |cols| {
                        cols[0].label(RichText::new("Build & SoC Properties").strong().color(ACCENT_CYAN));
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

                        cols[0].add_space(6.0);
                        cols[0].label(RichText::new("GPU & Graphics Driver").strong().color(ACCENT_CYAN));
                        edited |= prop_input(&mut cols[0], "GL Vendor", &mut draft.gpu.gl_vendor);
                        edited |= prop_input(&mut cols[0], "GL Renderer", &mut draft.gpu.gl_renderer);
                        edited |= prop_input(&mut cols[0], "GL Version", &mut draft.gpu.gl_version);
                        edited |= prop_input(&mut cols[0], "EGL Vendor", &mut draft.gpu.egl_vendor);
                        edited |= prop_input(&mut cols[0], "Vulkan Device", &mut draft.gpu.vulkan_device_name);
                        edited |= prop_input(&mut cols[0], "Vulkan Driver", &mut draft.gpu.vulkan_driver_version);

                        cols[1].label(RichText::new("Radio, SIM, Network & IDs").strong().color(ACCENT_CYAN));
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

                        cols[1].add_space(6.0);
                        cols[1].label(RichText::new("Battery & Sensors / GPS").strong().color(ACCENT_CYAN));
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
                        cols[1].horizontal(|ui| {
                            ui.label("mV:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.battery.voltage_mv).range(2800..=5000)).changed();
                            ui.label("Temp (0.1°C):");
                            edited |= ui.add(egui::DragValue::new(&mut draft.battery.temperature_tenths_c).range(0..=650)).changed();
                        });
                        edited |= prop_input(&mut cols[1], "Bat Health", &mut draft.battery.health);
                        edited |= prop_input(&mut cols[1], "Bat Tech", &mut draft.battery.technology);
                        cols[1].horizontal(|ui| {
                            ui.label("GPS Lat:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.sensor.latitude_deg).speed(0.01).range(-90.0..=90.0)).changed();
                            ui.label("Lon:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.sensor.longitude_deg).speed(0.01).range(-180.0..=180.0)).changed();
                            ui.label("Alt:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.sensor.altitude_m).speed(1.0).range(-400.0..=20000.0)).changed();
                        });
                        cols[1].horizontal(|ui| {
                            ui.label("Speed m/s:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.sensor.speed_mps).speed(0.2).range(0.0..=300.0)).changed();
                            ui.label("Lux:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.sensor.base_light_lux).speed(5.0).range(0.0..=100000.0)).changed();
                            ui.label("hPa:");
                            edited |= ui.add(egui::DragValue::new(&mut draft.sensor.base_pressure_hpa).speed(0.5).range(300.0..=1100.0)).changed();
                        });
                    });

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label("Extra Prop:");
                        ui.add(egui::TextEdit::singleline(&mut self.extra_prop_key).hint_text("ro.custom.key").desired_width(150.0));
                        ui.add(egui::TextEdit::singleline(&mut self.extra_prop_val).hint_text("value").desired_width(150.0));
                        if ui.button("Add Extra Prop").clicked() && !self.extra_prop_key.trim().is_empty() {
                            draft.extra_props.insert(self.extra_prop_key.trim().into(), self.extra_prop_val.trim().into());
                            self.extra_prop_key.clear();
                            self.extra_prop_val.clear();
                            edited = true;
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
                    ui.horizontal(|ui| {
                        ui.label("Save as Custom ID:");
                        ui.add(egui::TextEdit::singleline(&mut self.custom_profile_id).desired_width(140.0));
                        ui.label("Name:");
                        ui.add(egui::TextEdit::singleline(&mut self.custom_profile_name).desired_width(170.0));
                        if ui
                            .add(egui::Button::new("💾 Save & Apply Custom Spoof").fill(STATUS_GREEN))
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
                let leak_badge = if self.spoof_leaks.is_empty() {
                    ("0 EMULATOR LEAKS DETECTED", STATUS_GREEN)
                } else {
                    ("EMULATOR LEAK WARNING", STATUS_RED)
                };
                badge(ui, leak_badge.0, leak_badge.1);
                for f in &self.spoof_leaks {
                    ui.label(RichText::new(format!("[{}] line {}: {} -> {}", f.severity, f.line, f.token, f.raw)).color(STATUS_RED));
                }

                ui.columns(2, |cols| {
                    cols[0].label(RichText::new("asl-spoof.prop").strong());
                    egui::ScrollArea::vertical().id_salt("scroll_props").max_height(220.0).show(&mut cols[0], |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut self.spoof_preview_props.as_str())
                                .font(FontId::monospace(10.5))
                                .desired_width(f32::INFINITY),
                        );
                    });

                    cols[1].label(RichText::new("/proc/cpuinfo + /proc/meminfo").strong());
                    let combined = format!("{}\n---\n{}", self.spoof_preview_cpuinfo, self.spoof_preview_meminfo);
                    egui::ScrollArea::vertical().id_salt("scroll_cpu").max_height(220.0).show(&mut cols[1], |ui| {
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
            ui.heading(RichText::new("Modules — Magisk / KernelSU / Zygisk / OverlayFS").color(TEXT_PRIMARY));
            ui.label(RichText::new("Import any Magisk/KernelSU .zip module or local folder, or one-click install built-in compatibility templates. Active modules stack as OverlayFS lowerdirs.").color(TEXT_MUTED));
            ui.add_space(8.0);

            card(ui, "Import External Module (.zip / Directory)", |ui| {
                ui.horizontal(|ui| {
                    ui.label("Module ZIP path:");
                    ui.add(egui::TextEdit::singleline(&mut self.import_zip_path).desired_width(340.0).hint_text("C:\\path\\to\\PlayIntegrityFix.zip"));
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
                ui.horizontal(|ui| {
                    ui.label("Module Dir path:");
                    ui.add(egui::TextEdit::singleline(&mut self.import_dir_path).desired_width(340.0).hint_text("C:\\path\\to\\unpacked_module"));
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

            ui.add_space(8.0);
            card(ui, "Built-in Compatibility Catalog (1-Click Install)", |ui| {
                let installed_ids: Vec<String> = self.modules.iter().map(|m| m.meta.id.clone()).collect();
                for tpl in self.catalog.clone() {
                    let already = installed_ids.contains(&tpl.id);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&tpl.name).strong());
                        badge(ui, &tpl.category, BG_CARD_ALT);
                        badge(ui, &tpl.version, ACCENT_BLUE);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button(if already { "Reinstall" } else { "Install" }).clicked() {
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

            ui.add_space(8.0);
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
                    let enabled = inst.enabled_module_ids.contains(&m.meta.id);
                    ui.horizontal(|ui| {
                        let mut chk = enabled;
                        if ui.checkbox(&mut chk, "").changed() {
                            match self.engine.set_instance_module_enabled(&inst.id, &m.meta.id, chk) {
                                Ok(_) => {
                                    self.refresh_all();
                                    self.set_ok(format!("Module '{}' {}", m.meta.id, if chk { "enabled" } else { "disabled" }));
                                }
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                        ui.label(RichText::new(&m.meta.name).strong());
                        badge(ui, &m.meta.id, BG_CARD_ALT);
                        badge(ui, m.source.label(), ACCENT_BLUE);
                        if m.meta.has_zygisk {
                            badge(ui, "ZYGISK", ACCENT_CYAN);
                        }
                        if m.meta.has_system_overlay {
                            badge(ui, &format!("{} overlay files", m.overlay_paths.len()), STATUS_GREEN);
                        }

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Uninstall").clicked() {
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
                    ui.label(RichText::new(format!("by {} — {}", m.meta.author, m.meta.description)).size(11.0).color(TEXT_MUTED));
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
            ui.heading(RichText::new("ADB, Root (su / KernelSU / Magisk), and Shizuku Settings").color(TEXT_PRIMARY));
            ui.add_space(8.0);

            ui.columns(3, |cols| {
                // ADB Card
                card(&mut cols[0], "ADB (Android Debug Bridge)", |ui| {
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
                    if ui.button("Connect 127.0.0.1").clicked() {
                        match self.engine.adb_connect_instance(&inst.id) {
                            Ok(res) => self.set_ok(format!("ADB: {}", res.stdout.trim())),
                            Err(e) => self.set_err(e.to_string()),
                        }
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
                    let mut changed = false;
                    changed |= ui.checkbox(&mut inst.root.enabled, "Enable Root Access").changed();
                    ui.label("Root Engine:");
                    egui::ComboBox::from_id_salt("root_mode_cb")
                        .selected_text(inst.root.mode.label())
                        .show_ui(ui, |ui| {
                            changed |= ui.selectable_value(&mut inst.root.mode, RootMode::KernelSuNative, RootMode::KernelSuNative.label()).changed();
                            changed |= ui.selectable_value(&mut inst.root.mode, RootMode::MagiskDaemon, RootMode::MagiskDaemon.label()).changed();
                            changed |= ui.selectable_value(&mut inst.root.mode, RootMode::AslSuBridge, RootMode::AslSuBridge.label()).changed();
                        });
                    ui.label("Superuser Policy:");
                    egui::ComboBox::from_id_salt("su_policy_cb")
                        .selected_text(inst.root.policy.label())
                        .show_ui(ui, |ui| {
                            changed |= ui.selectable_value(&mut inst.root.policy, SuPolicy::Allowlist, SuPolicy::Allowlist.label()).changed();
                            changed |= ui.selectable_value(&mut inst.root.policy, SuPolicy::Prompt, SuPolicy::Prompt.label()).changed();
                            changed |= ui.selectable_value(&mut inst.root.policy, SuPolicy::AllowAll, SuPolicy::AllowAll.label()).changed();
                        });
                    changed |= ui.checkbox(&mut inst.root.mount_namespace_isolation, "Mount Namespace Isolation").changed();
                    changed |= ui.checkbox(&mut inst.root.hide_root, "Hide Root (DenyList / Shamiko)").changed();

                    ui.separator();
                    ui.label(RichText::new("Root Allowlist Packages:").strong().size(11.5));
                    for pkg in inst.root.allowlist_packages.clone() {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&pkg).size(11.0));
                            if ui.small_button("Revoke").clicked() {
                                revoke_root_package(&mut inst.root, &pkg);
                                changed = true;
                            }
                        });
                    }
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.root_pkg_input).desired_width(145.0));
                        if ui.button("Grant").clicked() {
                            match grant_root_package(&mut inst.root, self.root_pkg_input.trim()) {
                                Ok(_) => changed = true,
                                Err(e) => self.set_err(e.to_string()),
                            }
                        }
                    });
                    ui.separator();
                    ui.label(RichText::new("Root DenyList (Hidden Packages):").strong().size(11.5));
                    for pkg in inst.root.denylist_packages.clone() {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&pkg).size(11.0).color(TEXT_MUTED));
                            if ui.small_button("Remove").clicked() {
                                undeny_root_package(&mut inst.root, &pkg);
                                changed = true;
                            }
                        });
                    }
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.deny_pkg_input).desired_width(145.0));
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
                    let mut changed = false;
                    changed |= ui.checkbox(&mut inst.shizuku.enabled, "Enable Shizuku Service").changed();
                    ui.label("Shizuku Backend Mode:");
                    egui::ComboBox::from_id_salt("shizuku_mode_cb")
                        .selected_text(inst.shizuku.mode.label())
                        .show_ui(ui, |ui| {
                            changed |= ui.selectable_value(&mut inst.shizuku.mode, ShizukuMode::RootBacked, ShizukuMode::RootBacked.label()).changed();
                            changed |= ui.selectable_value(&mut inst.shizuku.mode, ShizukuMode::AdbBacked, ShizukuMode::AdbBacked.label()).changed();
                        });
                    changed |= ui.checkbox(&mut inst.shizuku.auto_start, "Auto-start on Android boot").changed();
                    if ui.button("Trigger Shizuku via ADB").clicked() {
                        match self.engine.shizuku_adb_start(&inst.id) {
                            Ok(res) => self.set_ok(format!("Shizuku triggered: {}", res.stdout.trim())),
                            Err(e) => self.set_err(e.to_string()),
                        }
                    }

                    ui.separator();
                    ui.label(RichText::new("Authorized Packages:").strong().size(11.5));
                    for pkg in inst.shizuku.authorized_packages.clone() {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&pkg).size(11.0));
                            if ui.small_button("Revoke").clicked() {
                                revoke_shizuku_package(&mut inst.shizuku, &pkg);
                                changed = true;
                            }
                        });
                    }
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.shizuku_pkg_input).desired_width(145.0));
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
                        cols[0].label(RichText::new("init.asl.rc").strong());
                        egui::ScrollArea::vertical().id_salt("init_rc_scroll").max_height(240.0).show(&mut cols[0], |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut prep.scripts.init_asl_rc.as_str())
                                    .font(FontId::monospace(10.5))
                                    .desired_width(f32::INFINITY),
                            );
                        });
                        cols[1].label(RichText::new("su_policy.json + shizuku_starter.sh + asl-early-bind.sh").strong());
                        let right = format!(
                            "{}\n\n{}\n\n{}",
                            prep.scripts.su_policy_json,
                            prep.scripts.shizuku_starter_sh,
                            prep.scripts.early_bind_sh
                        );
                        egui::ScrollArea::vertical().id_salt("su_pol_scroll").max_height(240.0).show(&mut cols[1], |ui| {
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
            ui.heading(RichText::new("Host Kernel & Zero-Emulation Diagnostics").color(TEXT_PRIMARY));
            ui.add_space(8.0);

            card(ui, "AslHostProbe (C++20 Native Kernel Prober)", |ui| {
                let p = &self.host_probe;
                ui.label(RichText::new(&p.summary).strong().color(if p.zero_emulation_ready() { STATUS_GREEN } else { STATUS_AMBER }));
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
                    ui.label(RichText::new(format!("Workspace Rootfs Path: {}", prep.paths.rootfs_dir.display())).size(11.5).color(TEXT_MUTED));
                    ui.label(RichText::new("Place an architecture-matched Android system image (with /init) into Rootfs Path on Linux to boot.").size(11.5).color(TEXT_MUTED));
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

fn card(ui: &mut egui::Ui, title: &str, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .rounding(10.0)
        .inner_margin(Margin::same(12.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).strong().size(13.5).color(TEXT_PRIMARY));
            ui.add_space(4.0);
            add_contents(ui);
        });
}

fn badge(ui: &mut egui::Ui, text: &str, bg: Color32) {
    egui::Frame::none()
        .fill(bg)
        .rounding(5.0)
        .inner_margin(Margin::symmetric(6.0, 2.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.5).strong().color(Color32::WHITE));
        });
}

fn kv_row(ui: &mut egui::Ui, k: &str, v: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{k}:")).size(11.5).color(TEXT_MUTED));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add(egui::Label::new(RichText::new(v).size(11.5).color(TEXT_PRIMARY)).truncate());
        });
    });
}

fn prop_input(ui: &mut egui::Ui, label: &str, value: &mut String) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.add_sized([115.0, 20.0], egui::Label::new(RichText::new(label).size(11.5).color(TEXT_MUTED)));
        changed = ui
            .add(egui::TextEdit::singleline(value).desired_width(ui.available_width()))
            .changed();
    });
    changed
}

fn probe_row(ui: &mut egui::Ui, label: &str, ok: bool) {
    ui.horizontal(|ui| {
        let (sym, col) = if ok { ("✓", STATUS_GREEN) } else { ("✗", STATUS_RED) };
        ui.label(RichText::new(sym).strong().color(col));
        ui.label(RichText::new(label).color(TEXT_PRIMARY));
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
    fn headless_egui_renders_all_tabs_and_phone_apps_without_panic() {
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

        for (w, h) in [(1420.0_f32, 880.0_f32), (1100.0_f32, 720.0_f32)] {
            for tab in tabs {
                app.tab = tab;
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

        app.tab = NavTab::Player;
        app.show_gps_popup = true;
        for phone_app in phone_apps {
            app.phone_app = phone_app;
            let raw_input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1420.0, 880.0),
                )),
                ..Default::default()
            };
            let _ = ctx.run(raw_input, |ctx| {
                app.ui_frame(ctx);
            });
        }
    }
}
