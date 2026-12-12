use std::f32::consts::{FRAC_PI_2, PI};

use eframe::egui::{
    self, Align, Color32, Layout, Margin, Painter, Pos2, Rect, RichText, Rounding, Shape, Stroke,
    Vec2, epaint::Mesh,
};

pub const BG_OBSIDIAN: Color32 = Color32::from_rgb(7, 10, 17);
pub const BG_CHROME: Color32 = Color32::from_rgb(11, 16, 27);
pub const BG_CARD: Color32 = Color32::from_rgb(16, 23, 37);
pub const BG_CARD_ALT: Color32 = Color32::from_rgb(22, 31, 49);
pub const BG_INPUT: Color32 = Color32::from_rgb(11, 17, 28);
pub const BORDER_GLASS: Color32 = Color32::from_rgba_premultiplied(21, 24, 28, 38);
pub const BORDER_HIGHLIGHT: Color32 = Color32::from_rgba_premultiplied(21, 70, 92, 96);

pub const ACCENT_BLUE: Color32 = Color32::from_rgb(59, 130, 246);
pub const ACCENT_BLUE_DEEP: Color32 = Color32::from_rgb(37, 99, 235);
pub const ACCENT_CYAN: Color32 = Color32::from_rgb(34, 211, 238);
pub const ACCENT_INDIGO: Color32 = Color32::from_rgb(99, 102, 241);
pub const STATUS_GREEN: Color32 = Color32::from_rgb(16, 185, 129);
pub const STATUS_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const STATUS_RED: Color32 = Color32::from_rgb(244, 63, 94);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 252);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(186, 198, 219);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(122, 139, 166);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavIconKind {
    Player,
    Instances,
    Spoofer,
    Modules,
    Control,
    KernelLogs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolbarIconKind {
    Home,
    Rotate,
    VolUp,
    VolDown,
    Shake,
    Gps,
    Apk,
    Adb,
    Audit,
    Props,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppIconKind {
    DeviceInfo,
    RootManager,
    Shizuku,
    Terminal,
    Sensors,
    ApkInstaller,
}

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let inv = 1.0 - t;
    Color32::from_rgba_unmultiplied(
        (a.r() as f32 * inv + b.r() as f32 * t).round() as u8,
        (a.g() as f32 * inv + b.g() as f32 * t).round() as u8,
        (a.b() as f32 * inv + b.b() as f32 * t).round() as u8,
        (a.a() as f32 * inv + b.a() as f32 * t).round() as u8,
    )
}

pub fn with_alpha(c: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), alpha)
}

pub fn rounded_rect_gradient(
    painter: &Painter,
    rect: Rect,
    rounding: f32,
    top: Color32,
    bottom: Color32,
) {
    if rect.width() <= 0.5 || rect.height() <= 0.5 {
        return;
    }
    let r = rounding.min(rect.width() * 0.5).min(rect.height() * 0.5).max(0.0);
    if r <= 0.5 {
        let mut mesh = Mesh::default();
        mesh.colored_vertex(rect.left_top(), top);
        mesh.colored_vertex(rect.right_top(), top);
        mesh.colored_vertex(rect.right_bottom(), bottom);
        mesh.colored_vertex(rect.left_bottom(), bottom);
        mesh.add_triangle(0, 1, 2);
        mesh.add_triangle(0, 2, 3);
        painter.add(Shape::mesh(mesh));
        return;
    }

    let segs = 6usize;
    let corners = [
        (Pos2::new(rect.right() - r, rect.top() + r), -FRAC_PI_2, 0.0),
        (Pos2::new(rect.right() - r, rect.bottom() - r), 0.0, FRAC_PI_2),
        (Pos2::new(rect.left() + r, rect.bottom() - r), FRAC_PI_2, PI),
        (Pos2::new(rect.left() + r, rect.top() + r), PI, PI + FRAC_PI_2),
    ];

    let mut pts = Vec::with_capacity(corners.len() * (segs + 1));
    for (center, a0, a1) in corners {
        for s in 0..=segs {
            let t = s as f32 / segs as f32;
            let ang = a0 + (a1 - a0) * t;
            pts.push(Pos2::new(center.x + r * ang.cos(), center.y + r * ang.sin()));
        }
    }

    let mut mesh = Mesh::default();
    let mid = rect.center();
    let denom_h = rect.height().max(1.0);
    mesh.colored_vertex(mid, lerp_color(top, bottom, 0.5));
    for p in &pts {
        let ty = ((p.y - rect.top()) / denom_h).clamp(0.0, 1.0);
        mesh.colored_vertex(*p, lerp_color(top, bottom, ty));
    }
    let count = pts.len() as u32;
    for i in 0..count {
        let next = (i + 1) % count;
        mesh.add_triangle(0, 1 + i, 1 + next);
    }
    painter.add(Shape::mesh(mesh));
}

pub fn rounded_rect_diagonal_gradient(
    painter: &Painter,
    rect: Rect,
    rounding: f32,
    tl: Color32,
    br: Color32,
) {
    if rect.width() <= 0.5 || rect.height() <= 0.5 {
        return;
    }
    let r = rounding.min(rect.width() * 0.5).min(rect.height() * 0.5).max(0.0);
    if r <= 0.5 {
        let mut mesh = Mesh::default();
        mesh.colored_vertex(rect.left_top(), tl);
        mesh.colored_vertex(rect.right_top(), lerp_color(tl, br, 0.5));
        mesh.colored_vertex(rect.right_bottom(), br);
        mesh.colored_vertex(rect.left_bottom(), lerp_color(tl, br, 0.5));
        mesh.add_triangle(0, 1, 2);
        mesh.add_triangle(0, 2, 3);
        painter.add(Shape::mesh(mesh));
        return;
    }
    let segs = 6usize;
    let corners = [
        (Pos2::new(rect.right() - r, rect.top() + r), -FRAC_PI_2, 0.0),
        (Pos2::new(rect.right() - r, rect.bottom() - r), 0.0, FRAC_PI_2),
        (Pos2::new(rect.left() + r, rect.bottom() - r), FRAC_PI_2, PI),
        (Pos2::new(rect.left() + r, rect.top() + r), PI, PI + FRAC_PI_2),
    ];
    let mut pts = Vec::with_capacity(corners.len() * (segs + 1));
    for (center, a0, a1) in corners {
        for s in 0..=segs {
            let t = s as f32 / segs as f32;
            let ang = a0 + (a1 - a0) * t;
            pts.push(Pos2::new(center.x + r * ang.cos(), center.y + r * ang.sin()));
        }
    }
    let mut mesh = Mesh::default();
    let denom_w = rect.width().max(1.0);
    let denom_h = rect.height().max(1.0);
    mesh.colored_vertex(rect.center(), lerp_color(tl, br, 0.5));
    for p in &pts {
        let tx = ((p.x - rect.left()) / denom_w).clamp(0.0, 1.0);
        let ty = ((p.y - rect.top()) / denom_h).clamp(0.0, 1.0);
        mesh.colored_vertex(*p, lerp_color(tl, br, 0.5 * (tx + ty)));
    }
    let count = pts.len() as u32;
    for i in 0..count {
        let next = (i + 1) % count;
        mesh.add_triangle(0, 1 + i, 1 + next);
    }
    painter.add(Shape::mesh(mesh));
}

pub fn paint_radial_glow(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    color: Color32,
    steps: usize,
) {
    if !radius.is_finite() || radius <= 0.5 {
        return;
    }
    let steps = steps.max(3);
    for i in (0..steps).rev() {
        let frac = (i + 1) as f32 / steps as f32;
        let r = radius * frac;
        let falloff = (1.0 - frac).powf(1.5) * 0.9 + 0.1;
        let alpha = ((color.a() as f32) * falloff / (steps as f32 * 0.48)).clamp(1.0, 255.0) as u8;
        painter.circle_filled(center, r, with_alpha(color, alpha));
    }
}

pub fn paint_pill_badge(ui: &mut egui::Ui, text: &str, accent: Color32, with_dot: bool) {
    let fill = with_alpha(accent, 34);
    let border = Stroke::new(1.0_f32, with_alpha(accent, 115));
    let txt_col = lerp_color(accent, Color32::WHITE, 0.35);

    egui::Frame::none()
        .fill(fill)
        .stroke(border)
        .rounding(Rounding::same(99.0))
        .inner_margin(Margin::symmetric(8.0, 3.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                if with_dot {
                    let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(7.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot_rect.center(), 3.0, accent);
                }
                ui.add(
                    egui::Label::new(RichText::new(text).size(10.5).strong().color(txt_col)).truncate(),
                );
            });
        });
}

pub fn paint_meter_bar(
    ui: &mut egui::Ui,
    label: &str,
    value_text: &str,
    ratio: f32,
    left_col: Color32,
    right_col: Color32,
) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 3.0;
        ui.horizontal(|ui| {
            ui.label(RichText::new(label).size(11.0).color(TEXT_MUTED));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(value_text)
                        .size(11.0)
                        .monospace()
                        .strong()
                        .color(TEXT_PRIMARY),
                );
            });
        });
        let w = ui.available_width().max(60.0);
        let (track, _) = ui.allocate_exact_size(Vec2::new(w, 6.0), egui::Sense::hover());
        ui.painter()
            .rect_filled(track, 3.0, Color32::from_rgb(12, 18, 30));
        ui.painter()
            .rect_stroke(track, 3.0, Stroke::new(0.5_f32, BORDER_GLASS));
        let fill_w = (track.width() * ratio.clamp(0.03, 1.0)).max(6.0);
        let fill_rect = Rect::from_min_size(track.min, Vec2::new(fill_w, track.height()));
        rounded_rect_diagonal_gradient(ui.painter(), fill_rect, 3.0, left_col, right_col);
    });
}

pub fn paint_nav_icon(painter: &Painter, c: Pos2, s: f32, kind: NavIconKind, color: Color32) {
    let stroke = Stroke::new(1.5_f32, color);
    let r = s * 0.42;
    match kind {
        NavIconKind::Player => {
            let rect = Rect::from_center_size(c, Vec2::new(r * 1.35, r * 1.95));
            painter.rect_stroke(rect, 3.0, stroke);
            painter.line_segment(
                [Pos2::new(c.x - r * 0.25, rect.top() + 2.5), Pos2::new(c.x + r * 0.25, rect.top() + 2.5)],
                Stroke::new(1.2_f32, color),
            );
            painter.circle_filled(Pos2::new(c.x, rect.bottom() - 2.6), 1.1, color);
        }
        NavIconKind::Instances => {
            let back = Rect::from_center_size(c + Vec2::new(2.2, -2.2), Vec2::new(r * 1.4, r * 1.4));
            let front = Rect::from_center_size(c + Vec2::new(-1.8, 1.8), Vec2::new(r * 1.4, r * 1.4));
            painter.rect_stroke(back, 2.5, Stroke::new(1.3_f32, with_alpha(color, 165)));
            painter.rect_filled(front, 2.5, with_alpha(color, 40));
            painter.rect_stroke(front, 2.5, stroke);
        }
        NavIconKind::Spoofer => {
            let pts = vec![
                Pos2::new(c.x, c.y - r * 0.98),
                Pos2::new(c.x + r * 0.85, c.y - r * 0.55),
                Pos2::new(c.x + r * 0.72, c.y + r * 0.35),
                Pos2::new(c.x, c.y + r * 0.98),
                Pos2::new(c.x - r * 0.72, c.y + r * 0.35),
                Pos2::new(c.x - r * 0.85, c.y - r * 0.55),
            ];
            painter.add(Shape::closed_line(pts, stroke));
            painter.line_segment(
                [Pos2::new(c.x - r * 0.28, c.y + 0.5), Pos2::new(c.x - r * 0.05, c.y + r * 0.32)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x - r * 0.05, c.y + r * 0.32), Pos2::new(c.x + r * 0.36, c.y - r * 0.24)],
                stroke,
            );
        }
        NavIconKind::Modules => {
            let top = Rect::from_center_size(c + Vec2::new(0.0, -r * 0.42), Vec2::new(r * 1.65, r * 0.65));
            let bot = Rect::from_center_size(c + Vec2::new(0.0, r * 0.42), Vec2::new(r * 1.65, r * 0.65));
            painter.rect_filled(top, 2.0, with_alpha(color, 45));
            painter.rect_stroke(top, 2.0, stroke);
            painter.rect_stroke(bot, 2.0, stroke);
        }
        NavIconKind::Control => {
            for (dy, dot_x) in [(-r * 0.48, -r * 0.25), (0.0, r * 0.35), (r * 0.48, -r * 0.1)] {
                painter.line_segment(
                    [Pos2::new(c.x - r * 0.85, c.y + dy), Pos2::new(c.x + r * 0.85, c.y + dy)],
                    Stroke::new(1.3_f32, with_alpha(color, 190)),
                );
                painter.circle_filled(Pos2::new(c.x + dot_x, c.y + dy), 2.3, color);
            }
        }
        NavIconKind::KernelLogs => {
            let box_r = Rect::from_center_size(c, Vec2::splat(r * 1.85));
            painter.rect_stroke(box_r, 3.0, Stroke::new(1.3_f32, with_alpha(color, 165)));
            let wave = vec![
                Pos2::new(c.x - r * 0.72, c.y + r * 0.05),
                Pos2::new(c.x - r * 0.32, c.y + r * 0.05),
                Pos2::new(c.x - r * 0.12, c.y - r * 0.45),
                Pos2::new(c.x + r * 0.15, c.y + r * 0.45),
                Pos2::new(c.x + r * 0.35, c.y + r * 0.05),
                Pos2::new(c.x + r * 0.72, c.y + r * 0.05),
            ];
            painter.add(Shape::line(wave, stroke));
        }
    }
}

pub fn paint_toolbar_icon(
    painter: &Painter,
    c: Pos2,
    s: f32,
    kind: ToolbarIconKind,
    color: Color32,
) {
    let stroke = Stroke::new(1.45_f32, color);
    let r = s * 0.42;
    match kind {
        ToolbarIconKind::Home => {
            let roof = vec![
                Pos2::new(c.x - r * 0.9, c.y - r * 0.05),
                Pos2::new(c.x, c.y - r * 0.85),
                Pos2::new(c.x + r * 0.9, c.y - r * 0.05),
            ];
            painter.add(Shape::line(roof, stroke));
            let body = Rect::from_min_max(
                Pos2::new(c.x - r * 0.62, c.y - r * 0.08),
                Pos2::new(c.x + r * 0.62, c.y + r * 0.78),
            );
            painter.rect_stroke(body, 1.5, stroke);
        }
        ToolbarIconKind::Rotate => {
            painter.circle_stroke(c, r * 0.72, Stroke::new(1.35_f32, with_alpha(color, 200)));
            painter.add(Shape::convex_polygon(
                vec![
                    Pos2::new(c.x + r * 0.35, c.y - r * 0.95),
                    Pos2::new(c.x + r * 0.98, c.y - r * 0.45),
                    Pos2::new(c.x + r * 0.32, c.y - r * 0.28),
                ],
                color,
                Stroke::NONE,
            ));
        }
        ToolbarIconKind::VolUp | ToolbarIconKind::VolDown => {
            let speaker = vec![
                Pos2::new(c.x - r * 0.75, c.y - r * 0.32),
                Pos2::new(c.x - r * 0.35, c.y - r * 0.32),
                Pos2::new(c.x + r * 0.08, c.y - r * 0.72),
                Pos2::new(c.x + r * 0.08, c.y + r * 0.72),
                Pos2::new(c.x - r * 0.35, c.y + r * 0.32),
                Pos2::new(c.x - r * 0.75, c.y + r * 0.32),
            ];
            painter.add(Shape::closed_line(speaker, stroke));
            painter.line_segment(
                [Pos2::new(c.x + r * 0.36, c.y), Pos2::new(c.x + r * 0.88, c.y)],
                stroke,
            );
            if kind == ToolbarIconKind::VolUp {
                painter.line_segment(
                    [Pos2::new(c.x + r * 0.62, c.y - r * 0.26), Pos2::new(c.x + r * 0.62, c.y + r * 0.26)],
                    stroke,
                );
            }
        }
        ToolbarIconKind::Shake => {
            let phone = Rect::from_center_size(c, Vec2::new(r * 0.95, r * 1.55));
            painter.rect_stroke(phone, 2.0, stroke);
            painter.line_segment(
                [Pos2::new(c.x - r * 0.85, c.y - r * 0.45), Pos2::new(c.x - r * 0.85, c.y + r * 0.45)],
                Stroke::new(1.3_f32, color),
            );
            painter.line_segment(
                [Pos2::new(c.x + r * 0.85, c.y - r * 0.45), Pos2::new(c.x + r * 0.85, c.y + r * 0.45)],
                Stroke::new(1.3_f32, color),
            );
        }
        ToolbarIconKind::Gps => {
            painter.circle_stroke(Pos2::new(c.x, c.y - r * 0.22), r * 0.56, stroke);
            painter.circle_filled(Pos2::new(c.x, c.y - r * 0.22), 1.8, color);
            painter.line_segment(
                [Pos2::new(c.x - r * 0.36, c.y + r * 0.2), Pos2::new(c.x, c.y + r * 0.86)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x + r * 0.36, c.y + r * 0.2), Pos2::new(c.x, c.y + r * 0.86)],
                stroke,
            );
        }
        ToolbarIconKind::Apk => {
            let box_r = Rect::from_center_size(c, Vec2::new(r * 1.5, r * 1.45));
            painter.rect_stroke(box_r, 2.5, stroke);
            painter.line_segment(
                [Pos2::new(c.x, c.y - r * 0.36), Pos2::new(c.x, c.y + r * 0.38)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x - r * 0.3, c.y + r * 0.1), Pos2::new(c.x, c.y + r * 0.4)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x + r * 0.3, c.y + r * 0.1), Pos2::new(c.x, c.y + r * 0.4)],
                stroke,
            );
        }
        ToolbarIconKind::Adb => {
            painter.circle_stroke(c, r * 0.42, stroke);
            for dx in [-r * 0.82, r * 0.82] {
                painter.line_segment(
                    [Pos2::new(c.x + dx * 0.55, c.y), Pos2::new(c.x + dx, c.y)],
                    stroke,
                );
            }
            for dy in [-r * 0.82, r * 0.82] {
                painter.line_segment(
                    [Pos2::new(c.x, c.y + dy * 0.55), Pos2::new(c.x, c.y + dy)],
                    stroke,
                );
            }
        }
        ToolbarIconKind::Audit => {
            paint_nav_icon(painter, c, s, NavIconKind::Spoofer, color);
        }
        ToolbarIconKind::Props => {
            let doc = Rect::from_center_size(c, Vec2::new(r * 1.35, r * 1.65));
            painter.rect_stroke(doc, 2.0, stroke);
            for dy in [-r * 0.32, 0.0, r * 0.32] {
                painter.line_segment(
                    [Pos2::new(c.x - r * 0.38, c.y + dy), Pos2::new(c.x + r * 0.38, c.y + dy)],
                    Stroke::new(1.2_f32, color),
                );
            }
        }
    }
}

pub fn paint_app_squircle(painter: &Painter, rect: Rect, kind: AppIconKind) {
    let (tl, br) = match kind {
        AppIconKind::DeviceInfo => (Color32::from_rgb(14, 165, 233), Color32::from_rgb(37, 99, 235)),
        AppIconKind::RootManager => (Color32::from_rgb(16, 185, 129), Color32::from_rgb(5, 150, 105)),
        AppIconKind::Shizuku => (Color32::from_rgb(99, 102, 241), Color32::from_rgb(139, 92, 246)),
        AppIconKind::Terminal => (Color32::from_rgb(51, 65, 85), Color32::from_rgb(15, 23, 42)),
        AppIconKind::Sensors => (Color32::from_rgb(245, 158, 11), Color32::from_rgb(234, 88, 12)),
        AppIconKind::ApkInstaller => (Color32::from_rgb(236, 72, 153), Color32::from_rgb(190, 24, 93)),
    };
    let rounding = (rect.width() * 0.28).clamp(8.0, 14.0);
    rounded_rect_diagonal_gradient(painter, rect, rounding, tl, br);
    painter.rect_stroke(
        rect,
        rounding,
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 58)),
    );

    let c = rect.center();
    let r = rect.width() * 0.25;
    let white = Color32::WHITE;
    let stroke = Stroke::new(1.8_f32, white);
    match kind {
        AppIconKind::DeviceInfo => {
            paint_nav_icon(painter, c, rect.width() * 0.56, NavIconKind::Spoofer, white);
        }
        AppIconKind::RootManager => {
            // Crisp # hash superuser emblem
            for dx in [-r * 0.35, r * 0.35] {
                painter.line_segment(
                    [Pos2::new(c.x + dx - 1.2, c.y + r * 0.8), Pos2::new(c.x + dx + 1.2, c.y - r * 0.8)],
                    stroke,
                );
            }
            for dy in [-r * 0.32, r * 0.32] {
                painter.line_segment(
                    [Pos2::new(c.x - r * 0.8, c.y + dy), Pos2::new(c.x + r * 0.8, c.y + dy)],
                    stroke,
                );
            }
        }
        AppIconKind::Shizuku => {
            // Crisp two-triangle lightning bolt (avoids concave convex_polygon fan artifact)
            let top_tri = vec![
                Pos2::new(c.x + r * 0.16, c.y - r * 0.95),
                Pos2::new(c.x - r * 0.56, c.y + r * 0.08),
                Pos2::new(c.x + r * 0.12, c.y + r * 0.08),
            ];
            let bot_tri = vec![
                Pos2::new(c.x - r * 0.12, c.y - r * 0.08),
                Pos2::new(c.x + r * 0.56, c.y - r * 0.08),
                Pos2::new(c.x - r * 0.16, c.y + r * 0.95),
            ];
            painter.add(Shape::convex_polygon(top_tri, white, Stroke::NONE));
            painter.add(Shape::convex_polygon(bot_tri, white, Stroke::NONE));
        }
        AppIconKind::Terminal => {
            // >_ prompt
            painter.line_segment(
                [Pos2::new(c.x - r * 0.7, c.y - r * 0.42), Pos2::new(c.x - r * 0.15, c.y)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x - r * 0.7, c.y + r * 0.42), Pos2::new(c.x - r * 0.15, c.y)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x + r * 0.05, c.y + r * 0.42), Pos2::new(c.x + r * 0.75, c.y + r * 0.42)],
                stroke,
            );
        }
        AppIconKind::Sensors => {
            painter.circle_filled(c, 2.4, white);
            painter.circle_stroke(c, r * 0.56, Stroke::new(1.4_f32, with_alpha(white, 215)));
            painter.circle_stroke(c, r * 0.96, Stroke::new(1.2_f32, with_alpha(white, 130)));
        }
        AppIconKind::ApkInstaller => {
            painter.line_segment(
                [Pos2::new(c.x, c.y - r * 0.75), Pos2::new(c.x, c.y + r * 0.4)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x - r * 0.45, c.y - r * 0.02), Pos2::new(c.x, c.y + r * 0.44)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x + r * 0.45, c.y - r * 0.02), Pos2::new(c.x, c.y + r * 0.44)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x - r * 0.68, c.y + r * 0.72), Pos2::new(c.x + r * 0.68, c.y + r * 0.72)],
                stroke,
            );
        }
    }
}

pub fn paint_phone_status_icons(
    painter: &Painter,
    anchor_right: Pos2,
    battery_pct: u8,
    charging: bool,
) {
    // Battery pill on the far right (18x10)
    let bat_rect = Rect::from_min_size(
        Pos2::new(anchor_right.x - 20.0, anchor_right.y - 5.0),
        Vec2::new(18.0, 10.0),
    );
    painter.rect_stroke(bat_rect, 2.5, Stroke::new(1.0_f32, Color32::from_rgb(148, 163, 184)));
    let nub = Rect::from_min_size(
        Pos2::new(bat_rect.right() + 0.5, bat_rect.center().y - 2.2),
        Vec2::new(2.0, 4.4),
    );
    painter.rect_filled(nub, 1.0, Color32::from_rgb(148, 163, 184));

    let fill_col = if charging || battery_pct >= 30 {
        STATUS_GREEN
    } else {
        STATUS_AMBER
    };
    let inner = bat_rect.shrink(2.0);
    let w = (inner.width() * (f32::from(battery_pct.min(100)) / 100.0)).max(2.0);
    painter.rect_filled(
        Rect::from_min_size(inner.min, Vec2::new(w, inner.height())),
        1.2,
        fill_col,
    );

    // 4-bar cellular signal just left of battery
    let sig_base_x = bat_rect.left() - 19.0;
    let sig_bottom = anchor_right.y + 4.5;
    for i in 0..4 {
        let h = 3.0 + (i as f32) * 2.1;
        let bar = Rect::from_min_size(
            Pos2::new(sig_base_x + (i as f32) * 3.6, sig_bottom - h),
            Vec2::new(2.3, h),
        );
        painter.rect_filled(bar, 0.8, TEXT_PRIMARY);
    }
}

pub fn paint_phone_wallpaper(
    painter: &Painter,
    screen_rect: Rect,
    rounding: f32,
    profile_id: &str,
) {
    let (top_col, bot_col, orb1, orb2) = if profile_id.contains("rog") {
        (
            Color32::from_rgb(19, 13, 31),
            Color32::from_rgb(9, 12, 22),
            Color32::from_rgba_unmultiplied(244, 63, 94, 48),
            Color32::from_rgba_unmultiplied(99, 102, 241, 44),
        )
    } else if profile_id.contains("pixel") {
        (
            Color32::from_rgb(11, 28, 36),
            Color32::from_rgb(8, 13, 23),
            Color32::from_rgba_unmultiplied(16, 185, 129, 46),
            Color32::from_rgba_unmultiplied(34, 211, 238, 42),
        )
    } else if profile_id.contains("oneplus") || profile_id.contains("xiaomi") {
        (
            Color32::from_rgb(16, 20, 44),
            Color32::from_rgb(8, 11, 20),
            Color32::from_rgba_unmultiplied(99, 102, 241, 52),
            Color32::from_rgba_unmultiplied(59, 130, 246, 44),
        )
    } else {
        (
            Color32::from_rgb(12, 24, 48),
            Color32::from_rgb(7, 11, 20),
            Color32::from_rgba_unmultiplied(34, 211, 238, 46),
            Color32::from_rgba_unmultiplied(59, 130, 246, 52),
        )
    };

    rounded_rect_gradient(painter, screen_rect, rounding, top_col, bot_col);

    // Subtle clipped aurora orbs inside the screen
    let screen_painter = painter.with_clip_rect(screen_rect);
    paint_radial_glow(
        &screen_painter,
        Pos2::new(
            screen_rect.left() + screen_rect.width() * 0.24,
            screen_rect.top() + screen_rect.height() * 0.24,
        ),
        screen_rect.width() * 0.56,
        orb1,
        10,
    );
    paint_radial_glow(
        &screen_painter,
        Pos2::new(
            screen_rect.left() + screen_rect.width() * 0.80,
            screen_rect.top() + screen_rect.height() * 0.68,
        ),
        screen_rect.width() * 0.62,
        orb2,
        10,
    );
}

pub fn generate_app_icon() -> egui::IconData {
    let size = 64u32;
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let fx = x as f32 / (size - 1) as f32;
            let fy = y as f32 / (size - 1) as f32;
            let r = 14.0_f32;
            let dx = if (x as f32) < r {
                r - x as f32
            } else if (x as f32) > (size as f32 - 1.0 - r) {
                x as f32 - (size as f32 - 1.0 - r)
            } else {
                0.0
            };
            let dy = if (y as f32) < r {
                r - y as f32
            } else if (y as f32) > (size as f32 - 1.0 - r) {
                y as f32 - (size as f32 - 1.0 - r)
            } else {
                0.0
            };
            let dist = (dx * dx + dy * dy).sqrt();
            if dist > r + 0.5 {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
                continue;
            }
            let t = 0.5 * (fx + fy);
            let bg = lerp_color(ACCENT_BLUE_DEEP, ACCENT_CYAN, t);
            // Simple crisp geometric "A" glyph in the center
            let cx = (fx - 0.5).abs();
            let in_a_legs =
                (0.24..=0.76).contains(&fy) && (cx - (fy - 0.24) * 0.42).abs() < 0.065;
            let in_a_bar = (0.51..=0.60).contains(&fy) && cx <= 0.16;
            let col = if in_a_legs || in_a_bar {
                Color32::WHITE
            } else {
                bg
            };
            rgba.extend_from_slice(&[col.r(), col.g(), col.b(), 255]);
        }
    }
    egui::IconData {
        rgba,
        width: size,
        height: size,
    }
}
