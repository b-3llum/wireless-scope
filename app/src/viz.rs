//! Drawing helpers for the analysis views, all on egui's 2-D painter:
//! * `sparklines`  — RSSI over time, per AP (2-D line plot).
//! * `anomaly_graph` — SSID ↔ BSSID ↔ OUI node-link graph with anomalies lit.
//! * `scatter3d`   — orbitable 3-D feature-space scatter (legit vs rogue).
//! * `raim_panel`  — the RAIM position-consistency proof, drawn to scale.

use eframe::egui;
use std::collections::BTreeMap;
use ws_core::{raim::Anchor, raim::RaimResult, Label, Sample};

const RSSI_FLOOR: f32 = -95.0;
const RSSI_CEIL: f32 = -30.0;

fn palette(i: usize) -> egui::Color32 {
    const C: [egui::Color32; 8] = [
        egui::Color32::from_rgb(90, 170, 240),
        egui::Color32::from_rgb(240, 150, 70),
        egui::Color32::from_rgb(90, 200, 120),
        egui::Color32::from_rgb(220, 100, 110),
        egui::Color32::from_rgb(180, 130, 230),
        egui::Color32::from_rgb(230, 200, 80),
        egui::Color32::from_rgb(120, 200, 210),
        egui::Color32::from_rgb(200, 120, 170),
    ];
    C[i % C.len()]
}

/// RSSI-over-time. `history`: series name → samples of (t_seconds, rssi_dbm).
pub fn sparklines(ui: &mut egui::Ui, history: &BTreeMap<String, Vec<(f64, i32)>>) {
    ui.label(egui::RichText::new("RSSI over time (dBm)").small().weak());
    let h = 150.0;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width().min(760.0), h), egui::Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 4.0, ui.visuals().extreme_bg_color);

    // Common time window across all series.
    let mut tmin = f64::INFINITY;
    let mut tmax = f64::NEG_INFINITY;
    for v in history.values() {
        for &(t, _) in v {
            tmin = tmin.min(t);
            tmax = tmax.max(t);
        }
    }
    if !tmin.is_finite() || tmax <= tmin {
        p.text(rect.center(), egui::Align2::CENTER_CENTER, "scan a few times to build history",
            egui::FontId::proportional(12.0), ui.visuals().weak_text_color());
        return;
    }

    // Horizontal gridlines at -40/-60/-80 dBm.
    for g in [-40, -60, -80] {
        let y = rect.bottom() - rect.height() * ((g as f32 - RSSI_FLOOR) / (RSSI_CEIL - RSSI_FLOOR));
        p.line_segment([egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
            egui::Stroke::new(1.0, ui.visuals().weak_text_color().linear_multiply(0.3)));
        p.text(egui::pos2(rect.left() + 2.0, y), egui::Align2::LEFT_BOTTOM, format!("{g}"),
            egui::FontId::proportional(9.0), ui.visuals().weak_text_color());
    }

    for (i, (name, series)) in history.iter().enumerate() {
        let col = palette(i);
        let pts: Vec<egui::Pos2> = series.iter().map(|&(t, r)| {
            let x = rect.left() + rect.width() * ((t - tmin) / (tmax - tmin)) as f32;
            let yv = ((r as f32).clamp(RSSI_FLOOR, RSSI_CEIL) - RSSI_FLOOR) / (RSSI_CEIL - RSSI_FLOOR);
            let y = rect.bottom() - rect.height() * yv;
            egui::pos2(x, y)
        }).collect();
        if pts.len() >= 2 {
            p.add(egui::Shape::line(pts.clone(), egui::Stroke::new(1.6, col)));
        }
        if let Some(last) = pts.last() {
            p.circle_filled(*last, 2.5, col);
        }
        // Legend.
        let ly = rect.top() + 4.0 + i as f32 * 13.0;
        if ly < rect.bottom() - 10.0 {
            p.text(egui::pos2(rect.right() - 4.0, ly), egui::Align2::RIGHT_TOP,
                name, egui::FontId::proportional(10.0), col);
        }
    }
}

struct GraphData {
    ssids: Vec<String>,
    bssids: Vec<String>,
    ouis: Vec<String>,
    ssid_bssid: Vec<(usize, usize)>,
    bssid_oui: Vec<(usize, usize)>,
    ssid_anom: Vec<bool>, // SSID advertised by >1 OUI
    bssid_rogue: Vec<bool>,
    bssid_softap: Vec<bool>,
}

fn build_graph(samples: &[Sample]) -> GraphData {
    let mut ssids: Vec<String> = Vec::new();
    let mut bssids: Vec<String> = Vec::new();
    let mut ouis: Vec<String> = Vec::new();
    let idx = |v: &mut Vec<String>, s: &str| -> usize {
        if let Some(i) = v.iter().position(|x| x == s) { i } else { v.push(s.to_string()); v.len() - 1 }
    };
    let mut ssid_bssid = Vec::new();
    let mut bssid_oui = Vec::new();
    let mut ssid_ouiset: BTreeMap<usize, std::collections::BTreeSet<usize>> = BTreeMap::new();
    let mut bssid_rogue = Vec::new();
    let mut bssid_softap = Vec::new();

    for s in samples {
        if s.scan.ssid.is_empty() || s.scan.bssid.is_empty() {
            continue;
        }
        let si = idx(&mut ssids, &s.scan.ssid);
        let bi = idx(&mut bssids, &s.scan.bssid);
        let oui = s.scan.oui().unwrap_or_else(|| "??".into());
        let oi = idx(&mut ouis, &oui);
        if !ssid_bssid.contains(&(si, bi)) { ssid_bssid.push((si, bi)); }
        if !bssid_oui.contains(&(bi, oi)) { bssid_oui.push((bi, oi)); }
        ssid_ouiset.entry(si).or_default().insert(oi);
        while bssid_rogue.len() <= bi { bssid_rogue.push(false); bssid_softap.push(false); }
        if s.label == Label::Rogue { bssid_rogue[bi] = true; }
        if s.scan.locally_administered() == Some(true) { bssid_softap[bi] = true; }
    }
    let ssid_anom = (0..ssids.len())
        .map(|i| ssid_ouiset.get(&i).map(|s| s.len() > 1).unwrap_or(false))
        .collect();
    GraphData { ssids, bssids, ouis, ssid_bssid, bssid_oui, ssid_anom, bssid_rogue, bssid_softap }
}

/// Tripartite node-link graph: SSID (left) → BSSID (middle) → OUI (right).
pub fn anomaly_graph(ui: &mut egui::Ui, samples: &[Sample]) {
    let g = build_graph(samples);
    if g.bssids.is_empty() {
        ui.label(egui::RichText::new("no saved samples with an SSID+BSSID yet").weak());
        return;
    }
    let rows = g.ssids.len().max(g.bssids.len()).max(g.ouis.len()).max(1);
    let row_h = 26.0;
    let height = (rows as f32 * row_h + 30.0).max(120.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), height), egui::Sense::hover());
    let p = ui.painter_at(rect);

    let col_x = [rect.left() + 90.0, rect.center().x, rect.right() - 90.0];
    let place = |n: usize, count: usize, x: f32| -> egui::Pos2 {
        let y = rect.top() + 24.0 + (n as f32 + 0.5) * (rect.height() - 30.0) / count.max(1) as f32;
        egui::pos2(x, y)
    };
    let sp: Vec<egui::Pos2> = (0..g.ssids.len()).map(|i| place(i, g.ssids.len(), col_x[0])).collect();
    let bp: Vec<egui::Pos2> = (0..g.bssids.len()).map(|i| place(i, g.bssids.len(), col_x[1])).collect();
    let op: Vec<egui::Pos2> = (0..g.ouis.len()).map(|i| place(i, g.ouis.len(), col_x[2])).collect();

    let faint = ui.visuals().weak_text_color().linear_multiply(0.5);
    for &(s, b) in &g.ssid_bssid {
        let col = if g.ssid_anom[s] { egui::Color32::from_rgb(220, 90, 90) } else { faint };
        p.line_segment([sp[s], bp[b]], egui::Stroke::new(if g.ssid_anom[s] { 1.8 } else { 1.0 }, col));
    }
    for &(b, o) in &g.bssid_oui {
        p.line_segment([bp[b], op[o]], egui::Stroke::new(1.0, faint));
    }

    let txt = ui.visuals().text_color();
    for (i, pos) in sp.iter().enumerate() {
        let c = if g.ssid_anom[i] { egui::Color32::from_rgb(220, 90, 90) } else { egui::Color32::from_rgb(90, 170, 240) };
        p.circle_filled(*pos, 5.0, c);
        p.text(egui::pos2(pos.x - 8.0, pos.y), egui::Align2::RIGHT_CENTER, &g.ssids[i], egui::FontId::proportional(10.0), txt);
    }
    for (i, pos) in bp.iter().enumerate() {
        let c = if g.bssid_rogue[i] { egui::Color32::from_rgb(220, 80, 80) }
            else if g.bssid_softap[i] { egui::Color32::from_rgb(230, 160, 60) }
            else { egui::Color32::from_rgb(120, 200, 140) };
        p.circle_filled(*pos, 5.0, c);
        let tag = &g.bssids[i][..g.bssids[i].len().min(8)];
        p.text(egui::pos2(pos.x, pos.y - 8.0), egui::Align2::CENTER_BOTTOM, tag, egui::FontId::proportional(9.0), txt);
    }
    for (i, pos) in op.iter().enumerate() {
        p.circle_filled(*pos, 5.0, egui::Color32::from_rgb(170, 140, 200));
        p.text(egui::pos2(pos.x + 8.0, pos.y), egui::Align2::LEFT_CENTER, &g.ouis[i], egui::FontId::proportional(10.0), txt);
    }

    p.text(egui::pos2(col_x[0], rect.top() + 8.0), egui::Align2::CENTER_CENTER, "SSID", egui::FontId::proportional(11.0), faint);
    p.text(egui::pos2(col_x[1], rect.top() + 8.0), egui::Align2::CENTER_CENTER, "BSSID", egui::FontId::proportional(11.0), faint);
    p.text(egui::pos2(col_x[2], rect.top() + 8.0), egui::Align2::CENTER_CENTER, "OUI", egui::FontId::proportional(11.0), faint);
}

/// A point in 3-D feature space with a colour and label.
pub struct P3 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub color: egui::Color32,
}

/// Orbitable 3-D scatter. `yaw`/`pitch` are mutated by dragging the canvas.
/// `axes` names the three axes. Points are normalised per-axis internally.
pub fn scatter3d(ui: &mut egui::Ui, pts: &[P3], yaw: &mut f32, pitch: &mut f32, axes: [&str; 3]) {
    let size = egui::vec2(ui.available_width(), ui.available_height().max(260.0));
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::drag());
    if resp.dragged() {
        *yaw += resp.drag_delta().x * 0.01;
        *pitch = (*pitch + resp.drag_delta().y * 0.01).clamp(-1.4, 1.4);
    }
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 4.0, ui.visuals().extreme_bg_color);
    if pts.is_empty() {
        p.text(rect.center(), egui::Align2::CENTER_CENTER, "no samples loaded",
            egui::FontId::proportional(12.0), ui.visuals().weak_text_color());
        return;
    }

    // Per-axis min/max for normalisation to [-1,1].
    let (mut lo, mut hi) = ([f32::INFINITY; 3], [f32::NEG_INFINITY; 3]);
    for q in pts {
        for (k, v) in [q.x, q.y, q.z].iter().enumerate() {
            lo[k] = lo[k].min(*v);
            hi[k] = hi[k].max(*v);
        }
    }
    let norm = |v: f32, k: usize| if hi[k] > lo[k] { 2.0 * (v - lo[k]) / (hi[k] - lo[k]) - 1.0 } else { 0.0 };

    let (sy, cy) = yaw.sin_cos();
    let (sp_, cp) = pitch.sin_cos();
    let scale = rect.height().min(rect.width()) * 0.34;
    let project = |x: f32, y: f32, z: f32| -> (egui::Pos2, f32) {
        let x1 = x * cy + z * sy;
        let z1 = -x * sy + z * cy;
        let y1 = y * cp - z1 * sp_;
        let depth = y * sp_ + z1 * cp;
        (rect.center() + egui::vec2(x1 * scale, -y1 * scale), depth)
    };

    // Axes from origin.
    let axis_col = ui.visuals().weak_text_color();
    let (o, _) = project(0.0, 0.0, 0.0);
    for (ax, name) in [[1.1f32, 0.0, 0.0], [0.0, 1.1, 0.0], [0.0, 0.0, 1.1]].iter().zip(axes) {
        let (e, _) = project(ax[0], ax[1], ax[2]);
        p.line_segment([o, e], egui::Stroke::new(1.0, axis_col));
        p.text(e, egui::Align2::CENTER_CENTER, name, egui::FontId::proportional(10.0), axis_col);
    }

    // Depth-sort back-to-front so nearer points draw on top.
    let mut proj: Vec<(egui::Pos2, f32, egui::Color32)> = pts.iter()
        .map(|q| {
            let (pos, d) = project(norm(q.x, 0), norm(q.y, 1), norm(q.z, 2));
            (pos, d, q.color)
        })
        .collect();
    proj.sort_by(|a, b| a.1.total_cmp(&b.1));
    for (pos, _, col) in proj {
        p.circle_filled(pos, 3.5, col);
    }
    p.text(rect.left_top() + egui::vec2(6.0, 6.0), egui::Align2::LEFT_TOP,
        "drag to orbit", egui::FontId::proportional(10.0), axis_col);
}

/// Draw the RAIM check to scale: anchors, their range circles, the estimated
/// position, and the SSE-vs-threshold verdict.
pub fn raim_panel(ui: &mut egui::Ui, anchors: &[Anchor], res: Option<RaimResult>) {
    let size = egui::vec2(ui.available_width(), ui.available_height().max(260.0));
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 4.0, ui.visuals().extreme_bg_color);
    if anchors.len() < 4 {
        p.text(rect.center(), egui::Align2::CENTER_CENTER, "add ≥ 4 anchors",
            egui::FontId::proportional(12.0), ui.visuals().weak_text_color());
        return;
    }

    // World bounds covering anchors and their range circles.
    let (mut minx, mut miny, mut maxx, mut maxy) = (f64::INFINITY, f64::INFINITY, f64::NEG_INFINITY, f64::NEG_INFINITY);
    for a in anchors {
        let r = a.range_m();
        minx = minx.min(a.x - r); maxx = maxx.max(a.x + r);
        miny = miny.min(a.y - r); maxy = maxy.max(a.y + r);
    }
    let pad = 0.08 * (maxx - minx).max(maxy - miny).max(1.0);
    minx -= pad; miny -= pad; maxx += pad; maxy += pad;
    let sx = (rect.width() as f64 - 20.0) / (maxx - minx).max(1e-6);
    let sy = (rect.height() as f64 - 20.0) / (maxy - miny).max(1e-6);
    let s = sx.min(sy);
    let to_screen = |x: f64, y: f64| egui::pos2(
        rect.left() + 10.0 + ((x - minx) * s) as f32,
        rect.bottom() - 10.0 - ((y - miny) * s) as f32,
    );

    let faint = ui.visuals().weak_text_color().linear_multiply(0.4);
    for a in anchors {
        let c = to_screen(a.x, a.y);
        p.circle_stroke(c, (a.range_m() * s) as f32, egui::Stroke::new(1.0, faint));
        p.circle_filled(c, 5.0, egui::Color32::from_rgb(90, 170, 240));
    }
    if let Some(r) = res {
        let c = to_screen(r.x, r.y);
        let col = if r.rogue_present { egui::Color32::from_rgb(220, 80, 80) } else { egui::Color32::from_rgb(60, 190, 90) };
        // Star-ish marker.
        for k in 0..4 {
            let a0 = k as f32 * std::f32::consts::FRAC_PI_4;
            p.line_segment([c + egui::Vec2::angled(a0) * 8.0, c - egui::Vec2::angled(a0) * 8.0], egui::Stroke::new(2.0, col));
        }
    }
}
