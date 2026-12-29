// Wireless Scope: a Mac GUI for passive Wi-Fi / BLE recon, driving a Cardputer that runs Pocket Claude
// over USB. Receive-only: it only asks the device to list what it hears. No transmit, injection or attack.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod dataset;
mod probes;
mod serial;
mod viz;

use dataset::Dataset;
use eframe::egui;
use egui_extras::{Column, TableBuilder};
use probes::ProbeConfig;
use serial::{Ap, Cmd, Dev, Evt, Kind, Status};
use std::collections::BTreeMap;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::Instant;
use viz::P3;
use ws_core::raim::{self, Anchor};
use ws_core::{assess, Label, ProbeFeatures, Sample, ScanFeatures, Security, Severity, SsidContext, Venue, Verdict};

/// Result handed back from a probe worker thread.
struct ProbeOutcome {
    scan: ScanFeatures,
    probe: ProbeFeatures,
    log: Vec<String>,
}

fn main() -> eframe::Result<()> {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([860.0, 640.0])
            .with_min_inner_size([640.0, 440.0])
            .with_title("Wireless Scope"),
        ..Default::default()
    };
    eframe::run_native("Wireless Scope", opts, Box::new(|_cc| Ok(Box::new(App::new()))))
}

struct App {
    tx: Sender<Cmd>,
    rx: Receiver<Evt>,
    ports: Vec<String>,
    selected: Option<String>,
    connected: Option<String>,
    busy: bool,
    status: Status,
    wifi: Vec<Ap>,
    ble: Vec<Dev>,
    log: Vec<String>,
    error: String,
    tab: Tab,
    auto: bool,
    auto_secs: u32,
    last_auto: Instant,
    // Collection / detection state.
    cfg: ProbeConfig,
    probe_tx: Sender<ProbeOutcome>,
    probe_rx: Receiver<ProbeOutcome>,
    collecting: bool,
    last_probe: Option<ProbeFeatures>,
    probe_log: Vec<String>,
    label: Label,
    venue: Venue,
    ssid_input: String,
    bssid_input: String,
    security_sel: Security,
    dataset: Dataset,
    saved_count: usize,
    save_msg: String,
    // Analysis state.
    history: BTreeMap<String, Vec<(f64, i32)>>,
    t0: Instant,
    loaded: Vec<Sample>,
    orbit_yaw: f32,
    orbit_pitch: f32,
    z3_axis: usize,
    anchors: Vec<Anchor>,
    raim_sigma: f64,
    raim_alpha: f64,
    pl_p0: f64,
    pl_n: f64,
}

#[derive(PartialEq)]
enum Tab {
    Collect,
    Wifi,
    Ble,
    Graph,
    Space3D,
    Raim,
}

fn default_anchors() -> Vec<Anchor> {
    // A square room of four surveyed APs; RSSIs consistent with a client near
    // the centre. Editable live in the RAIM tab.
    let mk = |x, y| Anchor { x, y, rssi_dbm: -70.0, p0_dbm: -40.0, d0_m: 1.0, n: 3.0 };
    vec![mk(0.0, 0.0), mk(10.0, 0.0), mk(0.0, 10.0), mk(10.0, 10.0)]
}

impl App {
    fn new() -> Self {
        let (cmd_tx, cmd_rx) = channel();
        let (evt_tx, evt_rx) = channel();
        serial::spawn(cmd_rx, evt_tx);
        let (probe_tx, probe_rx) = channel();
        let dataset = Dataset::new(Dataset::default_dir());
        let loaded = dataset.load();
        let saved_count = loaded.len();
        App {
            tx: cmd_tx,
            rx: evt_rx,
            ports: Vec::new(),
            selected: None,
            connected: None,
            busy: false,
            status: Status::default(),
            wifi: Vec::new(),
            ble: Vec::new(),
            log: Vec::new(),
            error: String::new(),
            tab: Tab::Collect,
            auto: false,
            auto_secs: 6,
            last_auto: Instant::now(),
            cfg: ProbeConfig::default(),
            probe_tx,
            probe_rx,
            collecting: false,
            last_probe: None,
            probe_log: Vec::new(),
            label: Label::Unknown,
            venue: Venue::Cafe,
            ssid_input: String::new(),
            bssid_input: String::new(),
            security_sel: Security::Open,
            dataset,
            saved_count,
            save_msg: String::new(),
            history: BTreeMap::new(),
            t0: Instant::now(),
            loaded,
            orbit_yaw: 0.7,
            orbit_pitch: 0.5,
            z3_axis: 0,
            anchors: default_anchors(),
            raim_sigma: 1.5,
            raim_alpha: 0.05,
            pl_p0: -40.0,
            pl_n: 3.0,
        }
    }

    /// Build the Sample currently described by the form + the last probe.
    fn current_sample(&self) -> Option<Sample> {
        let probe = self.last_probe.clone()?;
        let scan = ScanFeatures {
            ssid: self.ssid_input.clone(),
            bssid: self.bssid_input.trim().to_lowercase(),
            rssi_dbm: 0,
            frequency_mhz: 0,
            security: self.security_sel,
            beacon_interval: None,
            siblings_same_ssid: 1,
            times_seen: 1,
        };
        Some(Sample {
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
            collector: "mac".into(),
            label: self.label,
            venue: self.venue,
            scan,
            probe,
            lat: None,
            lon: None,
        })
    }

    fn run_probe(&mut self) {
        if self.collecting {
            return;
        }
        self.collecting = true;
        self.save_msg.clear();
        let cfg = self.cfg.clone();
        let tx = self.probe_tx.clone();
        std::thread::spawn(move || {
            let scan = probes::current_wifi();
            let (probe, log) = probes::collect(&cfg);
            let _ = tx.send(ProbeOutcome { scan, probe, log });
        });
    }

    fn logline(&mut self, s: String) {
        self.log.push(s);
        if self.log.len() > 200 {
            self.log.remove(0);
        }
    }

    fn drain(&mut self) {
        while let Ok(evt) = self.rx.try_recv() {
            match evt {
                Evt::Ports(p) => {
                    if self.selected.is_none() {
                        self.selected = p.first().cloned();
                    }
                    self.ports = p;
                }
                Evt::Connected(p) => {
                    self.connected = Some(p.clone());
                    self.busy = false;
                    self.error.clear();
                    self.logline(format!("connected: {p}"));
                }
                Evt::Disconnected => {
                    self.connected = None;
                    self.busy = false;
                    self.logline("disconnected".into());
                }
                Evt::Status(s) => {
                    self.status = s;
                    self.busy = false;
                }
                Evt::Wifi(v) => {
                    self.logline(format!("Wi-Fi: {} access points", v.len()));
                    let t = self.t0.elapsed().as_secs_f64();
                    for a in &v {
                        let name = if a.ssid.is_empty() { "(hidden)".to_string() } else { a.ssid.clone() };
                        if self.history.len() < 10 || self.history.contains_key(&name) {
                            let s = self.history.entry(name).or_default();
                            s.push((t, a.rssi));
                            if s.len() > 120 {
                                s.remove(0);
                            }
                        }
                    }
                    self.wifi = v;
                    self.busy = false;
                }
                Evt::Ble(v) => {
                    self.logline(format!("BLE: {} devices", v.len()));
                    self.ble = v;
                    self.busy = false;
                }
                Evt::Log(s) => self.logline(s),
                Evt::Error(e) => {
                    self.busy = false;
                    self.error = e.clone();
                    self.logline(format!("error: {e}"));
                }
            }
        }
        while let Ok(o) = self.probe_rx.try_recv() {
            self.collecting = false;
            // Prefill form from what macOS could detect, without clobbering edits.
            if self.ssid_input.is_empty() && !o.scan.ssid.is_empty() {
                self.ssid_input = o.scan.ssid.clone();
            }
            if self.bssid_input.is_empty() && !o.scan.bssid.is_empty() {
                self.bssid_input = o.scan.bssid.clone();
            }
            self.probe_log = o.log;
            self.last_probe = Some(o.probe);
            self.logline("probe complete".into());
        }
    }

    fn send(&mut self, c: Cmd) {
        if matches!(c, Cmd::Scan(_) | Cmd::Connect(_)) {
            self.busy = true;
        }
        let _ = self.tx.send(c);
    }

    fn collect_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(
            egui::RichText::new(
                "Join the network to test, fill the label, then Run probe. All probes are \
                 ordinary client traffic (DNS, ping, one HTTPS fetch) — nothing is transmitted.",
            )
            .small()
            .weak(),
        );
        ui.add_space(4.0);

        egui::Grid::new("collect_form").num_columns(4).spacing([8.0, 6.0]).show(ui, |ui| {
            ui.label("Label");
            egui::ComboBox::from_id_salt("label")
                .selected_text(format!("{:?}", self.label))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.label, Label::Legit, "Legit");
                    ui.selectable_value(&mut self.label, Label::Rogue, "Rogue (lab)");
                    ui.selectable_value(&mut self.label, Label::Unknown, "Unknown");
                });
            ui.label("Venue");
            egui::ComboBox::from_id_salt("venue")
                .selected_text(format!("{:?}", self.venue))
                .show_ui(ui, |ui| {
                    for v in [Venue::Cafe, Venue::Airport, Venue::Hotel, Venue::Campus, Venue::Home, Venue::Other] {
                        ui.selectable_value(&mut self.venue, v, format!("{v:?}"));
                    }
                });
            ui.end_row();

            ui.label("SSID");
            ui.add(egui::TextEdit::singleline(&mut self.ssid_input).desired_width(160.0));
            ui.label("Security");
            egui::ComboBox::from_id_salt("sec")
                .selected_text(format!("{:?}", self.security_sel))
                .show_ui(ui, |ui| {
                    for s in [Security::Open, Security::Wep, Security::Wpa2Psk, Security::Wpa2Enterprise, Security::Wpa3, Security::Other] {
                        ui.selectable_value(&mut self.security_sel, s, format!("{s:?}"));
                    }
                });
            ui.end_row();

            ui.label("BSSID");
            ui.add(egui::TextEdit::singleline(&mut self.bssid_input).hint_text("aa:bb:cc:dd:ee:ff").desired_width(160.0));
            ui.label("");
            ui.label(egui::RichText::new("paste from the Cardputer scan if macOS hides it").small().weak());
            ui.end_row();
        });

        ui.collapsing("probe targets", |ui| {
            ui.horizontal(|ui| { ui.label("WAN anchor"); ui.text_edit_singleline(&mut self.cfg.wan_anchor); });
            ui.horizontal(|ui| { ui.label("control domain"); ui.text_edit_singleline(&mut self.cfg.control_domain); });
            ui.horizontal(|ui| { ui.label("pinned host"); ui.text_edit_singleline(&mut self.cfg.pinned_host); });
        });

        ui.horizontal(|ui| {
            if ui.add_enabled(!self.collecting, egui::Button::new("▶ Run probe")).clicked() {
                self.run_probe();
            }
            if self.collecting {
                ui.spinner();
                ui.label("probing…");
            }
        });
        ui.separator();

        // Assessment of the current form + last probe.
        if let Some(sample) = self.current_sample() {
            let assessment = assess(&sample, &SsidContext::default());
            ui.horizontal(|ui| {
                let (txt, col) = match assessment.verdict {
                    Verdict::Legit => ("LEGIT", egui::Color32::from_rgb(60, 190, 90)),
                    Verdict::Suspicious => ("SUSPICIOUS", egui::Color32::from_rgb(220, 170, 50)),
                    Verdict::Rogue => ("ROGUE", egui::Color32::from_rgb(220, 80, 80)),
                };
                ui.label(egui::RichText::new(txt).strong().color(col).size(18.0));
                ui.label(format!("rogue-likelihood {:.0}%", assessment.score * 100.0));
                if assessment.evidence.iter().any(|e| e.provable) {
                    ui.label(egui::RichText::new("· proven on-path attacker").small().color(egui::Color32::from_rgb(220, 80, 80)));
                }
            });
            ui.add_space(2.0);
            egui::ScrollArea::vertical().max_height(150.0).id_salt("evidence").show(ui, |ui| {
                if assessment.evidence.is_empty() {
                    ui.label(egui::RichText::new("no anomalies in the probed features").small().weak());
                }
                for e in &assessment.evidence {
                    let col = match e.severity {
                        Severity::Critical => egui::Color32::from_rgb(220, 80, 80),
                        Severity::High => egui::Color32::from_rgb(220, 140, 50),
                        Severity::Medium => egui::Color32::from_rgb(200, 190, 60),
                        Severity::Low => egui::Color32::from_rgb(150, 170, 190),
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new(format!("● {}", e.code)).color(col).strong().small());
                        if e.provable {
                            ui.label(egui::RichText::new("[sound]").small().color(col));
                        } else {
                            ui.label(egui::RichText::new(format!("[+{:.2}]", e.weight)).small().weak());
                        }
                    });
                    ui.label(egui::RichText::new(&e.why).small());
                    ui.add_space(3.0);
                }
            });

            ui.separator();
            ui.horizontal(|ui| {
                let can_save = !self.ssid_input.trim().is_empty() && self.label != Label::Unknown;
                if ui.add_enabled(can_save, egui::Button::new("💾 Save sample")).clicked() {
                    match self.dataset.append(&sample, &assessment) {
                        Ok(n) => {
                            self.saved_count = n;
                            self.save_msg = format!("saved · {n} total → {}", self.dataset.jsonl_path().display());
                        }
                        Err(e) => self.save_msg = format!("save failed: {e}"),
                    }
                }
                if !can_save {
                    ui.label(egui::RichText::new("set an SSID and a non-Unknown label to save").small().weak());
                }
            });
            if !self.save_msg.is_empty() {
                ui.label(egui::RichText::new(&self.save_msg).small().color(egui::Color32::from_rgb(60, 190, 90)));
            }
        } else {
            ui.label(egui::RichText::new("run a probe to see the assessment").weak());
        }

        if !self.probe_log.is_empty() {
            ui.separator();
            ui.label(egui::RichText::new("probe detail").small().weak());
            egui::ScrollArea::vertical().max_height(110.0).id_salt("probelog").show(ui, |ui| {
                for l in &self.probe_log {
                    ui.label(egui::RichText::new(l).monospace().small());
                }
            });
        }
    }

    fn reload_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("⟳ Reload data").clicked() {
                self.loaded = self.dataset.load();
                self.saved_count = self.loaded.len();
            }
            ui.label(egui::RichText::new(format!("{} samples", self.loaded.len())).weak());
        });
    }

    fn graph_tab(&mut self, ui: &mut egui::Ui) {
        self.reload_bar(ui);
        ui.label(egui::RichText::new(
            "Red SSID: advertised by more than one vendor OUI (twin signal). \
             Red BSSID: labeled rogue. Orange BSSID: software-AP (locally-administered) MAC.")
            .small().weak());
        ui.separator();
        let loaded = std::mem::take(&mut self.loaded);
        egui::ScrollArea::vertical().show(ui, |ui| viz::anomaly_graph(ui, &loaded));
        self.loaded = loaded;
    }

    fn space3d_tab(&mut self, ui: &mut egui::Ui) {
        self.reload_bar(ui);
        ui.horizontal(|ui| {
            ui.label("Z axis:");
            ui.selectable_value(&mut self.z3_axis, 0, "rogue score");
            ui.selectable_value(&mut self.z3_axis, 1, "WAN jitter");
            ui.selectable_value(&mut self.z3_axis, 2, "times seen");
            ui.separator();
            ui.label(egui::RichText::new("X = private hops · Y = WAN RTT · green legit, red rogue, grey unknown").small().weak());
        });
        let pts: Vec<P3> = self.loaded.iter().map(|s| {
            let a = assess(s, &SsidContext::default());
            let x = s.probe.wan_hops.unwrap_or(0) as f32;
            let y = s.probe.rtt_wan_ms.unwrap_or(0.0);
            let z = match self.z3_axis {
                1 => s.probe.rtt_wan_jitter_ms.unwrap_or(0.0),
                2 => s.scan.times_seen as f32,
                _ => a.score,
            };
            let color = match s.label {
                Label::Rogue => egui::Color32::from_rgb(220, 80, 80),
                Label::Legit => egui::Color32::from_rgb(60, 190, 90),
                Label::Unknown => egui::Color32::from_rgb(150, 150, 150),
            };
            P3 { x, y, z, color }
        }).collect();
        let zname = ["rogue score", "WAN jitter", "times seen"][self.z3_axis];
        viz::scatter3d(ui, &pts, &mut self.orbit_yaw, &mut self.orbit_pitch, ["hops", "RTT", zname]);
    }

    fn raim_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(egui::RichText::new(
            "Position-consistency proof. SSE/σ² ~ χ²(m−2) under ‘no rogue’, so a rogue that sits \
             elsewhere than the AP it imitates inflates the residual past τ = σ²·χ²₁₋α(m−2). \
             False-alarm rate = α by construction.").small().weak());
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label("σ (m)");
            ui.add(egui::DragValue::new(&mut self.raim_sigma).speed(0.1).range(0.1..=20.0));
            ui.label("α");
            egui::ComboBox::from_id_salt("alpha")
                .selected_text(format!("{:.3}", self.raim_alpha))
                .show_ui(ui, |ui| {
                    for a in [0.001, 0.01, 0.05, 0.10] {
                        ui.selectable_value(&mut self.raim_alpha, a, format!("{a:.3}"));
                    }
                });
            ui.label("P0(dBm)");
            ui.add(egui::DragValue::new(&mut self.pl_p0).speed(1.0).range(-80.0..=-10.0));
            ui.label("n");
            ui.add(egui::DragValue::new(&mut self.pl_n).speed(0.1).range(1.5..=5.0));
            if ui.button("+ anchor").clicked() {
                self.anchors.push(Anchor { x: 5.0, y: 5.0, rssi_dbm: -70.0, p0_dbm: self.pl_p0, d0_m: 1.0, n: self.pl_n });
            }
        });

        // Sync shared path-loss params onto every anchor, then check.
        for a in &mut self.anchors {
            a.p0_dbm = self.pl_p0;
            a.n = self.pl_n;
        }
        let res = raim::check(&self.anchors, self.raim_sigma, self.raim_alpha);

        ui.horizontal(|ui| {
            // Compact anchor editor.
            egui::ScrollArea::vertical().max_height(230.0).id_salt("anchors").show(ui, |ui| {
                let mut remove = None;
                for i in 0..self.anchors.len() {
                    ui.horizontal(|ui| {
                        ui.label(format!("{}", i + 1));
                        ui.add(egui::DragValue::new(&mut self.anchors[i].x).speed(0.2).prefix("x "));
                        ui.add(egui::DragValue::new(&mut self.anchors[i].y).speed(0.2).prefix("y "));
                        ui.add(egui::DragValue::new(&mut self.anchors[i].rssi_dbm).speed(0.5).suffix(" dBm"));
                        if self.anchors.len() > 4 && ui.small_button("✕").clicked() {
                            remove = Some(i);
                        }
                    });
                }
                if let Some(i) = remove {
                    self.anchors.remove(i);
                }
            });
            ui.separator();
            ui.vertical(|ui| {
                if let Some(r) = res {
                    let (txt, col) = if r.rogue_present {
                        ("ROGUE PRESENT", egui::Color32::from_rgb(220, 80, 80))
                    } else {
                        ("CONSISTENT", egui::Color32::from_rgb(60, 190, 90))
                    };
                    ui.label(egui::RichText::new(txt).strong().color(col).size(16.0));
                    ui.monospace(format!("position  ≈ ({:.2}, {:.2}) m", r.x, r.y));
                    ui.monospace(format!("SSE       = {:.3} m²", r.sse));
                    ui.monospace(format!("threshold = {:.3} m² (τ)", r.threshold));
                    ui.monospace(format!("dof       = {}", r.dof));
                } else {
                    ui.label(egui::RichText::new("need ≥ 4 anchors").weak());
                }
            });
        });
        viz::raim_panel(ui, &self.anchors, res);
    }
}

// A coloured strength cell: a bar whose length and colour track signal quality.
fn signal_cell(ui: &mut egui::Ui, rssi: i32) {
    let q = ((rssi + 95) as f32 / 55.0).clamp(0.0, 1.0);
    let color = if rssi >= -60 {
        egui::Color32::from_rgb(60, 190, 90)
    } else if rssi >= -75 {
        egui::Color32::from_rgb(180, 200, 60)
    } else if rssi >= -85 {
        egui::Color32::from_rgb(220, 150, 50)
    } else {
        egui::Color32::from_rgb(210, 80, 80)
    };
    let (rect, _) = ui.allocate_exact_size(egui::vec2(70.0, 14.0), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 3.0, ui.visuals().extreme_bg_color);
    let mut fill = rect;
    fill.set_width(rect.width() * q);
    p.rect_filled(fill, 3.0, color);
}

// 2.4 GHz channel occupancy: how many APs sit on each channel 1..13.
fn channel_histogram(ui: &mut egui::Ui, wifi: &[Ap]) {
    let mut counts = [0u32; 14];
    for a in wifi {
        if (1..=13).contains(&a.chan) {
            counts[a.chan as usize] += 1;
        }
    }
    let max = counts.iter().copied().max().unwrap_or(1).max(1);
    ui.label(egui::RichText::new("2.4 GHz channel use").small());
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width().min(520.0), 70.0), egui::Sense::hover());
    let p = ui.painter();
    let n = 13.0;
    let gap = 4.0;
    let bw = (rect.width() - gap * (n - 1.0)) / n;
    for ch in 1..=13usize {
        let h = rect.height() * (counts[ch] as f32 / max as f32);
        let x = rect.left() + (ch as f32 - 1.0) * (bw + gap);
        let bar = egui::Rect::from_min_max(
            egui::pos2(x, rect.bottom() - h),
            egui::pos2(x + bw, rect.bottom()),
        );
        let busy = counts[ch] as f32 / max as f32;
        let color = egui::Color32::from_rgb(70 + (busy * 150.0) as u8, 120, 200 - (busy * 120.0) as u8);
        p.rect_filled(bar, 2.0, color);
        p.text(
            egui::pos2(x + bw / 2.0, rect.bottom() + 2.0),
            egui::Align2::CENTER_TOP,
            ch.to_string(),
            egui::FontId::proportional(10.0),
            ui.visuals().text_color(),
        );
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain();

        if self.auto && self.connected.is_some() && !self.busy
            && self.last_auto.elapsed().as_secs() >= self.auto_secs as u64
        {
            self.last_auto = Instant::now();
            self.send(Cmd::Scan(Kind::Wifi));
        }

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading("📡 Wireless Scope");
                ui.label(egui::RichText::new("passive recon · receive-only").weak());
            });
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("port")
                    .selected_text(self.selected.clone().unwrap_or_else(|| "— port —".into()))
                    .show_ui(ui, |ui| {
                        for p in &self.ports.clone() {
                            ui.selectable_value(&mut self.selected, Some(p.clone()), p);
                        }
                    });
                if ui.button("⟳").on_hover_text("refresh ports").clicked() {
                    self.send(Cmd::RefreshPorts);
                }
                if self.connected.is_some() {
                    if ui.button("Disconnect").clicked() {
                        self.send(Cmd::Disconnect);
                    }
                } else if ui.add_enabled(self.selected.is_some() && !self.busy, egui::Button::new("Connect")).clicked() {
                    if let Some(p) = self.selected.clone() {
                        self.send(Cmd::Connect(p));
                    }
                }
                ui.separator();
                if self.connected.is_some() {
                    let s = &self.status;
                    ui.label(format!(
                        "{} · {} · key {} · {} nets · {} kB free",
                        if s.model.is_empty() { "?" } else { &s.model },
                        if s.online { "online" } else { "offline" },
                        if s.key { "set" } else { "—" },
                        s.nets,
                        s.heap / 1024
                    ));
                } else {
                    ui.label(egui::RichText::new("not connected").weak());
                }
            });
            ui.add_space(4.0);
        });

        egui::Panel::bottom("log").resizable(true).show(ui, |ui| {
            if !self.error.is_empty() {
                ui.colored_label(egui::Color32::from_rgb(220, 90, 90), &self.error);
            }
            ui.label(egui::RichText::new("log").small().weak());
            egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                for l in &self.log {
                    ui.label(egui::RichText::new(l).monospace().small());
                }
            });
        });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                let can = self.connected.is_some() && !self.busy;
                if ui.add_enabled(can, egui::Button::new("Wi-Fi scan")).clicked() {
                    self.send(Cmd::Scan(Kind::Wifi));
                }
                if ui.add_enabled(can, egui::Button::new("BLE scan (5s)")).clicked() {
                    self.send(Cmd::Scan(Kind::Ble));
                }
                ui.separator();
                ui.checkbox(&mut self.auto, "auto Wi-Fi");
                ui.add_enabled(self.auto, egui::DragValue::new(&mut self.auto_secs).range(2..=60).suffix(" s"));
                if self.busy {
                    ui.spinner();
                }
            });
            ui.separator();
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Collect, format!("Collect ({} saved)", self.saved_count));
                ui.selectable_value(&mut self.tab, Tab::Wifi, format!("Wi-Fi ({})", self.wifi.len()));
                ui.selectable_value(&mut self.tab, Tab::Ble, format!("BLE ({})", self.ble.len()));
                ui.selectable_value(&mut self.tab, Tab::Graph, "Graph");
                ui.selectable_value(&mut self.tab, Tab::Space3D, "3D");
                ui.selectable_value(&mut self.tab, Tab::Raim, "RAIM");
            });
            ui.separator();

            match self.tab {
                Tab::Collect => self.collect_tab(ui),
                Tab::Graph => self.graph_tab(ui),
                Tab::Space3D => self.space3d_tab(ui),
                Tab::Raim => self.raim_tab(ui),
                Tab::Wifi => {
                    channel_histogram(ui, &self.wifi);
                    ui.add_space(6.0);
                    viz::sparklines(ui, &self.history);
                    ui.add_space(6.0);
                    let wifi = self.wifi.clone();
                    TableBuilder::new(ui)
                        .striped(true)
                        .column(Column::exact(80.0))
                        .column(Column::exact(50.0))
                        .column(Column::exact(40.0))
                        .column(Column::exact(60.0))
                        .column(Column::remainder())
                        .header(18.0, |mut h| {
                            h.col(|ui| { ui.strong("signal"); });
                            h.col(|ui| { ui.strong("dBm"); });
                            h.col(|ui| { ui.strong("ch"); });
                            h.col(|ui| { ui.strong("sec"); });
                            h.col(|ui| { ui.strong("SSID"); });
                        })
                        .body(|mut body| {
                            for a in &wifi {
                                body.row(18.0, |mut row| {
                                    row.col(|ui| signal_cell(ui, a.rssi));
                                    row.col(|ui| { ui.monospace(a.rssi.to_string()); });
                                    row.col(|ui| { ui.monospace(a.chan.to_string()); });
                                    row.col(|ui| { ui.label(if a.secured { "🔒" } else { "open" }); });
                                    row.col(|ui| { ui.label(&a.ssid); });
                                });
                            }
                        });
                }
                Tab::Ble => {
                    let ble = self.ble.clone();
                    TableBuilder::new(ui)
                        .striped(true)
                        .column(Column::exact(80.0))
                        .column(Column::exact(50.0))
                        .column(Column::remainder())
                        .header(18.0, |mut h| {
                            h.col(|ui| { ui.strong("signal"); });
                            h.col(|ui| { ui.strong("dBm"); });
                            h.col(|ui| { ui.strong("name"); });
                        })
                        .body(|mut body| {
                            for d in &ble {
                                body.row(18.0, |mut row| {
                                    row.col(|ui| signal_cell(ui, d.rssi));
                                    row.col(|ui| { ui.monospace(d.rssi.to_string()); });
                                    row.col(|ui| { ui.label(&d.name); });
                                });
                            }
                        });
                }
            }
        });

        if self.auto && self.connected.is_some() {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
        } else {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(150));
        }
    }
}
