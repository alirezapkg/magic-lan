mod engine;

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use eframe::egui;
use egui::{Color32, CornerRadius, Margin, Pos2, Rect, Stroke, StrokeKind, Vec2};
use egui_phosphor::regular as icons;
use engine::{ClientStatus, EngineCommand, EngineEvent};
use magic_lan_common::{AppConfig, TransportMode};
use tokio::sync::mpsc;

const BG_VOID: Color32 = Color32::from_rgb(11, 10, 16);
const BG_TOME: Color32 = Color32::from_rgb(19, 17, 28);
const BG_RECESS: Color32 = Color32::from_rgb(14, 13, 22);
const BG_INPUT: Color32 = Color32::from_rgb(12, 11, 19);

const BORDER_TOME: Color32 = Color32::from_rgb(44, 40, 64);
const BORDER_BRASS: Color32 = Color32::from_rgb(217, 173, 91);

const TEXT_PARCHMENT: Color32 = Color32::from_rgb(241, 236, 228);
const TEXT_MUTED: Color32 = Color32::from_rgb(152, 146, 172);
const TEXT_DIM: Color32 = Color32::from_rgb(94, 89, 116);

const CRYSTAL_VIOLET: Color32 = Color32::from_rgb(155, 123, 255);
const CRYSTAL_VIOLET_DEEP: Color32 = Color32::from_rgb(92, 64, 186);
const CRYSTAL_ICE: Color32 = Color32::from_rgb(124, 212, 253);
const RUNE_GOLD: Color32 = Color32::from_rgb(217, 173, 91);
const RUNE_EMERALD: Color32 = Color32::from_rgb(52, 211, 153);
const RUNE_AMBER: Color32 = Color32::from_rgb(245, 166, 66);
const RUNE_CRIMSON: Color32 = Color32::from_rgb(224, 82, 99);

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--cli") {
        let (config, _config_path) = match AppConfig::load_or_create_default() {
            Ok(value) => value,
            Err(error) => {
                eprintln!("Failed to load RustLAN config: {error}");
                std::process::exit(2);
            }
        };
        let mut username = "ali".to_string();
        let mut password = "1234".to_string();
        let mut i = 1;
        while i < args.len() {
            if args[i] == "--username" && i + 1 < args.len() {
                username = args[i + 1].clone();
                i += 1;
            } else if args[i] == "--password" && i + 1 < args.len() {
                password = args[i + 1].clone();
                i += 1;
            }
            i += 1;
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(run_cli(config, username, password));
        return Ok(());
    }

    let (config, config_path) = match AppConfig::load_or_create_default() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("Failed to load MagicLAN config: {error}");
            std::process::exit(2);
        }
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("create async runtime");
    let (command_tx, event_rx) = runtime.block_on(async { engine::start_engine(config.clone()) });
    let runtime = std::sync::Arc::new(runtime);

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1020.0, 705.0])
            .with_min_inner_size([540.0, 520.0]),
        ..Default::default()
    };

    eframe::run_native(
        "MagicLAN",
        native_options,
        Box::new(move |cc| {
            Ok(Box::new(RustLanApp::new(
                cc, config, config_path, command_tx, event_rx, runtime,
            )))
        }),
    )
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Profile {
    name: String,
    server_address: String,
    username: String,
    password: String,
}

struct RustLanApp {
    config: AppConfig,
    config_path: std::path::PathBuf,
    server_address: String,
    username: String,
    password: String,
    show_password: bool,
    transport_mode: TransportMode,
    profiles: Vec<Profile>,
    profiles_path: std::path::PathBuf,
    selected_profile: usize,
    loaded_profile: usize,
    profile_name: String,
    status: ClientStatus,
    command_tx: mpsc::Sender<EngineCommand>,
    event_rx: mpsc::Receiver<EngineEvent>,
    runtime: std::sync::Arc<tokio::runtime::Runtime>,
    logs: Vec<String>,
    rtt_history: VecDeque<f32>,
    copied_until: Option<Instant>,
}

impl RustLanApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        config: AppConfig,
        config_path: std::path::PathBuf,
        command_tx: mpsc::Sender<EngineCommand>,
        event_rx: mpsc::Receiver<EngineEvent>,
        runtime: std::sync::Arc<tokio::runtime::Runtime>,
    ) -> Self {
        Self::configure_theme(&cc.egui_ctx);

        let profiles_path = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|p| p.join("profiles.json")))
            .unwrap_or_else(|| std::path::PathBuf::from("profiles.json"));

        let mut profiles: Vec<Profile> = std::fs::read_to_string(&profiles_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();

        if profiles.is_empty() {
            let server_address = config
                .transport
                .candidates
                .first()
                .map(|candidate| match candidate {
                    magic_lan_common::TransportCandidate::Udp { address, .. } => address.clone(),
                })
                .unwrap_or_default();
            let username = "player".to_string();
            let password = config.security.token.clone().unwrap_or_default();
            profiles.push(Profile {
                name: "Default".into(),
                server_address,
                username,
                password,
            });
        }

        let first = profiles[0].clone();
        Self {
            transport_mode: config.transport.mode,
            config,
            config_path,
            username: first.username,
            password: first.password,
            show_password: false,
            server_address: first.server_address,
            status: ClientStatus::default(),
            command_tx,
            event_rx,
            runtime,
            logs: vec!["Ready — select a profile to connect.".into()],
            profiles,
            profiles_path,
            selected_profile: 0,
            loaded_profile: 0,
            profile_name: first.name,
            rtt_history: VecDeque::with_capacity(48),
            copied_until: None,
        }
    }

    fn configure_theme(ctx: &egui::Context) {
        let mut fonts = egui::FontDefinitions::default();
        egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
        ctx.set_fonts(fonts);

        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG_VOID;
        visuals.window_fill = BG_TOME;
        visuals.extreme_bg_color = BG_INPUT;
        visuals.faint_bg_color = BG_RECESS;
        visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(155, 123, 255, 65);
        visuals.selection.stroke = Stroke::new(1.0, RUNE_GOLD);

        let round = CornerRadius::same(8);
        visuals.widgets.noninteractive.corner_radius = round;
        visuals.widgets.noninteractive.bg_fill = BG_RECESS;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_TOME);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_MUTED);

        visuals.widgets.inactive.corner_radius = round;
        visuals.widgets.inactive.bg_fill = Color32::from_rgb(28, 25, 42);
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_TOME);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PARCHMENT);

        visuals.widgets.hovered.corner_radius = round;
        visuals.widgets.hovered.bg_fill = Color32::from_rgb(40, 35, 60);
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, RUNE_GOLD);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);

        visuals.widgets.active.corner_radius = round;
        visuals.widgets.active.bg_fill = Color32::from_rgb(52, 44, 78);
        visuals.widgets.active.bg_stroke = Stroke::new(1.5, CRYSTAL_VIOLET);

        ctx.set_visuals(visuals);

        let mut style = (*ctx.style_of(egui::Theme::Dark)).clone();
        style.spacing.item_spacing = Vec2::new(7.0, 6.0);
        style.spacing.button_padding = Vec2::new(10.0, 5.0);
        ctx.set_style_of(egui::Theme::Dark, style);
    }

    fn tome_frame() -> egui::Frame {
        egui::Frame::new()
            .fill(BG_TOME)
            .stroke(Stroke::new(1.0, BORDER_TOME))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(16))
    }

    fn crystal_frame() -> egui::Frame {
        egui::Frame::new()
            .fill(BG_RECESS)
            .stroke(Stroke::new(1.0, BORDER_TOME))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(10))
    }

    fn draw_corner_filigree(ui: &egui::Ui, rect: Rect) {
        let p = ui.painter();
        let inset = 5.0;
        let arm = 9.0;
        let col = Color32::from_rgba_unmultiplied(
            BORDER_BRASS.r(),
            BORDER_BRASS.g(),
            BORDER_BRASS.b(),
            145,
        );
        let stroke = Stroke::new(1.2, col);

        let tl = Pos2::new(rect.left() + inset, rect.top() + inset);
        let tr = Pos2::new(rect.right() - inset, rect.top() + inset);
        let bl = Pos2::new(rect.left() + inset, rect.bottom() - inset);
        let br = Pos2::new(rect.right() - inset, rect.bottom() - inset);

        p.line_segment([tl, Pos2::new(tl.x + arm, tl.y)], stroke);
        p.line_segment([tl, Pos2::new(tl.x, tl.y + arm)], stroke);
        p.line_segment([tr, Pos2::new(tr.x - arm, tr.y)], stroke);
        p.line_segment([tr, Pos2::new(tr.x, tr.y + arm)], stroke);
        p.line_segment([bl, Pos2::new(bl.x + arm, bl.y)], stroke);
        p.line_segment([bl, Pos2::new(bl.x, bl.y - arm)], stroke);
        p.line_segment([br, Pos2::new(br.x - arm, br.y)], stroke);
        p.line_segment([br, Pos2::new(br.x, br.y - arm)], stroke);
    }

    fn section_header(ui: &mut egui::Ui, icon: &str, title: &str, subtitle: &str) {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(icon).size(15.0).color(RUNE_GOLD));
            ui.label(
                egui::RichText::new(title)
                    .size(15.0)
                    .strong()
                    .color(TEXT_PARCHMENT),
            );
        });
        ui.add(egui::Label::new(egui::RichText::new(subtitle).size(11.0).color(TEXT_MUTED)).wrap());
    }

    fn field_label(ui: &mut egui::Ui, icon: &str, label: &str) {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(icon).size(10.5).color(CRYSTAL_VIOLET));
            ui.label(
                egui::RichText::new(label)
                    .size(9.5)
                    .strong()
                    .color(TEXT_MUTED),
            );
        });
    }

    fn styled_input(
        ui: &mut egui::Ui,
        value: &mut String,
        hint: &str,
        is_password: bool,
        total_width: f32,
    ) -> egui::Response {
        let w = total_width.max(80.0);
        egui::Frame::new()
            .fill(BG_INPUT)
            .stroke(Stroke::new(1.0, BORDER_TOME))
            .corner_radius(CornerRadius::same(7))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                let inner_w = (w - 20.0).max(60.0);
                ui.add_sized(
                    Vec2::new(inner_w, 19.0),
                    egui::TextEdit::singleline(value)
                        .hint_text(egui::RichText::new(hint).color(TEXT_DIM))
                        .password(is_password)
                        .frame(egui::Frame::NONE),
                )
            })
            .inner
    }

    fn send(&self, command: EngineCommand) {
        let tx = self.command_tx.clone();
        self.runtime.spawn(async move {
            let _ = tx.send(command).await;
        });
    }

    fn save_profiles(&self) {
        if let Ok(text) = serde_json::to_string_pretty(&self.profiles) {
            let _ = std::fs::write(&self.profiles_path, text);
        }
    }

    fn load_selected_profile(&mut self) {
        if let Some(p) = self.profiles.get(self.selected_profile) {
            self.profile_name = p.name.clone();
            self.server_address = p.server_address.clone();
            self.username = p.username.clone();
            self.password = p.password.clone();
        }
    }

    fn drain_events(&mut self) {
        while let Ok(event) = self.event_rx.try_recv() {
            match event {
                EngineEvent::Status(status) => {
                    if status.message != self.status.message {
                        self.logs.push(status.message.clone());
                    }
                    if !status.connected {
                        self.rtt_history.clear();
                    } else if let Some(rtt) = status.rtt_ms {
                        self.rtt_history.push_back(rtt as f32);
                        while self.rtt_history.len() > 48 {
                            self.rtt_history.pop_front();
                        }
                    }
                    self.status = status;
                }
                EngineEvent::Log(message) => self.logs.push(message),
            }
        }
        if self.logs.len() > 150 {
            self.logs.drain(0..self.logs.len() - 150);
        }
    }

    fn ping_color(rtt: f64) -> Color32 {
        if rtt < 60.0 {
            RUNE_EMERALD
        } else if rtt < 130.0 {
            RUNE_AMBER
        } else {
            RUNE_CRIMSON
        }
    }

    fn ping_quality(rtt: f64) -> &'static str {
        if rtt < 45.0 {
            "Optimal · LAN-grade"
        } else if rtt < 95.0 {
            "Smooth · Playable"
        } else if rtt < 150.0 {
            "Moderate latency"
        } else {
            "High latency"
        }
    }
}

impl eframe::App for RustLanApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_events();

        if self.loaded_profile != self.selected_profile {
            self.load_selected_profile();
            self.loaded_profile = self.selected_profile;
        }

        ui.ctx().request_repaint_after(Duration::from_millis(200));

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_VOID).inner_margin(Margin::same(16)))
            .show(ui, |ui| {
                let avail_w = ui.available_width();

                self.draw_header(ui, avail_w);
                ui.add_space(10.0);

                let (div_rect, _) =
                    ui.allocate_exact_size(Vec2::new(avail_w, 1.0), egui::Sense::hover());
                ui.painter().line_segment(
                    [
                        Pos2::new(div_rect.left(), div_rect.center().y),
                        Pos2::new(div_rect.right(), div_rect.center().y),
                    ],
                    Stroke::new(
                        1.0,
                        Color32::from_rgba_unmultiplied(
                            RUNE_GOLD.r(),
                            RUNE_GOLD.g(),
                            RUNE_GOLD.b(),
                            45,
                        ),
                    ),
                );
                ui.add_space(10.0);

                egui::ScrollArea::vertical()
                    .id_salt("main_body_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let body_w = ui.available_width();
                        let is_wide = body_w >= 760.0;

                        if is_wide {
                            let gap = 14.0;
                            let col_w = ((body_w - gap) / 2.0).floor();
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = gap;
                                ui.vertical(|ui| {
                                    ui.set_width(col_w);
                                    let resp = Self::tome_frame().show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.set_min_height(355.0);
                                        self.draw_connection_panel(ui);
                                    });
                                    Self::draw_corner_filigree(ui, resp.response.rect);
                                });
                                ui.vertical(|ui| {
                                    ui.set_width(col_w);
                                    let resp = Self::tome_frame().show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.set_min_height(355.0);
                                        self.draw_telemetry_panel(ui);
                                    });
                                    Self::draw_corner_filigree(ui, resp.response.rect);
                                });
                            });
                        } else {
                            let r1 = Self::tome_frame().show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                self.draw_connection_panel(ui);
                            });
                            Self::draw_corner_filigree(ui, r1.response.rect);

                            ui.add_space(12.0);

                            let r2 = Self::tome_frame().show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                self.draw_telemetry_panel(ui);
                            });
                            Self::draw_corner_filigree(ui, r2.response.rect);
                        }

                        ui.add_space(12.0);

                        let r3 = Self::tome_frame().show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            self.draw_logs_panel(ui);
                        });
                        Self::draw_corner_filigree(ui, r3.response.rect);

                        ui.add_space(8.0);

                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new(icons::SHIELD_CHECK)
                                    .size(11.0)
                                    .color(RUNE_GOLD),
                            );
                            ui.label(
                                egui::RichText::new(format!(
                                    "Subnet {}  ·  MTU {}  ·  Raw UDP",
                                    self.config.network.subnet, self.config.network.mtu
                                ))
                                .size(10.0)
                                .color(TEXT_DIM),
                            );
                            ui.label(
                                egui::RichText::new(format!("  ·  {}", self.config_path.display()))
                                    .size(10.0)
                                    .color(TEXT_DIM),
                            );
                        });
                    });
            });
    }
}

impl RustLanApp {
    fn draw_mana_crystal(&self, ui: &mut egui::Ui) {
        let size = Vec2::splat(44.0);
        let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
        let p = ui.painter_at(rect);
        let c = rect.center();
        let t = ui.ctx().input(|i| i.time) as f32;

        let (core_col, edge_col, glow_col) = if self.status.connected {
            (
                Color32::from_rgb(24, 96, 82),
                RUNE_EMERALD,
                Color32::from_rgba_unmultiplied(52, 211, 153, 38),
            )
        } else {
            (
                Color32::from_rgb(44, 34, 88),
                CRYSTAL_VIOLET,
                Color32::from_rgba_unmultiplied(155, 123, 255, 34),
            )
        };

        let pulse = 19.0 + if self.status.connected { (t * 2.5).sin() * 1.2 } else { 0.0 };
        p.circle_filled(c, pulse, glow_col);
        p.circle_stroke(
            c,
            20.0,
            Stroke::new(
                1.0,
                Color32::from_rgba_unmultiplied(RUNE_GOLD.r(), RUNE_GOLD.g(), RUNE_GOLD.b(), 120),
            ),
        );

        let top = Pos2::new(c.x, c.y - 14.0);
        let upper_l = Pos2::new(c.x - 9.0, c.y - 5.0);
        let upper_r = Pos2::new(c.x + 9.0, c.y - 5.0);
        let lower_l = Pos2::new(c.x - 9.0, c.y + 5.0);
        let lower_r = Pos2::new(c.x + 9.0, c.y + 5.0);
        let bot = Pos2::new(c.x, c.y + 14.0);

        let shard = vec![top, upper_r, lower_r, bot, lower_l, upper_l];
        p.add(egui::Shape::convex_polygon(
            shard,
            core_col,
            Stroke::new(1.3, edge_col),
        ));

        let facet_col = Color32::from_rgba_unmultiplied(255, 255, 255, 65);
        p.line_segment([top, Pos2::new(c.x, c.y + 3.0)], Stroke::new(1.0, facet_col));
        p.line_segment([upper_l, Pos2::new(c.x, c.y - 2.0)], Stroke::new(1.0, facet_col));
        p.line_segment([upper_r, Pos2::new(c.x, c.y - 2.0)], Stroke::new(1.0, facet_col));
        p.line_segment([Pos2::new(c.x, c.y + 3.0), bot], Stroke::new(1.0, facet_col));
    }

    fn draw_header(&self, ui: &mut egui::Ui, avail_w: f32) {
        let draw_brand = |ui: &mut egui::Ui| {
            ui.horizontal(|ui| {
                self.draw_mana_crystal(ui);
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("MAGICLAN")
                                .size(19.0)
                                .strong()
                                .color(TEXT_PARCHMENT),
                        );
                        egui::Frame::new()
                            .fill(Color32::from_rgba_unmultiplied(
                                RUNE_GOLD.r(),
                                RUNE_GOLD.g(),
                                RUNE_GOLD.b(),
                                20,
                            ))
                            .stroke(Stroke::new(
                                1.0,
                                Color32::from_rgba_unmultiplied(
                                    RUNE_GOLD.r(),
                                    RUNE_GOLD.g(),
                                    RUNE_GOLD.b(),
                                    100,
                                ),
                            ))
                            .corner_radius(CornerRadius::same(5))
                            .inner_margin(Margin::symmetric(7, 2))
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new("RAW UDP")
                                        .size(9.0)
                                        .strong()
                                        .color(RUNE_GOLD),
                                );
                            });
                    });
                    ui.label(
                        egui::RichText::new("Virtual switch & private LAN relay for remote squads")
                            .size(11.5)
                            .color(TEXT_MUTED),
                    );
                });
            });
        };

        let draw_badges = |ui: &mut egui::Ui| {
            let (dot_color, status_text, bg_tint) = if self.status.connected {
                (
                    RUNE_EMERALD,
                    "CONNECTED",
                    Color32::from_rgba_unmultiplied(52, 211, 153, 22),
                )
            } else {
                (
                    TEXT_MUTED,
                    "OFFLINE",
                    Color32::from_rgba_unmultiplied(152, 146, 172, 16),
                )
            };

            egui::Frame::new()
                .fill(bg_tint)
                .stroke(Stroke::new(1.0, dot_color))
                .corner_radius(CornerRadius::same(18))
                .inner_margin(Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(icons::SPARKLE)
                                .size(11.5)
                                .color(dot_color),
                        );
                        ui.label(
                            egui::RichText::new(status_text)
                                .size(11.0)
                                .strong()
                                .color(dot_color),
                        );
                        if let Some(ip) = self.status.assigned_ip {
                            ui.label(
                                egui::RichText::new(format!("· {ip}"))
                                    .size(11.0)
                                    .monospace()
                                    .color(CRYSTAL_ICE),
                            );
                        }
                    });
                });

            if let Some(rtt) = self.status.rtt_ms {
                let p_color = Self::ping_color(rtt);
                egui::Frame::new()
                    .fill(BG_TOME)
                    .stroke(Stroke::new(1.0, BORDER_TOME))
                    .corner_radius(CornerRadius::same(18))
                    .inner_margin(Margin::symmetric(11, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(icons::WIFI_HIGH)
                                    .size(12.0)
                                    .color(p_color),
                            );
                            ui.label(
                                egui::RichText::new(format!("{rtt:.0} ms"))
                                    .size(11.0)
                                    .strong()
                                    .monospace()
                                    .color(p_color),
                            );
                        });
                    });
            }
        };

        if avail_w >= 640.0 {
            ui.horizontal(|ui| {
                draw_brand(ui);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    draw_badges(ui);
                });
            });
        } else {
            draw_brand(ui);
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                draw_badges(ui);
            });
        }
    }

    fn draw_connection_panel(&mut self, ui: &mut egui::Ui) {
        Self::section_header(
            ui,
            icons::COMPASS,
            "Room & Profiles",
            "Select a saved profile or enter relay credentials",
        );
        ui.add_space(8.0);

        Self::field_label(ui, icons::BOOKMARK_SIMPLE, "SAVED PROFILES");
        ui.horizontal_wrapped(|ui| {
            for i in 0..self.profiles.len() {
                let is_sel = i == self.selected_profile;
                let name = self.profiles[i].name.clone();
                let btn = egui::Button::new(
                    egui::RichText::new(name)
                        .size(11.0)
                        .strong()
                        .color(if is_sel { Color32::WHITE } else { TEXT_MUTED }),
                )
                .fill(if is_sel { CRYSTAL_VIOLET_DEEP } else { BG_INPUT })
                .stroke(Stroke::new(
                    1.0,
                    if is_sel { RUNE_GOLD } else { BORDER_TOME },
                ))
                .corner_radius(CornerRadius::same(7));
                if ui.add(btn).clicked() {
                    self.selected_profile = i;
                }
            }
        });

        ui.add_space(6.0);

        Self::field_label(ui, icons::SPARKLE, "PROFILE NAME");
        ui.horizontal(|ui| {
            let buttons_w = 3.0 * 32.0 + 2.0 * 7.0 + 7.0;
            let input_w = (ui.available_width() - buttons_w).max(100.0);
            Self::styled_input(
                ui,
                &mut self.profile_name,
                "e.g. Friday Raid",
                false,
                input_w,
            );

            if ui
                .add_sized(
                    Vec2::new(32.0, 31.0),
                    egui::Button::new(
                        egui::RichText::new(icons::FLOPPY_DISK)
                            .size(14.0)
                            .color(RUNE_GOLD),
                    ),
                )
                .on_hover_text("Save profile")
                .clicked()
            {
                let name = if self.profile_name.trim().is_empty() {
                    "Profile".to_string()
                } else {
                    self.profile_name.trim().to_string()
                };
                let prof = Profile {
                    name: name.clone(),
                    server_address: self.server_address.clone(),
                    username: self.username.clone(),
                    password: self.password.clone(),
                };
                if let Some(existing) = self.profiles.iter().position(|p| p.name == name) {
                    self.profiles[existing] = prof;
                    self.selected_profile = existing;
                } else {
                    self.profiles.push(prof);
                    self.selected_profile = self.profiles.len() - 1;
                }
                self.loaded_profile = self.selected_profile;
                self.save_profiles();
                self.logs.push(format!("Saved profile '{name}'."));
            }

            if ui
                .add_sized(
                    Vec2::new(32.0, 31.0),
                    egui::Button::new(egui::RichText::new(icons::PLUS).size(14.0)),
                )
                .on_hover_text("New blank profile")
                .clicked()
            {
                self.profile_name.clear();
                self.server_address.clear();
                self.username.clear();
                self.password.clear();
            }

            if ui
                .add_sized(
                    Vec2::new(32.0, 31.0),
                    egui::Button::new(
                        egui::RichText::new(icons::TRASH)
                            .size(14.0)
                            .color(RUNE_CRIMSON),
                    ),
                )
                .on_hover_text("Delete profile")
                .clicked()
                && !self.profiles.is_empty()
            {
                let removed = self.profiles.remove(self.selected_profile);
                if self.profiles.is_empty() {
                    self.selected_profile = 0;
                } else if self.selected_profile >= self.profiles.len() {
                    self.selected_profile = self.profiles.len() - 1;
                }
                self.loaded_profile = usize::MAX;
                self.save_profiles();
                self.logs
                    .push(format!("Deleted profile '{}'.", removed.name));
            }
        });

        ui.add_space(5.0);

        Self::field_label(ui, icons::GLOBE, "SERVER ADDRESS");
        let w = ui.available_width();
        Self::styled_input(
            ui,
            &mut self.server_address,
            "relay.example.net:42000",
            false,
            w,
        );

        ui.add_space(5.0);

        Self::field_label(ui, icons::USER, "USERNAME");
        let w = ui.available_width();
        Self::styled_input(ui, &mut self.username, "player_one", false, w);

        ui.add_space(5.0);

        Self::field_label(ui, icons::KEY, "PASSWORD");
        ui.horizontal(|ui| {
            let input_w = (ui.available_width() - 39.0).max(100.0);
            Self::styled_input(
                ui,
                &mut self.password,
                "Enter room password",
                !self.show_password,
                input_w,
            );
            let eye_icon = if self.show_password {
                icons::EYE_SLASH
            } else {
                icons::EYE
            };
            if ui
                .add_sized(
                    Vec2::new(32.0, 31.0),
                    egui::Button::new(egui::RichText::new(eye_icon).size(14.0)),
                )
                .on_hover_text("Show / hide password")
                .clicked()
            {
                self.show_password = !self.show_password;
            }
        });

        ui.add_space(12.0);

        let (btn_text, btn_icon, btn_fill, btn_stroke) = if self.status.connected {
            (
                "DISCONNECT",
                icons::POWER,
                RUNE_CRIMSON,
                Color32::from_rgb(248, 130, 145),
            )
        } else {
            (
                "CONNECT",
                icons::MAGIC_WAND,
                CRYSTAL_VIOLET_DEEP,
                RUNE_GOLD,
            )
        };

        let action_btn = egui::Button::new(
            egui::RichText::new(format!("{btn_icon}   {btn_text}"))
                .strong()
                .size(13.5)
                .color(TEXT_PARCHMENT),
        )
        .fill(btn_fill)
        .stroke(Stroke::new(1.2, btn_stroke))
        .corner_radius(CornerRadius::same(8))
        .min_size(Vec2::new(ui.available_width(), 42.0));

        if ui.add(action_btn).clicked() {
            if self.status.connected {
                self.send(EngineCommand::Disconnect);
            } else {
                self.send(EngineCommand::Connect {
                    username: self.username.clone(),
                    password: self.password.clone(),
                    mode: self.transport_mode,
                });
            }
        }
    }

    fn draw_telemetry_panel(&mut self, ui: &mut egui::Ui) {
        Self::section_header(
            ui,
            icons::PULSE,
            "Network Telemetry",
            "Virtual LAN address & relay latency",
        );
        ui.add_space(8.0);

        let ip_str = self
            .status
            .assigned_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "Unassigned".into());
        let ping_str = self
            .status
            .rtt_ms
            .map(|r| format!("{r:.1} ms"))
            .unwrap_or_else(|| "—".into());
        let ping_col = self
            .status
            .rtt_ms
            .map(Self::ping_color)
            .unwrap_or(TEXT_PARCHMENT);
        let ping_caption = self
            .status
            .rtt_ms
            .map(Self::ping_quality)
            .unwrap_or("Awaiting probe");
        let path_str = self
            .status
            .candidate_id
            .clone()
            .unwrap_or_else(|| "Auto".into());
        let mtu_str = format!("{} B", self.config.network.mtu);

        let avail = ui.available_width();
        let gap = 8.0;
        let two_cols = avail >= 280.0;
        let card_w = if two_cols {
            ((avail - gap) / 2.0).floor()
        } else {
            avail
        };

        if two_cols {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                ui.vertical(|ui| {
                    ui.set_width(card_w);
                    Self::draw_ip_card(ui, &mut self.copied_until, &self.status, &ip_str);
                });
                ui.vertical(|ui| {
                    ui.set_width(card_w);
                    Self::metric_card(ui, "RELAY PING", &ping_str, ping_caption, ping_col);
                });
            });
            ui.add_space(8.0);
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                ui.vertical(|ui| {
                    ui.set_width(card_w);
                    Self::metric_card(
                        ui,
                        "ACTIVE PATH",
                        &path_str,
                        "Selected UDP relay",
                        TEXT_PARCHMENT,
                    );
                });
                ui.vertical(|ui| {
                    ui.set_width(card_w);
                    Self::metric_card(
                        ui,
                        "PACKET MTU",
                        &mtu_str,
                        "Tunnel frame size",
                        TEXT_PARCHMENT,
                    );
                });
            });
        } else {
            Self::draw_ip_card(ui, &mut self.copied_until, &self.status, &ip_str);
            ui.add_space(8.0);
            Self::metric_card(ui, "RELAY PING", &ping_str, ping_caption, ping_col);
            ui.add_space(8.0);
            Self::metric_card(
                ui,
                "ACTIVE PATH",
                &path_str,
                "Selected UDP relay",
                TEXT_PARCHMENT,
            );
            ui.add_space(8.0);
            Self::metric_card(
                ui,
                "PACKET MTU",
                &mtu_str,
                "Tunnel frame size",
                TEXT_PARCHMENT,
            );
        }

        ui.add_space(8.0);

        Self::crystal_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("{}  LATENCY PULSE (RTT)", icons::WAVEFORM))
                        .size(9.5)
                        .strong()
                        .color(TEXT_MUTED),
                );
                if !self.rtt_history.is_empty() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let min_r = self
                            .rtt_history
                            .iter()
                            .copied()
                            .fold(f32::INFINITY, f32::min);
                        let max_r = self.rtt_history.iter().copied().fold(0.0_f32, f32::max);
                        ui.label(
                            egui::RichText::new(format!("min {min_r:.0}ms · peak {max_r:.0}ms"))
                                .size(9.5)
                                .monospace()
                                .color(TEXT_DIM),
                        );
                    });
                }
            });
            ui.add_space(4.0);
            self.draw_ping_graph(ui);
        });

        ui.add_space(8.0);

        Self::crystal_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("STATE:")
                        .size(9.5)
                        .strong()
                        .color(RUNE_GOLD),
                );
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(&self.status.message)
                            .size(11.5)
                            .color(TEXT_PARCHMENT),
                    )
                    .wrap(),
                );
            });
        });
    }

    fn draw_ip_card(
        ui: &mut egui::Ui,
        copied_until: &mut Option<Instant>,
        status: &ClientStatus,
        ip_str: &str,
    ) {
        Self::crystal_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("VIRTUAL IP")
                        .size(9.5)
                        .strong()
                        .color(TEXT_MUTED),
                );
                if let Some(ip) = status.assigned_ip {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let just_copied = copied_until.map(|t| Instant::now() < t).unwrap_or(false);
                        let label = if just_copied {
                            format!("{} Copied", icons::CHECK)
                        } else {
                            format!("{} Copy", icons::COPY)
                        };
                        let color = if just_copied {
                            RUNE_EMERALD
                        } else {
                            CRYSTAL_ICE
                        };
                        if ui
                            .add(
                                egui::Button::new(
                                    egui::RichText::new(label).size(10.0).color(color),
                                )
                                .frame(false),
                            )
                            .clicked()
                        {
                            ui.ctx().copy_text(ip.to_string());
                            *copied_until = Some(Instant::now() + Duration::from_secs(2));
                        }
                    });
                }
            });
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(ip_str)
                        .size(17.0)
                        .strong()
                        .monospace()
                        .color(if status.assigned_ip.is_some() {
                            CRYSTAL_ICE
                        } else {
                            TEXT_MUTED
                        }),
                )
                .truncate(),
            );
            ui.add(
                egui::Label::new(
                    egui::RichText::new("Share with your squad")
                        .size(9.5)
                        .color(TEXT_DIM),
                )
                .truncate(),
            );
        });
    }

    fn metric_card(
        ui: &mut egui::Ui,
        label: &str,
        value: &str,
        caption: &str,
        value_color: Color32,
    ) {
        Self::crystal_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                egui::RichText::new(label)
                    .size(9.5)
                    .strong()
                    .color(TEXT_MUTED),
            );
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(value)
                        .size(17.0)
                        .strong()
                        .monospace()
                        .color(value_color),
                )
                .truncate(),
            );
            ui.add(
                egui::Label::new(egui::RichText::new(caption).size(9.5).color(TEXT_DIM))
                    .truncate(),
            );
        });
    }

    fn draw_ping_graph(&self, ui: &mut egui::Ui) {
        let desired_size = Vec2::new(ui.available_width(), 64.0);
        let (rect, _resp) = ui.allocate_exact_size(desired_size, egui::Sense::hover());
        let painter = ui.painter_at(rect);

        painter.rect_filled(rect, CornerRadius::same(6), BG_INPUT);
        painter.rect_stroke(
            rect,
            CornerRadius::same(6),
            Stroke::new(1.0, Color32::from_rgb(34, 31, 50)),
            StrokeKind::Inside,
        );

        for frac in [0.25_f32, 0.5, 0.75] {
            let y = rect.top() + rect.height() * frac;
            painter.line_segment(
                [Pos2::new(rect.left() + 4.0, y), Pos2::new(rect.right() - 4.0, y)],
                Stroke::new(1.0, Color32::from_rgb(24, 22, 36)),
            );
        }

        if self.rtt_history.len() < 2 {
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                if self.status.connected {
                    "Collecting latency samples..."
                } else {
                    "Connect to view real-time latency pulse"
                },
                egui::FontId::proportional(10.5),
                TEXT_DIM,
            );
            return;
        }

        let max_val = self
            .rtt_history
            .iter()
            .copied()
            .fold(60.0_f32, f32::max)
            .max(20.0);
        let pad_x = 8.0;
        let pad_y = 8.0;
        let plot_w = (rect.width() - pad_x * 2.0).max(1.0);
        let plot_h = (rect.height() - pad_y * 2.0).max(1.0);
        let n = self.rtt_history.len();

        let points: Vec<Pos2> = self
            .rtt_history
            .iter()
            .enumerate()
            .map(|(i, &val)| {
                let x = rect.left() + pad_x + (i as f32 / (n - 1) as f32) * plot_w;
                let norm = (val / max_val).clamp(0.0, 1.0);
                let y = rect.bottom() - pad_y - norm * plot_h;
                Pos2::new(x, y)
            })
            .collect();

        let line_color = self
            .rtt_history
            .back()
            .map(|&v| Self::ping_color(v as f64))
            .unwrap_or(CRYSTAL_VIOLET);
        let glow_color =
            Color32::from_rgba_unmultiplied(line_color.r(), line_color.g(), line_color.b(), 45);

        painter.add(egui::Shape::line(
            points.clone(),
            Stroke::new(5.5, glow_color),
        ));
        painter.add(egui::Shape::line(
            points.clone(),
            Stroke::new(1.8, line_color),
        ));

        if let Some(&last) = points.last() {
            painter.circle_filled(last, 5.5, glow_color);
            painter.circle_filled(last, 3.0, RUNE_GOLD);
        }
    }

    fn draw_logs_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(icons::SCROLL)
                    .size(14.5)
                    .color(RUNE_GOLD),
            );
            ui.label(
                egui::RichText::new("Connection Log & Path Probes")
                    .size(14.0)
                    .strong()
                    .color(TEXT_PARCHMENT),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .button(egui::RichText::new("Clear").size(10.0).color(TEXT_MUTED))
                    .clicked()
                {
                    self.logs.clear();
                }
            });
        });

        ui.add_space(6.0);

        egui::Frame::new()
            .fill(BG_INPUT)
            .stroke(Stroke::new(1.0, BORDER_TOME))
            .corner_radius(CornerRadius::same(7))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("connection_logs_scroll")
                    .max_height(84.0)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if self.logs.is_empty() {
                            ui.label(
                                egui::RichText::new("No events logged yet.")
                                    .size(10.5)
                                    .monospace()
                                    .color(TEXT_DIM),
                            );
                        } else {
                            for log in &self.logs {
                                let lower = log.to_lowercase();
                                let (icon, icon_col, text_col) =
                                    if lower.contains("error") || lower.contains("fail") {
                                        (icons::POWER, RUNE_CRIMSON, RUNE_CRIMSON)
                                    } else if lower.contains("connected")
                                        || lower.contains("configured")
                                        || lower.contains("assigned")
                                    {
                                        (icons::CHECK, RUNE_EMERALD, RUNE_EMERALD)
                                    } else if lower.contains("probe")
                                        || lower.contains("selected")
                                        || lower.contains("saved")
                                    {
                                        (
                                            icons::SPARKLE,
                                            RUNE_GOLD,
                                            Color32::from_rgb(218, 206, 185),
                                        )
                                    } else if lower.contains("disconnected") {
                                        (icons::CIRCLE, RUNE_AMBER, TEXT_MUTED)
                                    } else {
                                        (
                                            icons::PLAY,
                                            CRYSTAL_VIOLET,
                                            Color32::from_rgb(186, 180, 206),
                                        )
                                    };

                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(egui::RichText::new(icon).size(10.5).color(icon_col));
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(log)
                                                .size(10.8)
                                                .monospace()
                                                .color(text_col),
                                        )
                                        .wrap(),
                                    );
                                });
                            }
                        }
                    });
            });
    }
}

async fn run_cli(config: AppConfig, username: String, password: String) {
    use engine::{EngineCommand, EngineEvent};
    let (cmd_tx, mut event_rx) = engine::start_engine(config.clone());
    let _ = cmd_tx
        .send(EngineCommand::Connect {
            username,
            password,
            mode: config.transport.mode,
        })
        .await;
    while let Some(ev) = event_rx.recv().await {
        match ev {
            EngineEvent::Status(s) => println!(
                "STATUS: {} assigned_ip={:?} rtt={:?}",
                s.message, s.assigned_ip, s.rtt_ms
            ),
            EngineEvent::Log(m) => println!("LOG: {}", m),
        }
    }
    println!("ENGINE EXITED");
}