mod engine;

use eframe::egui;
use engine::{ClientStatus, EngineCommand, EngineEvent};
use magic_lan_common::{AppConfig, TransportMode};
use tokio::sync::mpsc;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--cli") {
        let (config, _config_path) = match AppConfig::load_or_create_default() {
            Ok(value) => value,
            Err(error) => { eprintln!("Failed to load RustLAN config: {error}"); std::process::exit(2); }
        };
        let mut username = "ali".to_string();
        let mut password = "1234".to_string();
        let mut i = 1;
        while i < args.len() {
            if args[i] == "--username" && i+1 < args.len() { username = args[i+1].clone(); i += 1; }
            else if args[i] == "--password" && i+1 < args.len() { password = args[i+1].clone(); i += 1; }
            i += 1;
        }
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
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

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("create async runtime");
    let (command_tx, event_rx) = runtime.block_on(async { engine::start_engine(config.clone()) });
    let runtime = std::sync::Arc::new(runtime);
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980.0, 700.0])
            .with_min_inner_size([760.0, 560.0]),
        ..Default::default()
    };

    eframe::run_native(
        "MagicLAN",
        native_options,
        Box::new(move |cc| Ok(Box::new(RustLanApp::new(cc, config, config_path, command_tx, event_rx, runtime)))),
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
        let mut visuals = egui::Visuals::dark();
        let mut fonts = egui::FontDefinitions::default();
        egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
        cc.egui_ctx.set_fonts(fonts);
        visuals.panel_fill = egui::Color32::from_rgb(13, 18, 30);
        visuals.window_fill = egui::Color32::from_rgb(19, 26, 42);
        visuals.widgets.noninteractive.bg_fill = egui::Color32::from_rgb(24, 32, 50);
        visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(30, 41, 62);
        visuals.selection.bg_fill = egui::Color32::from_rgb(58, 105, 205);
        cc.egui_ctx.set_visuals(visuals);
        let profiles_path = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.join("profiles.json"))).unwrap_or_else(|| std::path::PathBuf::from("profiles.json"));
        let mut profiles: Vec<Profile> = std::fs::read_to_string(&profiles_path).ok()
            .and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        if profiles.is_empty() {
            let server_address = config.transport.candidates.first().map(|candidate| match candidate {
                magic_lan_common::TransportCandidate::Udp { address, .. } => address.clone(),
            }).unwrap_or_default();
            let username = "user".to_string();
            let password = config.security.token.clone().unwrap_or_default();
            profiles.push(Profile { name: "Default".into(), server_address: server_address.clone(), username: username.clone(), password: password.clone() });
        }
        let first = profiles[0].clone();
        Self {
            transport_mode: config.transport.mode,
            config,
            config_path,
            username: first.username,
            password: first.password,
            server_address: first.server_address,
            status: ClientStatus::default(),
            command_tx,
            event_rx,
            runtime,
            logs: vec!["Ready — select or create a profile.".into()],
            profiles,
            profiles_path,
            selected_profile: 0,
            loaded_profile: 0,
            profile_name: first.name,
        }
    }

    fn panel_frame() -> egui::Frame {
        egui::Frame::group(&egui::Style::default())
            .fill(egui::Color32::from_rgb(21, 29, 46))
            .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(41, 54, 78)))
            .inner_margin(egui::Margin::same(18))
    }

    fn heading(ui: &mut egui::Ui, title: &str, subtitle: &str) {
        ui.label(egui::RichText::new(title).size(17.0).strong().color(egui::Color32::from_rgb(233, 240, 252)));
        ui.add_space(4.0);
        ui.label(egui::RichText::new(subtitle).size(12.0).color(egui::Color32::from_rgb(143, 158, 184)));
    }

    fn send(&self, command: EngineCommand) {
        let tx = self.command_tx.clone();
        self.runtime.spawn(async move { let _ = tx.send(command).await; });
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
                    self.logs.push(status.message.clone());
                    self.status = status;
                }
                EngineEvent::Log(message) => self.logs.push(message),
            }
        }
        if self.logs.len() > 100 { self.logs.drain(0..self.logs.len() - 100); }
    }
}

impl eframe::App for RustLanApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_events();
        if self.loaded_profile != self.selected_profile {
            self.load_selected_profile();
            self.loaded_profile = self.selected_profile;
        }
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(250));
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(egui::Color32::from_rgb(13, 18, 30)).inner_margin(egui::Margin::same(26)))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(egui::RichText::new("MAGICLAN").size(12.0).strong().color(egui::Color32::from_rgb(110, 160, 255)));
                        ui.label(egui::RichText::new("Your private game network").size(25.0).strong().color(egui::Color32::WHITE));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let color = if self.status.connected { egui::Color32::from_rgb(61, 210, 148) } else { egui::Color32::from_rgb(130, 143, 166) };
                        let label = if self.status.connected { "CONNECTED" } else { "NOT CONNECTED" };
                        ui.colored_label(color, egui::RichText::new(format!("{} {label}", egui_phosphor::regular::CIRCLE)).strong().size(12.0));
                    });
                });

                ui.add_space(26.0);
                ui.columns(2, |columns| {
                    Self::panel_frame().show(&mut columns[0], |ui| {
                        Self::heading(ui, "Connect to a room", "Enter the relay and room credentials");
                        ui.add_space(12.0);
                        ui.label(egui::RichText::new("PROFILE").size(10.0).strong().color(egui::Color32::from_rgb(143, 158, 184)));
                        ui.add_space(6.0);
                        let profile_names: Vec<String> = self.profiles.iter().map(|p| p.name.clone()).collect();
                        let mut selected = self.selected_profile;
                        egui::ComboBox::from_id_salt("profile")
                            .selected_text(profile_names.get(selected).cloned().unwrap_or_else(|| "New".into()))
                            .width(ui.available_width())
                            .show_ui(ui, |ui| {
                                for (i, name) in profile_names.iter().enumerate() {
                                    ui.selectable_value(&mut selected, i, name);
                                }
                            });
                        if selected != self.selected_profile {
                            self.selected_profile = selected;
                        }
                        ui.add_space(8.0);
                        ui.label(egui::RichText::new("PROFILE NAME").size(10.0).strong().color(egui::Color32::from_rgb(143, 158, 184)));
                        ui.add_space(6.0);
                        ui.add(egui::TextEdit::singleline(&mut self.profile_name).hint_text("Profile name").desired_width(f32::INFINITY));
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.button("Save profile").clicked() {
                                let name = if self.profile_name.trim().is_empty() { "Profile".to_string() } else { self.profile_name.trim().to_string() };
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
                            }
                            if ui.button("Delete profile").clicked() && !self.profiles.is_empty() {
                                self.profiles.remove(self.selected_profile);
                                if self.profiles.is_empty() {
                                    self.selected_profile = 0;
                                } else if self.selected_profile >= self.profiles.len() {
                                    self.selected_profile = self.profiles.len() - 1;
                                }
                                self.loaded_profile = usize::MAX;
                                self.save_profiles();
                            }
                            if ui.button("New profile").clicked() {
                                self.profile_name.clear();
                                self.server_address.clear();
                                self.username.clear();
                                self.password.clear();
                            }
                        });
                        ui.add_space(14.0);
                        ui.label(egui::RichText::new("SERVER ADDRESS").size(10.0).strong().color(egui::Color32::from_rgb(143, 158, 184)));
                        ui.add_space(6.0);
                        ui.add(egui::TextEdit::singleline(&mut self.server_address).hint_text("relay.example.net:42000").desired_width(f32::INFINITY));
                        ui.add_space(14.0);
                        ui.label(egui::RichText::new("USERNAME").size(10.0).strong().color(egui::Color32::from_rgb(143, 158, 184)));
                        ui.add_space(6.0);
                        ui.add(egui::TextEdit::singleline(&mut self.username).hint_text("user").desired_width(f32::INFINITY));
                        ui.add_space(14.0);
                        ui.label(egui::RichText::new("PASSWORD").size(10.0).strong().color(egui::Color32::from_rgb(143, 158, 184)));
                        ui.add_space(6.0);
                        ui.add(egui::TextEdit::singleline(&mut self.password).password(true).hint_text("Password").desired_width(f32::INFINITY));
                        ui.add_space(22.0);
                        let action = if self.status.connected { "Disconnect" } else { "Connect" };
                        let button = egui::Button::new(egui::RichText::new(action).strong().size(15.0).color(egui::Color32::WHITE))
                            .fill(if self.status.connected { egui::Color32::from_rgb(158, 65, 75) } else { egui::Color32::from_rgb(55, 112, 225) })
                            .min_size(egui::vec2(ui.available_width(), 48.0));
                        if ui.add(button).clicked() {
                            if self.status.connected { self.send(EngineCommand::Disconnect); }
                            else { self.send(EngineCommand::Connect { username: self.username.clone(), password: self.password.clone(), mode: self.transport_mode }); }
                        }
                        ui.add_space(10.0);
                        ui.label(egui::RichText::new("Path probe and handshake are active; virtual adapter/data forwarding are not implemented yet.").size(11.0).color(egui::Color32::from_rgb(143, 158, 184)));
                    });

                    Self::panel_frame().show(&mut columns[1], |ui| {
                        Self::heading(ui, "Network overview", "Your virtual LAN status");
                        ui.add_space(18.0);
                        ui.horizontal(|ui| {
                            Self::metric(ui, "VIRTUAL IP", &self.status.assigned_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "—".into()), "Assigned by relay");
                            ui.add_space(10.0);
                            Self::metric(ui, "PING", &self.status.rtt_ms.map(|rtt| format!("{rtt:.1} ms")).unwrap_or_else(|| "—".into()), "Relay round-trip");
                        });
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            Self::metric(ui, "PATH", &self.status.candidate_id.clone().unwrap_or_else(|| "—".into()), "Selected relay endpoint");
                            ui.add_space(10.0);
                            Self::metric(ui, "MTU", &self.config.network.mtu.to_string(), "Tunnel packet size");
                        });
                        ui.add_space(22.0);
                        ui.separator();
                        ui.add_space(14.0);
                        Self::heading(ui, "Connection state", &self.status.message);
                    });
                });

                ui.add_space(18.0);
                Self::panel_frame().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| Self::heading(ui, "Connection log", "Path probes and state transitions"));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(egui::RichText::new(format!("Config: {}", self.config_path.display())).size(10.0).color(egui::Color32::from_rgb(125, 141, 166)));
                        });
                    });
                    ui.add_space(12.0);
                    egui::ScrollArea::vertical().max_height(110.0).show(ui, |ui| {
                        for log in self.logs.iter().rev().take(8).rev() {
                            ui.label(egui::RichText::new(format!("{}  {log}", egui_phosphor::regular::DOT)).size(11.0).monospace().color(egui::Color32::from_rgb(181, 196, 220)));
                        }
                    });
                });
                ui.add_space(12.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new(format!("Network: {}  ·  MTU {}", self.config.network.subnet, self.config.network.mtu)).size(10.0).color(egui::Color32::from_rgb(111, 128, 154)));
                });
            });
    }
}

impl RustLanApp {
    fn metric(ui: &mut egui::Ui, label: &str, value: &str, caption: &str) {
        egui::Frame::group(ui.style())
            .fill(egui::Color32::from_rgb(17, 24, 39))
            .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(37, 50, 72)))
            .inner_margin(egui::Margin::same(13))
            .show(ui, |ui| {
                ui.set_min_width(128.0);
                ui.label(egui::RichText::new(label).size(9.0).strong().color(egui::Color32::from_rgb(130, 149, 178)));
                ui.add_space(5.0);
                ui.label(egui::RichText::new(value).size(22.0).strong().color(egui::Color32::from_rgb(231, 239, 252)));
                ui.label(egui::RichText::new(caption).size(10.0).color(egui::Color32::from_rgb(128, 144, 168)));
            });
    }
}

async fn run_cli(config: AppConfig, username: String, password: String) {
    use engine::{EngineCommand, EngineEvent};
    let (cmd_tx, mut event_rx) = engine::start_engine(config.clone());
    let _ = cmd_tx.send(EngineCommand::Connect { username, password, mode: config.transport.mode }).await;
    while let Some(ev) = event_rx.recv().await {
        match ev {
            EngineEvent::Status(s) => println!("STATUS: {} assigned_ip={:?} rtt={:?}", s.message, s.assigned_ip, s.rtt_ms),
            EngineEvent::Log(m) => println!("LOG: {}", m),
        }
    }
    println!("ENGINE EXITED");
}
