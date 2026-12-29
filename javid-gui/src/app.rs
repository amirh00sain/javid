use crate::model::{self, LiveStats, RunningProcess};
use crate::rtl::t;
use crate::theme::{self, ACCENT};
use javid::ClientCfg;
use egui::{Color32, RichText, Vec2};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    Settings,
    Log,
    About,
}

const TABS: &[(Tab, &str)] = &[
    (Tab::Home, "Home"),
    (Tab::Settings, "Settings"),
    (Tab::Log, "Log"),
    (Tab::About, "About"),
];

#[derive(Default)]
struct Toast {
    text: String,
    until: Option<Instant>,
}

pub struct JavidApp {
    dark: bool,
    tab: Tab,
    cfg_path: PathBuf,
    cfg: Option<ClientCfg>,
    cfg_load_error: Option<String>,
    token_visible: bool,

    // Tunnel runtime.
    running: Option<RunningProcess>,
    last_stats: LiveStats,
    last_up: u64,
    last_down: u64,
    last_sample: Instant,
    up_rate: f64,
    down_rate: f64,
    follow_log: bool,

    toast: Toast,
    busy_label: Option<String>,
}

impl JavidApp {
    pub fn new() -> Self {
        let cfg_path = model::config_path();
        let (cfg, cfg_load_error) = match model::load_config(&cfg_path) {
            Ok(c) => (Some(c), None),
            Err(e) => (None, Some(format!("{e:#}"))),
        };
        Self {
            dark: true,
            tab: Tab::Home,
            cfg_path,
            cfg,
            cfg_load_error,
            token_visible: false,
            running: None,
            last_stats: LiveStats::default(),
            last_up: 0,
            last_down: 0,
            last_sample: Instant::now(),
            up_rate: 0.0,
            down_rate: 0.0,
            follow_log: true,
            toast: Toast::default(),
            busy_label: None,
        }
    }

    fn toast(&mut self, text: impl Into<String>) {
        self.toast = Toast { text: text.into(), until: Some(Instant::now() + std::time::Duration::from_secs(4)) };
    }

    fn is_running(&self) -> bool {
        self.running.is_some()
    }

    fn client_binary(&self) -> Option<PathBuf> {
        model::find_binary("javid-client")
    }

    fn server_binary_hint(&self) -> Option<PathBuf> {
        model::find_binary("javid-server")
    }

    fn push_log(&mut self, line: impl Into<String>) {
        if let Some(r) = &self.running {
            let mut log = r.log.lock().unwrap();
            log.push_back(line.into());
            while log.len() > model::MAX_LOG_LINES {
                log.pop_front();
            }
        }
    }

    fn start_tunnel(&mut self) {
        if self.is_running() {
            return;
        }
        let Some(bin) = self.client_binary() else {
            self.toast("Could not find javid-client next to Javid.");
            return;
        };
        if !model::is_elevated() {
            self.toast("Run Javid with sudo/administrator to start the tunnel.");
            return;
        }
        let cfg_path = self.cfg_path.to_string_lossy();
        let args = ["--config", cfg_path.as_ref(), "start"];
        match model::spawn_logged(&bin, &args) {
            Ok(proc) => {
                self.running = Some(proc);
                self.last_up = 0;
                self.last_down = 0;
                self.up_rate = 0.0;
                self.down_rate = 0.0;
                self.last_sample = Instant::now();
            }
            Err(e) => self.toast(format!("Failed to start: {e:#}")),
        }
    }

    fn stop_tunnel(&mut self) {
        if let Some(mut r) = self.running.take() {
            let _ = r.child.kill();
            let _ = r.child.wait();
            self.toast("Tunnel stopped.");
        }
    }

    fn run_check(&mut self) {
        let Some(bin) = self.client_binary() else {
            self.toast("javid-client not found.");
            return;
        };
        self.busy_label = Some("Checking route…".into());
        let path = self.cfg_path.to_string_lossy().into_owned();
        let out = model::run_once(&bin, &["--config", &path, "check"]);
        self.busy_label = None;
        match out {
            Ok(text) => {
                for line in text.lines() {
                    if let Some(ip) = line.trim().strip_prefix("EXITIP ") {
                        self.last_stats.exit_ip = ip.to_string();
                        continue;
                    }
                    self.push_log(line.to_string());
                }
                self.push_log("check: finished");
                self.toast("Route check complete. See the Log tab for events.");
            }
            Err(e) => self.toast(format!("Check failed: {e:#}")),
        }
    }

    fn run_ca(&mut self, sub: &str) {
        let Some(bin) = self.client_binary() else {
            self.toast("javid-client not found.");
            return;
        };
        let path = self.cfg_path.to_string_lossy().into_owned();
        let needs_root = sub != "status";
        if needs_root && !model::is_elevated() {
            self.toast("Run Javid as root/administrator to install or remove the CA certificate.");
            return;
        }
        match model::run_once(&bin, &["--config", &path, "ca", sub]) {
            Ok(text) => {
                for line in text.lines() {
                    self.push_log(format!("ca {sub}: {line}"));
                }
                self.toast(format!("ca {sub} done. See the Log tab for output."));
            }
            Err(e) => self.toast(format!("ca {sub} failed: {e:#}")),
        }
    }

    fn save_cfg(&mut self) {
        if let Some(cfg) = &self.cfg {
            match model::save_config(&self.cfg_path, cfg) {
                Ok(()) => self.toast("Configuration saved."),
                Err(e) => self.toast(format!("Failed to save: {e:#}")),
            }
        }
    }

    fn poll_running(&mut self) {
        let mut finished = false;
        if let Some(r) = &mut self.running {
            let stats = r.stats.lock().unwrap();
            self.last_stats.up_bytes = stats.up_bytes;
            self.last_stats.down_bytes = stats.down_bytes;
            if !stats.exit_ip.is_empty() {
                self.last_stats.exit_ip = stats.exit_ip.clone();
            }
            drop(stats);
            if let Ok(Some(status)) = r.child.try_wait() {
                self.push_log(format!("javid-client exited: {status}"));
                finished = true;
            }
        }
        if finished {
            self.running = None;
            self.toast("The tunnel process stopped unexpectedly. See the Log tab.");
        }

        let now = Instant::now();
        let dt = now.duration_since(self.last_sample).as_secs_f64();
        if dt >= 0.5 {
            let up = self.last_stats.up_bytes;
            let down = self.last_stats.down_bytes;
            if up >= self.last_up && down >= self.last_down && dt > 0.0 {
                self.up_rate = (up - self.last_up) as f64 / dt;
                self.down_rate = (down - self.last_down) as f64 / dt;
            }
            self.last_up = up;
            self.last_down = down;
            self.last_sample = now;
        }
    }
}

impl eframe::App for JavidApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        theme::apply(ctx, self.dark);
        self.poll_running();
        if self.is_running() {
            ctx.request_repaint_after(std::time::Duration::from_millis(400));
        }

        egui::TopBottomPanel::top("topbar").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add_space(4.0);
                ui.label(RichText::new(t("⬡")).color(ACCENT).size(18.0));
                ui.label(RichText::new(t("Javid")).strong().size(16.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_space(4.0);
                    if ui.selectable_label(self.dark, t(if self.dark { "Dark" } else { "Light" })).clicked() {
                        self.dark = !self.dark;
                    }
                    ui.add_space(10.0);
                    let (dot, label) = if self.is_running() {
                        (Color32::from_rgb(0x3f, 0xa8, 0x5c), "ACTIVE")
                    } else {
                        (theme::muted(self.dark), "IDLE")
                    };
                    ui.colored_label(dot, t("■"));
                    ui.label(RichText::new(t(label)).monospace().small());
                });
            });
            ui.add_space(6.0);
        });

        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(160.0)
            .show(ctx, |ui| {
                ui.add_space(6.0);
                for (i, (tab, label)) in TABS.iter().enumerate() {
                    let selected = self.tab == *tab;
                    let text = RichText::new(t(format!("{:02}   {}", i + 1, label)))
                        .monospace()
                        .color(if selected { ACCENT } else { ui.visuals().text_color() });
                    if ui.add(egui::SelectableLabel::new(selected, text)).clicked() {
                        self.tab = *tab;
                    }
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(8.0);
                    ui.label(RichText::new(t(format!("Javid {} ready", env!("CARGO_PKG_VERSION")))).small().color(theme::muted(self.dark)));
                });
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(4.0);
                match self.tab {
                    Tab::Home => self.tab_home(ui),
                    Tab::Settings => self.tab_settings(ui),
                    Tab::Log => self.tab_log(ui),
                    Tab::About => self.tab_about(ui),
                }
            });
        });

        if let Some(until) = self.toast.until {
            if Instant::now() < until {
                egui::Area::new(egui::Id::new("toast"))
                    .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-16.0, -16.0))
                    .show(ctx, |ui| {
                        egui::Frame::popup(ui.style()).show(ui, |ui| {
                            ui.label(t(&self.toast.text));
                        });
                    });
                ctx.request_repaint_after(std::time::Duration::from_millis(300));
            } else {
                self.toast.until = None;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Panels: Home, Settings, Log, About.
// ---------------------------------------------------------------------------
impl JavidApp {
    fn section_title(&self, ui: &mut egui::Ui, title: &str, subtitle: &str) {
        ui.add_space(4.0);
        ui.label(RichText::new(t(title)).size(22.0).strong());
        ui.add_space(2.0);
        ui.label(RichText::new(t(subtitle)).color(theme::muted(self.dark)));
        ui.add_space(10.0);
    }

    fn subsection(&self, ui: &mut egui::Ui, title: &str) {
        ui.label(RichText::new(t(title)).small().strong().color(ACCENT));
        ui.add_space(4.0);
    }

    fn divider(&self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        let rect = ui.available_rect_before_wrap();
        let range = egui::Rangef::new(rect.left(), rect.right());
        ui.painter().hline(range, ui.cursor().top(), egui::Stroke::new(1.0_f32, theme::divider(self.dark)));
        ui.add_space(10.0);
    }

    fn stat_box(&self, ui: &mut egui::Ui, label: &str, value: String, sub: Option<String>) {
        ui.vertical(|ui| {
            ui.label(RichText::new(t(label)).small().color(theme::muted(self.dark)));
            ui.label(RichText::new(t(value)).monospace().size(16.0));
            if let Some(sub) = sub {
                ui.label(RichText::new(t(sub)).monospace().small().color(theme::muted(self.dark)));
            }
        });
    }

    fn save_button(&mut self, ui: &mut egui::Ui) {
        if ui.add(egui::Button::new(RichText::new(t("Save")).color(Color32::WHITE)).fill(ACCENT)).clicked() {
            self.save_cfg();
        }
    }

    // -- 01 Home: start/stop the tunnel and watch it live. ------------------
    fn tab_home(&mut self, ui: &mut egui::Ui) {
        self.section_title(ui, "Home", "Start or stop the javid-client tunnel and watch its live status.");

        if self.cfg.is_none() {
            ui.colored_label(ACCENT, t("No configuration yet. Go to the Settings tab first."));
            return;
        }
        if self.client_binary().is_none() {
            ui.colored_label(ACCENT, t("javid-client executable not found next to Javid or in PATH."));
        }

        ui.horizontal(|ui| {
            let start_btn = egui::Button::new(RichText::new(t("Start tunnel")).color(Color32::WHITE))
                .fill(if self.is_running() { ACCENT.linear_multiply(0.4) } else { ACCENT });
            if ui.add_enabled(!self.is_running(), start_btn).clicked() {
                self.start_tunnel();
            }
            if ui.add_enabled(self.is_running(), egui::Button::new(t("Stop"))).clicked() {
                self.stop_tunnel();
            }
            if ui.button(t("Check route")).clicked() {
                self.run_check();
            }
            if let Some(busy) = &self.busy_label {
                ui.label(RichText::new(t(busy.clone())).small().color(theme::muted(self.dark)));
            }
        });

        self.divider(ui);

        ui.horizontal(|ui| {
            let listen = self.cfg.as_ref().map(|c| c.proxy_listen.clone()).unwrap_or_default();
            ui.label(RichText::new(t("PROXY")).small().color(theme::muted(self.dark)));
            ui.monospace(t(&listen));
            if ui.small_button(t("Copy")).clicked() {
                ui.output_mut(|o| o.copied_text = listen);
            }
        });

        ui.add_space(14.0);
        egui::Grid::new("tunnel-stats").spacing(Vec2::new(40.0, 6.0)).show(ui, |ui| {
            self.stat_box(ui, "DOWN", model::format_bytes(self.last_stats.down_bytes), Some(model::format_rate(self.down_rate)));
            self.stat_box(ui, "UP", model::format_bytes(self.last_stats.up_bytes), Some(model::format_rate(self.up_rate)));
            let uptime = self.running.as_ref().map(|r| r.started_at.elapsed().as_secs()).unwrap_or(0);
            self.stat_box(ui, "UPTIME", model::format_uptime(uptime), None);
            let exit = if self.last_stats.exit_ip.is_empty() { "not measured".to_string() } else { self.last_stats.exit_ip.clone() };
            self.stat_box(ui, "EXIT", exit, None);
            ui.end_row();
        });

        self.divider(ui);
        ui.collapsing(t("Command line"), |ui| {
            if let Some(bin) = self.client_binary() {
                ui.monospace(t(format!("{} --config {} start", bin.display(), self.cfg_path.display())));
            } else {
                ui.label(t("javid-client not found."));
            }
        });
    }

    // -- 02 Settings: connection, protocol, CA identity, advanced info. ----
    fn tab_settings(&mut self, ui: &mut egui::Ui) {
        self.section_title(ui, "Settings", "Server connection, spoof mode, CA certificate and advanced info.");

        if self.cfg.is_none() {
            if ui.button(t("Create new configuration")).clicked() {
                self.cfg = Some(model::blank_config());
            }
            if let Some(err) = &self.cfg_load_error {
                ui.label(RichText::new(t(err)).small().color(theme::muted(self.dark)));
            }
            return;
        }

        // --- Connection -----------------------------------------------------
        self.subsection(ui, "CONNECTION");
        let mut token_visible = self.token_visible;
        let mut pending_toast: Option<String> = None;
        {
            let cfg = self.cfg.as_mut().unwrap();
            egui::Grid::new("conn-grid").num_columns(2).spacing(Vec2::new(12.0, 10.0)).show(ui, |ui| {
                ui.label(t("Server (IP or domain)"));
                ui.text_edit_singleline(&mut cfg.server);
                ui.end_row();

                ui.label(t("Token"));
                ui.horizontal(|ui| {
                    if token_visible {
                        ui.text_edit_singleline(&mut cfg.token);
                    } else {
                        let mut masked = "•".repeat(cfg.token.len().min(24));
                        ui.add_enabled(false, egui::TextEdit::singleline(&mut masked));
                    }
                    if ui.small_button(t(if token_visible { "Hide" } else { "Show" })).clicked() {
                        token_visible = !token_visible;
                    }
                });
                ui.end_row();

                ui.label(t("This client's public IP"));
                ui.horizontal(|ui| {
                    ui.text_edit_singleline(&mut cfg.public_ip);
                    if ui.small_button(t("Detect")).clicked() {
                        match javid::detect_public_ip() {
                            Ok(ip) => cfg.public_ip = ip,
                            Err(e) => pending_toast = Some(format!("IP detection failed: {e:#}")),
                        }
                    }
                });
                ui.end_row();

                ui.label(t("Local proxy listen"));
                ui.text_edit_singleline(&mut cfg.proxy_listen);
                ui.end_row();

                ui.label(t("Forwarding mode"));
                egui::ComboBox::from_id_source("mode").selected_text(cfg.mode.clone()).show_ui(ui, |ui| {
                    ui.selectable_value(&mut cfg.mode, "return-via-server".to_string(), t("return-via-server"));
                    ui.selectable_value(&mut cfg.mode, "direct".to_string(), t("direct (lab only)"));
                });
                ui.end_row();
            });
        }
        self.token_visible = token_visible;
        if let Some(msg) = pending_toast {
            self.toast(msg);
        }
        ui.add_space(8.0);
        self.save_button(ui);

        self.divider(ui);

        // --- Protocol ---------------------------------------------------------
        self.subsection(ui, "PROTOCOL");
        {
            let cfg = self.cfg.as_mut().unwrap();
            let mut choice = if cfg.ip_spoof && cfg.sni_spoof {
                3
            } else if cfg.ip_spoof {
                2
            } else {
                1
            };
            ui.horizontal(|ui| {
                ui.radio_value(&mut choice, 1, t("1) SNI spoof (https)"));
                ui.radio_value(&mut choice, 2, t("2) IP spoof"));
                ui.radio_value(&mut choice, 3, t("3) both (https)"));
            });
            if let Some((ip, sni)) = javid::flags_from_choice(choice) {
                cfg.ip_spoof = ip;
                cfg.sni_spoof = sni;
            }

            ui.add_space(8.0);
            ui.label(t("Protocol"));
            egui::ComboBox::from_id_source("protocol").selected_text(cfg.protocol.clone()).show_ui(ui, |ui| {
                ui.selectable_value(&mut cfg.protocol, "https".to_string(), t("https"));
                ui.selectable_value(&mut cfg.protocol, "http".to_string(), t("http"));
            });

            if choice == 1 || choice == 3 {
                ui.add_space(8.0);
                ui.label(t("SNI domain (e.g. time.ir)"));
                let mut sni = cfg.sni.clone().unwrap_or_default();
                if ui.text_edit_singleline(&mut sni).changed() {
                    cfg.sni = if sni.is_empty() { None } else { Some(sni) };
                }
            }
            if choice == 2 || choice == 3 {
                ui.add_space(8.0);
                ui.label(t("Fake source IP"));
                ui.text_edit_singleline(&mut cfg.fake_src_ip);
            }

            ui.add_space(10.0);
            for note in javid::spoof_notes(cfg.ip_spoof, cfg.sni_spoof) {
                ui.label(RichText::new(t(format!("⚠ {note}"))).small().color(theme::muted(self.dark)));
            }
        }
        ui.add_space(8.0);
        self.save_button(ui);

        self.divider(ui);

        // --- Identity (CA) -----------------------------------------------------
        self.subsection(ui, "IDENTITY (CA)");
        if let Some(cfg) = &self.cfg {
            ui.label(t(format!(
                "CA in configuration: {}",
                if cfg.ca_cert_pem.is_some() { "present" } else { "not created" }
            )));
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button(t("CA status")).clicked() {
                self.run_ca("status");
            }
            if ui.button(t("Install CA (root)")).clicked() {
                self.run_ca("install");
            }
            if ui.button(t("Uninstall CA (root)")).clicked() {
                self.run_ca("uninstall");
            }
        });
        ui.add_space(4.0);
        ui.label(RichText::new(t("Output of these commands appears in the Log tab.")).small().color(theme::muted(self.dark)));

        self.divider(ui);

        // --- Advanced -----------------------------------------------------
        self.subsection(ui, "ADVANCED");
        ui.label(t(format!("Config: {}", self.cfg_path.display())));
        ui.label(t(format!(
            "javid-client: {}",
            self.client_binary().map(|p| p.display().to_string()).unwrap_or_else(|| "not found".into())
        )));
        ui.label(t(format!(
            "javid-server (for reference; does not run on this client): {}",
            self.server_binary_hint().map(|p| p.display().to_string()).unwrap_or_else(|| "not found".into())
        )));
        ui.add_space(8.0);
        if ui.button(t("Open config folder")).clicked() {
            let dir = self.cfg_path.parent().unwrap_or(std::path::Path::new("."));
            #[cfg(target_os = "linux")]
            let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
            #[cfg(target_os = "macos")]
            let _ = std::process::Command::new("open").arg(dir).spawn();
            #[cfg(target_os = "windows")]
            let _ = std::process::Command::new("explorer").arg(dir).spawn();
        }
        if let Some(cfg) = &self.cfg {
            ui.add_space(10.0);
            ui.collapsing(t("Raw JSON (read-only preview)"), |ui| {
                let text = serde_json::to_string_pretty(cfg).unwrap_or_default();
                ui.add(egui::TextEdit::multiline(&mut text.clone()).code_editor().desired_rows(10));
            });
        }
    }

    // -- 03 Log: live activity from javid-client plus CA/check output. -----
    fn tab_log(&mut self, ui: &mut egui::Ui) {
        self.section_title(ui, "Log", "Live javid-client output. Check route and CA events are shown here too.");

        ui.horizontal(|ui| {
            if ui.small_button(t("Clear")).clicked() {
                if let Some(r) = &self.running {
                    r.log.lock().unwrap().clear();
                }
            }
            if ui.small_button(t("Copy")).clicked() {
                if let Some(r) = &self.running {
                    let text = r.log.lock().unwrap().iter().cloned().collect::<Vec<_>>().join("\n");
                    ui.output_mut(|o| o.copied_text = text);
                }
            }
            ui.checkbox(&mut self.follow_log, t("Follow"));
        });
        ui.add_space(6.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            egui::ScrollArea::vertical().max_height(380.0).stick_to_bottom(self.follow_log).show(ui, |ui| {
                if let Some(r) = &self.running {
                    for line in r.log.lock().unwrap().iter() {
                        ui.label(RichText::new(t(line)).monospace().small());
                    }
                } else {
                    ui.label(RichText::new(t("Javid idle. Nothing proxied yet.")).small().color(theme::muted(self.dark)));
                }
            });
        });
    }

    // -- 04 About: version, status and the creator's links. ----------------
    fn tab_about(&mut self, ui: &mut egui::Ui) {
        self.section_title(ui, "About", "Version, general status and how to contact the creator.");
        ui.label(t(format!("Javid: {}", env!("CARGO_PKG_VERSION"))));
        ui.label(t(format!("Javid protocol version: {}", javid::PROTO_VERSION)));
        ui.label(t(format!("Elevated (root/admin): {}", if model::is_elevated() { "yes" } else { "no" })));
        ui.add_space(8.0);
        ui.checkbox(&mut self.dark, t("Dark mode"));
        ui.add_space(8.0);
        ui.label(
            RichText::new(t("This version has no auto-update. Download new versions from the repository's Releases page."))
                .small()
                .color(theme::muted(self.dark)),
        );

        self.divider(ui);
        self.subsection(ui, "CREATOR");
        ui.hyperlink_to(t("GitHub: github.com/amirh00sain/javid"), "https://github.com/amirh00sain/javid");
        ui.hyperlink_to(t("Telegram: t.me/amirh00sain"), "https://t.me/amirh00sain");
    }
}
