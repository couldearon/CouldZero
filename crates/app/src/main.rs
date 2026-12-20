#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod tray;

use couldzero_core::config::{
    AppConfig, ProxyProfile, ProxyProtocol, RoutingRule, RuleAction,
};
use couldzero_core::presets::SERVICE_PRESETS;
use couldzero_core::proxy::test_proxy;
use couldzero_core::tun_engine::{start_engine, EngineHandle, EngineSharedState};
use couldzero_core::zapret::{is_zapret_running, stop_zapret, ZapretStopReport};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Main,
    Rules,
    Log,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RulesSubTab {
    Active,
    Best,
}

#[derive(Debug, Clone)]
enum TestState {
    Testing,
    Ok(Duration),
    Err(String),
}

struct EngineTransition {
    stopping: bool,
    result: std::sync::mpsc::Receiver<anyhow::Result<Option<EngineHandle>>>,
}

struct CouldZeroApp {
    rt: tokio::runtime::Runtime,
    shared: EngineSharedState,
    engine: Option<EngineHandle>,
    engine_transition: Option<EngineTransition>,
    active_tab: Tab,
    status_message: String,
    is_admin: bool,

    // Add proxy collapsible state & form
    add_proxy_open: bool,
    quick_paste: String,
    proxy_name: String,
    proxy_proto: ProxyProtocol,
    proxy_host: String,
    proxy_port: String,
    proxy_user: String,
    proxy_pass: String,
    show_password: bool,
    test_results: Arc<Mutex<HashMap<Uuid, TestState>>>,

    // Rule form & folders
    rules_subtab: RulesSubTab,
    expanded_folders: HashSet<Uuid>,
    selected_folder_id: Option<Uuid>,
    rule_search: String,
    add_rule_open: bool,
    rule_folder_id: Option<Uuid>,
    rule_name: String,
    rule_apps: String,
    rule_targets: String,
    rule_ports: String,
    rule_action: RuleAction,

    // Log filter
    log_filter: String,
    log_proxy_only: bool,

    // Zapret conflict detector
    zapret_running: bool,
    zapret_dismissed: bool,
    zapret_stopping: bool,
    last_zapret_check: Option<Instant>,
    zapret_stop_rx: Option<std::sync::mpsc::Receiver<ZapretStopReport>>,

    // System tray
    tray: tray::TrayController,
    force_quit: bool,
    window_hidden: bool,
}

impl CouldZeroApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        load_windows_fonts(&cc.egui_ctx);
        apply_graphite_theme(&cc.egui_ctx);

        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .max_blocking_threads(32)
            .thread_name("couldzero-io")
            .enable_all()
            .build()
            .expect("Failed to create Tokio runtime");

        let mut cfg = AppConfig::load().unwrap_or_default();
        if cfg.active_proxy_id.is_none() {
            cfg.active_proxy_id = cfg.proxies.first().map(|p| p.id);
        }
        let add_proxy_open = cfg.proxies.is_empty();

        let shared = EngineSharedState::new(cfg);

        Self {
            rt,
            shared,
            engine: None,
            engine_transition: None,
            active_tab: Tab::Main,
            status_message: String::new(),
            is_admin: check_is_admin(),
            add_proxy_open,
            quick_paste: String::new(),
            proxy_name: String::new(),
            proxy_proto: ProxyProtocol::Socks5,
            proxy_host: String::new(),
            proxy_port: "1080".to_string(),
            proxy_user: String::new(),
            proxy_pass: String::new(),
            show_password: false,
            test_results: Arc::new(Mutex::new(HashMap::new())),
            rules_subtab: RulesSubTab::Active,
            expanded_folders: HashSet::new(),
            selected_folder_id: None,
            rule_search: String::new(),
            add_rule_open: true,
            rule_folder_id: None,
            rule_name: String::new(),
            rule_apps: String::new(),
            rule_targets: String::new(),
            rule_ports: String::new(),
            rule_action: RuleAction::ActiveProxy,
            log_filter: String::new(),
            log_proxy_only: false,
            zapret_running: is_zapret_running(),
            zapret_dismissed: false,
            zapret_stopping: false,
            last_zapret_check: Some(Instant::now()),
            zapret_stop_rx: None,
            tray: tray::TrayController::start(cc.egui_ctx.clone()),
            force_quit: false,
            window_hidden: false,
        }
    }

    fn save_config(&mut self) {
        let cfg = self.shared.config.read().clone();
        if let Err(e) = cfg.save() {
            self.status_message = format!("Ошибка сохранения: {e}");
        }
    }

    fn refresh_zapret_if_needed(&mut self, force: bool) {
        if self.zapret_dismissed || self.zapret_stopping {
            return;
        }
        if force
            || self
                .last_zapret_check
                .map_or(true, |t| t.elapsed() >= Duration::from_secs(4))
        {
            self.zapret_running = is_zapret_running();
            self.last_zapret_check = Some(Instant::now());
        }
    }

    fn start_stop_zapret(&mut self, ctx: &egui::Context) {
        if self.zapret_stopping {
            return;
        }
        self.zapret_stopping = true;
        let (tx, rx) = std::sync::mpsc::channel();
        self.zapret_stop_rx = Some(rx);
        let egui_ctx = ctx.clone();
        self.rt.spawn_blocking(move || {
            let report = stop_zapret();
            let _ = tx.send(report);
            egui_ctx.request_repaint();
        });
    }

    fn toggle_engine(&mut self, ctx: &egui::Context) {
        if self.engine_transition.is_some() || self.force_quit {
            return;
        }
        let engine = self.engine.take();
        if engine.is_none() {
            self.refresh_zapret_if_needed(true);
        }
        let (tx, result) = std::sync::mpsc::channel();
        self.engine_transition = Some(EngineTransition {
            stopping: engine.is_some(),
            result,
        });
        self.status_message.clear();
        ctx.request_repaint();
        let shared = self.shared.clone();
        let rt = self.rt.handle().clone();
        let ctx = ctx.clone();
        self.rt.spawn_blocking(move || {
            let result = if let Some(mut handle) = engine {
                handle.stop();
                Ok(None)
            } else {
                start_engine(shared, rt).map(Some)
            };
            let _ = tx.send(result);
            ctx.request_repaint();
        });
    }

    fn poll_engine_transition(&mut self) {
        use std::sync::mpsc::TryRecvError;
        let Some(transition) = &self.engine_transition else {
            return;
        };
        self.status_message = match transition.result.try_recv() {
            Ok(Ok(Some(handle))) => {
                self.engine = Some(handle);
                "Подключено (Wintun)".to_string()
            }
            Ok(Ok(None)) => "Отключено".to_string(),
            Ok(Err(e)) => format!("Ошибка запуска: {e:#}"),
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => "Операция с туннелем прервана".to_string(),
        };
        self.engine_transition = None;
    }

    fn render_top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("CouldZero")
                    .strong()
                    .size(15.0)
                    .color(Color32::from_rgb(235, 237, 240)),
            );
            ui.separator();

            ui.selectable_value(&mut self.active_tab, Tab::Main, "Главная");
            ui.selectable_value(&mut self.active_tab, Tab::Rules, "Правила");
            ui.selectable_value(&mut self.active_tab, Tab::Log, "Лог");

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let tx = self.shared.stats.total_tx.load(Ordering::Relaxed);
                let rx = self.shared.stats.total_rx.load(Ordering::Relaxed);
                let active = self.shared.stats.active_connections.load(Ordering::Relaxed);
                ui.label(
                    RichText::new(format!(
                        "↑{} ↓{} ({active})",
                        format_bytes(tx),
                        format_bytes(rx)
                    ))
                    .size(11.0)
                    .color(Color32::from_rgb(155, 160, 170)),
                );
            });
        });

        if !self.is_admin {
            ui.add_space(6.0);
            egui::Frame::new()
                .fill(Color32::from_rgb(54, 38, 20))
                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(136, 92, 34)))
                .inner_margin(Margin::symmetric(8, 5))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Нужны права администратора для адаптера Wintun.")
                                .size(12.0)
                                .color(Color32::from_rgb(238, 198, 120)),
                        );
                        if ui
                            .add_enabled(
                                self.engine_transition.is_none(),
                                egui::Button::new("Перезапустить от администратора"),
                            )
                            .clicked()
                        {
                            relaunch_as_admin();
                        }
                    });
                });
        }

        if self.zapret_running && !self.zapret_dismissed {
            ui.add_space(6.0);
            egui::Frame::new()
                .fill(Color32::from_rgb(54, 38, 20))
                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(136, 92, 34)))
                .corner_radius(CornerRadius::same(3))
                .inner_margin(Margin::symmetric(8, 5))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new("Включён Zapret — его нужно выключить.")
                                .size(12.0)
                                .color(Color32::from_rgb(238, 198, 120)),
                        );
                        let stop_label = if self.zapret_stopping {
                            "Выключение..."
                        } else {
                            "Выключить"
                        };
                        let stop_btn = egui::Button::new(
                            RichText::new(stop_label).size(12.0).color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(140, 52, 46));
                        if ui
                            .add_enabled(!self.zapret_stopping, stop_btn)
                            .clicked()
                        {
                            self.start_stop_zapret(ui.ctx());
                        }
                        if ui
                            .add_enabled(!self.zapret_stopping, egui::Button::new("Оставить"))
                            .clicked()
                        {
                            self.zapret_dismissed = true;
                        }
                    });
                });
        }

        if !self.status_message.is_empty() {
            ui.add_space(4.0);
            ui.label(
                RichText::new(&self.status_message)
                    .size(12.0)
                    .color(Color32::from_rgb(175, 180, 190)),
            );
        }
    }

    fn render_main_tab(&mut self, ui: &mut egui::Ui) {
        let is_running = self.engine.is_some()
            || self.engine_transition.as_ref().is_some_and(|t| t.stopping);
        let active_proxy = self.shared.config.read().resolve_active_proxy().cloned();
        let active_proxy_id = active_proxy.as_ref().map(|p| p.id);

        // Centered Happ-style connect block
        egui::Frame::new()
            .fill(Color32::from_rgb(25, 27, 32))
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(44, 47, 55)))
            .corner_radius(CornerRadius::same(4))
            .inner_margin(Margin::symmetric(16, 18))
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    let (btn_text, btn_fill) = if is_running {
                        ("Отключить", Color32::from_rgb(152, 48, 48))
                    } else {
                        ("Подключить", Color32::from_rgb(38, 118, 72))
                    };

                    if ui
                        .add_enabled(
                            self.engine_transition.is_none() && !self.force_quit,
                            egui::Button::new(
                                RichText::new(btn_text).size(16.0).strong().color(Color32::WHITE),
                            )
                            .fill(btn_fill)
                            .corner_radius(CornerRadius::same(4))
                            .min_size(egui::vec2(180.0, 44.0)),
                        )
                        .clicked()
                    {
                        self.toggle_engine(ui.ctx());
                    }

                    ui.add_space(8.0);

                    let (state_text, state_color) = if let Some(t) = &self.engine_transition {
                        let text = if t.stopping { "Отключение..." } else { "Подключение..." };
                        (text, Color32::from_rgb(140, 145, 155))
                    } else if is_running {
                        ("Туннель активен", Color32::from_rgb(84, 200, 124))
                    } else {
                        ("Отключено", Color32::from_rgb(140, 145, 155))
                    };
                    ui.label(RichText::new(state_text).size(13.0).color(state_color));

                    ui.add_space(2.0);
                    let active_line = match &active_proxy {
                        Some(p) => format!("{}  •  {}  ({}:{})", p.name, p.protocol.label(), p.host, p.port),
                        None => "Прокси не добавлен — добавьте сервер ниже".to_string(),
                    };
                    ui.label(
                        RichText::new(active_line)
                            .size(12.5)
                            .color(Color32::from_rgb(185, 190, 200)),
                    );

                    ui.add_space(10.0);

                    // Compact routing mode switch
                    let mut new_mode = None;
                    {
                        let all_via_proxy =
                            self.shared.config.read().default_action == RuleAction::ActiveProxy;
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .selectable_label(all_via_proxy, "Весь трафик через прокси")
                                .clicked()
                                && !all_via_proxy
                            {
                                new_mode = Some(RuleAction::ActiveProxy);
                            }
                            ui.separator();
                            if ui
                                .selectable_label(!all_via_proxy, "Только по правилам")
                                .clicked()
                                && all_via_proxy
                            {
                                new_mode = Some(RuleAction::Direct);
                            }
                        });
                    }
                    if let Some(action) = new_mode {
                        self.shared.config.write().default_action = action;
                        self.save_config();
                    }
                });
            });

        ui.add_space(12.0);

        // Proxy server list directly on the main screen
        ui.horizontal(|ui| {
            ui.label(RichText::new("Список прокси").strong().size(13.5));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let toggle_label = if self.add_proxy_open {
                    "- Скрыть форму"
                } else {
                    "+ Добавить прокси"
                };
                if ui.button(toggle_label).clicked() {
                    self.add_proxy_open = !self.add_proxy_open;
                }
            });
        });
        ui.add_space(4.0);

        if self.add_proxy_open {
            self.render_add_proxy_panel(ui);
            ui.add_space(10.0);
        }

        let proxies = self.shared.config.read().proxies.clone();
        if proxies.is_empty() {
            ui.label(
                RichText::new("Нет добавленных прокси. Вставьте строку прокси выше.")
                    .color(Color32::from_rgb(135, 140, 150)),
            );
            return;
        }

        let mut select_id: Option<Uuid> = None;
        let mut delete_id: Option<Uuid> = None;
        let mut test_profile: Option<ProxyProfile> = None;
        let results = self.test_results.lock().unwrap().clone();

        egui::ScrollArea::vertical()
            .id_salt("main_proxies_scroll")
            .show(ui, |ui| {
                for p in &proxies {
                    let selected = active_proxy_id == Some(p.id);
                    let row_fill = if selected {
                        Color32::from_rgb(36, 46, 60)
                    } else {
                        Color32::from_rgb(26, 28, 34)
                    };
                    let row_stroke = if selected {
                        Stroke::new(1.0_f32, Color32::from_rgb(70, 108, 160))
                    } else {
                        Stroke::new(1.0_f32, Color32::from_rgb(42, 45, 52))
                    };

                    egui::Frame::new()
                        .fill(row_fill)
                        .stroke(row_stroke)
                        .corner_radius(CornerRadius::same(3))
                        .inner_margin(Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let dot_color = if selected {
                                    Color32::from_rgb(84, 200, 124)
                                } else {
                                    Color32::from_rgb(90, 94, 104)
                                };

                                if ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(if selected { "●" } else { "○" })
                                                .color(dot_color),
                                        )
                                        .sense(egui::Sense::click()),
                                    )
                                    .clicked()
                                {
                                    select_id = Some(p.id);
                                }

                                let row_resp = ui.selectable_label(
                                    selected,
                                    format!(
                                        "{}  [{}]  {}:{}",
                                        p.name,
                                        p.protocol.label(),
                                        p.host,
                                        p.port
                                    ),
                                );
                                if row_resp.clicked() {
                                    select_id = Some(p.id);
                                }

                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("×").clicked() {
                                            delete_id = Some(p.id);
                                        }
                                        if ui.small_button("Проверить").clicked() {
                                            test_profile = Some(p.clone());
                                        }
                                        match results.get(&p.id) {
                                            Some(TestState::Testing) => {
                                                ui.label(
                                                    RichText::new("...")
                                                        .size(12.0)
                                                        .color(Color32::from_rgb(200, 180, 90)),
                                                );
                                            }
                                            Some(TestState::Ok(dur)) => {
                                                ui.label(
                                                    RichText::new(format!("{} ms", dur.as_millis()))
                                                        .size(12.0)
                                                        .color(Color32::from_rgb(80, 200, 120)),
                                                );
                                            }
                                            Some(TestState::Err(err)) => {
                                                ui.label(
                                                    RichText::new("Ошибка")
                                                        .size(12.0)
                                                        .color(Color32::from_rgb(220, 95, 95)),
                                                )
                                                .on_hover_text(err);
                                            }
                                            None => {}
                                        }
                                    },
                                );
                            });
                        });
                    ui.add_space(4.0);
                }
            });

        if let Some(id) = select_id {
            self.shared.config.write().active_proxy_id = Some(id);
            self.save_config();
        }

        if let Some(p) = test_profile {
            let id = p.id;
            let results = Arc::clone(&self.test_results);
            results.lock().unwrap().insert(id, TestState::Testing);
            let phys = *self.shared.physical_if_index.lock();
            let egui_ctx = ui.ctx().clone();
            self.rt.spawn(async move {
                let state = match test_proxy(&p, phys).await {
                    Ok(dur) => TestState::Ok(dur),
                    Err(e) => TestState::Err(e.to_string()),
                };
                results.lock().unwrap().insert(id, state);
                egui_ctx.request_repaint();
            });
        }

        if let Some(id) = delete_id {
            {
                let mut cfg = self.shared.config.write();
                cfg.proxies.retain(|p| p.id != id);
                if cfg.active_proxy_id == Some(id) {
                    cfg.active_proxy_id = cfg.proxies.first().map(|p| p.id);
                }
                if cfg.default_action == RuleAction::Proxy(id) {
                    cfg.default_action = RuleAction::Direct;
                }
            }
            self.save_config();
        }
    }

    fn render_add_proxy_panel(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(Color32::from_rgb(25, 27, 32))
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(46, 50, 58)))
            .corner_radius(CornerRadius::same(4))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let paste_w = (ui.available_width() - 92.0).max(160.0);
                    let paste_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.quick_paste)
                            .desired_width(paste_w)
                            .hint_text("socks5://user:pass@host:port или host:port:user:pass"),
                    );
                    let enter_pressed =
                        paste_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.button("Разобрать").clicked() || enter_pressed {
                        if let Some(parsed) = ProxyProfile::parse_quick(&self.quick_paste) {
                            self.proxy_name = parsed.name;
                            self.proxy_proto = parsed.protocol;
                            self.proxy_host = parsed.host;
                            self.proxy_port = parsed.port.to_string();
                            self.proxy_user = parsed.username;
                            self.proxy_pass = parsed.password;
                            self.status_message = "Строка прокси распознана".to_string();
                        } else if !self.quick_paste.trim().is_empty() {
                            self.status_message = "Не удалось распознать формат строки".to_string();
                        }
                    }
                });

                ui.add_space(6.0);
                egui::Grid::new("proxy_form_grid")
                    .num_columns(2)
                    .spacing([10.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Название:");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.proxy_name)
                                    .desired_width(185.0)
                                    .hint_text("Мой прокси"),
                            );
                            egui::ComboBox::from_id_salt("proxy_proto_cb")
                                .width(85.0)
                                .selected_text(self.proxy_proto.label())
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut self.proxy_proto, ProxyProtocol::Socks5, "SOCKS5");
                                    ui.selectable_value(&mut self.proxy_proto, ProxyProtocol::Http, "HTTP");
                                });
                        });
                        ui.end_row();

                        ui.label("Хост / Порт:");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.proxy_host)
                                    .desired_width(205.0)
                                    .hint_text("1.2.3.4"),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.proxy_port)
                                    .desired_width(65.0)
                                    .hint_text("1080"),
                            );
                        });
                        ui.end_row();

                        ui.label("Логин:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.proxy_user)
                                .desired_width(278.0)
                                .hint_text("(необязательно)"),
                        );
                        ui.end_row();

                        ui.label("Пароль:");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.proxy_pass)
                                    .password(!self.show_password)
                                    .desired_width(195.0),
                            );
                            ui.checkbox(&mut self.show_password, "Показать");
                        });
                        ui.end_row();
                    });

                ui.add_space(6.0);
                if ui.button("Сохранить прокси").clicked() {
                    // Auto-parse if user pasted full proxy string into quick_paste or host field directly
                    if self.proxy_host.trim().is_empty() && !self.quick_paste.trim().is_empty() {
                        if let Some(parsed) = ProxyProfile::parse_quick(&self.quick_paste) {
                            if self.proxy_name.trim().is_empty() {
                                self.proxy_name = parsed.name;
                            }
                            self.proxy_proto = parsed.protocol;
                            self.proxy_host = parsed.host;
                            self.proxy_port = parsed.port.to_string();
                            if self.proxy_user.trim().is_empty() {
                                self.proxy_user = parsed.username;
                            }
                            if self.proxy_pass.trim().is_empty() {
                                self.proxy_pass = parsed.password;
                            }
                        }
                    } else if self.proxy_host.contains(':') || self.proxy_host.contains('@') {
                        if let Some(parsed) = ProxyProfile::parse_quick(&self.proxy_host) {
                            if self.proxy_name.trim().is_empty() {
                                self.proxy_name = parsed.name;
                            }
                            if self.proxy_host.contains("://") {
                                self.proxy_proto = parsed.protocol;
                            }
                            self.proxy_host = parsed.host;
                            self.proxy_port = parsed.port.to_string();
                            if self.proxy_user.trim().is_empty() && !parsed.username.is_empty() {
                                self.proxy_user = parsed.username;
                            }
                            if self.proxy_pass.trim().is_empty() && !parsed.password.is_empty() {
                                self.proxy_pass = parsed.password;
                            }
                        }
                    }

                    let host = self.proxy_host.trim().to_string();
                    let port = self.proxy_port.trim().parse::<u16>().unwrap_or(0);
                    if host.is_empty() || port == 0 {
                        self.status_message = "Укажите корректный хост и порт".to_string();
                    } else {
                        let name = if self.proxy_name.trim().is_empty() {
                            format!("{host}:{port}")
                        } else {
                            self.proxy_name.trim().to_string()
                        };
                        let profile = ProxyProfile::new(
                            name,
                            self.proxy_proto,
                            host,
                            port,
                            self.proxy_user.trim(),
                            self.proxy_pass.trim(),
                        );
                        let new_id = profile.id;
                        {
                            let mut cfg = self.shared.config.write();
                            cfg.proxies.push(profile);
                            if cfg.active_proxy_id.is_none() {
                                cfg.active_proxy_id = Some(new_id);
                            }
                        }
                        self.save_config();
                        self.proxy_name.clear();
                        self.proxy_host.clear();
                        self.proxy_user.clear();
                        self.proxy_pass.clear();
                        self.quick_paste.clear();
                        self.add_proxy_open = false;
                        self.status_message = "Прокси сохранён (пароль зашифрован DPAPI)".to_string();
                    }
                }
            });
    }

    fn render_rules_tab(&mut self, ui: &mut egui::Ui) {
        let (proxies, mut default_action, mut block_quic) = {
            let cfg = self.shared.config.read();
            (
                cfg.proxies.clone(),
                cfg.default_action.clone(),
                cfg.block_quic,
            )
        };

        let mut config_changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("По умолчанию:").strong());
            config_changed |=
                render_action_combo(ui, "default_action_cb", &mut default_action, &proxies);
            ui.separator();
            config_changed |= ui
                .checkbox(&mut block_quic, "Блокировать QUIC (UDP:443)")
                .on_hover_text(
                    "Заставляет браузеры использовать TCP/TLS вместо UDP QUIC, чтобы корректно работали правила по сайтам.",
                )
                .changed();
        });
        if config_changed {
            let mut cfg = self.shared.config.write();
            cfg.default_action = default_action;
            cfg.block_quic = block_quic;
            drop(cfg);
            self.save_config();
        }

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.rules_subtab, RulesSubTab::Active, "Активные");
            ui.selectable_value(&mut self.rules_subtab, RulesSubTab::Best, "Лучшее");
        });
        ui.separator();
        ui.add_space(6.0);

        match self.rules_subtab {
            RulesSubTab::Best => self.render_best_presets_subtab(ui),
            RulesSubTab::Active => self.render_active_rules_subtab(ui, &proxies),
        }
    }

    fn render_best_presets_subtab(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new(
                "Готовые наборы доменов и приложений — при включении сразу добавляются папкой в активные правила.",
            )
            .size(12.0)
            .color(Color32::from_rgb(160, 165, 175)),
        );
        ui.add_space(6.0);

        let mut toggle_preset: Option<(&'static str, bool)> = None;
        {
            let cfg = self.shared.config.read();
            egui::ScrollArea::vertical()
                .id_salt("best_presets_scroll")
                .show(ui, |ui| {
                    for preset in SERVICE_PRESETS {
                        let mut active = cfg.is_preset_enabled(preset.key);
                        egui::Frame::new()
                            .fill(Color32::from_rgb(26, 28, 34))
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(42, 45, 52)))
                            .corner_radius(CornerRadius::same(3))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    if ui.checkbox(&mut active, "").changed() {
                                        toggle_preset = Some((preset.key, active));
                                    }
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new(preset.name).strong().size(13.5));
                                        ui.label(
                                            RichText::new(preset.description)
                                                .size(11.5)
                                                .color(Color32::from_rgb(150, 155, 165)),
                                        );
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.label(
                                                RichText::new(format_rule_count(preset.items.len()))
                                                    .size(11.5)
                                                    .color(Color32::from_rgb(140, 145, 155)),
                                            );
                                        },
                                    );
                                });
                            });
                        ui.add_space(4.0);
                    }
                });
        }

        if let Some((key, enabled)) = toggle_preset {
            self.shared.config.write().set_preset_enabled(key, enabled);
            self.save_config();
        }
    }

    fn render_active_rules_subtab(&mut self, ui: &mut egui::Ui, proxies: &[ProxyProfile]) {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.rule_search)
                    .desired_width(220.0)
                    .hint_text("Поиск папок или доменов..."),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let btn_lbl = if self.add_rule_open {
                    "Скрыть"
                } else {
                    "Добавить правило"
                };
                if ui.button(btn_lbl).clicked() {
                    self.add_rule_open = !self.add_rule_open;
                }
            });
        });
        ui.add_space(6.0);

        if self.add_rule_open {
            let folder_choices: Vec<(Uuid, String)> = self
                .shared
                .config
                .read()
                .folders
                .iter()
                .map(|f| (f.id, f.name.clone()))
                .collect();

            if let Some(fid) = self.rule_folder_id {
                if !folder_choices.iter().any(|(id, _)| *id == fid) {
                    self.rule_folder_id = None;
                }
            }

            egui::Frame::new()
                .fill(Color32::from_rgb(25, 27, 32))
                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(46, 50, 58)))
                .corner_radius(CornerRadius::same(4))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    egui::Grid::new("rule_form_grid")
                        .num_columns(3)
                        .spacing([8.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Папка:");
                            let selected_folder = self
                                .rule_folder_id
                                .and_then(|fid| folder_choices.iter().find(|(id, _)| *id == fid))
                                .map(|(_, name)| name.as_str())
                                .unwrap_or("Без папки");
                            egui::ComboBox::from_id_salt("new_rule_folder_cb")
                                .width(205.0)
                                .selected_text(selected_folder)
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut self.rule_folder_id, None, "Без папки");
                                    for (fid, fname) in &folder_choices {
                                        ui.selectable_value(
                                            &mut self.rule_folder_id,
                                            Some(*fid),
                                            fname,
                                        );
                                    }
                                });
                            ui.label("");
                            ui.end_row();

                            ui.label("Название:");
                            ui.add_sized(
                                [205.0, 22.0],
                                egui::TextEdit::singleline(&mut self.rule_name)
                                    .desired_width(205.0)
                                    .hint_text("Например: YouTube"),
                            );
                            ui.label("");
                            ui.end_row();

                            ui.label("Приложения:");
                            ui.add_sized(
                                [205.0, 22.0],
                                egui::TextEdit::singleline(&mut self.rule_apps)
                                    .desired_width(205.0)
                                    .hint_text("chrome.exe; discord.exe"),
                            );
                            if ui.button("Выбрать .exe...").clicked() {
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("Executable", &["exe"])
                                    .pick_file()
                                {
                                    if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
                                        if self.rule_apps.trim().is_empty() {
                                            self.rule_apps = fname.to_string();
                                        } else {
                                            self.rule_apps.push_str("; ");
                                            self.rule_apps.push_str(fname);
                                        }
                                    }
                                }
                            }
                            ui.end_row();

                            ui.label("Сайты / IP:");
                            ui.add_sized(
                                [205.0, 22.0],
                                egui::TextEdit::singleline(&mut self.rule_targets)
                                    .desired_width(205.0)
                                    .hint_text("*.youtube.com; 1.1.1.1"),
                            );
                            ui.label(RichText::new("через ;").size(11.0).color(Color32::GRAY));
                            ui.end_row();

                            ui.label("Порты:");
                            ui.add_sized(
                                [205.0, 22.0],
                                egui::TextEdit::singleline(&mut self.rule_ports)
                                    .desired_width(205.0)
                                    .hint_text("443; 80; 8000-8080"),
                            );
                            ui.label("");
                            ui.end_row();

                            ui.label("Действие:");
                            render_action_combo(
                                ui,
                                "new_rule_action_cb",
                                &mut self.rule_action,
                                proxies,
                            );
                            if ui.button("Добавить правило").clicked() {
                                let name = if self.rule_name.trim().is_empty() {
                                    if !self.rule_apps.trim().is_empty() {
                                        self.rule_apps.trim().to_string()
                                    } else if !self.rule_targets.trim().is_empty() {
                                        self.rule_targets.trim().to_string()
                                    } else {
                                        "Новое правило".to_string()
                                    }
                                } else {
                                    self.rule_name.trim().to_string()
                                };

                                let mut rule = RoutingRule::new(
                                    name,
                                    self.rule_apps.trim(),
                                    self.rule_targets.trim(),
                                    self.rule_ports.trim(),
                                    self.rule_action.clone(),
                                );
                                if let Some(fid) = self.rule_folder_id {
                                    rule = rule.in_folder(fid);
                                    self.expanded_folders.insert(fid);
                                }
                                self.shared.config.write().rules.push(rule);
                                self.save_config();
                                self.rule_name.clear();
                                self.rule_apps.clear();
                                self.rule_targets.clear();
                                self.rule_ports.clear();
                                self.add_rule_open = false;
                            }
                            ui.end_row();
                        });
                });
            ui.add_space(8.0);
        }

        let mut remove_folder_id: Option<Uuid> = None;
        let mut remove_rule_id: Option<Uuid> = None;
        let mut swap_ids = None;
        let mut folder_updates = Vec::new();
        let mut rule_updates = Vec::new();
        let query = self.rule_search.trim().to_ascii_lowercase();

        {
            // Packet workers can keep reading the rules while egui lays out the list.
            let cfg = self.shared.config.read();

            egui::ScrollArea::vertical()
                .id_salt("active_rules_scroll")
                .show(ui, |ui| {
                    for folder in &cfg.folders {
                        let fid = folder.id;
                        let mut f_enabled = folder.enabled;
                        let folder_name_match =
                            !query.is_empty() && folder.name.to_ascii_lowercase().contains(&query);
                        let has_matching_child = !query.is_empty()
                            && cfg
                                .rules
                                .iter()
                                .any(|r| r.folder_id == Some(fid) && rule_matches_query(r, &query));

                        if !query.is_empty() && !folder_name_match && !has_matching_child {
                            continue;
                        }

                        let expanded =
                            has_matching_child || self.expanded_folders.contains(&fid);
                        let is_highlighted = self.selected_folder_id == Some(fid)
                            || folder_name_match
                            || has_matching_child;
                        let item_count = cfg
                            .rules
                            .iter()
                            .filter(|r| r.folder_id == Some(fid))
                            .count();

                        let (frame_fill, frame_stroke) = if is_highlighted {
                            (
                                Color32::from_rgb(56, 50, 28),
                                Stroke::new(1.0_f32, Color32::from_rgb(165, 140, 60)),
                            )
                        } else {
                            (
                                Color32::from_rgb(26, 28, 34),
                                Stroke::new(1.0_f32, Color32::from_rgb(42, 45, 52)),
                            )
                        };

                        egui::Frame::new()
                            .fill(frame_fill)
                            .stroke(frame_stroke)
                            .corner_radius(CornerRadius::same(3))
                            .inner_margin(Margin::symmetric(8, 6))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    if ui.small_button(if expanded { "v" } else { ">" }).clicked() {
                                        if expanded {
                                            self.expanded_folders.remove(&fid);
                                        } else {
                                            self.expanded_folders.insert(fid);
                                        }
                                    }
                                    if ui.checkbox(&mut f_enabled, "").changed() {
                                        folder_updates.push((fid, f_enabled));
                                    }
                                    let title_color = if is_highlighted {
                                        Color32::from_rgb(245, 220, 130)
                                    } else if f_enabled {
                                        Color32::from_rgb(230, 232, 238)
                                    } else {
                                        Color32::from_rgb(130, 135, 145)
                                    };
                                    if ui
                                        .add(
                                            egui::Label::new(
                                                RichText::new(&folder.name).strong().color(title_color),
                                            )
                                            .sense(egui::Sense::click()),
                                        )
                                        .clicked()
                                    {
                                        if self.selected_folder_id == Some(fid) {
                                            self.selected_folder_id = None;
                                        } else {
                                            self.selected_folder_id = Some(fid);
                                        }
                                    }
                                    ui.label(
                                        RichText::new(format!("({item_count})"))
                                            .size(11.5)
                                            .color(Color32::from_rgb(140, 145, 155)),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("×").clicked() {
                                                remove_folder_id = Some(fid);
                                            }
                                        },
                                    );
                                });
                            });
                        ui.add_space(3.0);

                        if expanded {
                            ui.indent(fid, |ui| {
                                for rule in cfg.rules.iter().filter(|r| r.folder_id == Some(fid)) {
                                    let rule_match = !query.is_empty() && rule_matches_query(rule, &query);
                                    let summary = rule_summary(rule);
                                    let act = action_label(&rule.action, proxies);
                                    let (r_fill, r_stroke, r_text_color) = if rule_match {
                                        (
                                            Color32::from_rgb(56, 50, 28),
                                            Stroke::new(1.0_f32, Color32::from_rgb(165, 140, 60)),
                                            Color32::from_rgb(245, 220, 130),
                                        )
                                    } else {
                                        (
                                            Color32::from_rgb(22, 24, 29),
                                            Stroke::new(1.0_f32, Color32::from_rgb(36, 39, 46)),
                                            Color32::from_rgb(215, 218, 225),
                                        )
                                    };
                                    egui::Frame::new()
                                        .fill(r_fill)
                                        .stroke(r_stroke)
                                        .corner_radius(CornerRadius::same(3))
                                        .inner_margin(Margin::symmetric(8, 5))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                let mut enabled = rule.enabled;
                                                if ui.checkbox(&mut enabled, "").changed() {
                                                    rule_updates.push((rule.id, enabled));
                                                }
                                                ui.label(
                                                    RichText::new(&rule.name)
                                                        .size(12.5)
                                                        .color(r_text_color),
                                                );
                                                if !summary.is_empty() && summary != rule.name {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(&summary)
                                                                .size(11.5)
                                                                .color(if rule_match {
                                                                    Color32::from_rgb(235, 205, 110)
                                                                } else {
                                                                    Color32::from_rgb(135, 140, 150)
                                                                }),
                                                        )
                                                        .truncate(),
                                                    )
                                                    .on_hover_text(&summary);
                                                }
                                                ui.with_layout(
                                                    egui::Layout::right_to_left(egui::Align::Center),
                                                    |ui| {
                                                        if ui.small_button("×").clicked() {
                                                            remove_rule_id = Some(rule.id);
                                                        }
                                                        ui.label(
                                                            RichText::new(act)
                                                                .size(11.0)
                                                                .color(Color32::from_rgb(145, 150, 160)),
                                                        );
                                                    },
                                                );
                                            });
                                        });
                                    ui.add_space(2.0);
                                }
                            });
                            ui.add_space(4.0);
                        }
                    }

                    let standalone: Vec<_> = cfg
                        .rules
                        .iter()
                        .filter(|r| {
                            r.folder_id.is_none() && (query.is_empty() || rule_matches_query(r, &query))
                        })
                        .collect();

                    if !standalone.is_empty() && !cfg.folders.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Отдельные правила")
                                .size(11.5)
                                .color(Color32::from_rgb(145, 150, 160)),
                        );
                        ui.add_space(3.0);
                    }

                    let st_len = standalone.len();
                    for (pos, &rule) in standalone.iter().enumerate() {
                        let summary = rule_summary(rule);
                        let act = action_label(&rule.action, proxies);
                        egui::Frame::new()
                            .fill(Color32::from_rgb(26, 28, 34))
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(42, 45, 52)))
                            .corner_radius(CornerRadius::same(3))
                            .inner_margin(Margin::symmetric(8, 6))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let mut enabled = rule.enabled;
                                    if ui.checkbox(&mut enabled, "").changed() {
                                        rule_updates.push((rule.id, enabled));
                                    }
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new(&rule.name).strong().size(12.5));
                                        if !summary.is_empty() {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&summary)
                                                        .size(11.0)
                                                        .color(Color32::from_rgb(140, 145, 155)),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(&summary);
                                        }
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("×").clicked() {
                                                remove_rule_id = Some(rule.id);
                                            }
                                            if pos + 1 < st_len && ui.small_button("↓").clicked() {
                                                swap_ids = Some((rule.id, standalone[pos + 1].id));
                                            }
                                            if pos > 0 && ui.small_button("↑").clicked() {
                                                swap_ids = Some((rule.id, standalone[pos - 1].id));
                                            }
                                            ui.label(
                                                RichText::new(act)
                                                    .size(11.0)
                                                    .color(Color32::from_rgb(155, 160, 170)),
                                            );
                                        },
                                    );
                                });
                            });
                        ui.add_space(3.0);
                    }
                });
        }

        if folder_updates.is_empty()
            && rule_updates.is_empty()
            && remove_folder_id.is_none()
            && remove_rule_id.is_none()
            && swap_ids.is_none()
        {
            return;
        }
        {
            let mut cfg = self.shared.config.write();
            for (id, enabled) in folder_updates {
                if let Some(folder) = cfg.folders.iter_mut().find(|f| f.id == id) {
                    folder.enabled = enabled;
                }
            }
            for (id, enabled) in rule_updates {
                if let Some(rule) = cfg.rules.iter_mut().find(|r| r.id == id) {
                    rule.enabled = enabled;
                }
            }
            if let Some(fid) = remove_folder_id {
                cfg.remove_folder(fid);
                self.expanded_folders.remove(&fid);
                if self.selected_folder_id == Some(fid) {
                    self.selected_folder_id = None;
                }
            }
            if let Some(rid) = remove_rule_id {
                cfg.rules.retain(|r| r.id != rid);
            }
            if let Some((a, b)) = swap_ids {
                let first = cfg.rules.iter().position(|r| r.id == a);
                let second = cfg.rules.iter().position(|r| r.id == b);
                if let (Some(i), Some(j)) = (first, second) {
                    cfg.rules.swap(i, j);
                }
            }
        }
        self.save_config();
    }

    fn render_log_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Фильтр:");
            ui.add(
                egui::TextEdit::singleline(&mut self.log_filter)
                    .desired_width(165.0)
                    .hint_text("процесс, сайт или правило..."),
            );

            let proxy_btn = if self.log_proxy_only {
                egui::Button::new(RichText::new("Только прокси").color(Color32::WHITE))
                    .fill(Color32::from_rgb(56, 86, 130))
            } else {
                egui::Button::new("Только прокси")
            };
            if ui.add(proxy_btn).clicked() {
                if !self.log_proxy_only {
                    self.shared.logs.lock().clear();
                    self.log_proxy_only = true;
                } else {
                    self.log_proxy_only = false;
                }
            }

            if ui.button("Очистить").clicked() {
                self.shared.logs.lock().clear();
            }
        });

        ui.add_space(6.0);
        let filter = self.log_filter.trim().to_ascii_lowercase();
        let logs: Vec<_> = {
            let guard = self.shared.logs.lock();
            guard
                .iter()
                .rev()
                .filter(|l| {
                    if self.log_proxy_only && !l.is_proxied {
                        return false;
                    }
                    if filter.is_empty() {
                        return true;
                    }
                    l.process_name.to_ascii_lowercase().contains(&filter)
                        || l.target.to_ascii_lowercase().contains(&filter)
                        || l.rule_name.to_ascii_lowercase().contains(&filter)
                        || l.action_label.to_ascii_lowercase().contains(&filter)
                })
                .cloned()
                .collect()
        };

        egui::ScrollArea::both().id_salt("conn_log_scroll").show(ui, |ui| {
            egui::Grid::new("conn_log_table")
                .striped(true)
                .num_columns(7)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Время").strong());
                    ui.label(RichText::new("Процесс").strong());
                    ui.label(RichText::new("Цель").strong());
                    ui.label(RichText::new("Правило").strong());
                    ui.label(RichText::new("Маршрут").strong());
                    ui.label(RichText::new("Трафик").strong());
                    ui.label(RichText::new("Статус").strong());
                    ui.end_row();

                    for entry in &logs {
                        ui.label(entry.time.format("%H:%M:%S").to_string());
                        ui.label(&entry.process_name);
                        ui.label(&entry.target);
                        ui.label(&entry.rule_name);
                        ui.label(&entry.action_label);
                        ui.label(format!(
                            "↑{} ↓{}",
                            format_bytes(entry.tx_bytes.load(Ordering::Relaxed)),
                            format_bytes(entry.rx_bytes.load(Ordering::Relaxed))
                        ));
                        let st_color = if entry.status == "Active" {
                            Color32::from_rgb(80, 200, 120)
                        } else if entry.status.starts_with("Error") || entry.status == "Blocked" {
                            Color32::from_rgb(220, 95, 95)
                        } else {
                            Color32::from_rgb(150, 155, 165)
                        };
                        ui.label(RichText::new(&entry.status).color(st_color));
                        ui.end_row();
                    }
                });
        });
    }
}

impl eframe::App for CouldZeroApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tray.ensure_app_hwnd();
        self.poll_engine_transition();

        while let Some(action) = self.tray.poll_action() {
            match action {
                tray::TrayAction::Show => {
                    self.window_hidden = false;
                    self.last_zapret_check = None;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                tray::TrayAction::Quit => {
                    self.force_quit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }

        if ctx.input(|i| i.viewport().close_requested()) && !self.force_quit {
            self.window_hidden = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.tray.hide_to_tray();
            return;
        }

        if self.window_hidden {
            return;
        }

        if let Some(rx) = &self.zapret_stop_rx {
            match rx.try_recv() {
                Ok(report) => {
                    self.zapret_stop_rx = None;
                    self.zapret_stopping = false;
                    self.zapret_running = report.still_running;
                    self.last_zapret_check = Some(Instant::now());
                    self.status_message = if !report.still_running {
                        "Zapret выключен".to_string()
                    } else if report.access_denied {
                        "Не удалось выключить Zapret — нужны права администратора".to_string()
                    } else {
                        "Не удалось выключить Zapret".to_string()
                    };
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.zapret_stop_rx = None;
                    self.zapret_stopping = false;
                    self.refresh_zapret_if_needed(true);
                }
            }
        }

        self.refresh_zapret_if_needed(false);

        let is_testing = self
            .test_results
            .lock()
            .unwrap()
            .values()
            .any(|v| matches!(v, TestState::Testing));
        if is_testing || self.engine_transition.is_some() {
            ctx.request_repaint_after(Duration::from_millis(300));
        } else if self.engine.is_some() {
            ctx.request_repaint_after(Duration::from_millis(750));
        } else if !self.zapret_dismissed {
            ctx.request_repaint_after(Duration::from_secs(4));
        }

        egui::TopBottomPanel::top("top_bar")
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(24, 26, 31))
                    .inner_margin(Margin::symmetric(12, 8))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(42, 45, 52))),
            )
            .show(ctx, |ui| {
                self.render_top_bar(ui);
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(20, 22, 26))
                    .inner_margin(Margin::same(12)),
            )
            .show(ctx, |ui| match self.active_tab {
                Tab::Main => self.render_main_tab(ui),
                Tab::Rules => self.render_rules_tab(ui),
                Tab::Log => self.render_log_tab(ui),
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Keep the runtime alive until a pending stop finishes or a new tunnel can be closed.
        if let Some(transition) = self.engine_transition.take() {
            if let Ok(Ok(Some(handle))) = transition.result.recv() {
                self.engine = Some(handle);
            }
        }
        if let Some(mut handle) = self.engine.take() {
            handle.stop();
        }
    }
}

fn rule_matches_query(rule: &RoutingRule, query_lower: &str) -> bool {
    rule.name.to_ascii_lowercase().contains(query_lower)
        || rule.targets.to_ascii_lowercase().contains(query_lower)
        || rule.applications.to_ascii_lowercase().contains(query_lower)
        || rule.ports.to_ascii_lowercase().contains(query_lower)
}

fn rule_summary(rule: &RoutingRule) -> String {
    let mut parts = Vec::new();
    if !rule.applications.trim().is_empty() {
        parts.push(rule.applications.trim().to_string());
    }
    if !rule.targets.trim().is_empty() {
        parts.push(rule.targets.trim().to_string());
    }
    if !rule.ports.trim().is_empty() {
        parts.push(format!("порты: {}", rule.ports.trim()));
    }
    parts.join("  •  ")
}

fn format_rule_count(n: usize) -> String {
    let mod100 = n % 100;
    let mod10 = n % 10;
    let word = if (11..=14).contains(&mod100) {
        "правил"
    } else if mod10 == 1 {
        "правило"
    } else if (2..=4).contains(&mod10) {
        "правила"
    } else {
        "правил"
    };
    format!("{n} {word}")
}

fn render_action_combo(
    ui: &mut egui::Ui,
    id_salt: &str,
    value: &mut RuleAction,
    proxies: &[ProxyProfile],
) -> bool {
    let mut changed = false;
    let selected = action_label(value, proxies);
    egui::ComboBox::from_id_salt(id_salt)
        .width(190.0)
        .selected_text(selected)
        .show_ui(ui, |ui| {
            changed |= ui
                .selectable_value(value, RuleAction::ActiveProxy, "Активный прокси")
                .changed();
            changed |= ui
                .selectable_value(value, RuleAction::Direct, "Напрямую (Direct)")
                .changed();
            changed |= ui
                .selectable_value(value, RuleAction::Block, "Блокировать (Block)")
                .changed();
            for p in proxies {
                changed |= ui
                    .selectable_value(
                        value,
                        RuleAction::Proxy(p.id),
                        format!("Прокси: {} ({})", p.name, p.protocol.label()),
                    )
                    .changed();
            }
        });
    changed
}

fn action_label(action: &RuleAction, proxies: &[ProxyProfile]) -> String {
    match action {
        RuleAction::ActiveProxy => "Активный прокси".to_string(),
        RuleAction::Direct => "Напрямую (Direct)".to_string(),
        RuleAction::Block => "Блокировать (Block)".to_string(),
        RuleAction::Proxy(id) => proxies
            .iter()
            .find(|p| p.id == *id)
            .map(|p| format!("Прокси: {} ({})", p.name, p.protocol.label()))
            .unwrap_or_else(|| "Прокси (удалён)".to_string()),
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn load_windows_fonts(ctx: &egui::Context) {
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        let mut fonts = egui::FontDefinitions::empty();
        fonts
            .font_data
            .insert("segoe_ui".to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
        fonts
            .families
            .insert(egui::FontFamily::Proportional, vec!["segoe_ui".to_owned()]);
        fonts
            .families
            .insert(egui::FontFamily::Monospace, vec!["segoe_ui".to_owned()]);
        ctx.set_fonts(fonts);
    }
}

fn apply_graphite_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = Color32::from_rgb(20, 22, 26);
    visuals.panel_fill = Color32::from_rgb(20, 22, 26);
    visuals.extreme_bg_color = Color32::from_rgb(15, 16, 20);
    visuals.faint_bg_color = Color32::from_rgb(27, 29, 35);
    visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(28, 30, 36);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(46, 50, 58));
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(38, 41, 48);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(3);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(50, 54, 64);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(3);
    visuals.widgets.active.bg_fill = Color32::from_rgb(60, 66, 78);
    visuals.widgets.active.corner_radius = CornerRadius::same(3);
    visuals.selection.bg_fill = Color32::from_rgb(56, 86, 130);
    ctx.set_visuals(visuals);
}

fn check_is_admin() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION) as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

fn relaunch_as_admin() {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;

    if let Ok(exe) = std::env::current_exe() {
        let verb: Vec<u16> = "runas\0".encode_utf16().collect();
        let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            );
        }
        std::process::exit(0);
    }
}

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("couldzero_core=info,couldzero=info")
        .init();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([480.0, 560.0])
            .with_min_inner_size([440.0, 480.0])
            .with_icon(Arc::new(egui::IconData {
                rgba: include_bytes!("../../../assets/icon_64.rgba").to_vec(),
                width: 64,
                height: 64,
            }))
            .with_title("CouldZero"),
        depth_buffer: 0,
        stencil_buffer: 0,
        multisampling: 0,
        ..Default::default()
    };

    eframe::run_native(
        "CouldZero",
        options,
        Box::new(|cc| Ok(Box::new(CouldZeroApp::new(cc)))),
    )
}
