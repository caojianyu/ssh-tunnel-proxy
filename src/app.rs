use crate::tunnel::{TunnelConfig, run_tunnel};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use directories::ProjectDirs;
use eframe::egui;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const DEFAULT_SSH_PORT: &str = "22";
const PROFILE_NAME_WIDTH: f32 = 120.0;
const HOST_WIDTH: f32 = 220.0;
const PORT_WIDTH: f32 = 70.0;
const CREDENTIAL_WIDTH: f32 = 180.0;
const NOTE_WIDTH: f32 = 220.0;
const LOG_MAX_HEIGHT: f32 = 280.0;
const AUTO_SAVE_INTERVAL_MS: u64 = 600;
const LOG_MAX_LINES: usize = 600;
const LOG_TRIM_LINES: usize = 120;

struct TunnelRuntime {
    running: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

impl TunnelRuntime {
    fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for TunnelRuntime {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct MappingRow {
    local_port: String,
    remote_port: String,
    note: String,
}

impl Default for MappingRow {
    fn default() -> Self {
        Self {
            local_port: String::new(),
            remote_port: String::new(),
            note: String::new(),
        }
    }
}

pub struct TunnelApp {
    host: String,
    ssh_port: String,
    username: String,
    password: String,
    mappings: Vec<MappingRow>,
    profiles: Vec<SavedProfile>,
    selected_profile: Option<usize>,
    profile_name_input: String,
    auto_start_on_launch: bool,
    status: String,
    logs: Vec<String>,
    log_rx: Option<Receiver<String>>,
    runtime: Option<TunnelRuntime>,
    last_auto_save_at: Instant,
    confirm_delete_dialog: bool,
    show_import_dialog: bool,
    import_text: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct AppConfig {
    host: String,
    ssh_port: String,
    username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    mappings: Vec<MappingRow>,
}

#[derive(Clone, Serialize, Deserialize)]
struct SavedProfile {
    name: String,
    config: AppConfig,
}

#[derive(Serialize, Deserialize)]
struct ConfigStore {
    selected_profile: Option<String>,
    profiles: Vec<SavedProfile>,
    #[serde(default)]
    auto_start_on_launch: bool,
}

#[derive(Serialize, Deserialize)]
struct SharedConfigText {
    name: String,
    host: String,
    #[serde(default = "default_ssh_port_string")]
    ssh_port: String,
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    mappings: Vec<MappingRow>,
}

impl Default for TunnelApp {
    fn default() -> Self {
        let mut app = Self {
            host: String::new(),
            ssh_port: DEFAULT_SSH_PORT.to_string(),
            username: String::new(),
            password: String::new(),
            mappings: vec![MappingRow::default()],
            profiles: Vec::new(),
            selected_profile: None,
            profile_name_input: String::new(),
            auto_start_on_launch: false,
            status: "Disconnected".to_string(),
            logs: Vec::new(),
            log_rx: None,
            runtime: None,
            last_auto_save_at: Instant::now(),
            confirm_delete_dialog: false,
            show_import_dialog: false,
            import_text: String::new(),
        };
        app.load_config();
        if app.auto_start_on_launch {
            app.start_tunnel();
        }
        app
    }
}

impl eframe::App for TunnelApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // 确保使用暗色主题
        ctx.set_visuals(egui::Visuals::dark());

        self.pull_logs();

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                .show(ui, |ui| {
                    ui.heading("SSH Tunnel Proxy");
                    ui.separator();

                    ui.horizontal(|ui| {
                        ui.label("Profile:");
                        let selected_text = self
                            .selected_profile
                            .and_then(|idx| self.profiles.get(idx))
                            .map(|p| p.name.as_str())
                            .unwrap_or("Unsaved");
                        let previous = self.selected_profile;
                        egui::ComboBox::from_id_salt("profile_selector")
                            .selected_text(selected_text)
                            .show_ui(ui, |ui| {
                                for (idx, profile) in self.profiles.iter().enumerate() {
                                    ui.selectable_value(
                                        &mut self.selected_profile,
                                        Some(idx),
                                        profile.name.as_str(),
                                    );
                                }
                            });
                        if self.selected_profile != previous {
                            self.load_selected_profile();
                            if let Err(e) = self.save_config() {
                                self.logs
                                    .push(format!("[WARN] Save last used profile failed: {}", e));
                            }
                        }
                        ui.label("Name:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.profile_name_input)
                                .desired_width(PROFILE_NAME_WIDTH),
                        );
                        if ui.button("Add").clicked() {
                            self.add_profile();
                        }
                        if ui.button("Config Text").clicked() {
                            let _ = self.export_current_to_text();
                            self.show_import_dialog = true;
                        }
                        if ui.button("Delete").clicked() {
                            if self.selected_profile.is_some() {
                                self.confirm_delete_dialog = true;
                            } else {
                                self.logs.push("[WARN] No profile selected".to_string());
                            }
                        }
                    });

                    ui.horizontal(|ui| {
                        ui.label("Server IP/Host:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.host).desired_width(HOST_WIDTH),
                        );
                        ui.label("SSH Port:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.ssh_port)
                                .desired_width(PORT_WIDTH),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.label("Username:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.username)
                                .desired_width(CREDENTIAL_WIDTH),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.label("Password:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.password)
                                .password(true)
                                .desired_width(CREDENTIAL_WIDTH),
                        );
                    });

                    ui.add_space(8.0);
                    ui.label("Port Mappings");
                    ui.separator();
                    let mut remove_idx = None;
                    for (idx, row) in self.mappings.iter_mut().enumerate() {
                        ui.horizontal(|ui| {
                            ui.label(format!("#{}", idx + 1));
                            ui.label("Local:");
                            ui.add(
                                egui::TextEdit::singleline(&mut row.local_port)
                                    .desired_width(PORT_WIDTH),
                            );
                            ui.label("Remote:");
                            ui.add(
                                egui::TextEdit::singleline(&mut row.remote_port)
                                    .desired_width(PORT_WIDTH),
                            );
                            ui.label("Note:");
                            ui.add(
                                egui::TextEdit::singleline(&mut row.note).desired_width(NOTE_WIDTH),
                            );
                            if ui.button("Remove").clicked() {
                                remove_idx = Some(idx);
                            }
                        });
                    }
                    if let Some(idx) = remove_idx {
                        self.mappings.remove(idx);
                    }
                    if ui.button("Add Mapping").clicked() {
                        self.mappings.push(MappingRow::default());
                    }

                    ui.add_space(8.0);
                    ui.label(format!("Status: {}", self.status));
                    ui.checkbox(
                        &mut self.auto_start_on_launch,
                        "Auto start tunnel on app launch",
                    );

                    let is_running = self.runtime.is_some();
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!is_running, egui::Button::new("Start Tunnel"))
                            .clicked()
                        {
                            self.start_tunnel();
                        }
                        if ui
                            .add_enabled(is_running, egui::Button::new("Stop Tunnel"))
                            .clicked()
                        {
                            self.stop_tunnel();
                        }
                    });

                    ui.add_space(8.0);
                    ui.label("Logs:");
                    egui::ScrollArea::vertical()
                        .scroll_bar_visibility(
                            egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded,
                        )
                        .auto_shrink([false, false])
                        .max_height(LOG_MAX_HEIGHT)
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            for line in &self.logs {
                                ui.monospace(line);
                            }
                        });
                });
        });

        self.auto_save_selected_profile();

        if self.confirm_delete_dialog {
            egui::Window::new("Confirm Delete")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    let name = self
                        .selected_profile
                        .and_then(|idx| self.profiles.get(idx))
                        .map(|p| p.name.as_str())
                        .unwrap_or("current profile");
                    ui.label(format!("Delete profile '{}' ?", name));
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            self.confirm_delete_dialog = false;
                        }
                        if ui.button("Delete").clicked() {
                            self.delete_selected_profile();
                            self.confirm_delete_dialog = false;
                        }
                    });
                });
        }

        if self.show_import_dialog {
            egui::Window::new("Config Text")
                .collapsible(false)
                .resizable(true)
                .default_size([620.0, 420.0])
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("Copy current config text, or paste config text then apply.");
                    ui.add(
                        egui::TextEdit::multiline(&mut self.import_text)
                            .desired_width(f32::INFINITY)
                            .desired_rows(16),
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            self.show_import_dialog = false;
                        }
                        if ui.button("Load Current").clicked() {
                            match self.export_current_to_text() {
                                Ok(()) => self
                                    .logs
                                    .push("[INFO] Current config exported to text".to_string()),
                                Err(e) => self.logs.push(format!("[ERROR] Export failed: {}", e)),
                            }
                        }
                        if ui.button("Apply").clicked() {
                            match self.apply_from_text() {
                                Ok(()) => {
                                    self.logs.push("[INFO] Config text applied".to_string());
                                    self.show_import_dialog = false;
                                }
                                Err(e) => self.logs.push(format!("[ERROR] Apply failed: {}", e)),
                            }
                        }
                    });
                });
        }

        ctx.request_repaint_after(Duration::from_millis(200));
    }
}

impl TunnelApp {
    fn clear_form(&mut self) {
        self.host.clear();
        self.ssh_port = DEFAULT_SSH_PORT.to_string();
        self.username.clear();
        self.password.clear();
        self.mappings = vec![MappingRow::default()];
    }

    fn add_profile(&mut self) {
        let name = self.profile_name_input.trim();
        if name.is_empty() {
            self.logs
                .push("[WARN] Profile name cannot be empty".to_string());
            return;
        }
        if self.profiles.iter().any(|p| p.name == name) {
            self.logs.push("[WARN] Profile already exists".to_string());
            return;
        }
        let cfg = AppConfig {
            host: String::new(),
            ssh_port: DEFAULT_SSH_PORT.to_string(),
            username: String::new(),
            password: None,
            mappings: vec![MappingRow::default()],
        };
        self.profiles.push(SavedProfile {
            name: name.to_string(),
            config: cfg,
        });
        self.selected_profile = Some(self.profiles.len() - 1);
        self.clear_form();
        if let Err(e) = self.save_config() {
            self.logs
                .push(format!("[ERROR] Auto save profile store failed: {}", e));
        } else {
            self.logs.push("[INFO] Profile added".to_string());
        }
    }

    fn export_current_to_text(&mut self) -> Result<(), String> {
        let profile_name = self
            .selected_profile
            .and_then(|idx| self.profiles.get(idx))
            .map(|p| p.name.clone())
            .unwrap_or_else(|| {
                let name = self.profile_name_input.trim().to_string();
                if name.is_empty() {
                    "shared-config".to_string()
                } else {
                    name
                }
            });
        let payload = SharedConfigText {
            name: profile_name,
            host: self.host.clone(),
            ssh_port: self.ssh_port.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
            mappings: self.mappings.clone(),
        };
        self.import_text = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("serialize failed: {}", e))?;
        Ok(())
    }

    fn apply_from_text(&mut self) -> Result<(), String> {
        let raw = self.import_text.trim();
        if raw.is_empty() {
            return Err("config text is empty".to_string());
        }
        let payload: SharedConfigText =
            serde_json::from_str(raw).map_err(|e| format!("invalid JSON: {}", e))?;
        let profile_name = self.upsert_shared_config(payload)?;
        if let Some(idx) = self.profiles.iter().position(|p| p.name == profile_name)
            && let Some(profile) = self.profiles.get(idx).cloned()
        {
            self.selected_profile = Some(idx);
            self.profile_name_input = profile.name.clone();
            self.apply_config(&profile.config, Some(profile.name.as_str()));
        }
        self.save_config()
    }

    fn upsert_shared_config(&mut self, profile: SharedConfigText) -> Result<String, String> {
        let name = profile.name.trim().to_string();
        if name.is_empty() {
            return Err("profile name cannot be empty".to_string());
        }
        let cfg = AppConfig {
            host: profile.host,
            ssh_port: if profile.ssh_port.trim().is_empty() {
                DEFAULT_SSH_PORT.to_string()
            } else {
                profile.ssh_port
            },
            username: profile.username,
            password: encrypt_password(&name, &normalize_password(&profile.password)),
            mappings: if profile.mappings.is_empty() {
                vec![MappingRow::default()]
            } else {
                profile.mappings
            },
        };

        if let Some(idx) = self.profiles.iter().position(|p| p.name == name) {
            self.profiles[idx].config = cfg;
            self.selected_profile = Some(idx);
        } else {
            self.profiles.push(SavedProfile {
                name: name.clone(),
                config: cfg,
            });
            self.selected_profile = Some(self.profiles.len() - 1);
        }
        Ok(name)
    }

    fn apply_config(&mut self, cfg: &AppConfig, profile_name: Option<&str>) {
        self.host = cfg.host.clone();
        self.ssh_port = cfg.ssh_port.clone();
        self.username = cfg.username.clone();
        self.password.clear();
        if let Some(stored) = &cfg.password {
            if let Some(name) = profile_name {
                match decrypt_password(name, stored) {
                    Ok(v) => self.password = v,
                    Err(_) => {
                        // Backward compatibility with old plain-text password format.
                        self.password = stored.clone();
                    }
                }
            } else {
                self.password = stored.clone();
            }
        }
        self.mappings = if cfg.mappings.is_empty() {
            vec![MappingRow::default()]
        } else {
            cfg.mappings.clone()
        };
    }

    fn load_selected_profile(&mut self) {
        if let Some(idx) = self.selected_profile
            && let Some(profile) = self.profiles.get(idx).cloned()
        {
            self.apply_config(&profile.config, Some(profile.name.as_str()));
            self.profile_name_input = profile.name;
            self.logs.push("[INFO] Profile loaded".to_string());
        }
    }

    fn auto_save_selected_profile(&mut self) {
        if self.last_auto_save_at.elapsed() < Duration::from_millis(AUTO_SAVE_INTERVAL_MS) {
            return;
        }
        self.last_auto_save_at = Instant::now();

        let idx = match self.selected_profile {
            Some(v) if v < self.profiles.len() => v,
            _ => return,
        };

        let profile_name = self.profiles[idx].name.clone();
        let cfg = &mut self.profiles[idx].config;
        let mut changed = false;

        if cfg.host != self.host {
            cfg.host = self.host.clone();
            changed = true;
        }
        if cfg.ssh_port != self.ssh_port {
            cfg.ssh_port = self.ssh_port.clone();
            changed = true;
        }
        if cfg.username != self.username {
            cfg.username = self.username.clone();
            changed = true;
        }
        if cfg.mappings != self.mappings {
            cfg.mappings = self.mappings.clone();
            changed = true;
        }

        let normalized_password = normalize_password(&self.password);
        let saved_password = cfg
            .password
            .as_ref()
            .and_then(|v| decrypt_password(&profile_name, v).ok())
            .or_else(|| cfg.password.clone())
            .unwrap_or_default();
        if normalized_password != saved_password {
            cfg.password = encrypt_password(&profile_name, &normalized_password);
            changed = true;
        }

        if changed && let Err(e) = self.save_config() {
            self.logs
                .push(format!("[ERROR] Auto save profile failed: {}", e));
        }
    }

    fn delete_selected_profile(&mut self) {
        let idx = match self.selected_profile {
            Some(v) => v,
            None => {
                self.logs.push("[WARN] No profile selected".to_string());
                return;
            }
        };
        if idx >= self.profiles.len() {
            self.logs
                .push("[WARN] Selected profile is invalid".to_string());
            return;
        }
        let _deleted = self.profiles.remove(idx);
        self.selected_profile = None;
        self.profile_name_input.clear();
        self.clear_form();
        match self.save_config() {
            Ok(()) => self.logs.push("[INFO] Profile deleted".to_string()),
            Err(e) => self
                .logs
                .push(format!("[ERROR] Save profile store failed: {}", e)),
        }
    }

    fn pull_logs(&mut self) {
        if let Some(rx) = &self.log_rx {
            while let Ok(line) = rx.try_recv() {
                self.logs.push(line);
                if self.logs.len() > LOG_MAX_LINES {
                    self.logs.drain(..LOG_TRIM_LINES);
                }
            }
        }
    }

    fn start_tunnel(&mut self) {
        let configs = match self.parse_configs() {
            Ok(cfgs) => cfgs,
            Err(err) => {
                self.status = "Invalid Input".to_string();
                self.logs.push(format!("[ERROR] {}", err));
                return;
            }
        };

        let (tx, rx) = mpsc::channel();
        self.log_rx = Some(rx);
        self.logs.clear();

        let running = Arc::new(AtomicBool::new(true));
        let mut handles = Vec::with_capacity(configs.len());
        for cfg in &configs {
            let running_thread = Arc::clone(&running);
            let tx_thread = tx.clone();
            let cfg_thread = cfg.clone();
            let handle = thread::spawn(move || {
                if let Err(err) = run_tunnel(cfg_thread, running_thread, tx_thread.clone()) {
                    let _ = tx_thread.send(format!("[ERROR] Tunnel exited: {}", err));
                }
            });
            handles.push(handle);
        }

        self.runtime = Some(TunnelRuntime { running, handles });
        self.status = format!("Running: {} mapping(s)", configs.len());
    }

    fn stop_tunnel(&mut self) {
        if let Some(runtime) = &mut self.runtime {
            runtime.stop();
        }
        self.runtime = None;
        self.status = "Stopped".to_string();
        self.logs.push("[INFO] Tunnel stopped".to_string());
    }

    fn parse_configs(&self) -> Result<Vec<TunnelConfig>, String> {
        if self.host.trim().is_empty() {
            return Err("Server IP/host cannot be empty".to_string());
        }
        if self.username.trim().is_empty() {
            return Err("Username cannot be empty".to_string());
        }
        if self.password.is_empty() {
            return Err("Password cannot be empty".to_string());
        }
        let ssh_port = self
            .ssh_port
            .trim()
            .parse::<u16>()
            .map_err(|_| "SSH port must be a number in 1..65535".to_string())?;

        let mut configs = Vec::new();
        for (idx, row) in self.mappings.iter().enumerate() {
            let local_raw = row.local_port.trim();
            let remote_raw = row.remote_port.trim();
            if local_raw.is_empty() && remote_raw.is_empty() && row.note.trim().is_empty() {
                continue;
            }

            let local_port = local_raw
                .parse::<u16>()
                .map_err(|_| format!("Row {} local port is invalid", idx + 1))?;
            let remote_port = remote_raw
                .parse::<u16>()
                .map_err(|_| format!("Row {} remote port is invalid", idx + 1))?;

            configs.push(TunnelConfig {
                host: self.host.trim().to_string(),
                ssh_port,
                username: self.username.trim().to_string(),
                password: normalize_password(&self.password),
                local_port,
                remote_port,
                note: row.note.trim().to_string(),
            });
        }

        if configs.is_empty() {
            return Err("At least one mapping row is required".to_string());
        }
        Ok(configs)
    }
}

fn normalize_password(input: &str) -> String {
    input
        .trim_matches(|c| c == '\r' || c == '\n')
        .chars()
        .filter(|c| !matches!(c, '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}'))
        .collect()
}

fn default_ssh_port_string() -> String {
    DEFAULT_SSH_PORT.to_string()
}

impl TunnelApp {
    fn load_config(&mut self) {
        let path = config_path();
        let data = match fs::read_to_string(&path) {
            Ok(v) => v,
            Err(_) => return,
        };
        if let Ok(store) = serde_json::from_str::<ConfigStore>(&data) {
            self.profiles = store.profiles;
            self.auto_start_on_launch = store.auto_start_on_launch;
            if self.profiles.is_empty() {
                self.selected_profile = None;
                return;
            }

            let idx = store
                .selected_profile
                .as_ref()
                .and_then(|name| self.profiles.iter().position(|p| &p.name == name))
                .unwrap_or(0);
            self.selected_profile = Some(idx);
            self.profile_name_input = self.profiles[idx].name.clone();
            let cfg = self.profiles[idx].config.clone();
            let profile_name = self.profiles[idx].name.clone();
            self.apply_config(&cfg, Some(profile_name.as_str()));
            return;
        }

        if let Ok(cfg) = serde_json::from_str::<AppConfig>(&data) {
            self.apply_config(&cfg, None);
        }
    }

    fn save_config(&self) -> Result<(), String> {
        let path = config_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create config directory failed: {}", e))?;
        }
        let selected_profile = self
            .selected_profile
            .and_then(|idx| self.profiles.get(idx))
            .map(|p| p.name.clone());
        let cfg = ConfigStore {
            selected_profile,
            profiles: self.profiles.clone(),
            auto_start_on_launch: self.auto_start_on_launch,
        };
        let text = serde_json::to_string_pretty(&cfg)
            .map_err(|e| format!("serialize config failed: {}", e))?;
        fs::write(&path, text).map_err(|e| format!("write config failed: {}", e))?;
        Ok(())
    }
}

fn config_path() -> PathBuf {
    if let Some(proj_dirs) = ProjectDirs::from("com", "evst", "ssh-tunnel-proxy") {
        let mut p = proj_dirs.config_dir().to_path_buf();
        p.push("config.json");
        return p;
    }
    PathBuf::from("ssh-tunnel-proxy.config.json")
}

fn encrypt_password(profile_name: &str, plain: &str) -> Option<String> {
    if plain.is_empty() {
        return None;
    }
    let key = derive_password_key(profile_name);
    let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let encrypted = cipher.encrypt(nonce, plain.as_bytes()).ok()?;

    let n = base64::engine::general_purpose::STANDARD.encode(nonce_bytes);
    let c = base64::engine::general_purpose::STANDARD.encode(encrypted);
    Some(format!("enc:v1:{}:{}", n, c))
}

fn decrypt_password(profile_name: &str, encoded: &str) -> Result<String, String> {
    let mut parts = encoded.split(':');
    let p0 = parts.next().unwrap_or_default();
    let p1 = parts.next().unwrap_or_default();
    let nonce_b64 = parts.next().unwrap_or_default();
    let data_b64 = parts.next().unwrap_or_default();
    if !(p0 == "enc" && p1 == "v1") || nonce_b64.is_empty() || data_b64.is_empty() {
        return Err("unsupported password format".to_string());
    }

    let nonce_vec = base64::engine::general_purpose::STANDARD
        .decode(nonce_b64)
        .map_err(|e| format!("nonce decode failed: {}", e))?;
    if nonce_vec.len() != 12 {
        return Err("invalid nonce size".to_string());
    }
    let data = base64::engine::general_purpose::STANDARD
        .decode(data_b64)
        .map_err(|e| format!("cipher decode failed: {}", e))?;

    let key = derive_password_key(profile_name);
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|e| format!("cipher init failed: {}", e))?;
    let nonce = Nonce::from_slice(&nonce_vec);
    let plain = cipher
        .decrypt(nonce, data.as_ref())
        .map_err(|_| "decrypt failed".to_string())?;
    String::from_utf8(plain).map_err(|e| format!("utf8 decode failed: {}", e))
}

fn derive_password_key(profile_name: &str) -> [u8; 32] {
    let secret = device_secret();
    let mut hasher = Sha256::new();
    hasher.update(b"ssh-tunnel-proxy::password");
    hasher.update(profile_name.as_bytes());
    hasher.update(secret.as_bytes());
    let out = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out[..32]);
    key
}

fn device_secret() -> String {
    let machine_id = read_first_existing(&["/etc/machine-id", "/var/lib/dbus/machine-id"]);
    if !machine_id.is_empty() {
        return machine_id;
    }
    let user = std::env::var("USER").unwrap_or_default();
    let host = std::env::var("HOSTNAME").unwrap_or_default();
    format!("{}@{}", user, host)
}

fn read_first_existing(paths: &[&str]) -> String {
    for p in paths {
        if let Ok(content) = fs::read_to_string(Path::new(p)) {
            let v = content.trim().to_string();
            if !v.is_empty() {
                return v;
            }
        }
    }
    String::new()
}
