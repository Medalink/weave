use crate::{
    anyconnect, credentials,
    model::{TunnelTelemetry, VpnConfig, VpnPhase, VpnSnapshot},
    net_win::{self, Event},
    saml, tray, tunnel, window_frame,
};
use serde::Deserialize;
use std::{
    os::windows::process::CommandExt,
    path::PathBuf,
    process::Command,
    sync::{
        Arc,
        mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SupervisorCmd {
    Snapshot,
    Connect,
    Disconnect,
    SaveProfile {
        config: VpnConfig,
        password: Option<String>,
    },
    ClearPassword,
    SetAutoReconnect {
        enabled: bool,
    },
    ClearSamlCookies,
    ProbeHost {
        host: String,
    },
    Relaunch,
    Shutdown,
}

enum Update {
    Interactive,
    Connecting(Option<String>),
    Telemetry(Box<TunnelTelemetry>),
    Finished(Result<(), String>),
    Probe(Result<String, String>),
    Notice(String),
    Relaunched(Result<(), String>),
}

enum Message {
    Command(SupervisorCmd, Option<SyncSender<Result<String, String>>>),
    PrepareUpdate(SyncSender<()>),
    CancelUpdate,
    Worker(Update),
}

#[derive(Clone)]
pub struct Control(Sender<Message>);
impl Control {
    fn post(&self, message: Message) -> Result<(), String> {
        self.0
            .send(message)
            .map_err(|_| "VPN supervisor stopped.".into())
    }
    pub fn send(&self, cmd: SupervisorCmd) -> Result<(), String> {
        self.post(Message::Command(cmd, None))
    }
    pub fn request(&self, cmd: SupervisorCmd) -> Result<String, String> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.post(Message::Command(cmd, Some(tx)))?;
        rx.recv().map_err(|_| "VPN supervisor stopped.")?
    }
    pub fn prepare_update(&self) -> Result<(), String> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.post(Message::PrepareUpdate(tx))?;
        rx.recv()
            .map_err(|_| "Could not stop the VPN for the update.".into())
    }
    pub fn cancel_update(&self) {
        let _ = self.post(Message::CancelUpdate);
    }
}

struct TunnelHandle {
    stop: Arc<Event>,
    worker: thread::JoinHandle<()>,
}
struct Supervisor {
    app: AppHandle,
    dir: PathBuf,
    tx: Sender<Message>,
    state: VpnSnapshot,
    active: Option<TunnelHandle>,
    want_connected: bool,
    retry: Option<Instant>,
    attempt: u32,
    quitting: bool,
    relaunching: bool,
}

pub fn start(app: &AppHandle) -> Result<Control, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let (tx, rx) = mpsc::channel();
    let control = Control(tx.clone());
    let app = app.clone();
    thread::spawn(move || {
        let profile = VpnConfig::load(&dir);
        let config = profile.as_ref().cloned().unwrap_or_default();
        let mut state = VpnSnapshot {
            phase: VpnPhase::Disconnected,
            has_saved_password: credentials::has_password(&config),
            config,
            is_elevated: net_win::is_elevated(),
            wintun_ready: app
                .path()
                .resource_dir()
                .is_ok_and(|p| tunnel::library(Some(&p)).is_ok()),
            telemetry: None,
            banner: None,
            recent_events: Vec::new(),
        };
        let want_connected = profile.is_ok()
            && state.config.auto_reconnect
            && state.is_elevated
            && state.wintun_ready
            && !state.config.host.is_empty();
        if let Err(message) = profile {
            state.log(&dir, "danger", message)
        }
        state.log(&dir, "pending", "Ready to connect.");
        Supervisor {
            app,
            dir,
            tx,
            state,
            active: None,
            want_connected,
            retry: None,
            attempt: 0,
            quitting: false,
            relaunching: false,
        }
        .run(rx);
    });
    Ok(control)
}

fn connect(
    app: &AppHandle,
    config: &VpnConfig,
    stop: &Event,
    notify: impl Fn(Update),
) -> Result<(), String> {
    let init =
        anyconnect::probe_sso_init(&config.host, &config.group, config.prefer_ipv4, Some(stop))?;
    if stop.stopped() {
        return Ok(());
    }
    let token = saml::authenticate(
        app,
        config,
        &init,
        stop,
        || notify(Update::Interactive),
        |text| notify(Update::Notice(text)),
    )?;
    if stop.stopped() {
        return Ok(());
    }
    let session = anyconnect::complete_sso_auth(&init, &config.host, &token)?;
    notify(Update::Connecting(session.banner));
    let resources = app.path().resource_dir().map_err(|e| e.to_string())?;
    let result = if stop.stopped() {
        Ok(())
    } else {
        tunnel::run(
            &resources,
            &config.host,
            init.ip,
            &init.group,
            &session.token,
            stop,
            |stats| notify(Update::Telemetry(Box::new(stats.clone()))),
        )
    };
    if stop.stopped() {
        anyconnect::logout_session(init.ip, &config.host, &session.token);
    }
    result
}

impl Supervisor {
    fn log(&mut self, tone: &str, message: impl Into<String>) {
        self.state.log(&self.dir, tone, message);
    }

    fn run(mut self, rx: Receiver<Message>) {
        if self.want_connected {
            self.begin();
        }
        let mut update_ready: Option<SyncSender<()>> = None;
        let mut installing = false;
        loop {
            if self.active.is_none()
                && let Some(reply) = update_ready.take()
            {
                installing = reply.send(()).is_ok();
            }
            if self.app.get_webview_window("main").is_some() {
                let _ = self.app.emit_to("main", "vpn:state", &self.state);
            }
            tray::refresh(&self.app, &self.state);
            if self.quitting && self.active.is_none() {
                window_frame::save_now(&self.app);
                self.app.exit(0);
                break;
            }
            let result = if let Some(until) = self.retry {
                rx.recv_timeout(
                    until
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_secs(1)),
                )
            } else {
                rx.recv().map_err(|_| RecvTimeoutError::Disconnected)
            };
            match result {
                Ok(Message::PrepareUpdate(reply))
                    if !self.quitting
                        && !self.relaunching
                        && !installing
                        && update_ready.is_none() =>
                {
                    self.pause();
                    update_ready = Some(reply);
                }
                Ok(Message::CancelUpdate) => installing = false,
                Ok(Message::Command(cmd, reply)) if !self.quitting => {
                    let result = if installing || update_ready.is_some() {
                        Err("An update is in progress.".into())
                    } else {
                        self.command(cmd)
                    };
                    match &result {
                        Ok(message) if !message.is_empty() => self.log("success", message),
                        Err(message) => self.log("danger", message),
                        _ => {}
                    }
                    if let Some(reply) = reply {
                        let _ = reply.send(result);
                    }
                }
                Ok(Message::Worker(update)) => self.update(update),
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout) => {
                    if let Some(deadline) = self.retry {
                        let left = deadline.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            self.begin()
                        } else if let VpnPhase::Reconnecting {
                            next_retry_secs, ..
                        } = &mut self.state.phase
                        {
                            *next_retry_secs = left.as_secs() + 1
                        }
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    }
    fn command(&mut self, cmd: SupervisorCmd) -> Result<String, String> {
        match cmd {
            SupervisorCmd::Snapshot => {}
            SupervisorCmd::Connect => {
                if self.state.config.host.is_empty() {
                    return Err("Configure your VPN gateway in Settings first.".into());
                }
                if self.want_connected || self.active.is_some() {
                    return Ok(String::new());
                }
                self.want_connected = true;
                self.attempt = 0;
                self.begin();
            }
            SupervisorCmd::Shutdown | SupervisorCmd::Disconnect => {
                self.quitting = matches!(cmd, SupervisorCmd::Shutdown);
                self.pause();
            }
            SupervisorCmd::SaveProfile { config, password } => {
                if self.active.is_some() || self.want_connected {
                    return Err("Disconnect before changing the profile.".into());
                }
                let config = config.normalize()?;
                if config.host.is_empty() {
                    return Err("Enter a VPN gateway hostname.".into());
                }
                if let Some(password) = password.filter(|p| !p.is_empty()) {
                    credentials::save_password(&config, &password)?
                }
                if self.state.config.username != config.username
                    || self.state.config.host != config.host
                    || self.state.config.login_origin != config.login_origin
                {
                    saml::clear(&self.app)?;
                }
                config.save(&self.dir)?;
                self.state.has_saved_password = credentials::has_password(&config);
                self.state.config = config;
                self.state.phase = VpnPhase::Disconnected;
                return Ok("Profile saved.".into());
            }
            SupervisorCmd::ClearPassword => {
                credentials::delete_password(&self.state.config)?;
                self.state.has_saved_password = false;
                return Ok("Saved password cleared.".into());
            }
            SupervisorCmd::SetAutoReconnect { enabled } => {
                let mut config = self.state.config.clone();
                config.auto_reconnect = enabled;
                config.save(&self.dir)?;
                self.state.config = config;
                if !enabled && self.retry.is_some() {
                    self.pause()
                }
            }
            SupervisorCmd::ClearSamlCookies => {
                if self.active.is_some() {
                    return Err("Disconnect before clearing sign-in data.".into());
                }
                saml::clear(&self.app)?;
                return Ok("Cleared SAML sign-in data.".into());
            }
            SupervisorCmd::ProbeHost { host } => {
                let host = host.trim().to_ascii_lowercase();
                let tx = self.tx.clone();
                let prefer = self.state.config.prefer_ipv4;
                thread::spawn(move || {
                    let result = anyconnect::probe_sso_init(&host, "", prefer, None)
                        .map(|init| format!("SAML available on {host} ({})", init.group));
                    let _ = tx.send(Message::Worker(Update::Probe(result)));
                });
            }
            SupervisorCmd::Relaunch => {
                if self.state.is_elevated || self.active.is_some() || self.relaunching {
                    return Err("Relaunch is unavailable.".into());
                }
                let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                let tx = self.tx.clone();
                self.relaunching = true;
                thread::spawn(move || {
                    let result = Command::new("C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
                        .env("VPN_EXE", exe)
                        .creation_flags(0x08000000)
                        .args([
                            "-NoProfile",
                            "-NonInteractive",
                            "-Command",
                            "Start-Process -FilePath $env:VPN_EXE -ArgumentList '--handoff' -Verb RunAs -ErrorAction Stop",
                        ])
                        .status()
                        .map_err(|e| e.to_string())
                        .and_then(|status| {
                            if status.success() {
                                Ok(())
                            } else {
                                Err("Administrator launch cancelled.".into())
                            }
                        });
                    let _ = tx.send(Message::Worker(Update::Relaunched(result)));
                });
            }
        }
        Ok(String::new())
    }

    fn pause(&mut self) {
        self.want_connected = false;
        self.retry = None;
        if let Some(handle) = &self.active {
            handle.stop.signal();
            self.state.phase = VpnPhase::Paused
        } else {
            self.state.phase = VpnPhase::Disconnected
        }
        self.state.banner = None;
        self.state.telemetry = None;
        self.log("pending", "Automatic connection paused.");
    }

    fn begin(&mut self) {
        self.retry = None;
        if !self.state.is_elevated {
            self.fail("Relaunch as administrator to use Wintun.".into(), false);
            return;
        }
        if !self.state.wintun_ready {
            self.fail("The signed Wintun library is unavailable.".into(), false);
            return;
        }
        let stop = match Event::new() {
            Ok(event) => Arc::new(event),
            Err(e) => {
                self.fail(e, false);
                return;
            }
        };
        let app = self.app.clone();
        let config = self.state.config.clone();
        let tx = self.tx.clone();
        let cancel = stop.clone();
        let worker = thread::spawn(move || {
            let notify = |update| {
                let _ = tx.send(Message::Worker(update));
            };
            let result = connect(&app, &config, &cancel, notify);
            notify(Update::Finished(result));
        });
        self.active = Some(TunnelHandle { stop, worker });
        self.state.phase = VpnPhase::Authenticating {
            stage: "Checking saved sign-in".into(),
            interactive: false,
        };
        self.log("pending", "Checking the gateway and saved SAML session.");
    }
    fn update(&mut self, update: Update) {
        match update {
            Update::Relaunched(result) => {
                self.relaunching = false;
                match result {
                    Ok(()) => self.quitting = true,
                    Err(message) => self.log("danger", message),
                }
            }
            Update::Notice(message) => self.log("warning", message),
            Update::Probe(Ok(message)) => self.log("success", message),
            Update::Probe(Err(message)) => self.log("danger", message),
            Update::Finished(result) => {
                if let Some(handle) = self.active.take() {
                    let _ = handle.worker.join();
                }
                self.state.telemetry = None;
                self.state.banner = None;
                if !self.want_connected
                    || result.as_ref().err().map(String::as_str) == Some(saml::CANCELLED)
                {
                    self.want_connected = false;
                    self.state.phase = VpnPhase::Disconnected;
                    self.log("pending", "Disconnected.");
                } else {
                    let message = result.err().unwrap_or_else(|| "Tunnel closed.".into());
                    let retryable = !matches!(
                        self.state.phase,
                        VpnPhase::Authenticating {
                            interactive: true,
                            ..
                        }
                    ) && message != saml::DENIED
                        && !message.starts_with("Gateway denied")
                        && !message.starts_with("Gateway issued no");
                    self.fail(message, retryable);
                }
            }
            _ if !self.want_connected => {}
            Update::Interactive => {
                self.state.phase = VpnPhase::Authenticating {
                    stage: "Complete sign-in".into(),
                    interactive: true,
                };
                self.log("warning", "Sign-in needs your attention.");
            }
            Update::Connecting(banner) => {
                self.state.phase = VpnPhase::Connecting;
                self.state.banner = banner;
                self.log("pending", "Opening CSTP tunnel.");
            }
            Update::Telemetry(stats) => {
                if self.state.telemetry.is_none() {
                    self.log("success", "Connected over CSTP TLS.")
                }
                self.attempt = 0;
                self.state.phase = VpnPhase::Connected;
                self.state.telemetry = Some(*stats);
            }
        }
    }
    fn fail(&mut self, message: String, retryable: bool) {
        self.log("danger", &message);
        if retryable && self.want_connected && self.state.config.auto_reconnect {
            let seconds = [3, 6, 12, 24, 45, 60][self.attempt.min(5) as usize];
            self.attempt = self.attempt.saturating_add(1);
            self.retry = Some(Instant::now() + Duration::from_secs(seconds));
            self.state.phase = VpnPhase::Reconnecting {
                attempt: self.attempt,
                next_retry_secs: seconds,
                reason: message,
            };
            self.log("warning", format!("Reconnecting in {seconds} seconds."));
        } else {
            self.want_connected = false;
            self.state.phase = VpnPhase::Error { message, retryable };
        }
    }
}
