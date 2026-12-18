use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    fs,
    io::{self, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct VpnConfig {
    pub host: String,
    pub group: String,
    pub username: String,
    pub auto_reconnect: bool,
    pub auto_fill_saml: bool,
    pub silent_saml_timeout_secs: u64,
    pub prefer_ipv4: bool,
    pub login_origin: String,
}

impl Default for VpnConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            group: String::new(),
            username: String::new(),
            auto_reconnect: true,
            auto_fill_saml: true,
            silent_saml_timeout_secs: 10,
            prefer_ipv4: true,
            login_origin: "https://login.microsoftonline.com".into(),
        }
    }
}

pub fn valid_host(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

impl VpnConfig {
    pub fn normalize(mut self) -> Result<Self, String> {
        self.host = self.host.trim().to_ascii_lowercase();
        self.username = self.username.trim().to_owned();
        self.group = self.group.trim().to_owned();
        self.silent_saml_timeout_secs = self.silent_saml_timeout_secs.clamp(4, 30);
        if !self.host.is_empty() && !valid_host(&self.host) {
            return Err("Enter a gateway hostname without a path or port.".into());
        }
        let origin = tauri::Url::parse(self.login_origin.trim())
            .map_err(|_| "Enter the HTTPS sign-in origin.")?;
        if origin.scheme() != "https"
            || origin.path() != "/"
            || origin.port().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !origin.username().is_empty()
            || origin.password().is_some()
        {
            return Err("Use an HTTPS sign-in origin without a path or port.".into());
        }
        self.login_origin = origin.origin().ascii_serialization();
        Ok(self)
    }

    pub fn load(dir: &Path) -> Result<Self, String> {
        match fs::read(dir.join("config.json")) {
            Ok(bytes) => serde_json::from_slice::<Self>(&bytes)
                .map_err(|_| "Invalid profile. Save a new profile.")?
                .normalize(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        let tmp = dir.join(format!("config-{}.tmp", std::process::id()));
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        fs::create_dir_all(dir)
            .and_then(|_| fs::write(&tmp, bytes))
            .and_then(|_| fs::rename(tmp, dir.join("config.json")))
            .map_err(|e| e.to_string())
    }
}

#[derive(Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VpnPhase {
    Disconnected,
    Authenticating {
        stage: String,
        interactive: bool,
    },
    Connecting,
    Connected,
    Reconnecting {
        attempt: u32,
        next_retry_secs: u64,
        reason: String,
    },
    Paused,
    Error {
        message: String,
        retryable: bool,
    },
}

impl VpnPhase {
    pub fn active(&self) -> bool {
        matches!(
            self,
            Self::Authenticating { .. }
                | Self::Connecting
                | Self::Connected
                | Self::Reconnecting { .. }
        )
    }
}

#[derive(Clone, Serialize, Default)]
pub struct TunnelTelemetry {
    pub host: String,
    pub group: String,
    pub client_ipv4: String,
    pub server_ipv4: String,
    pub mtu: u32,
    pub dns_servers: Vec<std::net::Ipv4Addr>,
    pub split_dns: Vec<String>,
    pub default_domain: Option<String>,
    pub split_include: Vec<String>,
    pub connected_since_epoch_secs: u64,
    pub session_timeout_secs: Option<u64>,
    pub sampled_ms: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub dpd_rtt_ms: Option<u64>,
    pub rx_rate_bps: Option<u64>,
    pub tx_rate_bps: Option<u64>,
    pub throughput_history: VecDeque<u64>,
    pub latency_history: VecDeque<u64>,
}

const TREND_POINTS: usize = 45;

#[derive(Clone, Copy)]
pub struct TrafficMark {
    sampled_ms: u64,
    bytes_sent: u64,
    bytes_received: u64,
}

fn per_second(bytes: u64, elapsed_ms: u64) -> u64 {
    bytes.saturating_mul(1000).saturating_add(elapsed_ms / 2) / elapsed_ms
}

fn push_trend(history: &mut VecDeque<u64>, value: u64) {
    if history.len() == TREND_POINTS {
        history.pop_front();
    }
    history.push_back(value);
}

impl TunnelTelemetry {
    pub fn sample(&mut self, sampled_ms: u64, since: Option<TrafficMark>) -> TrafficMark {
        self.sampled_ms = sampled_ms;
        if let Some(since) = since
            && let Some(elapsed_ms) = sampled_ms
                .checked_sub(since.sampled_ms)
                .filter(|&ms| ms > 0)
        {
            let rx = per_second(
                self.bytes_received.saturating_sub(since.bytes_received),
                elapsed_ms,
            );
            let tx = per_second(self.bytes_sent.saturating_sub(since.bytes_sent), elapsed_ms);
            self.rx_rate_bps = Some(rx);
            self.tx_rate_bps = Some(tx);
            push_trend(&mut self.throughput_history, rx.saturating_add(tx));
        }
        if let Some(rtt) = self.dpd_rtt_ms {
            push_trend(&mut self.latency_history, rtt);
        }
        TrafficMark {
            sampled_ms,
            bytes_sent: self.bytes_sent,
            bytes_received: self.bytes_received,
        }
    }
}

#[derive(Clone, Serialize)]
pub struct LogEntry {
    pub ts_epoch_secs: u64,
    pub tone: String,
    pub message: String,
}

#[derive(Clone, Serialize)]
pub struct VpnSnapshot {
    pub phase: VpnPhase,
    pub config: VpnConfig,
    pub has_saved_password: bool,
    pub is_elevated: bool,
    pub wintun_ready: bool,
    pub telemetry: Option<TunnelTelemetry>,
    pub banner: Option<String>,
    pub recent_events: Vec<LogEntry>,
}

pub fn epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl LogEntry {
    fn append(&self, dir: &Path) -> io::Result<()> {
        let message = &self.message;
        let summary = if message.starts_with("Gateway denied sign-in:") {
            "Gateway denied sign-in.".to_owned()
        } else if message.starts_with("SAML available on ") {
            "SAML available.".to_owned()
        } else if message.starts_with("Sign-in opened ") {
            "Sign-in opened outside the trusted origin.".to_owned()
        } else {
            message.replace(['\r', '\n'], " ")
        };
        let line = format!("{} [{}] {summary}\n", self.ts_epoch_secs, self.tone);
        fs::create_dir_all(dir)?;
        let path = dir.join("activity.log");
        if fs::metadata(&path).is_ok_and(|info| info.len() + line.len() as u64 > 256 * 1024) {
            return fs::write(path, line);
        }
        fs::File::options()
            .create(true)
            .append(true)
            .open(path)?
            .write_all(line.as_bytes())
    }
}

impl VpnSnapshot {
    pub fn log(&mut self, dir: &Path, tone: &str, message: impl Into<String>) {
        let entry = LogEntry {
            ts_epoch_secs: epoch(),
            tone: tone.into(),
            message: message.into(),
        };
        let _ = entry.append(dir);
        self.recent_events.insert(0, entry);
        self.recent_events.truncate(50);
    }
}
