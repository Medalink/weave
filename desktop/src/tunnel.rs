#![allow(
    unsafe_code,
    reason = "Load the verified Wintun library from an absolute path"
)]
use crate::{
    anyconnect::{self, AGENT, Tls},
    model::{TunnelTelemetry, epoch, valid_host},
    net_win::{self, ActiveNetworkConfig, Event, Route, SocketEvent},
};
use std::{
    io::{ErrorKind, Read, Write},
    net::Ipv4Addr,
    os::windows::{
        ffi::OsStringExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, AsRawSocket},
    },
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, FreeLibrary},
    Storage::FileSystem::{FILE_SHARE_READ, GetFinalPathNameByHandleW},
    System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
};

pub fn library(resources: Option<&Path>) -> Result<wintun::Wintun, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let resource = resources
        .or_else(|| exe.parent())
        .ok_or("Missing application path.")?;
    let candidates = [
        exe.with_file_name("wintun.dll"),
        resource.join("resources/wintun.dll"),
        resource.join("wintun.dll"),
        #[cfg(debug_assertions)]
        Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/wintun.dll"),
    ];
    let path = candidates
        .into_iter()
        .find(|p| p.exists())
        .ok_or("Wintun 0.14.1 is missing.")?;
    let file = std::fs::File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)
        .map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    (&file)
        .take(1024 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes != include_bytes!("../resources/wintun.dll") {
        return Err("Wintun differs from the signed bundled DLL.".into());
    }
    let mut path = vec![0u16; 32768];
    // SAFETY: The file pins the verified bytes through both loads. Wintun owns the second reference.
    unsafe {
        let len = GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            path.as_mut_ptr(),
            path.len() as u32,
            0,
        ) as usize;
        if len == 0 || len >= path.len() {
            return Err("Could not resolve the signed Wintun library.".into());
        }
        let module = LoadLibraryExW(
            path.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let dll = wintun::load_from_path(std::ffi::OsString::from_wide(&path[..len]));
        FreeLibrary(module);
        dll.map_err(|e| e.to_string())
    }
}

const MAX_CSTP_PAYLOAD: usize = 16384 - 8;

struct Negotiated {
    stats: TunnelTelemetry,
    prefix: u8,
    exclude: Vec<Route>,
    dpd: Option<Duration>,
    keepalive: Option<Duration>,
}

fn negotiate(
    stream: &mut Tls,
    host: &str,
    ip: std::net::IpAddr,
    group: &str,
    token: &str,
) -> Result<Negotiated, String> {
    let machine = std::env::var("COMPUTERNAME")
        .ok()
        .filter(|v| valid_host(v))
        .unwrap_or_else(|| "Windows".into());
    let request = format!(
        "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: {AGENT}\r\n\
         Cookie: webvpn={token}\r\n\
         X-CSTP-Version: 1\r\n\
         X-CSTP-Hostname: {machine}\r\n\
         X-CSTP-Protocol: Copyright (c) 2004 Cisco Systems, Inc.\r\n\
         X-CSTP-Base-MTU: 1400\r\n\
         X-CSTP-MTU: 1380\r\n\
         X-CSTP-Address-Type: IPv4\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| e.to_string())?;
    let headers = anyconnect::headers(stream)?;
    let mut settings = Negotiated {
        stats: TunnelTelemetry {
            host: host.into(),
            group: group.into(),
            server_ipv4: if ip.is_ipv4() {
                ip.to_string()
            } else {
                String::new()
            },
            mtu: 1380,
            ..Default::default()
        },
        prefix: 32,
        exclude: Vec::new(),
        dpd: Some(Duration::from_secs(30)),
        keepalive: None,
    };
    let stats = &mut settings.stats;
    for (key, value) in headers.lines().filter_map(|s| s.split_once(':')) {
        let value = value.trim();
        let seconds = || value.parse::<u32>().ok().filter(|&s| s > 0).map(u64::from);
        let values = || value.split(|c: char| c == ',' || c.is_ascii_whitespace());
        match key.to_ascii_lowercase().as_str() {
            "x-cstp-address" => {
                stats.client_ipv4 = value
                    .parse::<Ipv4Addr>()
                    .map_err(|_| "Invalid CSTP address.")?
                    .to_string()
            }
            "x-cstp-netmask" => {
                settings.prefix = match net_win::prefix(value)? {
                    0 => 32,
                    bits => bits,
                }
            }
            "x-cstp-mtu" => {
                stats.mtu = value
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (576..=65535).contains(n))
                    .ok_or("Invalid tunnel MTU.")?
                    .min(MAX_CSTP_PAYLOAD as u32)
            }
            "x-cstp-dns" => stats
                .dns_servers
                .extend(values().filter_map(|s| s.parse::<Ipv4Addr>().ok())),
            "x-cstp-split-dns" => stats
                .split_dns
                .extend(values().filter(|s| valid_host(s)).map(str::to_owned)),
            "x-cstp-default-domain" if valid_host(value) => {
                stats.default_domain = Some(value.into())
            }
            "x-cstp-split-include" | "x-cstp-split-exclude" => {
                for route in value.split(',') {
                    let route = Route::parse(route.trim())?;
                    if key.eq_ignore_ascii_case("x-cstp-split-include") {
                        stats.split_include.push(format!("{}/{}", route.0, route.1))
                    } else {
                        settings.exclude.push(route)
                    }
                }
            }
            "x-cstp-dpd" => settings.dpd = seconds().map(Duration::from_secs),
            "x-cstp-keepalive" => settings.keepalive = seconds().map(Duration::from_secs),
            "x-cstp-session-timeout" => stats.session_timeout_secs = seconds(),
            "x-cstp-content-encoding"
                if !value.eq_ignore_ascii_case("identity")
                    && !value.eq_ignore_ascii_case("none") =>
            {
                return Err("Unsupported tunnel compression.".into());
            }
            _ => {}
        }
    }
    if stats.client_ipv4.is_empty() {
        return Err("The gateway assigned no IPv4 address.".into());
    }
    if stats.split_include.is_empty() {
        stats.split_include.push("0.0.0.0/0".into())
    }
    Ok(settings)
}

struct Pump<'a> {
    stream: &'a mut Tls,
    session: Arc<wintun::Session>,
    settings: Negotiated,
    last_rx: Instant,
    last_tx: Instant,
    dpd_sent: Option<Instant>,
    frame: Vec<u8>,
}
impl Pump<'_> {
    fn send(&mut self, kind: u8, bytes: &[u8]) -> Result<(), String> {
        let [hi, lo] = u16::try_from(bytes.len())
            .map_err(|_| "CSTP frame too large.")?
            .to_be_bytes();
        self.frame.clear();
        self.frame
            .extend_from_slice(&[b'S', b'T', b'F', 1, hi, lo, kind, 0]);
        self.frame.extend_from_slice(bytes);
        self.stream
            .conn
            .writer()
            .write_all(&self.frame)
            .map_err(|e| e.to_string())?;
        self.last_tx = Instant::now();
        Ok(())
    }
    fn receive(&mut self, kind: u8, data: &[u8]) -> Result<(), String> {
        self.last_rx = Instant::now();
        match kind {
            0 => {
                if data.len() < 20 || data[0] >> 4 != 4 {
                    return Ok(());
                }
                let len = u16::from_be_bytes([data[2], data[3]]);
                if len < 20 || usize::from(len) > data.len() {
                    return Ok(());
                }
                let data = &data[..usize::from(len)];
                let mut packet = match self.session.allocate_send_packet(len) {
                    Ok(packet) => packet,
                    Err(wintun::Error::Io(e))
                        if e.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) =>
                    {
                        return Ok(());
                    }
                    Err(e) => return Err(e.to_string()),
                };
                packet.bytes_mut().copy_from_slice(data);
                self.session.send_packet(packet);
                self.settings.stats.bytes_received += data.len() as u64;
                self.settings.stats.packets_received += 1;
            }
            3 if data.len() <= MAX_CSTP_PAYLOAD => self.send(4, data)?,
            4 => {
                if let Some(sent) = self.dpd_sent.take() {
                    self.settings.stats.dpd_rtt_ms = Some(sent.elapsed().as_millis() as u64)
                }
            }
            5 | 9 => return Err("Gateway ended the session.".into()),
            _ => {}
        }
        Ok(())
    }

    fn drain_frames(&mut self, buffer: &mut Vec<u8>) -> Result<bool, String> {
        let mut scratch = [0; 16384];
        loop {
            match self.stream.conn.reader().read(&mut scratch) {
                Ok(0) => return Err("TLS connection closed.".into()),
                Ok(n) => buffer.extend_from_slice(&scratch[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.to_string()),
            }
        }
        let mut cursor = 0;
        while buffer.len() - cursor >= 8 {
            let frame = &buffer[cursor..];
            if &frame[..4] != b"STF\x01" {
                return Err("Invalid CSTP frame.".into());
            }
            let end = 8 + usize::from(u16::from_be_bytes([frame[4], frame[5]]));
            if frame.len() < end {
                break;
            }
            if frame[6] == 3 {
                self.flush()?;
                if self.stream.conn.wants_write() {
                    buffer.drain(..cursor);
                    return Ok(false);
                }
            }
            self.receive(frame[6], &frame[8..end])?;
            cursor += end;
        }
        buffer.drain(..cursor);
        Ok(true)
    }

    fn flush(&mut self) -> Result<(), String> {
        while self.stream.conn.wants_write() {
            match self.stream.conn.write_tls(&mut self.stream.sock) {
                Ok(0) => return Err("Tunnel write closed.".into()),
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(())
    }

    fn run(&mut self, stop: &Event, notify: impl Fn(&TunnelTelemetry)) -> Result<(), String> {
        let start = Instant::now();
        let socket = SocketEvent::register(self.stream.sock.as_raw_socket() as usize)?;
        let read = self
            .session
            .get_read_wait_event()
            .map_err(|e| e.to_string())?;
        let mut buffer = Vec::with_capacity(32768);
        let mut report = start;
        let mut reported = None;
        let mut probe_due = start;
        self.stream.conn.set_buffer_limit(Some(512 * 1024));
        while !stop.stopped() {
            self.flush()?;
            let mut ready = self.drain_frames(&mut buffer)?;
            for _ in 0..32 {
                if !ready {
                    break;
                }
                match self.stream.conn.read_tls(&mut self.stream.sock) {
                    Ok(0) => return Err("Gateway closed the connection.".into()),
                    Ok(_) => {
                        self.stream
                            .conn
                            .process_new_packets()
                            .map_err(|e| e.to_string())?;
                        ready = self.drain_frames(&mut buffer)?;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.to_string()),
                }
            }
            self.flush()?;
            let mut more = false;
            if ready && !self.stream.conn.wants_write() {
                for n in 0..64 {
                    let Some(packet) = self.session.try_receive().map_err(|e| e.to_string())?
                    else {
                        break;
                    };
                    let bytes = packet.bytes();
                    if bytes.len() <= MAX_CSTP_PAYLOAD && bytes.first().is_some_and(|b| b >> 4 == 4)
                    {
                        self.send(0, bytes)?;
                        self.settings.stats.bytes_sent += bytes.len() as u64;
                        self.settings.stats.packets_sent += 1;
                        self.flush()?;
                        if self.stream.conn.wants_write() {
                            break;
                        }
                    }
                    more = n == 63;
                }
            }
            let now = Instant::now();
            if let Some(timeout) = self.settings.stats.session_timeout_secs
                && start.elapsed().as_secs() >= timeout.saturating_sub(10).max(1)
            {
                return Err("Renewing the expiring VPN session.".into());
            }
            if let Some(interval) = self.settings.dpd {
                if self.last_rx.elapsed() >= interval * 3 {
                    return Err("Gateway stopped responding.".into());
                }
                if !self.stream.conn.wants_write() && now >= probe_due {
                    self.send(3, &[])?;
                    self.dpd_sent = Some(now);
                    let probe_every = interval.min(Duration::from_secs(10));
                    probe_due = now + probe_every;
                }
            }
            self.flush()?;
            if !self.stream.conn.wants_write()
                && self
                    .settings
                    .keepalive
                    .is_some_and(|d| self.last_tx.elapsed() >= d)
            {
                self.send(7, &[])?
            }
            self.flush()?;
            if now >= report {
                let sampled_ms = start.elapsed().as_millis() as u64;
                reported = Some(self.settings.stats.sample(sampled_ms, reported));
                notify(&self.settings.stats);
                report = now + Duration::from_secs(1);
            }
            let blocked = self.stream.conn.wants_write();
            if (more || !ready) && !blocked {
                continue;
            }
            let mut deadline = report;
            if !blocked && self.settings.dpd.is_some() {
                deadline = deadline.min(probe_due)
            }
            if !blocked && let Some(d) = self.settings.keepalive {
                deadline = deadline.min(self.last_tx + d)
            }
            socket.wait(
                stop,
                (!blocked).then_some(read),
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis() as u32
                    + 1,
            )?;
        }
        self.send(5, &[0])?;
        self.stream.conn.send_close_notify();
        self.flush()
    }
}

pub fn run(
    resources: &Path,
    host: &str,
    ip: std::net::IpAddr,
    group: &str,
    token: &str,
    stop: &Event,
    notify: impl Fn(&TunnelTelemetry),
) -> Result<(), String> {
    let mut stream = anyconnect::tls(ip, host)?;
    let mut settings = negotiate(&mut stream, host, ip, group, token)?;
    if stop.stopped() {
        return Ok(());
    }
    let dll = library(Some(resources))?;
    let adapter = wintun::Adapter::open(&dll, "Weave")
        .or_else(|_| wintun::Adapter::create(&dll, "Weave", "Weave", None))
        .map_err(|e| e.to_string())?;
    let session = Arc::new(adapter.start_session(0x400000).map_err(|e| e.to_string())?);
    let network = ActiveNetworkConfig::apply(
        adapter.get_adapter_index().map_err(|e| e.to_string())?,
        ip,
        &settings.stats,
        settings.prefix,
        &settings.exclude,
    )?;
    settings.stats.connected_since_epoch_secs = epoch();
    let now = Instant::now();
    let result = Pump {
        stream: &mut stream,
        session: session.clone(),
        settings,
        last_rx: now,
        last_tx: now,
        dpd_sent: None,
        frame: Vec::new(),
    }
    .run(stop, notify);
    drop(network);
    let _ = session.shutdown();
    result
}
