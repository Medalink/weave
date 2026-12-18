use crate::{model::valid_host, net_win::Event};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};
use std::{
    io::{Read, Write},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tauri::Url;

pub type Tls = StreamOwned<ClientConnection, TcpStream>;
pub const AGENT: &str = "AnyConnect Windows 5.1.20.333";
pub struct SsoInitChallenge {
    pub ip: IpAddr,
    pub login: Url,
    pub callback: Url,
    pub token_cookie: String,
    pub error_cookie: String,
    pub opaque: String,
    pub group: String,
    pub groups: Vec<String>,
}
pub struct SessionAuth {
    pub token: String,
    pub banner: Option<String>,
}

pub fn tls(ip: IpAddr, host: &str) -> Result<Tls, String> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    #[expect(
        deprecated,
        reason = "The approved ring provider supports this gateway's TLS versions"
    )]
    let config = CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            Ok(Arc::new(
                ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(roots)
                .with_no_client_auth(),
            ))
        })
        .clone()?;
    let name = ServerName::try_from(host.to_owned()).map_err(|_| "Invalid TLS hostname.")?;
    let conn = ClientConnection::new(config, name).map_err(|e| e.to_string())?;
    let socket = TcpStream::connect_timeout(&(ip, 443).into(), Duration::from_secs(6))
        .map_err(|e| e.to_string())?;
    let timeout = Some(Duration::from_secs(12));
    socket
        .set_read_timeout(timeout)
        .and_then(|_| socket.set_write_timeout(timeout))
        .and_then(|_| socket.set_nodelay(true))
        .map_err(|e| e.to_string())?;
    Ok(StreamOwned::new(conn, socket))
}

fn until(stream: &mut Tls, delimiter: &[u8], limit: usize) -> Result<String, String> {
    let mut out = Vec::new();
    while out.len() < limit {
        let mut byte = [0];
        stream.read_exact(&mut byte).map_err(|e| e.to_string())?;
        out.push(byte[0]);
        if out.ends_with(delimiter) {
            return String::from_utf8(out).map_err(|_| "Invalid gateway headers.".into());
        }
    }
    Err("Gateway response too large.".into())
}

fn gateway_reason(value: &str) -> Option<String> {
    let reason: String = value
        .trim()
        .chars()
        .filter(|c| matches!(c, ' '..='~'))
        .take(120)
        .collect();
    let reason = reason.trim();
    (!reason.is_empty()).then(|| reason.to_owned())
}

pub fn headers(stream: &mut Tls) -> Result<String, String> {
    let raw = until(stream, b"\r\n\r\n", 65536)?;
    match raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
    {
        Some(200) => Ok(raw),
        Some(status) => {
            let reason = raw
                .lines()
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .filter(|(name, _)| name.trim().eq_ignore_ascii_case("x-reason"))
                .find_map(|(_, value)| gateway_reason(value));
            Err(match reason {
                Some(reason) => format!("Gateway rejected the request (HTTP {status}: {reason})."),
                None => format!("Gateway rejected the request (HTTP {status})."),
            })
        }
        None => Err("Invalid HTTP response.".into()),
    }
}

fn post(ip: IpAddr, host: &str, kind: &str, content: &str) -> Result<String, String> {
    let mut stream = tls(ip, host)?;
    let body = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="{kind}" aggregate-auth-version="2"><version who="vpn">5.1.20.333</version><device-id>win</device-id>{content}</config-auth>"#
    );
    let request = format!(
        "POST / HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: {AGENT}\r\n\
         X-Transcend-Version: 1\r\n\
         X-Aggregate-Auth: 1\r\n\
         X-AnyConnect-Platform: win\r\n\
         Content-Type: application/xml\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| e.to_string())?;
    let header = headers(&mut stream)?.to_ascii_lowercase();
    let mut body = Vec::new();
    const MAX: usize = 1024 * 1024;
    if header
        .lines()
        .filter_map(|line| line.split_once(':'))
        .any(|(name, value)| {
            name.trim() == "transfer-encoding"
                && value.split(',').any(|token| token.trim() == "chunked")
        })
    {
        loop {
            let line = until(&mut stream, b"\r\n", 128)?;
            let size = usize::from_str_radix(line.split(';').next().unwrap_or_default().trim(), 16)
                .map_err(|_| "Invalid chunk size.")?;
            if size == 0 {
                break;
            }
            if size > MAX - body.len() {
                return Err("Gateway response too large.".into());
            }
            let start = body.len();
            body.resize(start + size, 0);
            stream
                .read_exact(&mut body[start..])
                .map_err(|e| e.to_string())?;
            until(&mut stream, b"\r\n", 2)?;
        }
    } else if let Some(length) = header
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
    {
        let n = length
            .trim()
            .parse::<usize>()
            .map_err(|_| "Invalid response length.")?;
        if n > MAX {
            return Err("Gateway response too large.".into());
        }
        body.resize(n, 0);
        stream.read_exact(&mut body).map_err(|e| e.to_string())?;
    } else {
        if let Err(e) = stream.take((MAX + 1) as u64).read_to_end(&mut body)
            && (e.kind() != std::io::ErrorKind::UnexpectedEof || body.is_empty())
        {
            return Err(e.to_string());
        }
        if body.len() > MAX {
            return Err("Gateway response too large.".into());
        }
    }
    String::from_utf8(body).map_err(|_| "Gateway response is not UTF-8.".into())
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn entity(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "amp" => Some('&'),
        _ => {
            let number = name.strip_prefix('#')?;
            let (digits, radix) = match number.strip_prefix(['x', 'X']) {
                Some(hex) => (hex, 16),
                None => (number, 10),
            };
            if digits.starts_with('+') {
                return None;
            }
            let code = u32::from_str_radix(digits, radix).ok()?;
            char::from_u32(code).filter(|&c| c != char::MIN)
        }
    }
}
fn decode(s: &str) -> String {
    if let Some(raw) = s
        .trim()
        .strip_prefix("<![CDATA[")
        .and_then(|v| v.strip_suffix("]]>"))
    {
        return raw.into();
    }
    let mut parts = s.split('&');
    let mut decoded = String::with_capacity(s.len());
    decoded.push_str(parts.next().unwrap_or_default());
    for part in parts {
        if let Some((name, rest)) = part.split_once(';')
            && let Some(c) = entity(name)
        {
            decoded.push(c);
            decoded.push_str(rest);
        } else {
            decoded.push('&');
            decoded.push_str(part);
        }
    }
    decoded
}
fn element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let start = xml
        .match_indices(&format!("<{tag}"))
        .find(|(at, s)| xml[at + s.len()..].starts_with(['>', ' ', '\t', '\n', '\r']))?
        .0;
    let end = format!("</{tag}>");
    Some(&xml[start..start + xml[start..].find(&end)? + end.len()])
}
fn field(xml: &str, tag: &str) -> Option<String> {
    let content = element(xml, tag)?.split_once('>')?.1.rsplit_once('<')?.0;
    let decoded = decode(content);
    let text = decoded.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

pub fn challenge(ip: IpAddr, host: &str, group: &str) -> Result<SsoInitChallenge, String> {
    if !valid_host(host) {
        return Err("Invalid gateway hostname.".into());
    }
    let choice = if group.is_empty() {
        String::new()
    } else {
        format!("<group-select>{}</group-select>", escape(group))
    };
    let xml = post(
        ip,
        host,
        "init",
        &format!(
            "<group-access>https://{host}/</group-access>{choice}<capabilities><auth-method>single-sign-on-v2</auth-method></capabilities>"
        ),
    )?;
    let parse_url = |tag: &str| {
        field(&xml, tag)
            .and_then(|s| Url::parse(&s).ok())
            .filter(|url| {
                url.scheme() == "https" && url.username().is_empty() && url.password().is_none()
            })
            .ok_or_else(|| format!("Gateway did not provide a secure {tag} URL."))
    };
    let callback = parse_url("sso-v2-login-final")?;
    if !callback
        .host_str()
        .is_some_and(|name| name.eq_ignore_ascii_case(host))
        || callback.port().is_some()
    {
        return Err("The sign-in callback must belong to the VPN gateway.".into());
    }
    let mut selected = None;
    let mut groups = Vec::new();
    for option in xml.split("<option").skip(1) {
        if option.starts_with(['>', ' ', '\t', '\r', '\n'])
            && let Some((attrs, body)) = option.split_once('>')
            && let Some((label, _)) = body.split_once("</option>")
        {
            let name = decode(label.trim());
            if attrs
                .split_ascii_whitespace()
                .filter_map(|attr| attr.strip_prefix("selected="))
                .any(|value| matches!(value.trim_matches(['\'', '"']), "true" | "selected" | "1"))
            {
                selected = Some(name.clone())
            }
            groups.push(name);
        }
    }
    Ok(SsoInitChallenge {
        ip,
        login: parse_url("sso-v2-login")?,
        callback,
        token_cookie: field(&xml, "sso-v2-token-cookie-name")
            .unwrap_or_else(|| "acSamlv2Token".into()),
        error_cookie: field(&xml, "sso-v2-error-cookie-name")
            .unwrap_or_else(|| "acSamlv2Error".into()),
        opaque: element(&xml, "opaque")
            .ok_or("Missing authentication challenge.")?
            .into(),
        group: selected
            .or_else(|| field(&xml, "group-alias"))
            .or_else(|| field(&xml, "tunnel-group"))
            .unwrap_or_default(),
        groups,
    })
}

pub fn probe_sso_init(
    host: &str,
    group: &str,
    prefer_ipv4: bool,
    stop: Option<&Event>,
) -> Result<SsoInitChallenge, String> {
    if !valid_host(host) {
        return Err("Invalid gateway hostname.".into());
    }
    let mut addresses = (host, 443)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .collect::<Vec<_>>();
    if prefer_ipv4 {
        addresses.sort_by_key(|ip| ip.is_ipv6())
    }
    let mut error = "No gateway address found.".to_owned();
    for addr in addresses {
        if stop.is_some_and(Event::stopped) {
            return Err("Gateway check cancelled.".into());
        }
        let ip = addr.ip();
        match challenge(ip, host, group) {
            Ok(init) if group.is_empty() || init.group == group => return Ok(init),
            Ok(_) => error = format!("{ip}: The gateway did not select the requested group."),
            Err(e) => error = format!("{ip}: {e}"),
        }
    }
    Err(error)
}

pub fn complete_sso_auth(
    init: &SsoInitChallenge,
    host: &str,
    sso_token: &str,
) -> Result<SessionAuth, String> {
    let xml = post(
        init.ip,
        host,
        "auth-reply",
        &format!(
            "<session-token/><session-id/>{}<auth><sso-token>{}</sso-token></auth>",
            init.opaque,
            escape(sso_token)
        ),
    )?;
    let token = field(&xml, "session-token")
        .filter(|s| s.bytes().all(|c| c.is_ascii_graphic() && c != b';'))
        .ok_or_else(|| match field(&xml, "error") {
            Some(error) => match gateway_reason(&error) {
                Some(reason) => format!("Gateway denied sign-in: {reason}"),
                None => "Gateway denied sign-in.".into(),
            },
            None => "Gateway issued no session.".into(),
        })?;
    Ok(SessionAuth {
        token,
        banner: field(&xml, "banner"),
    })
}

pub fn logout_session(ip: IpAddr, host: &str, token: &str) {
    if let Ok(mut stream) = tls(ip, host) {
        let request = format!(
            "GET /+webvpn+/webvpn_logout.html HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {AGENT}\r\nCookie: webvpn={token}\r\nConnection: close\r\n\r\n"
        );
        let _ = stream
            .write_all(request.as_bytes())
            .and_then(|_| stream.flush());
    }
}
