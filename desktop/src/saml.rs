use crate::{anyconnect::SsoInitChallenge, credentials, model::VpnConfig, net_win::Event};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{
    AppHandle, Manager, Url, WebviewUrl, WebviewWindow, WebviewWindowBuilder,
    webview::{NewWindowResponse, PageLoadEvent},
};

pub const CANCELLED: &str = "Sign-in cancelled.";
pub const DENIED: &str = "Sign-in failed. Check your account before reconnecting.";

struct LoginWindow(WebviewWindow);
impl Drop for LoginWindow {
    fn drop(&mut self) {
        let _ = self.0.destroy();
    }
}

fn profile(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|dir| dir.join("saml-profile"))
        .map_err(|e| e.to_string())
}

fn window(app: &AppHandle, loaded: Arc<AtomicU64>, origin: String) -> Result<LoginWindow, String> {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let blank = Url::parse("about:blank").map_err(|e| e.to_string())?;
    let webview = WebviewWindowBuilder::new(app, format!("saml-{id}"), WebviewUrl::External(blank))
        .title("Weave sign-in")
        .inner_size(510., 690.)
        .data_directory(profile(app)?)
        .on_page_load(move |_, page| {
            if matches!(page.event(), PageLoadEvent::Finished)
                && page.url().origin().ascii_serialization() == origin
            {
                loaded.fetch_add(1, Ordering::Release);
            }
        })
        .visible(false)
        .focused(false)
        .disable_drag_drop_handler()
        .on_navigation(|url| url.scheme() == "https" || url.as_str() == "about:blank")
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .initialization_script(include_str!("login.js"))
        .build()
        .map_err(|_| "Could not open the sign-in window.")?;
    Ok(LoginWindow(webview))
}

pub fn clear(app: &AppHandle) -> Result<(), String> {
    if app
        .webview_windows()
        .keys()
        .any(|label| label.starts_with("saml-"))
    {
        return Err("Close the sign-in window before clearing sign-in data.".into());
    }
    let path = profile(app)?;
    for attempt in 0..20 {
        match std::fs::remove_dir_all(&path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) if attempt < 19 => thread::sleep(Duration::from_millis(100)),
            Err(_) => break,
        }
    }
    Err("Could not clear the sign-in profile. Try again.".into())
}

pub fn authenticate(
    app: &AppHandle,
    config: &VpnConfig,
    challenge: &SsoInitChallenge,
    stop: &Event,
    interactive: impl FnOnce(),
    notice: impl FnOnce(String),
) -> Result<String, String> {
    let loaded = Arc::new(AtomicU64::new(0));
    let login = window(app, loaded.clone(), config.login_origin.clone())?;
    let view = &login.0;
    let cookies = || {
        view.cookies_for_url(challenge.callback.clone())
            .map_err(|_| "Could not read the gateway response.")
    };
    let matches = |name: &str| name == challenge.token_cookie || name == challenge.error_cookie;
    for cookie in cookies()? {
        if matches(cookie.name()) {
            view.delete_cookie(cookie)
                .map_err(|_| "Could not clear the previous gateway response.")?
        }
    }
    view.navigate(challenge.login.clone())
        .map_err(|_| "Could not start VPN sign-in.")?;
    let start = Instant::now();
    let mut show = Some(interactive);
    let mut filled = 0;
    let mut mismatch = Some(notice);
    loop {
        if stop.stopped() || app.get_webview_window(view.label()).is_none() {
            return Err(CANCELLED.into());
        }
        let current = view.url().map_err(|_| CANCELLED)?;
        if current.origin() == challenge.callback.origin()
            && current.path() == challenge.callback.path()
        {
            let mut token = None;
            for cookie in cookies()? {
                if !matches(cookie.name()) {
                    continue;
                }
                let error = cookie.name() == challenge.error_cookie;
                let value = cookie.value().to_owned();
                view.delete_cookie(cookie)
                    .map_err(|_| "Could not consume the gateway response.")?;
                if error && !value.is_empty() {
                    return Err(DENIED.into());
                }
                if !error && !value.is_empty() {
                    token = Some(value)
                }
            }
            if let Some(token) = token {
                return Ok(token);
            }
        }
        if config.auto_fill_saml && current.scheme() == "https" {
            let origin = current.origin().ascii_serialization();
            if origin == config.login_origin {
                let generation = loaded.load(Ordering::Acquire);
                if generation != filled {
                    filled = generation;
                    if let Some(password) = credentials::load_password(config)? {
                        let origin = serde_json::json!(origin);
                        let user = serde_json::json!(config.username);
                        let secret = serde_json::json!(password);
                        view.eval(format!("if (window === top && location.origin === {origin}) window.fillVpnLogin?.({user},{secret})")).map_err(|_|"Could not fill sign-in.")?;
                    }
                }
            } else if current.origin() != challenge.callback.origin()
                && let Some(report) = mismatch.take()
            {
                report(format!(
                    "Sign-in opened {origin}; set Trusted sign-in origin to enable auto-fill."
                ));
            }
        }
        if start.elapsed() >= Duration::from_secs(config.silent_saml_timeout_secs)
            && let Some(report) = show.take()
        {
            view.show().map_err(|_| CANCELLED)?;
            let _ = view.set_focus();
            report();
        }
        if start.elapsed() > Duration::from_secs(300) {
            return Err("Sign-in timed out.".into());
        }
        thread::sleep(Duration::from_millis(250));
    }
}
