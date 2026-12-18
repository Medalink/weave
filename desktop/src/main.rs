#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![deny(unsafe_code)]

mod anyconnect;
mod credentials;
mod model;
mod net_win;
mod saml;
mod supervisor;
mod tray;
mod tunnel;

mod runtime_stats;
mod window_frame;

use std::sync::Mutex;

use fleet_updater::{FeedLayout, Track, UpdaterConfig};
use tauri::{AppHandle, Manager};
use tauri_plugin_updater::Update;

const UPDATE_BASE: &str = "WEAVE_UPDATE_BASE";
type Offer = Mutex<Option<Update>>;

#[tauri::command]
async fn check_update(app: AppHandle) -> Result<Option<(String, String)>, String> {
    let current = fleet_updater::version(&app);
    if !fleet_updater::enabled(&current, UPDATE_BASE) || !fleet_updater::is_active(app.config()) {
        return Err("Updates are off for this development build.".into());
    }
    if fleet_updater::pubkey(app.config()).is_none_or(|key| key.trim().is_empty()) {
        return Err("Configure the app’s public update key.".into());
    }
    let feed = app
        .config()
        .plugins
        .0
        .get("fleet-updater")
        .ok_or("Configure the app’s update feed.")?;
    let feed_base = feed["feedBase"].as_str().unwrap_or_default();
    if !feed_base.starts_with("https://") && fleet_updater::override_base(UPDATE_BASE).is_none() {
        return Err("Configure the app’s HTTPS update feed.".into());
    }
    let layout = match feed["layout"].as_str() {
        Some("directory") => FeedLayout::Directory,
        Some("github") => FeedLayout::GithubReleases {
            beta_channel: "beta-channel".into(),
        },
        _ => return Err("Choose the directory or github update layout.".into()),
    };
    let config = UpdaterConfig {
        base_env: UPDATE_BASE,
        feed_base: feed_base.to_owned(),
        layout,
        notes_drop_prefixes: &["Install:", "App commit:"],
    };
    let track = Track::resolve(None, &current);
    let found = fleet_updater::check(&app, &config, track, &current).await?;
    let offer = found
        .update
        .as_ref()
        .map(|update| (update.version.clone(), found.notes));
    *app.state::<Offer>().lock().map_err(|e| e.to_string())? = found.update;
    if found.version.is_none() {
        return Err("No update feed is available yet.".into());
    }
    if found.support.is_refused() && offer.is_none() {
        return Err("This build requires an update, but no newer version is available.".into());
    }
    Ok(offer)
}

#[tauri::command]
async fn install_update(app: AppHandle, version: String) -> Result<(), String> {
    let update = app
        .state::<Offer>()
        .lock()
        .map_err(|e| e.to_string())?
        .take_if(|update| update.version == version)
        .ok_or("Check for updates again before installing.")?;
    let bytes = update
        .download(|_, _| {}, || {})
        .await
        .map_err(|e| e.to_string())?;
    let control = app.state::<supervisor::Control>().inner().clone();
    tauri::async_runtime::spawn_blocking(move || control.prepare_update())
        .await
        .map_err(|e| e.to_string())??;
    window_frame::save_now(&app);
    if let Err(error) = update.install(bytes) {
        app.state::<supervisor::Control>().cancel_update();
        return Err(error.to_string());
    }
    app.restart();
}

#[tauri::command]
async fn vpn(
    window: tauri::WebviewWindow,
    control: tauri::State<'_, supervisor::Control>,
    cmd: supervisor::SupervisorCmd,
) -> Result<String, String> {
    if window.label() != "main" {
        return Err("Only the main window controls the VPN.".into());
    }
    let control = control.inner().clone();
    tauri::async_runtime::spawn_blocking(move || control.request(cmd))
        .await
        .map_err(|e| e.to_string())?
}

fn cli(flag: &str) -> Result<serde_json::Value, String> {
    match flag {
        "--probe" => {
            let host = std::env::args()
                .nth(2)
                .ok_or("Supply a gateway hostname.")?
                .to_ascii_lowercase();
            let init = match std::env::args().nth(3) {
                Some(ip) => anyconnect::challenge(
                    ip.parse().map_err(|_| "Expected an IP address.")?,
                    &host,
                    "",
                )?,
                None => anyconnect::probe_sso_init(&host, "", true, None)?,
            };
            Ok(
                serde_json::json!({"host":host,"server_ip":init.ip,"auth":"single-sign-on-v2","group":init.group,"groups":init.groups,"login_origin":init.login.origin().ascii_serialization(),"callback_origin":init.callback.origin().ascii_serialization()}),
            )
        }
        "--verify-wintun" => {
            let dll = tunnel::library(None)?;
            Ok(
                serde_json::json!({"wintun_dll":"0.14.1","running_driver":wintun::get_running_driver_version(&dll).ok().map(|v|v.to_string())}),
            )
        }
        "--verify-vault" => {
            credentials::verify()?;
            Ok(serde_json::json!({"vault":"round trip and deletion verified"}))
        }
        _ => Err("Expected --probe, --verify-vault or --verify-wintun.".into()),
    }
}

fn main() -> tauri::Result<()> {
    let arg = std::env::args().nth(1);
    if let Some(flag) = arg
        .as_deref()
        .filter(|f| !matches!(*f, "--hidden" | "--handoff"))
    {
        use std::io::Write;
        let (result, code) = match cli(flag) {
            Ok(value) => (value, 0),
            Err(message) => (serde_json::json!({"error":message}), 1),
        };
        let _ = writeln!(std::io::stdout().lock(), "{result}");
        std::process::exit(code);
    }
    let Some(_instance) = net_win::instance(arg.as_deref() == Some("--handoff"))? else {
        return Ok(());
    };
    let context = tauri::generate_context!();
    let mut builder = tauri::Builder::default();
    if fleet_updater::is_active(context.config()) {
        builder = builder.plugin(tauri_plugin_updater::Builder::new().build());
    }
    builder
        .manage(Offer::default())
        .manage(runtime_stats::RuntimeMeter::for_current_process())
        .setup(|app| {
            tray::build(app)?;
            app.manage(supervisor::start(app.handle())?);
            window_frame::setup(app);
            Ok(())
        })
        .on_window_event(|window, event| {
            window_frame::on_window_event(window, event);
            if window.label() == "main"
                && let tauri::WindowEvent::CloseRequested { api, .. } = event
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            vpn,
            check_update,
            install_update,
            runtime_stats::runtime_stats
        ])
        .run(context)
}
