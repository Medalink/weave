use crate::{
    model::{VpnPhase, VpnSnapshot, epoch},
    supervisor::{Control, SupervisorCmd},
};
use tauri::{
    App, AppHandle, Manager, Wry,
    image::Image,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
struct Items {
    color: std::sync::Mutex<[u8; 4]>,
    auto: CheckMenuItem<Wry>,
    connect: MenuItem<Wry>,
    disconnect: MenuItem<Wry>,
}
fn toggle(app: &AppHandle) {
    if let Some(view) = app.get_webview_window("main") {
        if view.is_visible().unwrap_or_default() && !view.is_minimized().unwrap_or_default() {
            let _ = view.hide();
        } else {
            let _ = view.unminimize();
            let _ = view.show();
            let _ = view.set_focus();
        }
    }
}
fn color(phase: &VpnPhase) -> [u8; 4] {
    match phase {
        VpnPhase::Connected => [64, 194, 122, 255],
        VpnPhase::Disconnected | VpnPhase::Paused => [151, 157, 166, 255],
        VpnPhase::Error { .. } => [238, 83, 83, 255],
        _ => [242, 178, 65, 255],
    }
}
fn icon(color: [u8; 4]) -> Image<'static> {
    let mut pixels = vec![0; 32 * 32 * 4];
    for y in 3..29 {
        for x in 3..29 {
            let start = (y * 32 + x) * 4;
            let cutout = (10..22).contains(&x) && (10..22).contains(&y);
            if !cutout || (x >= 16 && y >= 16) {
                pixels[start..start + 4].copy_from_slice(&color)
            }
        }
    }
    Image::new_owned(pixels, 32, 32)
}
pub fn build(app: &App) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "Show / Hide", true, None::<&str>)?;
    let connect = MenuItem::with_id(app, "connect", "Connect", true, None::<&str>)?;
    let disconnect = MenuItem::with_id(app, "disconnect", "Disconnect", false, None::<&str>)?;
    let auto = CheckMenuItem::with_id(app, "auto", "Auto-reconnect", true, true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[&show, &connect, &disconnect, &auto, &separator, &quit],
    )?;
    let initial = color(&VpnPhase::Disconnected);
    app.manage(Items {
        color: std::sync::Mutex::new(initial),
        auto,
        connect,
        disconnect,
    });
    TrayIconBuilder::with_id("vpn")
        .icon(icon(initial))
        .tooltip("Weave")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| {
            let cmd = match event.id.as_ref() {
                "show" => return toggle(app),
                "connect" => SupervisorCmd::Connect,
                "disconnect" => SupervisorCmd::Disconnect,
                "auto" => SupervisorCmd::SetAutoReconnect {
                    enabled: app.state::<Items>().auto.is_checked().unwrap_or_default(),
                },
                "quit" => SupervisorCmd::Shutdown,
                _ => return,
            };
            let _ = app.state::<Control>().send(cmd);
        })
        .on_tray_icon_event(|tray, event| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) {
                toggle(tray.app_handle())
            }
        })
        .build(app)?;
    Ok(())
}

pub fn refresh(app: &AppHandle, state: &VpnSnapshot) {
    let Some(tray) = app.tray_by_id("vpn") else {
        return;
    };
    let items = app.state::<Items>();
    let _ = items.auto.set_checked(state.config.auto_reconnect);
    let _ = items
        .connect
        .set_enabled(!state.phase.active() && !matches!(state.phase, VpnPhase::Paused));
    let _ = items.disconnect.set_enabled(state.phase.active());
    let current = color(&state.phase);
    if let Ok(mut previous) = items.color.lock()
        && *previous != current
        && tray.set_icon(Some(icon(current))).is_ok()
    {
        *previous = current;
    }
    let status = match state.phase {
        VpnPhase::Connected => "Connected",
        VpnPhase::Connecting => "Connecting",
        VpnPhase::Authenticating { .. } => "Signing in",
        VpnPhase::Reconnecting { .. } => "Reconnecting",
        VpnPhase::Error { .. } => "Error",
        VpnPhase::Paused => "Disconnecting",
        VpnPhase::Disconnected => "Disconnected",
    };
    let mut text = format!("Weave · {status}");
    if !state.config.host.is_empty() {
        text.push_str(" · ");
        text.push_str(&state.config.host);
    }
    if let Some(stats) = &state.telemetry {
        use std::fmt::Write;
        let _ = write!(
            text,
            " · {} KiB sent · {} KiB received",
            stats.bytes_sent / 1024,
            stats.bytes_received / 1024
        );
        if let Some(limit) = stats.session_timeout_secs {
            let left =
                limit.saturating_sub(epoch().saturating_sub(stats.connected_since_epoch_secs));
            let _ = write!(text, " · {}m left", left / 60);
        }
    }
    let _ = tray.set_tooltip(Some(text.chars().take(126).collect::<String>()));
}
