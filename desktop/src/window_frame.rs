use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};
use tauri::{
    AppHandle, Manager, Monitor, PhysicalPosition, PhysicalSize, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder, Window, WindowEvent, webview::PageLoadEvent, window::Color,
};

const MAIN: &str = "main";
const WRITE_INTERVAL: Duration = Duration::from_millis(400);
const REVEAL_FALLBACK: Duration = Duration::from_millis(500);
const BUILD_RETRIES: u32 = 5;
const BUILD_RETRY_DELAY: Duration = Duration::from_millis(200);
const INK_950: Color = Color(0x0a, 0x0a, 0x0b, 0xff);
const LEAN_SOFTWARE_BROWSER_ARGS: &str = concat!(
    "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection",
    " --disable-gpu --in-process-gpu --renderer-process-limit=1",
    " --js-flags=--optimize-for-size --disable-extensions --disable-background-networking",
    " --disable-sync --disable-component-update --disable-default-apps",
    " --disable-domain-reliability --disable-client-side-phishing-detection --no-pings",
);

static BUILDING_MAIN: AtomicBool = AtomicBool::new(false);
static MAIN_LIFECYCLE: Mutex<MainLifecycle> = Mutex::new(MainLifecycle::CLOSED);

struct Building;

impl Building {
    fn start() -> Option<Self> {
        if BUILDING_MAIN.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(Self)
        }
    }
}

impl Drop for Building {
    fn drop(&mut self) {
        BUILDING_MAIN.store(false, Ordering::Release);
    }
}

enum Milestone {
    Placed { maximize: bool },
    Loaded,
    TimedOut,
}

struct MainLifecycle {
    generation: u64,
    placed: bool,
    loaded: bool,
    revealed: bool,
    pending_maximize: bool,
    profile_dirty: bool,
}

impl MainLifecycle {
    const CLOSED: Self = Self {
        generation: 0,
        placed: false,
        loaded: false,
        revealed: false,
        pending_maximize: false,
        profile_dirty: false,
    };

    fn lock() -> MutexGuard<'static, Self> {
        MAIN_LIFECYCLE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn restart(&mut self) -> u64 {
        *self = Self {
            generation: self.generation.wrapping_add(1),
            ..Self::CLOSED
        };
        self.generation
    }

    fn advance(&mut self, generation: u64, milestone: Milestone) -> Option<bool> {
        if generation != self.generation || self.revealed {
            return None;
        }
        match milestone {
            Milestone::Placed { maximize } => {
                self.placed = true;
                self.pending_maximize = maximize;
            }
            Milestone::Loaded | Milestone::TimedOut => self.loaded = true,
        }
        self.revealed = self.placed && self.loaded;
        self.revealed.then_some(self.pending_maximize)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Rect {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

impl Rect {
    fn parse(value: &Value) -> Option<Self> {
        Some(Self {
            x: value["x"].as_i64()?.try_into().ok()?,
            y: value["y"].as_i64()?.try_into().ok()?,
            width: value["width"].as_u64()?.try_into().ok()?,
            height: value["height"].as_u64()?.try_into().ok()?,
        })
    }

    fn json(self) -> Value {
        json!({ "x": self.x, "y": self.y, "width": self.width, "height": self.height })
    }

    fn overlap(self, area: &MonitorHint) -> i64 {
        let right = (i64::from(self.x) + i64::from(self.width))
            .min(i64::from(area.x) + i64::from(area.width));
        let bottom = (i64::from(self.y) + i64::from(self.height))
            .min(i64::from(area.y) + i64::from(area.height));
        let width = (right - i64::from(self.x.max(area.x))).max(0);
        let height = (bottom - i64::from(self.y.max(area.y))).max(0);
        width.saturating_mul(height)
    }

    fn fit(mut self, area: &MonitorHint, center: bool) -> Self {
        self.width = self.width.clamp(460.min(area.width), area.width);
        self.height = self.height.clamp(420.min(area.height), area.height);
        let dx = area.width - self.width;
        let dy = area.height - self.height;
        if center {
            self.x = area.x.saturating_add_unsigned(dx / 2);
            self.y = area.y.saturating_add_unsigned(dy / 2);
        } else {
            self.x = self.x.clamp(area.x, area.x.saturating_add_unsigned(dx));
            self.y = self.y.clamp(area.y, area.y.saturating_add_unsigned(dy));
        }
        self
    }
}

#[derive(Clone, PartialEq, Eq)]
struct MonitorHint {
    name: Option<String>,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

impl MonitorHint {
    fn parse(value: &Value) -> Option<Self> {
        let area = Rect::parse(value)?;
        Some(Self {
            name: value["name"].as_str().map(str::to_owned),
            x: area.x,
            y: area.y,
            width: area.width,
            height: area.height,
        })
    }

    fn json(&self) -> Value {
        json!({
            "name": self.name, "x": self.x, "y": self.y,
            "width": self.width, "height": self.height
        })
    }
}

impl From<&Monitor> for MonitorHint {
    fn from(monitor: &Monitor) -> Self {
        let area = monitor.work_area();
        Self {
            name: monitor.name().cloned(),
            x: area.position.x,
            y: area.position.y,
            width: area.size.width,
            height: area.size.height,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct WindowFrame {
    rect: Rect,
    maximized: bool,
    monitor: Option<MonitorHint>,
}

impl WindowFrame {
    fn load(path: &Path) -> Option<Self> {
        let value: Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
        Some(Self {
            rect: Rect::parse(&value["rect"])?,
            maximized: value["maximized"].as_bool()?,
            monitor: MonitorHint::parse(&value["monitor"]),
        })
    }

    fn write(&self, path: &Path) -> std::io::Result<()> {
        let data = json!({
            "rect": self.rect.json(),
            "maximized": self.maximized,
            "monitor": self.monitor.as_ref().map(MonitorHint::json)
        });
        let staging = path.with_extension("json.tmp");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&staging, serde_json::to_vec(&data)?)?;
        fs::rename(staging, path)
    }

    fn fitted(&self, areas: &[MonitorHint]) -> Option<Self> {
        let primary = areas.first()?;
        let mut rect = self.rect;
        let (area, center) = if let Some(old) = &self.monitor
            && let Some(name) = &old.name
            && let Some(area) = areas
                .iter()
                .filter(|area| area.name.as_ref() == Some(name))
                .min_by_key(|area| (area.x, area.y) != (old.x, old.y))
        {
            if (area.x, area.y) != (old.x, old.y) {
                rect.x = area.x.saturating_add(rect.x.saturating_sub(old.x));
                rect.y = area.y.saturating_add(rect.y.saturating_sub(old.y));
            }
            (area, false)
        } else if let Some(area) = areas
            .iter()
            .max_by_key(|area| rect.overlap(area))
            .filter(|area| rect.overlap(area) > 0)
        {
            (area, false)
        } else {
            (primary, true)
        };
        Some(Self {
            rect: rect.fit(area, center),
            maximized: self.maximized,
            monitor: Some(area.clone()),
        })
    }

    fn place(&self, window: &Window) -> tauri::Result<()> {
        let rect = self.rect;
        window.set_position(PhysicalPosition::new(rect.x, rect.y))?;
        let outer = window.outer_size()?;
        let inner = window.inner_size()?;
        let inset_w = outer.width.saturating_sub(inner.width);
        let inset_h = outer.height.saturating_sub(inner.height);
        window.set_size(PhysicalSize::new(
            rect.width.saturating_sub(inset_w),
            rect.height.saturating_sub(inset_h),
        ))
    }
}

fn work_areas(window: &Window) -> Vec<MonitorHint> {
    let mut monitors = window.available_monitors().unwrap_or_default();
    if let Ok(Some(primary)) = window.primary_monitor() {
        monitors.retain(|monitor| monitor.position() != primary.position());
        monitors.insert(0, primary);
    }
    monitors
        .iter()
        .map(MonitorHint::from)
        .filter(|area| area.width > 0 && area.height > 0)
        .collect()
}

fn outer_rect(window: &Window) -> Option<Rect> {
    let position = window.outer_position().ok()?;
    let size = window.outer_size().ok()?;
    if size.width < 200 || size.height < 200 {
        return None;
    }
    Some(Rect {
        x: position.x,
        y: position.y,
        width: size.width,
        height: size.height,
    })
}

fn first_frame(window: &Window, primary: &MonitorHint) -> Option<WindowFrame> {
    let initial = outer_rect(window);
    let rect = initial.unwrap_or(Rect {
        x: 0,
        y: 0,
        width: 640,
        height: 520,
    });
    if initial == Some(rect.fit(primary, false)) {
        return None;
    }
    Some(WindowFrame {
        rect: rect.fit(primary, true),
        maximized: false,
        monitor: Some(primary.clone()),
    })
}

fn normal_frame(window: &Window) -> Option<WindowFrame> {
    let rect = outer_rect(window)?;
    let area = i64::from(rect.width).saturating_mul(i64::from(rect.height));
    let monitor = window
        .available_monitors()
        .ok()?
        .iter()
        .map(MonitorHint::from)
        .max_by_key(|monitor| rect.overlap(monitor))
        .filter(|monitor| rect.overlap(monitor).saturating_mul(2) >= area)?;
    Some(WindowFrame {
        rect,
        maximized: false,
        monitor: Some(monitor),
    })
}

struct FrameKeeper {
    state: Arc<Mutex<FrameState>>,
    changed: mpsc::SyncSender<()>,
}

impl FrameKeeper {
    fn new(initial: FrameState) -> Self {
        let state = Arc::new(Mutex::new(initial));
        let writer = Arc::clone(&state);
        let (changed, events) = mpsc::sync_channel(1);
        thread::spawn(move || {
            while events.recv().is_ok() {
                while events.recv_timeout(WRITE_INTERVAL).is_ok() {}
                writer.lock().unwrap_or_else(|e| e.into_inner()).flush();
            }
        });
        Self { state, changed }
    }
}

enum Placement {
    Normal(WindowFrame),
    Maximized(Option<MonitorHint>),
}

impl Placement {
    fn capture(window: &Window) -> Option<Self> {
        if window.is_minimized().unwrap_or(true) || window.is_fullscreen().unwrap_or(true) {
            return None;
        }
        if window.is_maximized().ok()? {
            let monitor = window.current_monitor().ok().flatten();
            Some(Self::Maximized(monitor.as_ref().map(MonitorHint::from)))
        } else {
            normal_frame(window).map(Self::Normal)
        }
    }
}

struct FrameState {
    path: PathBuf,
    latest: Option<WindowFrame>,
    last_saved: Option<WindowFrame>,
}

impl FrameState {
    fn record(&mut self, placement: Placement) {
        match placement {
            Placement::Normal(frame) => self.latest = Some(frame),
            Placement::Maximized(monitor) => {
                if self.latest.is_none() {
                    self.latest = self.last_saved.clone();
                }
                let Some(frame) = &mut self.latest else {
                    return;
                };
                frame.maximized = true;
                if monitor.is_some() {
                    frame.monitor = monitor;
                }
            }
        }
    }

    fn flush(&mut self) {
        if let Some(frame) = &self.latest
            && Some(frame) != self.last_saved.as_ref()
            && frame.write(&self.path).is_ok()
        {
            self.last_saved = Some(frame.clone());
        }
    }
}

pub fn init(app: &tauri::App) {
    if let Ok(dir) = app.path().app_data_dir() {
        let path = dir.join("window-frame.json");
        let last_saved = WindowFrame::load(&path);
        app.manage(FrameKeeper::new(FrameState {
            path,
            latest: None,
            last_saved,
        }));
    }
    if !std::env::args().any(|arg| arg == "--hidden") {
        let _ = open_main(app.handle());
    }
}

pub fn toggle_main(app: &AppHandle) {
    match app.get_webview_window(MAIN) {
        Some(view)
            if view.is_visible().unwrap_or_default()
                && !view.is_minimized().unwrap_or_default() =>
        {
            close_main(app, &view);
        }
        _ => {
            let _ = open_main(app);
        }
    }
}

fn open_main(app: &AppHandle) -> tauri::Result<()> {
    if let Some(view) = app.get_webview_window(MAIN) {
        let revealed = MainLifecycle::lock().revealed;
        if revealed {
            let _ = view.unminimize();
            reveal(&view, false);
        }
        return Ok(());
    }
    let Some(_building) = Building::start() else {
        return Ok(());
    };
    let mut retries = BUILD_RETRIES;
    let (generation, view) = loop {
        let generation = MainLifecycle::lock().restart();
        match build_main(app, generation) {
            Ok(view) => break (generation, view),
            Err(error) if retries == 0 || app.get_webview_window(MAIN).is_some() => {
                return Err(error);
            }
            Err(_) => {
                retries -= 1;
                thread::sleep(BUILD_RETRY_DELAY);
            }
        }
    };
    let maximize = restore_frame(&view);
    advance_main(app, generation, Milestone::Placed { maximize });
    let app = app.clone();
    thread::spawn(move || {
        thread::sleep(REVEAL_FALLBACK);
        advance_main(&app, generation, Milestone::TimedOut);
    });
    Ok(())
}

fn build_main(app: &AppHandle, generation: u64) -> tauri::Result<WebviewWindow> {
    WebviewWindowBuilder::new(app, MAIN, WebviewUrl::App("index.html".into()))
        .title("Weave")
        .inner_size(640.0, 520.0)
        .min_inner_size(460.0, 420.0)
        .center()
        .decorations(false)
        .visible(false)
        .background_color(INK_950)
        .additional_browser_args(LEAN_SOFTWARE_BROWSER_ARGS)
        .on_page_load(move |view, page| {
            if matches!(page.event(), PageLoadEvent::Finished) {
                advance_main(view.app_handle(), generation, Milestone::Loaded);
            }
        })
        .build()
}

fn advance_main(app: &AppHandle, generation: u64, milestone: Milestone) {
    let maximize = MainLifecycle::lock().advance(generation, milestone);
    if let Some(maximize) = maximize
        && let Some(view) = app.get_webview_window(MAIN)
    {
        reveal(&view, maximize);
    }
}

fn restore_frame(view: &WebviewWindow) -> bool {
    let window = view.as_ref().window();
    let Some(keeper) = window.try_state::<FrameKeeper>() else {
        return false;
    };
    let known = {
        let state = keeper.state.lock().unwrap_or_else(|e| e.into_inner());
        state.latest.clone().or_else(|| state.last_saved.clone())
    };
    let areas = work_areas(&window);
    let restored = match &known {
        Some(frame) => frame.fitted(&areas),
        None => areas.first().and_then(|area| first_frame(&window, area)),
    };
    let (maximize, latest) = match restored {
        Some(frame) if frame.place(&window).is_ok() => (frame.maximized, Some(frame)),
        _ => (false, normal_frame(&window)),
    };
    keeper
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .latest = latest;
    maximize
}

fn reveal(view: &WebviewWindow, maximize: bool) {
    let _ = view.show();
    if maximize {
        let _ = view.maximize();
    }
    let _ = view.set_focus();
}

fn close_main(app: &AppHandle, view: &WebviewWindow) {
    save_now(app);
    let keep_profile_edits = MainLifecycle::lock().profile_dirty;
    let _ = if keep_profile_edits {
        view.hide()
    } else {
        view.destroy()
    };
}

#[tauri::command]
pub fn set_profile_dirty(window: WebviewWindow, dirty: bool) -> Result<(), String> {
    if window.label() != MAIN {
        return Err("Only the main window edits the profile.".into());
    }
    let revealed = {
        let mut lifecycle = MainLifecycle::lock();
        lifecycle.profile_dirty = dirty;
        lifecycle.revealed
    };
    if !dirty && revealed && !window.is_visible().unwrap_or(true) {
        let _ = window.destroy();
    }
    Ok(())
}

pub fn on_window_event(window: &Window, event: &WindowEvent) {
    if window.label() != MAIN {
        return;
    }
    match event {
        WindowEvent::CloseRequested { api, .. } => {
            save_now(window.app_handle());
            let keep_profile_edits = MainLifecycle::lock().profile_dirty;
            if keep_profile_edits {
                api.prevent_close();
                let _ = window.hide();
            }
        }
        WindowEvent::Destroyed => {
            MainLifecycle::lock().restart();
            save_now(window.app_handle());
        }
        WindowEvent::Moved(_) | WindowEvent::Resized(_) => {
            let revealed = MainLifecycle::lock().revealed;
            if revealed
                && let Some(keeper) = window.try_state::<FrameKeeper>()
                && let Some(placement) = Placement::capture(window)
            {
                keeper
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record(placement);
                let _ = keeper.changed.try_send(());
            }
        }
        _ => {}
    }
}

pub fn save_now(app: &AppHandle) {
    if let Some(keeper) = app.try_state::<FrameKeeper>() {
        keeper
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .flush();
    }
}
