//! FlowLink desktop: lives in the tray. The window (a webview) only exists while it is open, so in the
//! background there is just this process waiting on sockets and clipboard notifications.

#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

mod clipboard;
mod commands;
mod packaged;
mod shell;
mod tray;
mod updater;

use clipboard::Board;
use flowlink_core::analytics::{Analytics, Device};
use flowlink_core::engine::{Clip, Engine, Event};
use flowlink_core::settings::{data_dir, is_safe_id};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_notification::NotificationExt;

pub struct App {
    pub engine: Arc<Engine>,
    /// Does nothing unless the user accepted.
    pub analytics: Arc<Analytics>,
    pub updater: updater::Updater,
    pub board: Board,
    pub paused: AtomicBool,
    /// A clip that arrived while receiving was off or paused, waiting for a click.
    pub held_clip: Mutex<Option<Clip>>,
    /// Files handed over on the command line, waiting for a device to be picked.
    pub staged: Mutex<Vec<PathBuf>>,
    /// Paths for "send to" that arrive close together, per device.
    batches: Mutex<HashMap<String, Vec<PathBuf>>>,
    /// One unattended send per device at a time.
    turns: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// What the file manager menu was last built from.
    menu_of: Mutex<String>,
}

pub fn state(app: &AppHandle) -> Arc<App> {
    app.state::<Arc<App>>().inner().clone()
}

pub fn notify(app: &AppHandle, title: &str, body: &str) {
    // The plugin uses the installer's app id, which Windows ignores for the Store package.
    #[cfg(windows)]
    if let Some(id) = packaged::app_id() {
        let _ = tauri_winrt_notification::Toast::new(&id).title(title).text1(body).show();
        return;
    }
    let _ = app.notification().builder().title(title).body(body).show();
}

/// Creates the window, or brings it forward. Closing it destroys it and frees the webview.
pub fn open_window(app: &AppHandle) {
    let app = app.clone();
    // Building a webview from an event handler deadlocks on Windows, so hop to another thread.
    std::thread::spawn(move || {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
            return;
        }
        let built = WebviewWindowBuilder::new(&app, "main", WebviewUrl::App("index.html".into()))
            .title("FlowLink")
            .inner_size(940.0, 660.0)
            .min_inner_size(720.0, 520.0)
            .center()
            .build();
        if let Err(e) = built {
            notify(&app, "FlowLink could not open its window", &e.to_string());
        }
    });
}

pub fn autostart_enabled(app: &AppHandle) -> bool {
    if packaged::is_packaged() {
        packaged::startup_enabled()
    } else {
        app.autolaunch().is_enabled().unwrap_or(false)
    }
}

pub fn set_autostart(app: &AppHandle, on: bool) -> Result<(), String> {
    if packaged::is_packaged() {
        return packaged::set_startup(on);
    }
    let launcher = app.autolaunch();
    if on { launcher.enable() } else { launcher.disable() }.map_err(|e| e.to_string())
}

/// The Store package cannot add Explorer menu entries (its registry writes are private).
pub fn has_file_menu() -> bool {
    !cfg!(target_os = "macos") && !packaged::is_packaged()
}

/// Rebuilds the file manager menu when the paired devices change.
pub fn sync_file_menu(app: &AppHandle) {
    // A run with its own data folder (tests) must not rewrite the user's real menu.
    if std::env::var_os("FLOWLINK_DATA_DIR").is_some() || !has_file_menu() {
        return;
    }
    let me = state(app);
    let settings = me.engine.settings();
    let mut peers = me.engine.peers();
    peers.sort_by(|a, b| a.id.cmp(&b.id));
    let key = format!(
        "{}|{}",
        settings.explorer_menu,
        peers.iter().map(|p| format!("{}={}", p.id, p.name)).collect::<Vec<_>>().join(";")
    );
    let mut last = me.menu_of.lock().unwrap();
    if *last != key {
        *last = key;
        shell::sync_file_menu(settings.explorer_menu, &peers);
    }
}

fn on_event(app: &AppHandle, event: Event) {
    let me = state(app);
    match event {
        Event::Transfer { kind, direction, route, ok, bytes } => me.analytics.transfer(kind, direction, route, ok, bytes),
        Event::PeersChanged => {
            sync_file_menu(app);
            tray::refresh(app);
            let _ = app.emit("peers", me.engine.peers());
            let _ = app.emit("relay", me.engine.relay_status());
        }
        Event::History(entry) => {
            let _ = app.emit("history", entry);
        }
        Event::Progress(progress) => {
            let _ = app.emit("progress", progress);
        }
        Event::Clip(clip) => {
            let receive = me.engine.settings().auto_receive_clipboard && !me.paused.load(Ordering::Relaxed);
            if receive {
                match me.board.write(&clip.mime, &clip.data) {
                    Ok(()) => me.engine.note("clip", format!("Clipboard from {}", clip.from), None),
                    Err(why) => {
                        me.analytics.error("clipboard_write_failed", "clipboard");
                        me.engine.note("error", format!("Clipboard from {} not copied: {why}", clip.from), None)
                    }
                }
            } else {
                me.engine.note("clip", format!("Clipboard from {} is waiting", clip.from), None);
                let from = clip.from.clone();
                *me.held_clip.lock().unwrap() = Some(clip);
                let _ = app.emit("held", from);
                tray::refresh(app);
            }
        }
        Event::FileReceived { from, path } => {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            notify(app, &format!("Received from {from}"), &name);
        }
    }
}

pub fn copy_held_clip(app: &AppHandle) {
    let me = state(app);
    let Some(clip) = me.held_clip.lock().unwrap().take() else { return };
    if let Err(why) = me.board.write(&clip.mime, &clip.data) {
        me.engine.note("error", format!("Clipboard from {} not copied: {why}", clip.from), None);
    }
    tray::refresh(app);
}

/// Sends what is on the clipboard now. Blocking.
pub fn send_clipboard(app: &AppHandle, targets: Vec<String>) -> Result<usize, String> {
    let me = state(app);
    if targets.is_empty() {
        return Err("No devices online.".into());
    }
    let images = me.engine.settings().sync_images;
    let content = me.board.read(images).ok_or("The clipboard is empty (or holds something FlowLink can't send).")?;
    me.board.remember(content.hash);
    let n = me.engine.send_clip(content.mime, &content.data, &targets)?;
    if n > 0 {
        me.engine.note("sent", format!("Clipboard sent to {n} device{}", if n == 1 { "" } else { "s" }), None);
        Ok(n)
    } else {
        Err("The clipboard could not be sent.".into())
    }
}

fn on_local_copy(app: &AppHandle) {
    let me = state(app);
    let settings = me.engine.settings();
    if !settings.auto_send_allowed(me.paused.load(Ordering::Relaxed)) || me.engine.keys().is_none() {
        return;
    }
    let online = me.engine.online_ids();
    if online.is_empty() || !me.engine.license_status().unlocked() {
        return;
    }
    let Some(content) = me.board.changed(settings.sync_images) else { return };
    std::thread::spawn(move || {
        let _ = me.engine.send_clip(content.mime, &content.data, &online);
    });
}

/// The file manager starts one process per selected item: collect them into one send.
fn queue_send(app: &AppHandle, peer: String, path: PathBuf) {
    let me = state(app);
    {
        let mut batches = me.batches.lock().unwrap();
        if let Some(batch) = batches.get_mut(&peer) {
            batch.push(path);
            return;
        }
        batches.insert(peer.clone(), vec![path]);
    }
    let app = app.clone();
    std::thread::spawn(move || {
        let turn = me.turns.lock().unwrap().entry(peer.clone()).or_default().clone();
        let _turn = turn.lock().unwrap();
        let mut seen = 0;
        let items = loop {
            std::thread::sleep(Duration::from_secs(1));
            let mut batches = me.batches.lock().unwrap();
            let count = batches.get(&peer).map_or(0, Vec::len);
            if count == seen {
                break batches.remove(&peer).unwrap_or_default();
            }
            seen = count;
        };
        me.engine.send_to(&peer, &items, Duration::from_secs(20), &|title, body| notify(&app, title, body));
    });
}

/// Handles a command line, ours or a second instance's. Returns whether a window is wanted.
fn handle_args(app: &AppHandle, args: &[String], cwd: &str) -> bool {
    let full = |p: &str| -> PathBuf {
        let path = PathBuf::from(p);
        if path.is_absolute() || cwd.is_empty() { path } else { PathBuf::from(cwd).join(path) }
    };
    match args {
        [flag, peer, path, ..] if flag == "--send-to" && is_safe_id(peer) => {
            queue_send(app, peer.clone(), full(path));
            false
        }
        [flag, ..] if flag == "--minimized" => false,
        _ => {
            let files: Vec<PathBuf> = args.iter().filter(|a| !a.starts_with('-')).map(|a| full(a)).filter(|p| p.exists()).collect();
            if !files.is_empty() {
                state(app).staged.lock().unwrap().extend(files);
                let _ = app.emit("staged", ());
            }
            true
        }
    }
}

/// Once the webview is gone, hand the pages it made us touch back to Windows.
fn trim_memory() {
    #[cfg(windows)]
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(5));
        use windows_sys::Win32::System::{ProcessStatus::K32EmptyWorkingSet, Threading::GetCurrentProcess};
        // SAFETY: the pseudo handle of the current process is always valid.
        unsafe { K32EmptyWorkingSet(GetCurrentProcess()) };
    });
}

/// Facts about the computer for opted-in analytics: never a name the user chose.
fn device(app: &AppHandle) -> Device {
    #[cfg(windows)]
    let (os, model) = {
        use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
        let read = |key: &str, value: &str| -> String {
            RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(key).and_then(|k| k.get_value(value)).unwrap_or_default()
        };
        let build: u32 = read(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild").parse().unwrap_or(0);
        let os = if build >= 22000 { "Windows 11" } else { "Windows 10" };
        (os, read(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName"))
    };
    #[cfg(target_os = "macos")]
    let (os, model) = {
        let out = std::process::Command::new("/usr/sbin/sysctl").args(["-n", "hw.model"]).output();
        ("macOS", out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default())
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let (os, model) = ("Linux", std::fs::read_to_string("/sys/class/dmi/id/product_name").unwrap_or_default().trim().to_string());
    Device {
        platform: flowlink_core::engine::PLATFORM.into(),
        app_version: app.package_info().version.to_string(),
        os: os.into(),
        model,
    }
}

/// Refreshes the account once a day and renews license receipts when they are due, at start and while
/// running (the app can stay open for months).
fn keep_license_current(app: tauri::AppHandle) {
    let _ = std::thread::Builder::new().name("license".into()).spawn(move || loop {
        let me = state(&app);
        let mut changed = false;
        if let Some(acct) = me.engine.account_state() {
            let now = flowlink_core::now_ms().max(0) as u64;
            if flowlink_core::account::needs_refresh(&acct, now) {
                // Ok: new facts. A 401 signs out locally inside refresh. Both change the UI.
                let _ = me.engine.account_refresh();
                changed = true;
            }
        }
        let server = flowlink_core::license::LicenseServer::new(me.engine.account_ctx().1);
        changed |= me.engine.license_recheck(&server);
        if changed {
            let _ = app.emit("account", ());
            let _ = app.emit("relay", me.engine.relay_status());
            tray::refresh(&app);
        }
        drop(me);
        std::thread::sleep(std::time::Duration::from_secs(15 * 60));
    });
}

fn main() {
    static HANDLE: OnceLock<AppHandle> = OnceLock::new();
    let builder = tauri::Builder::default()
        // Must be the first plugin: a second start hands its arguments to this one and exits.
        .plugin(tauri_plugin_single_instance::init(|app, argv, cwd| {
            if app.try_state::<Arc<App>>().is_some() && handle_args(app, argv.get(1..).unwrap_or(&[]), &cwd) {
                open_window(app);
            }
        }))
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init());
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let builder = builder
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build());
    builder
        .invoke_handler(commands::handler())
        .on_window_event(|window, event| {
            if matches!(event, WindowEvent::Destroyed) {
                if let Some(app) = window.try_state::<Arc<App>>() {
                    app.analytics.nudge();
                }
                trim_memory();
            }
        })
        .setup(|app| {
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            let handle = app.handle().clone();
            let _ = HANDLE.set(handle.clone());
            let engine = Engine::new(
                data_dir(),
                Box::new(|event| {
                    if let Some(app) = HANDLE.get() {
                        on_event(app, event);
                    }
                }),
            );
            let analytics = Analytics::new(&data_dir(), device(&handle));
            let (license_id, email) = engine.license_identity();
            analytics.set_identity(license_id, email);
            analytics.start();
            app.manage(Arc::new(App {
                engine: engine.clone(),
                analytics: analytics.clone(),
                updater: updater::Updater::new(&data_dir()),
                board: Board::default(),
                paused: AtomicBool::new(false),
                held_clip: Default::default(),
                staged: Default::default(),
                batches: Default::default(),
                turns: Default::default(),
                menu_of: Default::default(),
            }));
            tray::build(&handle)?;
            updater::start(&handle);
            keep_license_current(handle.clone());
            if let Err(e) = engine.start() {
                let why = format!("Could not listen on the network ({e}). Is the old FlowLink still running?");
                analytics.error("listen_failed", "engine");
                engine.note("error", why.clone(), None);
                notify(&handle, "FlowLink is not connected", &why);
            }
            sync_file_menu(&handle);
            // "Start when I sign in" may still point at an older copy (or the old Windows app, which
            // used the same name): point it at this one.
            // The Store package's startup task follows updates by itself.
            if std::env::var_os("FLOWLINK_DATA_DIR").is_none() && !packaged::is_packaged() && autostart_enabled(&handle) {
                let _ = handle.autolaunch().enable();
            }
            let watching = handle.clone();
            clipboard::watch(move || on_local_copy(&watching));

            let args: Vec<String> = std::env::args().skip(1).collect();
            let first_run = !engine.settings().first_run_done;
            if handle_args(&handle, &args, "") || first_run {
                open_window(&handle);
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("FlowLink failed to start")
        .run(|_app, event| {
            // Closing the last window must not quit: only the tray's Quit (which passes a code) does.
            if let RunEvent::ExitRequested { code: None, api, .. } = event {
                api.prevent_exit();
            }
        });
}
