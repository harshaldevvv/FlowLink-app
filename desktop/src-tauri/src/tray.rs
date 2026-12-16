//! The tray icon and its menu. Everything here works without opening the window.

use crate::{copy_held_clip, notify, open_window, send_clipboard, state, updater};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, IsMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Wry};
use tauri_plugin_dialog::DialogExt;

fn icon() -> tauri::Result<Image<'static>> {
    #[cfg(target_os = "macos")]
    return Image::from_bytes(include_bytes!("../icons/tray-template.png"));
    #[cfg(target_os = "linux")]
    return Image::from_bytes(include_bytes!("../icons/tray-dark.png"));
    #[cfg(windows)]
    {
        use winreg::{enums::HKEY_CURRENT_USER, RegKey};
        let light = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
            .and_then(|k| k.get_value::<u32, _>("SystemUsesLightTheme"))
            .unwrap_or(0)
            == 1;
        if light {
            Image::from_bytes(include_bytes!("../icons/tray-light.png"))
        } else {
            Image::from_bytes(include_bytes!("../icons/tray-dark.png"))
        }
    }
}

fn menu(app: &AppHandle) -> tauri::Result<Menu<Wry>> {
    let me = state(app);
    let peers = me.engine.peers();
    let online = peers.iter().filter(|p| p.online).count();
    let status = match online {
        _ if me.engine.keys().is_none() => "Set up a sync key to start".to_string(),
        0 => "No devices online".to_string(),
        1 => "1 device online".to_string(),
        n => format!("{n} devices online"),
    };

    let mut items: Vec<Box<dyn IsMenuItem<Wry>>> = Vec::new();
    items.push(Box::new(MenuItem::with_id(app, "status", status, false, None::<&str>)?));
    for p in &peers {
        // A single & is a shortcut marker in menus.
        let name = p.name.replace('&', "&&");
        if p.online {
            let clip = MenuItem::with_id(app, format!("clip:{}", p.id), "Send clipboard", true, None::<&str>)?;
            let files = MenuItem::with_id(app, format!("files:{}", p.id), "Send files…", true, None::<&str>)?;
            let folder = MenuItem::with_id(app, format!("folder:{}", p.id), "Send folder…", true, None::<&str>)?;
            items.push(Box::new(Submenu::with_items(app, name, true, &[&clip, &files, &folder])?));
        } else {
            let text = format!("{name} (offline)");
            items.push(Box::new(MenuItem::with_id(app, format!("off:{}", p.id), text, false, None::<&str>)?));
        }
    }
    items.push(Box::new(PredefinedMenuItem::separator(app)?));
    items.push(Box::new(MenuItem::with_id(app, "clip-all", "Send clipboard to all", online > 0, None::<&str>)?));
    if let Some(from) = me.held_clip.lock().unwrap().as_ref().map(|c| c.from.replace('&', "&&")) {
        let text = format!("Copy clipboard from {from}");
        items.push(Box::new(MenuItem::with_id(app, "held", text, true, None::<&str>)?));
    }
    let autosend = me.engine.settings().auto_send_clipboard;
    items.push(Box::new(CheckMenuItem::with_id(app, "autosend", "Automatically send what I copy", true, autosend, None::<&str>)?));
    let paused = me.paused.load(Ordering::Relaxed);
    items.push(Box::new(CheckMenuItem::with_id(app, "pause", "Pause clipboard sync", true, paused, None::<&str>)?));
    items.push(Box::new(PredefinedMenuItem::separator(app)?));
    items.push(Box::new(MenuItem::with_id(app, "open", "Open FlowLink", true, None::<&str>)?));
    if updater::is_enabled() {
        if let Some(info) = me.updater.current() {
            let text = format!("Update to {}...", info.version.replace('&', "&&"));
            items.push(Box::new(MenuItem::with_id(app, "update-open", text, true, None::<&str>)?));
        } else {
            items.push(Box::new(MenuItem::with_id(app, "update-check", "Check for updates", true, None::<&str>)?));
        }
    }
    items.push(Box::new(MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?));
    let refs: Vec<&dyn IsMenuItem<Wry>> = items.iter().map(|i| i.as_ref()).collect();
    Menu::with_items(app, &refs)
}

pub fn refresh(app: &AppHandle) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let (Some(tray), Ok(menu)) = (handle.tray_by_id("main"), menu(&handle)) {
            let _ = tray.set_menu(Some(menu));
        }
    });
}

fn send_picked(app: &AppHandle, peer: String, folder: bool) {
    let handle = app.clone();
    let send = move |paths: Vec<PathBuf>| {
        std::thread::spawn(move || {
            let r = state(&handle).engine.send_files(&paths, &peer);
            if r.failed == 0 {
                notify(&handle, "Sent", &format!("{} file{}", r.sent, if r.sent == 1 { "" } else { "s" }));
            } else {
                notify(&handle, "Sending failed", &r.error.unwrap_or_default());
            }
        });
    };
    let dialog = app.dialog().file();
    if folder {
        dialog.pick_folder(move |p| {
            if let Some(p) = p.and_then(|p| p.into_path().ok()) {
                send(vec![p]);
            }
        });
    } else {
        dialog.pick_files(move |list| {
            if let Some(list) = list {
                send(list.into_iter().filter_map(|p| p.into_path().ok()).collect());
            }
        });
    }
}

fn clicked(app: &AppHandle, id: &str) {
    let clip = |targets: Vec<String>| {
        let app = app.clone();
        std::thread::spawn(move || {
            if let Err(why) = send_clipboard(&app, targets) {
                notify(&app, "Clipboard not sent", &why);
            }
        });
    };
    match id.split_once(':') {
        Some(("clip", peer)) => clip(vec![peer.into()]),
        Some(("files", peer)) => send_picked(app, peer.into(), false),
        Some(("folder", peer)) => send_picked(app, peer.into(), true),
        _ => match id {
            "clip-all" => clip(state(app).engine.online_ids()),
            "held" => copy_held_clip(app),
            "autosend" => {
                let _ = state(app).engine.update_settings(|s| s.auto_send_clipboard = !s.auto_send_clipboard);
                refresh(app);
            }
            "pause" => {
                state(app).paused.fetch_xor(true, Ordering::Relaxed);
                refresh(app);
            }
            "open" | "update-open" => open_window(app),
            "update-check" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    match updater::check(&app, true).await {
                        Ok(Some(_)) => open_window(&app),
                        Ok(None) => notify(&app, "You're up to date.", &format!("FlowLink {}", app.package_info().version)),
                        Err(why) => notify(&app, "FlowLink", &why),
                    }
                });
            }
            "quit" => {
                state(app).analytics.save();
                app.exit(0)
            }
            _ => {}
        },
    }
}

pub fn build(app: &AppHandle) -> tauri::Result<()> {
    let tray = TrayIconBuilder::with_id("main");
    #[cfg(target_os = "macos")]
    let tray = tray.icon_templated(icon()?); // follows the menu bar's light or dark look
    #[cfg(not(target_os = "macos"))]
    let tray = tray.icon(icon()?);
    tray
        .tooltip("FlowLink")
        .menu(&menu(app)?)
        // Left click opens the window on Windows; macOS and Linux show the menu.
        .show_menu_on_left_click(!cfg!(windows))
        .on_menu_event(|app, event| clicked(app, event.id().as_ref()))
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                if cfg!(windows) {
                    open_window(tray.app_handle());
                }
            }
        })
        .build(app)?;
    Ok(())
}
