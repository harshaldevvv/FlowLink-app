//! File manager integration, firewall rule and opening things.
//!
//! "Send with FlowLink": per-user registry verbs on Windows (as in the WinForms app), Nautilus scripts
//! on Linux. macOS would need a signed Quick Action bundle and is not covered.

use flowlink_core::engine::PeerView;
use flowlink_core::settings::is_safe_id;
use std::path::Path;
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
use std::process::Command;

/// A device name made safe to show as menu text: no control or direction-changing characters.
#[cfg(any(windows, target_os = "linux"))]
fn label(name: &str) -> String {
    let clean: String = name
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
        .take(60)
        .collect();
    let clean = clean.trim();
    format!("Send to {}", if clean.is_empty() { "device" } else { clean })
}

#[cfg(windows)]
pub fn sync_file_menu(enabled: bool, peers: &[PeerView]) {
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};
    let Ok(exe) = std::env::current_exe() else { return };
    let exe = exe.display().to_string();
    let mut list: Vec<&PeerView> = peers.iter().filter(|p| is_safe_id(&p.id)).collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));
    let root = RegKey::predef(HKEY_CURRENT_USER);
    for target in ["*", "Directory"] {
        let path = format!(r"Software\Classes\{target}\shell\FlowLink.Send");
        let _ = root.delete_subkey_all(&path);
        if !enabled || list.is_empty() {
            continue;
        }
        let describe = |key: &RegKey, text: &str| -> std::io::Result<()> {
            key.set_value("MUIVerb", &text)?;
            key.set_value("Icon", &format!("\"{exe}\",0"))?;
            // Otherwise the entry disappears above 15 selected items.
            key.set_value("MultiSelectModel", &"Player")
        };
        let _ = (|| -> std::io::Result<()> {
            let (menu, _) = root.create_subkey(&path)?;
            describe(&menu, "Send with FlowLink")?;
            menu.set_value("SubCommands", &"")?; // the entries are in the "shell" subkey
            for p in &list {
                let (item, _) = menu.create_subkey(format!(r"shell\{}", p.id))?;
                // A single & is a shortcut marker.
                describe(&item, &label(&p.name).replace('&', "&&"))?;
                let (command, _) = item.create_subkey("command")?;
                command.set_value("", &format!("\"{exe}\" --send-to {} \"%1\"", p.id))?;
            }
            Ok(())
        })();
    }
}

#[cfg(target_os = "linux")]
pub fn sync_file_menu(enabled: bool, peers: &[PeerView]) {
    use std::os::unix::fs::PermissionsExt;
    let Some(data) = std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".local/share")))
    else {
        return;
    };
    if !data.join("nautilus").exists() {
        return;
    }
    let folder = data.join("nautilus/scripts/Send with FlowLink");
    let _ = std::fs::remove_dir_all(&folder);
    let Some(exe) = std::env::var_os("APPIMAGE").map(std::path::PathBuf::from).or_else(|| std::env::current_exe().ok()) else {
        return;
    };
    if !enabled || peers.is_empty() || std::fs::create_dir_all(&folder).is_err() {
        return;
    }
    let exe = exe.display().to_string().replace('\'', r"'\''");
    for p in peers.iter().filter(|p| is_safe_id(&p.id)) {
        let script = folder.join(label(&p.name).replace('/', "-"));
        let body = format!(
            "#!/bin/sh\nprintf '%s' \"$NAUTILUS_SCRIPT_SELECTED_FILE_PATHS\" | while IFS= read -r f || [ -n \"$f\" ]; do\n  [ -n \"$f\" ] && '{exe}' --send-to {} \"$f\" >/dev/null 2>&1 &\ndone\n",
            p.id
        );
        if std::fs::write(&script, body).is_ok() {
            let _ = std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755));
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn sync_file_menu(_enabled: bool, _peers: &[PeerView]) {
    let _ = is_safe_id;
}

#[cfg(windows)]
fn shell_execute(verb: &str, file: &str, parameters: &str) -> bool {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (verb, file, parameters) = (wide(verb), wide(file), wide(parameters));
    // SAFETY: all strings are nul-terminated and outlive the call.
    let result = unsafe {
        ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), parameters.as_ptr(), std::ptr::null(), 0)
    };
    result as usize > 32
}

/// Allows FlowLink on every network profile (Wi-Fi is often wrongly marked "Public"). Asks for admin.
pub fn fix_firewall() -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?.display().to_string();
        let command = format!(
            "/c netsh advfirewall firewall delete rule name=\"FlowLink\" >nul & netsh advfirewall firewall add rule name=\"FlowLink\" dir=in action=allow program=\"{exe}\" enable=yes profile=any >nul"
        );
        // cmd would expand %VAR% inside the path.
        if exe.contains('%') || !shell_execute("runas", "cmd.exe", &command) {
            return Err("The firewall rule was not added.".into());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    Err("Allow UDP 47820 and TCP 47821 in your firewall.".into())
}

/// Shows a file in the file manager, or opens a folder. Never runs the file itself.
pub fn reveal(path: &Path) {
    if !path.exists() {
        return;
    }
    #[cfg(windows)]
    {
        let mut command = Command::new("explorer.exe");
        if path.is_dir() {
            command.arg(path);
        } else {
            use std::os::windows::process::CommandExt;
            command.raw_arg(format!("/select,\"{}\"", path.display()));
        }
        let _ = command.spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg("-R").arg(path).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let folder = if path.is_dir() { Some(path) } else { path.parent() };
        if let Some(f) = folder {
            let _ = Command::new("xdg-open").arg(f).spawn();
        }
    }
}

/// Opens the Google sign-in page the relay built (only `https://accounts.google.com/`, no control characters).
/// `browser` is an id from `browsers()`; anything else opens the default browser.
pub fn open_auth_url(url: &str, browser: Option<&str>) {
    if !url.starts_with("https://accounts.google.com/")
        || url.len() > 4096
        || url.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | '<' | '>'))
    {
        return;
    }
    // The id is only looked up in our own list: nothing from the caller is ever run.
    if let Some(chosen) = browser.and_then(|id| installed_browsers().into_iter().find(|(b, _)| b.id == id)) {
        #[cfg(target_os = "macos")]
        let spawned = std::process::Command::new("open").arg("-a").arg(&chosen.1).arg(url).spawn();
        #[cfg(not(target_os = "macos"))]
        let spawned = std::process::Command::new(&chosen.1).arg(url).spawn();
        if spawned.is_ok() {
            return;
        }
    }
    #[cfg(windows)]
    shell_execute("open", url, "");
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

#[derive(serde::Serialize)]
pub struct Browser {
    pub id: String,
    pub name: String,
}

/// The browsers installed on this computer, for the sign-in picker.
pub fn browsers() -> Vec<Browser> {
    installed_browsers().into_iter().map(|(b, _)| b).collect()
}

/// Each browser with what starts it.
#[cfg(windows)]
fn installed_browsers() -> Vec<(Browser, String)> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;
    const ROOT: &str = r"SOFTWARE\Clients\StartMenuInternet";
    let mut found: Vec<(Browser, String)> = Vec::new();
    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let Ok(root) = RegKey::predef(hive).open_subkey(ROOT) else { continue };
        for id in root.enum_keys().flatten() {
            if id.to_ascii_uppercase().contains("IEXPLORE") {
                continue;
            }
            let Ok(key) = root.open_subkey(&id) else { continue };
            let Ok(name) = key.get_value::<String, _>("") else { continue };
            let Ok(command) = key.open_subkey(r"shell\open\command").and_then(|k| k.get_value::<String, _>("")) else { continue };
            let exe = command.trim().trim_matches('"').to_string();
            if std::path::Path::new(&exe).is_file() && !found.iter().any(|(b, _)| b.name == name) {
                found.push((Browser { id, name }, exe));
            }
        }
    }
    found
}

#[cfg(target_os = "macos")]
fn installed_browsers() -> Vec<(Browser, String)> {
    let home = std::env::var("HOME").unwrap_or_default();
    let folders = ["/Applications".to_string(), format!("{home}/Applications"),
        "/System/Volumes/Preboot/Cryptexes/App/System/Applications".to_string()];
    ["Safari", "Google Chrome", "Firefox", "Microsoft Edge", "Brave Browser", "Opera", "Arc"]
        .iter()
        .filter(|name| folders.iter().any(|f| std::path::Path::new(&format!("{f}/{name}.app")).exists()))
        .map(|name| (Browser { id: name.to_string(), name: name.to_string() }, name.to_string()))
        .collect()
}

#[cfg(target_os = "linux")]
fn installed_browsers() -> Vec<(Browser, String)> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    [("google-chrome", "Google Chrome"), ("firefox", "Firefox"), ("brave-browser", "Brave"),
        ("microsoft-edge", "Microsoft Edge"), ("chromium", "Chromium"), ("chromium-browser", "Chromium"), ("opera", "Opera")]
        .iter()
        .filter(|(bin, _)| std::env::split_paths(&path).any(|d| d.join(bin).is_file()))
        .map(|(bin, name)| (Browser { id: bin.to_string(), name: name.to_string() }, bin.to_string()))
        .collect()
}

/// Opens one of our own web pages (`https://flowlink.harshal.dev/...`); never an untrusted address.
pub fn open_website(url: &str) {
    if crate::updater::is_allowed_url(url) {
        launch(url);
    }
}

/// The "Made with love by Harshal" link. A fixed address, so nothing from outside gets opened.
pub fn open_author() {
    launch("https://harshal.dev");
}

fn launch(url: &str) {
    #[cfg(windows)]
    shell_execute("open", url, "");
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();
}
