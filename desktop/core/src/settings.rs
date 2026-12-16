//! Settings. Same file and field names as the WinForms app, so switching keeps the key and devices.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct Peer {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub ip: String,
    pub port: u16,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "PascalCase", default)]
pub struct Settings {
    pub device_id: String,
    pub device_name: String,
    pub sync_key: String,
    pub auto_send_clipboard: bool,
    pub auto_receive_clipboard: bool,
    pub sync_images: bool,
    pub download_folder: String,
    pub download_folder_migrated: bool,
    pub explorer_menu: bool,
    pub first_run_done: bool,
    /// Whether the first-run questions and paywall were completed.
    pub onboarded: bool,
    /// "Use FlowLink Remote" on this device. Unset: on only with a Remote license.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_remote: Option<bool>,
    pub peers: Vec<Peer>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            device_id: new_uuid(),
            device_name: gethostname::gethostname().to_string_lossy().into_owned(),
            sync_key: String::new(),
            auto_send_clipboard: true,
            auto_receive_clipboard: true,
            sync_images: true,
            download_folder: crate::paths::downloads().to_string_lossy().into_owned(),
            download_folder_migrated: true,
            explorer_menu: true,
            first_run_done: false,
            onboarded: false,
            use_remote: None,
            peers: Vec::new(),
        }
    }
}

pub fn new_uuid() -> String {
    let mut b = crate::random_bytes::<16>();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = crate::hex(&b);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// Ids come off the network and end up in registry key names and command lines: GUIDs only.
pub fn is_safe_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_hexdigit() }
        })
}

/// `%APPDATA%\FlowLink` on Windows, the usual config folder elsewhere. FLOWLINK_DATA_DIR overrides.
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("FLOWLINK_DATA_DIR") {
        return PathBuf::from(d);
    }
    dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("FlowLink")
}

/// Write to a temporary file, then rename over the old one: a crash never leaves half a file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Unique per call so two writers never share a temp file; Windows keeps its plain rename.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(format!(".{}.{}.tmp", std::process::id(), SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    let tmp = path.with_file_name(name);
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600); // holds the sync and license keys
        let mut f = options.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

impl Settings {
    pub fn load(dir: &Path) -> Settings {
        let path = dir.join("settings.json");
        match std::fs::read(&path) {
            Ok(bytes) => {
                // .NET may write a byte order mark.
                let json = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
                serde_json::from_slice(json).unwrap_or_else(|_| {
                    // Keep the unreadable file so the sync key can be recovered by hand.
                    let _ = std::fs::copy(&path, dir.join("settings.json.bad"));
                    Settings::default()
                })
            }
            Err(_) => Settings::default(),
        }
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        write_atomic(&dir.join("settings.json"), &serde_json::to_vec_pretty(self)?)
    }

    pub fn auto_send_allowed(&self, paused: bool) -> bool {
        self.auto_send_clipboard && !paused
    }
}
