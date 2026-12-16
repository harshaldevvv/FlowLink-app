//! Signed desktop self-update (Tauri v2 updater + process plugins).
//!
//! Automatic checks run ~20 s after startup and every 24 h while running. Errors are logged and never
//! panic, crash, block startup, or touch the installed app. Windows Store (MSIX) builds disable the
//! updater completely; Linux non-AppImage builds (.deb/.rpm) offer a validated download link instead.

use crate::{notify, packaged, shell, state, tray};
use flowlink_core::now_ms;
use flowlink_core::settings::write_atomic;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use tauri::{AppHandle, Emitter};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tauri_plugin_updater::{Update, UpdaterExt};

pub const ALLOWED_ORIGIN: &str = "https://flowlink.harshal.dev/";
pub const FALLBACK_DOWNLOAD_URL: &str = "https://flowlink.harshal.dev/#download";
const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const INITIAL_DELAY: Duration = Duration::from_secs(20);
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct UpdateInfo {
    pub version: String,
    pub notes: String,
    /// `"auto"` (in-app download & install) or `"manual"` (open download page / package link).
    pub kind: String,
    pub download_url: Option<String>,
}

pub type UpdateInfoDto = UpdateInfo;

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct PlatformEntry {
    pub url: String,
    pub signature: String,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct Manifest {
    pub version: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub pub_date: Option<String>,
    #[serde(default)]
    pub platforms: HashMap<String, PlatformEntry>,
    #[serde(default)]
    pub downloads: HashMap<String, String>,
}

#[derive(Serialize, Clone, Debug)]
struct ProgressPayload {
    downloaded: u64,
    total: u64,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
struct Stored {
    snooze_until: i64,
    last_check: i64,
    notified_version: Option<String>,
}

#[derive(Default)]
struct Inner {
    stored: Stored,
    info: Option<UpdateInfo>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pending: Option<Update>,
}

pub struct Updater {
    path: PathBuf,
    installing: AtomicBool,
    inner: Mutex<Inner>,
}

fn now_secs() -> i64 {
    now_ms() / 1000
}

/// Only HTTPS URLs on `flowlink.harshal.dev` without whitespace, quotes or control characters.
pub fn is_allowed_url(url: &str) -> bool {
    url.starts_with(ALLOWED_ORIGIN)
        && url.len() <= 2048
        && !url.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\'))
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64, bool)> {
    let s = raw.trim();
    let s = s.strip_prefix('v').or_else(|| s.strip_prefix('V')).unwrap_or(s);
    let before_build = match s.split_once('+') {
        Some((head, build)) if !build.is_empty() => head,
        Some(_) => return None,
        None => s,
    };
    let (core, is_release) = match before_build.split_once('-') {
        Some((head, pre)) if !pre.is_empty() => (head, false),
        Some(_) => return None,
        None => (before_build, true),
    };
    let mut parts = core.split('.');
    let (Some(maj), Some(min), Some(pat), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    let parse_part = |p: &str| -> Option<u64> {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse::<u64>().ok()
    };
    Some((parse_part(maj)?, parse_part(min)?, parse_part(pat)?, is_release))
}

/// Semver compare of `MAJOR.MINOR.PATCH` (`v` prefix allowed; prerelease < same release; garbage => false).
pub fn is_newer(current: &str, candidate: &str) -> bool {
    let (Some(cur), Some(cand)) = (parse_semver(current), parse_semver(candidate)) else {
        return false;
    };
    cand > cur
}

/// Parses and validates our update manifest JSON, rejecting inputs > 256 KB or any URL outside our origin.
pub fn parse_manifest(json: &str) -> Result<Manifest, String> {
    if json.trim().is_empty() {
        return Err("Manifest is empty.".into());
    }
    if json.len() > MAX_MANIFEST_BYTES {
        return Err("Manifest exceeds 256 KB.".into());
    }
    let manifest: Manifest = serde_json::from_str(json).map_err(|e| format!("Invalid manifest JSON: {e}"))?;
    if manifest.version.trim().is_empty() || parse_semver(&manifest.version).is_none() {
        return Err("Manifest version is missing or invalid.".into());
    }
    let _ = &manifest.pub_date;
    for (target, entry) in &manifest.platforms {
        let _ = &entry.signature;
        if !is_allowed_url(&entry.url) {
            return Err(format!("Disallowed URL for platform {target}."));
        }
    }
    for (target, url) in &manifest.downloads {
        if !is_allowed_url(url) {
            return Err(format!("Disallowed download URL for {target}."));
        }
    }
    Ok(manifest)
}

fn select_linux_download(downloads: &HashMap<String, String>, arch: &str, has_dpkg: bool) -> String {
    let pkg = if has_dpkg { "deb" } else { "rpm" };
    let key = format!("linux-{arch}-{pkg}");
    downloads
        .get(&key)
        .filter(|u| is_allowed_url(u))
        .cloned()
        .unwrap_or_else(|| FALLBACK_DOWNLOAD_URL.into())
}

/// Disabled for the Microsoft Store (MSIX) package, where the Store manages updates.
pub fn is_enabled() -> bool {
    !packaged::is_packaged() && !cfg!(any(target_os = "android", target_os = "ios"))
}

/// Linux `.deb`, `.rpm`, or unpackaged installs cannot replace themselves without root: only AppImage can.
pub fn cannot_self_update() -> bool {
    cfg!(target_os = "linux") && std::env::var_os("APPIMAGE").is_none()
}

fn notification_body(info: &UpdateInfo) -> String {
    let first = info.notes.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
    if first.is_empty() {
        if info.kind == "manual" {
            "Open FlowLink to download the update.".into()
        } else {
            "Open FlowLink to install the update.".into()
        }
    } else {
        first.chars().take(140).collect()
    }
}

impl Updater {
    pub fn new(dir: &Path) -> Updater {
        let path = dir.join("updater.json");
        let stored: Stored = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Updater {
            path,
            installing: AtomicBool::new(false),
            inner: Mutex::new(Inner { stored, ..Inner::default() }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, stored: &Stored) {
        if !self.path.as_os_str().is_empty() {
            if let Ok(bytes) = serde_json::to_vec_pretty(stored) {
                let _ = write_atomic(&self.path, &bytes);
            }
        }
    }

    pub fn current(&self) -> Option<UpdateInfo> {
        if !is_enabled() {
            return None;
        }
        self.lock().info.clone()
    }

    fn snooze(&self, now: i64, hours: u32) {
        let clamped = i64::from(hours.clamp(1, 168));
        let mut inner = self.lock();
        inner.stored.snooze_until = now.saturating_add(clamped * 3600);
        inner.info = None;
        self.save(&inner.stored);
    }

    fn record_up_to_date(&self, now: i64) {
        let mut inner = self.lock();
        inner.stored.last_check = now;
        inner.info = None;
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            inner.pending = None;
        }
        self.save(&inner.stored);
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn record_available(
        &self,
        now: i64,
        manual: bool,
        info: UpdateInfo,
        pending: Option<Update>,
    ) -> Option<(UpdateInfo, bool)> {
        let mut inner = self.lock();
        inner.stored.last_check = now;
        if !manual && now < inner.stored.snooze_until {
            inner.info = None;
            inner.pending = None;
            self.save(&inner.stored);
            return None;
        }
        if manual {
            inner.stored.snooze_until = 0;
        }
        let should_notify = inner.stored.notified_version.as_deref() != Some(info.version.as_str());
        if should_notify {
            inner.stored.notified_version = Some(info.version.clone());
        }
        inner.info = Some(info.clone());
        inner.pending = pending;
        self.save(&inner.stored);
        Some((info, should_notify))
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn pending(&self) -> Option<Update> {
        self.lock().pending.clone()
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct Checked {
    info: UpdateInfo,
    pending: Option<Update>,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn check_inner(app: &AppHandle) -> Result<Option<Checked>, String> {
    let updater = app.updater().map_err(|e| e.to_string())?;
    let Some(update) = updater.check().await.map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    if !is_newer(env!("CARGO_PKG_VERSION"), &update.version) {
        return Ok(None);
    }
    let raw = serde_json::to_string(&update.raw_json).map_err(|e| e.to_string())?;
    let manifest = if raw != "null" { Some(parse_manifest(&raw)?) } else { None };
    let notes = update
        .body
        .clone()
        .or_else(|| manifest.as_ref().and_then(|m| m.notes.clone()))
        .unwrap_or_default();
    if cannot_self_update() {
        let has_dpkg = Path::new("/usr/bin/dpkg").exists();
        let url = manifest
            .as_ref()
            .map(|m| select_linux_download(&m.downloads, std::env::consts::ARCH, has_dpkg))
            .unwrap_or_else(|| FALLBACK_DOWNLOAD_URL.into());
        Ok(Some(Checked {
            info: UpdateInfo {
                version: update.version,
                notes,
                kind: "manual".into(),
                download_url: Some(url),
            },
            pending: None,
        }))
    } else {
        Ok(Some(Checked {
            info: UpdateInfo {
                version: update.version.clone(),
                notes,
                kind: "auto".into(),
                download_url: None,
            },
            pending: Some(update),
        }))
    }
}

pub async fn check(app: &AppHandle, manual: bool) -> Result<Option<UpdateInfoDto>, String> {
    if !is_enabled() {
        return Ok(None);
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        match check_inner(app).await {
            Ok(found) => {
                let now = now_secs();
                let me = state(app);
                let Some(checked) = found else {
                    me.updater.record_up_to_date(now);
                    tray::refresh(app);
                    return Ok(None);
                };
                let outcome = me.updater.record_available(now, manual, checked.info, checked.pending);
                tray::refresh(app);
                if let Some((info, should_notify)) = outcome {
                    let _ = app.emit("update-available", &info);
                    if should_notify {
                        let body = notification_body(&info);
                        notify(app, &format!("FlowLink {} is available", info.version), &body);
                    }
                    Ok(Some(info))
                } else {
                    Ok(None)
                }
            }
            Err(why) => {
                eprintln!("updater check failed: {why}");
                state(app).analytics.error("update_check_failed", "updater");
                if manual {
                    Err("Could not check for updates".into())
                } else {
                    Ok(None)
                }
            }
        }
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = (app, manual);
        Ok(None)
    }
}

pub async fn install(app: &AppHandle) -> Result<(), String> {
    if !is_enabled() {
        return Err("Updates are managed by Microsoft Store.".into());
    }
    if cannot_self_update() {
        return Err("Automatic install is only available for AppImage builds on Linux.".into());
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let me = state(app);
        if me.updater.installing.swap(true, Ordering::SeqCst) {
            return Err("An update is already installing.".into());
        }
        struct Reset<'a>(&'a AtomicBool);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _reset = Reset(&me.updater.installing);

        let update = match me.updater.pending() {
            Some(u) => u,
            None => {
                let Some(checked) = check_inner(app).await.map_err(|why| {
                    eprintln!("updater pre-install check failed: {why}");
                    me.analytics.error("update_install_failed", "updater");
                    why
                })? else {
                    return Err("No update is available.".into());
                };
                let Some(u) = checked.pending else {
                    return Err("Automatic install is not available for this package.".into());
                };
                u
            }
        };

        let mut downloaded: u64 = 0;
        let mut last_sent: u64 = 0;
        let chunk_app = app.clone();
        let finish_app = app.clone();
        update
            .download_and_install(
                move |chunk, total| {
                    downloaded = downloaded.saturating_add(chunk as u64);
                    let total = total.unwrap_or(0);
                    if last_sent == 0 || downloaded == total || downloaded.saturating_sub(last_sent) >= 64 * 1024 {
                        last_sent = downloaded;
                        let _ = chunk_app.emit("update-progress", ProgressPayload { downloaded, total });
                    }
                },
                move || {
                    let _ = finish_app.emit("update-progress", ProgressPayload { downloaded: 1, total: 1 });
                },
            )
            .await
            .map_err(|e| {
                let why = e.to_string();
                eprintln!("updater install failed: {why}");
                me.analytics.error("update_install_failed", "updater");
                why
            })?;

        me.analytics.save();
        app.restart()
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = app;
        Err("Updater is not supported on mobile.".into())
    }
}

pub fn snooze(app: &AppHandle, hours: u32) {
    if !is_enabled() {
        return;
    }
    state(app).updater.snooze(now_secs(), hours);
    tray::refresh(app);
}

pub fn get_state(app: &AppHandle) -> Option<UpdateInfoDto> {
    state(app).updater.current()
}

pub fn open_download_page(app: &AppHandle) -> Result<(), String> {
    if !is_enabled() {
        return Err("Updates are managed by Microsoft Store.".into());
    }
    let url = state(app)
        .updater
        .current()
        .and_then(|i| i.download_url)
        .unwrap_or_else(|| FALLBACK_DOWNLOAD_URL.into());
    if !is_allowed_url(&url) {
        return Err("Refused to open an untrusted download URL.".into());
    }
    shell::open_website(&url);
    Ok(())
}

/// Spawns the background schedule (~20 s after startup, then every 24 h).
pub fn start(app: &AppHandle) {
    if !is_enabled() {
        return;
    }
    let app = app.clone();
    let _ = std::thread::Builder::new().name("updater".into()).spawn(move || {
        std::thread::sleep(INITIAL_DELAY);
        loop {
            let (tx, rx) = std::sync::mpsc::channel();
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = check(&handle, false).await;
                let _ = tx.send(());
            });
            if rx.recv().is_err() {
                break;
            }
            std::thread::sleep(CHECK_INTERVAL);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_is_newer_comparisons() {
        assert!(is_newer("1.0.0", "1.0.1"));
        assert!(is_newer("1.0.9", "1.0.10"));
        assert!(is_newer("1.0.99", "1.1.0"));
        assert!(!is_newer("1.1.0", "1.0.99"));
        assert!(!is_newer("1.0.1", "1.0.1"));
        assert!(!is_newer("1.0.2", "1.0.1"));
        assert!(!is_newer("1.0.1", "abc"));
        assert!(!is_newer("abc", "1.0.2"));
        assert!(!is_newer("", "1.0.2"));
        assert!(is_newer("1.0.1", "v1.0.2"));
        assert!(is_newer("v1.0.1", "v1.0.2"));
        assert!(is_newer("1.0.1-beta", "1.0.1"));
        assert!(!is_newer("1.0.1", "1.0.1-beta"));
        assert!(is_newer("1.0.1+build.1", "1.0.2+build.2"));
        assert!(!is_newer("1.0.1+build.1", "1.0.1+build.2"));
    }

    #[test]
    fn manifest_valid() {
        let json = r#"{
            "version": "1.0.2",
            "notes": "Stability fixes",
            "pub_date": "2026-12-09T00:00:00Z",
            "platforms": {
                "windows-x86_64": {
                    "url": "https://flowlink.harshal.dev/downloads/FlowLink_1.0.2_x64-setup.exe",
                    "signature": "dW50cnVzdGVkIGNvbW1lbnQ="
                },
                "linux-x86_64": {
                    "url": "https://flowlink.harshal.dev/downloads/FlowLink_1.0.2_amd64.AppImage",
                    "signature": "dW50cnVzdGVkIGNvbW1lbnQ="
                }
            },
            "downloads": {
                "linux-x86_64-deb": "https://flowlink.harshal.dev/downloads/FlowLink_1.0.2_amd64.deb",
                "linux-x86_64-rpm": "https://flowlink.harshal.dev/downloads/FlowLink-1.0.2-1.x86_64.rpm"
            },
            "android": {
                "version": "1.0.2"
            }
        }"#;
        let m = parse_manifest(json).expect("valid manifest should parse");
        assert_eq!(m.version, "1.0.2");
        assert_eq!(m.notes.as_deref(), Some("Stability fixes"));
        assert_eq!(m.platforms.len(), 2);
        assert_eq!(
            select_linux_download(&m.downloads, "x86_64", true),
            "https://flowlink.harshal.dev/downloads/FlowLink_1.0.2_amd64.deb"
        );
        assert_eq!(
            select_linux_download(&m.downloads, "x86_64", false),
            "https://flowlink.harshal.dev/downloads/FlowLink-1.0.2-1.x86_64.rpm"
        );
        assert_eq!(
            select_linux_download(&m.downloads, "aarch64", true),
            FALLBACK_DOWNLOAD_URL
        );
    }

    #[test]
    fn manifest_missing_version_rejected() {
        let json = r#"{"notes": "no version", "platforms": {}}"#;
        assert!(parse_manifest(json).is_err());
        let empty_ver = r#"{"version": "", "platforms": {}}"#;
        assert!(parse_manifest(empty_ver).is_err());
    }

    #[test]
    fn manifest_http_url_rejected() {
        let platform_http = r#"{
            "version": "1.0.2",
            "platforms": {
                "windows-x86_64": {
                    "url": "http://flowlink.harshal.dev/downloads/FlowLink.exe",
                    "signature": "sig"
                }
            }
        }"#;
        assert!(parse_manifest(platform_http).is_err());

        let download_http = r#"{
            "version": "1.0.2",
            "platforms": {},
            "downloads": {
                "linux-x86_64-deb": "http://flowlink.harshal.dev/downloads/FlowLink.deb"
            }
        }"#;
        assert!(parse_manifest(download_http).is_err());
    }

    #[test]
    fn manifest_foreign_host_rejected() {
        let foreign_platform = r#"{
            "version": "1.0.2",
            "platforms": {
                "windows-x86_64": {
                    "url": "https://evil.example/FlowLink.exe",
                    "signature": "sig"
                }
            }
        }"#;
        assert!(parse_manifest(foreign_platform).is_err());

        let lookalike_host = r#"{
            "version": "1.0.2",
            "platforms": {},
            "downloads": {
                "linux-x86_64-deb": "https://flowlink.harshal.dev.evil.example/FlowLink.deb"
            }
        }"#;
        assert!(parse_manifest(lookalike_host).is_err());
    }

    #[test]
    fn manifest_empty_string_rejected() {
        assert!(parse_manifest("").is_err());
        assert!(parse_manifest("   \n\t  ").is_err());
    }

    #[test]
    fn manifest_huge_input_rejected() {
        let padding = "a".repeat(MAX_MANIFEST_BYTES + 1);
        let huge = format!(r#"{{"version":"1.0.2","notes":"{padding}","platforms":{{}}}}"#);
        assert!(parse_manifest(&huge).is_err());
    }

    #[test]
    fn snooze_and_once_per_version_notification() {
        let updater = Updater {
            path: PathBuf::new(),
            installing: AtomicBool::new(false),
            inner: Mutex::new(Inner::default()),
        };
        let info = UpdateInfo {
            version: "1.0.2".into(),
            notes: "Fixes".into(),
            kind: "auto".into(),
            download_url: None,
        };

        // First automatic discovery notifies once.
        let (_, notify_first) = updater.record_available(1_000, false, info.clone(), None).expect("shown");
        assert!(notify_first);

        // Snooze for 24 h hides the pending update and silences automatic checks while snoozed.
        updater.snooze(1_000, 24);
        assert!(updater.lock().info.is_none());
        assert!(updater.record_available(2_000, false, info.clone(), None).is_none());

        // Manual check ignores snooze, but does not re-send OS notification for the same version.
        let (_, notify_again) = updater.record_available(2_500, true, info, None).expect("manual ignores snooze");
        assert!(!notify_again);
    }
}
