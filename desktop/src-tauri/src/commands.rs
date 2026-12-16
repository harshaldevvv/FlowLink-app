//! What the window may ask for. The webview has no file or shell access of its own.

use crate::{autostart_enabled, copy_held_clip, has_file_menu, send_clipboard, set_autostart, shell, state, sync_file_menu, tray, updater};
use flowlink_core::crypto::{generate_long_key, is_long_key};
use flowlink_core::engine::{Entry, PeerView};
use flowlink_core::license::{LicenseServer, Status};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use tauri::{AppHandle, Emitter, Wry};
use tauri_plugin_dialog::DialogExt;

const BUY_URL: &str = "https://flowlink.harshal.dev/#pricing";
const PRIVACY_URL: &str = "https://flowlink.harshal.dev/privacy";
const MANAGE_URL: &str = "https://flowlink.harshal.dev/manage";
const REFUND_URL: &str = "https://flowlink.harshal.dev/refund";

#[derive(Serialize)]
struct Options {
    device_name: String,
    sync_key: String,
    auto_send_clipboard: bool,
    auto_receive_clipboard: bool,
    sync_images: bool,
    download_folder: String,
    explorer_menu: bool,
    autostart: bool,
    paused: bool,
    use_remote: bool,
}

#[derive(Serialize, Clone)]
pub struct AccountDto {
    pub signed_in: bool,
    pub email: Option<String>,
    pub lifetime: bool,
    pub remote: bool,
    pub remote_valid_until: Option<u64>,
}

fn account_dto(engine: &flowlink_core::engine::Engine) -> AccountDto {
    let now = flowlink_core::now_ms().max(0) as u64;
    match engine.account_state().filter(|a| a.token_valid_at(now)) {
        Some(a) => AccountDto {
            signed_in: true,
            email: Some(a.email.clone()),
            lifetime: a.has_lifetime(),
            remote: engine.has_remote_account(),
            remote_valid_until: a.remote_valid_until,
        },
        None => AccountDto {
            signed_in: false,
            email: None,
            lifetime: false,
            remote: false,
            remote_valid_until: None,
        },
    }
}

#[derive(Serialize)]
struct Snapshot {
    version: String,
    onboarded: bool,
    /// None until the user has answered.
    analytics_consent: Option<bool>,
    remote_ui: bool,
    /// Whether this build can add "Send with FlowLink" to the file manager.
    file_menu: bool,
    /// False for the Microsoft Store package, where the Store manages updates.
    updater: bool,
    platform: &'static str,
    options: Options,
    peers: Vec<PeerView>,
    history: Vec<Entry>,
    license: Status,
    account: AccountDto,
    staged: Vec<PathBuf>,
    held_from: Option<String>,
    long_key: bool,
    relay_status: String,
}

#[tauri::command]
fn snapshot(app: AppHandle) -> Snapshot {
    let me = state(&app);
    let s = me.engine.settings();
    if !s.first_run_done {
        let _ = me.engine.update_settings(|s| s.first_run_done = true);
    }
    let staged = me.staged.lock().unwrap().clone();
    let held_from = me.held_clip.lock().unwrap().as_ref().map(|c| c.from.clone());
    let long_key = is_long_key(&s.sync_key);
    let use_remote = s.use_remote.unwrap_or(me.engine.has_remote_account());
    Snapshot {
        version: app.package_info().version.to_string(),
        onboarded: s.onboarded,
        analytics_consent: me.analytics.consent(),
        remote_ui: flowlink_core::license::remote_for_sale(),
        file_menu: has_file_menu(),
        updater: updater::is_enabled(),
        platform: flowlink_core::engine::PLATFORM,
        options: Options {
            device_name: s.device_name,
            sync_key: s.sync_key,
            auto_send_clipboard: s.auto_send_clipboard,
            auto_receive_clipboard: s.auto_receive_clipboard,
            sync_images: s.sync_images,
            download_folder: s.download_folder,
            explorer_menu: s.explorer_menu,
            autostart: autostart_enabled(&app),
            paused: me.paused.load(Ordering::Relaxed),
            use_remote,
        },
        peers: me.engine.peers(),
        history: me.engine.history(),
        license: me.engine.license_status(),
        account: account_dto(&me.engine),
        staged,
        held_from,
        long_key,
        relay_status: me.engine.relay_status(),
    }
}

#[derive(Deserialize)]
#[serde(tag = "name", content = "value", rename_all = "snake_case")]
enum Change {
    DeviceName(String),
    AutoSendClipboard(bool),
    AutoReceiveClipboard(bool),
    SyncImages(bool),
    ExplorerMenu(bool),
    Autostart(bool),
    Paused(bool),
    UseRemote(bool),
}

#[tauri::command]
fn change(app: AppHandle, option: Change) -> Result<(), String> {
    let me = state(&app);
    let save = |f: &dyn Fn(&mut flowlink_core::settings::Settings)| me.engine.update_settings(f).map_err(|e| e.to_string());
    match option {
        Change::DeviceName(name) => {
            let name: String = name.chars().filter(|c| !c.is_control()).take(60).collect();
            let name = name.trim().to_string();
            if name.is_empty() {
                return Err("The name cannot be empty.".into());
            }
            save(&|s| s.device_name = name.clone())?;
            me.engine.say_hello(&[]);
        }
        Change::AutoSendClipboard(on) => {
            save(&|s| s.auto_send_clipboard = on)?;
            tray::refresh(&app);
        }
        Change::AutoReceiveClipboard(on) => save(&|s| s.auto_receive_clipboard = on)?,
        Change::SyncImages(on) => save(&|s| s.sync_images = on)?,
        Change::ExplorerMenu(on) => {
            save(&|s| s.explorer_menu = on)?;
            sync_file_menu(&app);
        }
        Change::Autostart(on) => set_autostart(&app, on)?,
        Change::Paused(on) => {
            me.paused.store(on, Ordering::Relaxed);
            if on {
                me.analytics.feature("clipboard_paused");
            }
            tray::refresh(&app);
        }
        Change::UseRemote(on) => {
            if on {
                let now = flowlink_core::now_ms().max(0) as u64;
                if !me.engine.account_state().is_some_and(|a| a.token_valid_at(now)) {
                    return Err("Sign in to use Remote".into());
                }
                if !me.engine.has_remote_account() {
                    return Err("This account has no Remote subscription".into());
                }
                if !is_long_key(&me.engine.settings().sync_key) {
                    return Err("Settings > Advanced > Make key stronger first.".into());
                }
            }
            save(&|s| s.use_remote = Some(on))?;
        }
    }
    Ok(())
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_key(app: AppHandle, key: String) -> Result<(), String> {
    blocking(move || {
        let me = state(&app);
        me.engine.set_key(&key)?;
        me.analytics.feature("key_saved");
        Ok(())
    })
    .await?
}

#[tauri::command]
fn new_key(app: AppHandle) -> String {
    let _ = state(&app);
    generate_long_key() // one strong key for everyone, so Remote never needs a second step
}

/// QR code (SVG) a phone scans to get this computer's sync key and license.
#[tauri::command]
async fn pair_qr(app: AppHandle) -> Result<String, String> {
    let ticket = tauri::async_runtime::spawn_blocking(flowlink_core::account::pair_ticket).await.ok().flatten();
    let me = state(&app);
    let sign_in = ticket.as_ref().map(|(t, v)| (t.as_str(), v.as_str()));
    let link = me.engine.pair_link(sign_in).ok_or("Set a sync key first.")?;
    let code = qrcode::QrCode::new(link).map_err(|e| e.to_string())?;
    me.analytics.feature("pair_code_shown");
    Ok(code.render::<qrcode::render::svg::Color>().min_dimensions(240, 240).build())
}

#[tauri::command]
fn new_long_key() -> String {
    generate_long_key()
}

#[tauri::command]
async fn add_address(app: AppHandle, address: String) -> Result<(), String> {
    let ip: Ipv4Addr = address.trim().parse().map_err(|_| "Enter an IPv4 address like 192.168.1.20.")?;
    if state(&app).engine.keys().is_none() {
        return Err("Set a sync key first.".into());
    }
    let probing = app.clone();
    if blocking(move || state(&probing).engine.probe(ip)).await? {
        state(&app).analytics.feature("device_added_by_ip");
        Ok(())
    } else {
        Err(format!("No FlowLink with your sync key answered at {ip}."))
    }
}

#[tauri::command]
fn forget(app: AppHandle, id: String) {
    let me = state(&app);
    me.engine.forget(&id);
    me.analytics.feature("device_forgotten");
}

#[tauri::command]
async fn send_files(app: AppHandle, peer: String, paths: Vec<PathBuf>) -> Result<usize, String> {
    let r = blocking(move || state(&app).engine.send_files(&paths, &peer)).await?;
    match r.error {
        None => Ok(r.sent),
        Some(why) => Err(format!("{} of {} not sent. {why}", r.failed, r.sent + r.failed)),
    }
}

/// Sends the clipboard to one device, or to all that are online.
#[tauri::command]
async fn send_clip(app: AppHandle, peer: Option<String>) -> Result<usize, String> {
    let targets = match peer {
        Some(p) => vec![p],
        None => state(&app).engine.online_ids(),
    };
    blocking(move || send_clipboard(&app, targets)).await?
}

#[tauri::command]
async fn pick(app: AppHandle, folder: bool) -> Result<Vec<PathBuf>, String> {
    blocking(move || {
        let dialog = app.dialog().file();
        let picked = if folder {
            dialog.blocking_pick_folder().map(|p| vec![p])
        } else {
            dialog.blocking_pick_files()
        };
        picked.unwrap_or_default().into_iter().filter_map(|p| p.into_path().ok()).collect()
    })
    .await
}

#[tauri::command]
async fn choose_download_folder(app: AppHandle) -> Result<Option<String>, String> {
    blocking(move || {
        let Some(path) = app.dialog().file().blocking_pick_folder().and_then(|p| p.into_path().ok()) else {
            return Ok(None);
        };
        let text = path.to_string_lossy().into_owned();
        state(&app).engine.update_settings(|s| s.download_folder = text.clone()).map_err(|e| e.to_string())?;
        Ok(Some(text))
    })
    .await?
}

#[tauri::command]
fn clear_staged(app: AppHandle) {
    state(&app).staged.lock().unwrap().clear();
}

#[tauri::command]
fn open_downloads(app: AppHandle) {
    let folder = PathBuf::from(state(&app).engine.settings().download_folder);
    let _ = std::fs::create_dir_all(&folder);
    shell::reveal(&folder);
}

/// Only paths that are in the history can be shown.
#[tauri::command]
fn reveal(app: AppHandle, path: String) {
    if state(&app).engine.history().iter().any(|e| e.path.as_deref() == Some(path.as_str())) {
        shell::reveal(&PathBuf::from(path));
    }
}

#[tauri::command]
fn clear_history(app: AppHandle) {
    state(&app).engine.clear_history();
}

#[tauri::command]
fn copy_held(app: AppHandle) {
    copy_held_clip(&app);
}

#[tauri::command]
fn fix_firewall() -> Result<(), String> {
    shell::fix_firewall()
}

#[tauri::command]
async fn activate(app: AppHandle, key: String) -> Result<Status, String> {
    blocking(move || {
        let me = state(&app);
        let trimmed = key.trim().to_string();
        let result = me.engine.activate(&LicenseServer::new(me.engine.account_ctx().1), &trimmed);
        match &result {
            Ok(_) => {
                let (license_id, email) = me.engine.license_identity();
                me.analytics.set_identity(license_id, email);
                me.analytics.feature("license_activated");
                if me.engine.account_state().is_some() {
                    let linking = app.clone();
                    std::thread::spawn(move || {
                        flowlink_core::account::link_license("dodo", &trimmed);
                        let _ = linking.emit("account", ());
                    });
                }
            }
            Err(_) => me.analytics.error("activation_failed", "license"),
        }
        result
    })
    .await?
}

#[tauri::command]
async fn remove_license(app: AppHandle) -> Result<Status, String> {
    blocking(move || {
        let me = state(&app);
        me.engine.remove_license(&LicenseServer::new(me.engine.account_ctx().1))
    })
    .await?
}

#[tauri::command]
fn account_status(app: AppHandle) -> AccountDto {
    account_dto(&state(&app).engine)
}

/// Runs a blocking account call with the engine's data folder and relay address.
async fn with_account<T: Send + 'static>(
    app: AppHandle,
    f: impl FnOnce(&std::path::Path, &str) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    blocking(move || {
        let me = state(&app);
        let (dir, base) = me.engine.account_ctx();
        let out = f(&dir, &base);
        // Sign-in, sign-out, a revoked token or a license change all land here.
        me.engine.account_changed();
        let _ = app.emit("account", ());
        out
    })
    .await?
}

#[tauri::command]
async fn account_signup(app: AppHandle, email: String, password: String) -> Result<(), String> {
    with_account(app, move |_, base| flowlink_core::account::signup_at(base, &email, &password)).await
}

/// A key entered before signing in joins the account, so the same purchase unlocks the other devices.
fn link_key(dir: &std::path::Path, base: &str, key: Option<&str>) {
    if let Some(key) = key {
        flowlink_core::account::link_license_at(dir, base, "dodo", key);
    }
}

#[tauri::command]
async fn account_verify_email(app: AppHandle, email: String, code: String) -> Result<AccountDto, String> {
    let key = state(&app).engine.active_license_key();
    with_account(app.clone(), move |dir, base| {
        flowlink_core::account::verify_email_at(dir, base, &email, &code)?;
        link_key(dir, base, key.as_deref());
        Ok(())
    })
    .await?;
    Ok(account_dto(&state(&app).engine))
}

#[tauri::command]
async fn account_login(app: AppHandle, email: String, password: String) -> Result<AccountDto, String> {
    let key = state(&app).engine.active_license_key();
    with_account(app.clone(), move |dir, base| {
        flowlink_core::account::login_at(dir, base, &email, &password)?;
        link_key(dir, base, key.as_deref());
        Ok(())
    })
    .await?;
    Ok(account_dto(&state(&app).engine))
}

#[tauri::command]
async fn account_forgot(app: AppHandle, email: String) -> Result<(), String> {
    with_account(app, move |_, base| flowlink_core::account::forgot_at(base, &email)).await
}

#[tauri::command]
async fn account_reset(app: AppHandle, email: String, code: String, new_password: String) -> Result<(), String> {
    with_account(app, move |_, base| flowlink_core::account::reset_at(base, &email, &code, &new_password)).await
}

#[tauri::command]
async fn account_google(app: AppHandle, browser: Option<String>) -> Result<AccountDto, String> {
    let key = state(&app).engine.active_license_key();
    with_account(app.clone(), move |dir, base| {
        flowlink_core::account::google_sign_in_at(dir, base, |url| shell::open_auth_url(url, browser.as_deref()))?;
        link_key(dir, base, key.as_deref());
        Ok(())
    })
    .await?;
    Ok(account_dto(&state(&app).engine))
}

#[tauri::command]
fn list_browsers() -> Vec<shell::Browser> {
    shell::browsers()
}

#[tauri::command]
async fn account_info(app: AppHandle) -> Result<flowlink_core::account::AccountInfo, String> {
    with_account(app, move |dir, base| flowlink_core::account::info_at(dir, base)).await
}

#[tauri::command]
async fn account_change_password(app: AppHandle, current: String, new_password: String) -> Result<(), String> {
    with_account(app, move |dir, base| flowlink_core::account::change_password_at(dir, base, &current, &new_password)).await
}

#[tauri::command]
async fn account_sessions(app: AppHandle) -> Result<Vec<flowlink_core::account::SessionInfo>, String> {
    with_account(app, move |dir, base| flowlink_core::account::sessions_at(dir, base)).await
}

#[tauri::command]
async fn account_revoke(app: AppHandle, id: String) -> Result<(), String> {
    with_account(app, move |dir, base| flowlink_core::account::revoke_session_at(dir, base, &id)).await
}

#[tauri::command]
async fn account_sign_out(app: AppHandle) -> Result<AccountDto, String> {
    with_account(app.clone(), move |dir, base| {
        flowlink_core::account::logout_at(dir, base);
        Ok(())
    })
    .await?;
    Ok(account_dto(&state(&app).engine))
}

#[tauri::command]
async fn account_sign_out_all(app: AppHandle) -> Result<AccountDto, String> {
    with_account(app.clone(), move |dir, base| flowlink_core::account::logout_all_at(dir, base)).await?;
    Ok(account_dto(&state(&app).engine))
}

#[tauri::command]
async fn account_delete(app: AppHandle, password: String) -> Result<AccountDto, String> {
    with_account(app.clone(), move |dir, base| flowlink_core::account::delete_account_at(dir, base, &password)).await?;
    Ok(account_dto(&state(&app).engine))
}

#[tauri::command]
async fn account_delete_code(app: AppHandle) -> Result<(), String> {
    with_account(app, move |dir, base| flowlink_core::account::delete_code_at(dir, base)).await
}

#[tauri::command]
async fn account_delete_with_code(app: AppHandle, code: String) -> Result<AccountDto, String> {
    with_account(app.clone(), move |dir, base| flowlink_core::account::delete_account_with_code_at(dir, base, &code)).await?;
    Ok(account_dto(&state(&app).engine))
}

#[tauri::command]
fn start_trial(app: AppHandle) -> Result<Status, String> {
    let me = state(&app);
    let was_new = me.engine.license_status() == Status::New;
    let status = me.engine.start_trial()?;
    if was_new {
        me.analytics.trial_start();
    }
    Ok(status)
}

#[tauri::command]
fn finish_onboarding(app: AppHandle) -> Result<(), String> {
    state(&app).engine.update_settings(|s| s.onboarded = true).map_err(|e| e.to_string())
}

#[tauri::command]
fn set_analytics(app: AppHandle, on: bool, source: String) -> Result<(), String> {
    if source != "onboarding" && source != "settings" {
        return Err("Unknown source.".into());
    }
    let analytics = &state(&app).analytics;
    if on { analytics.accept(&source) } else { analytics.decline(&source) }
    Ok(())
}

#[tauri::command]
fn track_screen(app: AppHandle, screen: String) {
    state(&app).analytics.screen_view(&screen);
}

#[tauri::command]
fn track_click(app: AppHandle, element: String, screen: Option<String>) {
    state(&app).analytics.click(&element, screen.as_deref());
}

#[tauri::command]
fn track_answer(app: AppHandle, question: String, answer: Vec<String>) {
    state(&app).analytics.answer(&question, &answer);
}

#[tauri::command]
fn track_paywall(app: AppHandle, source: String) {
    state(&app).analytics.paywall_view(&source);
}

#[tauri::command]
fn open_page(page: String) {
    if page == "author" {
        shell::open_author();
        return;
    }
    shell::open_website(match page.as_str() {
        "privacy" => PRIVACY_URL,
        "manage" => MANAGE_URL,
        "refund" => REFUND_URL,
        _ => BUY_URL,
    });
}

#[tauri::command]
async fn check_for_update(app: AppHandle, manual: Option<bool>) -> Result<Option<updater::UpdateInfoDto>, String> {
    updater::check(&app, manual.unwrap_or(true)).await
}

#[tauri::command]
async fn install_update(app: AppHandle) -> Result<(), String> {
    updater::install(&app).await
}

#[tauri::command]
fn snooze_update(app: AppHandle, hours: Option<u32>) {
    updater::snooze(&app, hours.unwrap_or(24));
}

#[tauri::command]
fn get_update_state(app: AppHandle) -> Option<updater::UpdateInfoDto> {
    updater::get_state(&app)
}

#[tauri::command]
fn open_download_page(app: AppHandle) -> Result<(), String> {
    updater::open_download_page(&app)
}

pub fn handler() -> impl Fn(tauri::ipc::Invoke<Wry>) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        snapshot,
        change,
        set_key,
        new_key,
        new_long_key,
        pair_qr,
        add_address,
        forget,
        send_files,
        send_clip,
        pick,
        choose_download_folder,
        clear_staged,
        open_downloads,
        reveal,
        clear_history,
        copy_held,
        fix_firewall,
        activate,
        remove_license,
        account_status,
        account_signup,
        account_verify_email,
        account_login,
        account_forgot,
        account_reset,
        account_google,
        list_browsers,
        account_info,
        account_change_password,
        account_delete_code,
        account_delete_with_code,
        account_sessions,
        account_revoke,

        account_sign_out,
        account_sign_out_all,
        account_delete,
        start_trial,
        finish_onboarding,
        set_analytics,
        track_screen,
        track_click,
        track_answer,
        track_paywall,
        open_page,
        check_for_update,
        install_update,
        snooze_update,
        get_update_state,
        open_download_page,
    ]
}
