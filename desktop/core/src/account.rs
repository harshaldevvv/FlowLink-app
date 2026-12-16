//! Optional FlowLink account (docs/ACCOUNTS.md, contract v2): email + password or Google sign-in so a new
//! device can unlock Lifetime without a key, and so FlowLink Remote can verify its subscription.
//!
//! Local sync never needs an account. Passwords are never stored. Passwords, codes, tokens and emails are never logged.

use crate::settings::{data_dir, write_atomic};
use crate::{now_ms, RELAY_URL};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const FILE_NAME: &str = "account.json";

/// Stored in `account.json` beside `license.json`.
///
/// For `remote_valid_until`:
/// - `None`: no active Remote entitlement at the last check (or not checked yet).
/// - `Some(0)`: Remote was active at the last check with no known expiry timestamp.
/// - `Some(ts)`: Remote was active at the last check and valid until `ts` (ms since Unix epoch).
#[derive(Serialize, Deserialize, Clone, Default, PartialEq)]
#[serde(default)]
pub struct AccountState {
    pub token: String,
    pub email: String,
    #[serde(alias = "expiresAt")]
    pub expires_at: u64,
    pub lifetime: bool,
    /// The server's signed proof that this computer may use the account's Lifetime (docs/LICENSING.md).
    pub receipt: String,
    #[serde(alias = "remoteValidUntil")]
    pub remote_valid_until: Option<u64>,
    #[serde(alias = "checkedAt")]
    pub checked_at: u64,
}

impl fmt::Debug for AccountState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountState")
            .field("token", &"[redacted]")
            .field("email", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("lifetime", &self.lifetime)
            .field("remote_valid_until", &self.remote_valid_until)
            .field("checked_at", &self.checked_at)
            .finish()
    }
}

impl AccountState {
    pub fn has_lifetime(&self) -> bool {
        !self.token.is_empty() && self.lifetime
    }

    pub fn token_valid_at(&self, now: u64) -> bool {
        !self.token.is_empty() && (self.expires_at == 0 || self.expires_at > now)
    }

    /// Returns `Some(token)` only if signed in (with a non-expired account token) and either
    /// `remote_valid_until` is in the future or unknown-but-remote was true at last check (`Some(0)`).
    pub fn remote_token_at(&self, now: u64) -> Option<String> {
        if !self.token_valid_at(now) {
            return None;
        }
        let ok = match self.remote_valid_until {
            None => false,
            Some(0) => true,
            Some(until) => until > now,
        };
        ok.then(|| self.token.clone())
    }
}

fn now_u64() -> u64 {
    now_ms().max(0) as u64
}

fn base_url() -> String {
    let url = cfg!(debug_assertions).then(|| std::env::var("FLOWLINK_RELAY_URL").ok()).flatten();
    url.unwrap_or_else(|| RELAY_URL.into()).trim_end_matches('/').to_string()
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(20)).redirects(0).build()
}

pub fn account_path(dir: &Path) -> PathBuf {
    dir.join(FILE_NAME)
}

pub fn load_in(dir: &Path) -> Option<AccountState> {
    let bytes = std::fs::read(account_path(dir)).ok()?;
    let state: AccountState = serde_json::from_slice(&bytes).ok()?;
    (!state.token.is_empty()).then_some(state)
}

pub fn load() -> Option<AccountState> {
    load_in(&data_dir())
}

pub fn save_in(dir: &Path, state: &AccountState) -> std::io::Result<()> {
    write_atomic(&account_path(dir), &serde_json::to_vec_pretty(state)?)
}

pub fn sign_out_in(dir: &Path) {
    let _ = std::fs::remove_file(account_path(dir));
}

pub fn sign_out() {
    sign_out_in(&data_dir());
}

pub fn remote_token_in(dir: &Path, now: u64) -> Option<String> {
    load_in(dir).and_then(|s| s.remote_token_at(now))
}

pub fn remote_token() -> Option<String> {
    remote_token_in(&data_dir(), now_u64())
}


/// Sentinel error text: login/verify needs the 6-digit email code first.
pub const EMAIL_UNVERIFIED: &str = "email_unverified";

const NETWORK_DOWN: &str = "Could not reach FlowLink. Check your internet connection.";
const BAD_ANSWER: &str = "FlowLink sent an unexpected answer.";
const GOOGLE_TIMEOUT: Duration = Duration::from_secs(300);
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

pub fn clean_email(email: &str) -> Result<String, String> {
    let trimmed = email.trim();
    if trimmed.is_empty()
        || trimmed.len() > 254
        || trimmed.matches('@').count() != 1
        || trimmed.starts_with('@')
        || trimmed.ends_with('@')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Enter a valid email address.".into());
    }
    Ok(trimmed.to_string())
}

/// Same length rule as the relay (10 to 128 characters); the relay checks the rest.
pub fn check_password(password: &str) -> Result<(), String> {
    let n = password.chars().count();
    if !(10..=128).contains(&n) {
        return Err("Use a password of 10 to 128 characters.".into());
    }
    Ok(())
}

pub fn clean_code(code: &str) -> Result<String, String> {
    let digits: String = code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Enter the 6-digit code from your email.".into());
    }
    Ok(digits)
}

/// Free-text label for the relay's device list (at most 60 characters).
pub fn device_label() -> String {
    let host = gethostname::gethostname().to_string_lossy().into_owned();
    let os = match std::env::consts::OS {
        "windows" => "Windows",
        "macos" => "macOS",
        "linux" => "Linux",
        other => other,
    };
    let label = if host.trim().is_empty() { os.to_string() } else { format!("{} ({os})", host.trim()) };
    label.chars().filter(|c| !c.is_control()).take(60).collect()
}

/// Turns a relay error into text for the window. Never includes request content.
pub fn map_error(status: u16, code: &str, retry_after: Option<u64>) -> String {
    match (status, code) {
        (_, "email_unverified") => EMAIL_UNVERIFIED.into(),
        (_, "invalid_credentials") => "Wrong email or password.".into(),
        (_, "bad_code") => "That code is wrong or has expired. Check it or ask for a new code.".into(),
        (_, "locked") => {
            let mins = retry_after.map(|s| s.div_ceil(60).max(1)).unwrap_or(1);
            format!("Too many wrong attempts. Try again in {mins} minute{}.", if mins == 1 { "" } else { "s" })
        }
        (429, _) | (_, "rate_limited") => "Too many attempts. Wait a minute and try again.".into(),
        (_, "weak_password") | (_, "password_pwned") | (_, "password_common") | (_, "invalid_password") => {
            "Choose a stronger password: 10 or more characters, not common, not part of your email.".into()
        }
        (_, "invalid_email") => "Enter a valid email address.".into(),
        (401, _) => "Your sign-in expired. Please sign in again.".into(),
        (400, _) => "FlowLink could not use that. Check what you entered.".into(),
        (503, _) => "FlowLink is busy right now. Try again in a moment.".into(),
        _ => format!("The sign-in server answered {status}. Try again later."),
    }
}

struct ApiError {
    status: u16,
    code: String,
    message: String,
}

impl ApiError {
    fn net() -> ApiError {
        ApiError { status: 0, code: String::new(), message: NETWORK_DOWN.into() }
    }
}

fn read_error(status: u16, r: ureq::Response) -> ApiError {
    let retry_after = r.header("retry-after").and_then(|v| v.trim().parse::<u64>().ok());
    let body = r.into_json::<serde_json::Value>().ok();
    let code = body.as_ref().and_then(|v| v["error"].as_str()).unwrap_or("").to_string();
    let retry = body.as_ref().and_then(|v| v["retryAfter"].as_u64()).or(retry_after);
    let message = map_error(status, &code, retry);
    ApiError { status, code, message }
}

fn call(
    method: &str,
    base: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value, ApiError> {
    let url = format!("{}{}", base.trim_end_matches('/'), path);
    let mut req = agent().request(method, &url);
    if let Some(token) = bearer {
        req = req.set("Authorization", &format!("Bearer {token}"));
    }
    let result = match body {
        Some(b) => req.send_json(b),
        None => req.call(),
    };
    match result {
        Ok(r) => Ok(r.into_json::<serde_json::Value>().unwrap_or(serde_json::Value::Null)),
        Err(ureq::Error::Status(code, r)) => Err(read_error(code, r)),
        Err(_) => Err(ApiError::net()),
    }
}

/// Signed-in call. A 401 means the token was revoked: sign out here, keep any key-activated license.
fn authed(
    dir: &Path,
    base: &str,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
    let state = load_in(dir).ok_or("Not signed in.")?;
    match call(method, base, path, Some(&state.token), body) {
        Ok(v) => Ok(v),
        // Only a revoked token signs out; `invalid_credentials` (wrong current password) must not.
        Err(e) if e.status == 401 && e.code == "unauthorized" => {
            sign_out_in(dir);
            Err("Your sign-in expired. Please sign in again.".into())
        }
        Err(e) => Err(e.message),
    }
}

/// Applies a `200` JSON body from `GET /v1/account` or `POST /v1/account/license` onto `state`.
pub(crate) fn apply_account_body(state: &mut AccountState, body: &serde_json::Value, now: u64) -> Result<(), String> {
    let lifetime = body["lifetime"].as_bool().ok_or("FlowLink sent an unexpected account answer.")?;
    if let Some(email) = body["email"].as_str().filter(|s| !s.is_empty()) {
        state.email = email.to_string();
    }
    state.lifetime = lifetime;
    state.remote_valid_until = match &body["remote"] {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(false) => None,
        serde_json::Value::Bool(true) => Some(0),
        serde_json::Value::Object(map) => {
            let until = map.get("validUntil").and_then(|v| v.as_u64()).unwrap_or(0);
            Some(until)
        }
        _ => None,
    };
    state.checked_at = now;
    Ok(())
}

/// Builds the stored account from a relay `Session` body `{ token, email, expiresAt, accountId }`.
pub fn session_state(body: &serde_json::Value, fallback_email: &str) -> Result<AccountState, String> {
    let token = body["token"]
        .as_str()
        .filter(|t| !t.is_empty() && t.len() <= 512 && t.bytes().all(|c| c.is_ascii_graphic()))
        .ok_or(BAD_ANSWER)?;
    let expires_at = body["expiresAt"].as_u64().filter(|&t| t > 0).ok_or(BAD_ANSWER)?;
    let email = body["email"].as_str().filter(|s| !s.is_empty()).unwrap_or(fallback_email);
    Ok(AccountState {
        token: token.into(),
        email: email.into(),
        expires_at,
        lifetime: false,
        receipt: String::new(),
        remote_valid_until: None,
        checked_at: 0,
    })
}

fn finish_sign_in(dir: &Path, base: &str, body: &serde_json::Value, fallback_email: &str) -> Result<AccountState, String> {
    let state = session_state(body, fallback_email)?;
    save_in(dir, &state).map_err(|e| format!("Signed in, but the account could not be saved: {e}"))?;
    Ok(refresh_at(dir, base).unwrap_or(state))
}

/// True when the cached account facts are older than a day (or from the future) and should be refreshed.
pub fn needs_refresh(state: &AccountState, now: u64) -> bool {
    state.checked_at > now
        || now - state.checked_at >= DAY_MS
        || (state.lifetime && crate::license::needs_receipt(&state.receipt, now as i64))
}

pub fn signup_at(base: &str, email: &str, password: &str) -> Result<(), String> {
    let email = clean_email(email)?;
    check_password(password)?;
    call("POST", base, "/v1/auth/signup", None, Some(serde_json::json!({ "email": email, "password": password })))
        .map(|_| ())
        .map_err(|e| e.message)
}

pub fn verify_email_at(dir: &Path, base: &str, email: &str, code: &str) -> Result<AccountState, String> {
    let email = clean_email(email)?;
    let code = clean_code(code)?;
    let body = call("POST", base, "/v1/auth/verify-email", None, Some(serde_json::json!({ "email": email, "code": code })))
        .map_err(|e| e.message)?;
    finish_sign_in(dir, base, &body, &email)
}

pub fn login_body(email: &str, password: &str, device: &str) -> serde_json::Value {
    serde_json::json!({ "email": email, "password": password, "device": device })
}

pub fn login_at(dir: &Path, base: &str, email: &str, password: &str) -> Result<AccountState, String> {
    let email = clean_email(email)?;
    if password.is_empty() || password.chars().count() > 128 {
        return Err("Wrong email or password.".into());
    }
    let body = call("POST", base, "/v1/auth/login", None, Some(login_body(&email, password, &device_label())))
        .map_err(|e| e.message)?;
    finish_sign_in(dir, base, &body, &email)
}

pub fn forgot_at(base: &str, email: &str) -> Result<(), String> {
    let email = clean_email(email)?;
    call("POST", base, "/v1/auth/password/forgot", None, Some(serde_json::json!({ "email": email })))
        .map(|_| ())
        .map_err(|e| e.message)
}

pub fn reset_at(base: &str, email: &str, code: &str, new_password: &str) -> Result<(), String> {
    let email = clean_email(email)?;
    let code = clean_code(code)?;
    check_password(new_password)?;
    call(
        "POST",
        base,
        "/v1/auth/password/reset",
        None,
        Some(serde_json::json!({ "email": email, "code": code, "newPassword": new_password })),
    )
    .map(|_| ())
    .map_err(|e| e.message)
}

/// An empty `current` sets a first password on a Google-only account (the relay allows it for a session under 10 minutes old).
pub fn change_password_at(dir: &Path, base: &str, current: &str, new_password: &str) -> Result<(), String> {
    check_password(new_password)?;
    let body = if current.is_empty() {
        serde_json::json!({ "newPassword": new_password })
    } else {
        serde_json::json!({ "currentPassword": current, "newPassword": new_password })
    };
    authed(dir, base, "POST", "/v1/account/password", Some(body)).map(|_| ())
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct SessionInfo {
    pub id: String,
    pub device: String,
    pub created_at: u64,
    pub last_seen: u64,
    pub current: bool,
}

pub fn parse_sessions(body: &serde_json::Value) -> Vec<SessionInfo> {
    body.as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|s| {
                    Some(SessionInfo {
                        id: s["id"].as_str().filter(|i| !i.is_empty())?.to_string(),
                        device: s["device"].as_str().filter(|d| !d.is_empty()).unwrap_or("Unknown device").to_string(),
                        created_at: s["createdAt"].as_u64().unwrap_or(0),
                        last_seen: s["lastSeen"].as_u64().unwrap_or(0),
                        current: s["current"].as_bool().unwrap_or(false),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn sessions_at(dir: &Path, base: &str) -> Result<Vec<SessionInfo>, String> {
    authed(dir, base, "GET", "/v1/account/sessions", None).map(|b| parse_sessions(&b))
}

pub fn revoke_session_at(dir: &Path, base: &str, id: &str) -> Result<(), String> {
    if id.is_empty() || !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
        return Err("Unknown device.".into());
    }
    authed(dir, base, "DELETE", &format!("/v1/account/sessions/{id}"), None).map(|_| ())
}

/// Tells the relay to end this session (best effort), then forgets the token here.
pub fn logout_at(dir: &Path, base: &str) {
    if let Some(state) = load_in(dir) {
        if !state.receipt.is_empty() {
            let body = serde_json::json!({ "device": crate::license::device_hash() });
            let _ = call("POST", base, "/v1/license/release", Some(&state.token), Some(body));
        }
        let _ = call("POST", base, "/v1/auth/logout", Some(&state.token), None);
    }
    sign_out_in(dir);
}

pub fn logout_all_at(dir: &Path, base: &str) -> Result<(), String> {
    authed(dir, base, "POST", "/v1/auth/logout-all", None)?;
    sign_out_in(dir);
    Ok(())
}

pub fn delete_account_at(dir: &Path, base: &str, password: &str) -> Result<(), String> {
    if password.is_empty() {
        return Err("Enter your password to delete the account.".into());
    }
    authed(dir, base, "DELETE", "/v1/account", Some(serde_json::json!({ "password": password })))?;
    sign_out_in(dir);
    Ok(())
}

/// Google-only accounts: mails a reset-purpose code to the signed-in email (docs/ACCOUNTS.md).
pub fn delete_code_at(dir: &Path, base: &str) -> Result<(), String> {
    let email = load_in(dir).ok_or("Not signed in.")?.email;
    forgot_at(base, &email)
}

/// Deletes the account with the 6-digit code mailed by `delete_code_at`.
pub fn delete_account_with_code_at(dir: &Path, base: &str, code: &str) -> Result<(), String> {
    let code = clean_code(code)?;
    authed(dir, base, "DELETE", "/v1/account", Some(serde_json::json!({ "code": code })))?;
    sign_out_in(dir);
    Ok(())
}

/// Account facts for the settings screen.
#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct AccountInfo {
    pub has_password: bool,
    pub google: bool,
}

pub fn info_at(dir: &Path, base: &str) -> Result<AccountInfo, String> {
    let body = authed(dir, base, "GET", "/v1/account", None)?;
    Ok(AccountInfo {
        has_password: body["hasPassword"].as_bool().unwrap_or(false),
        google: body["google"].as_bool().unwrap_or(false),
    })
}

pub fn refresh_at(dir: &Path, base: &str) -> Result<AccountState, String> {
    let Some(mut state) = load_in(dir) else {
        return Err("Not signed in.".into());
    };
    let body = authed(dir, base, "GET", "/v1/account", None)?;
    apply_account_body(&mut state, &body, now_u64())?;
    renew_receipt(base, &mut state);
    save_in(dir, &state).map_err(|e| format!("Could not save account state: {e}"))?;
    Ok(state)
}

/// Gets this computer a new receipt for the account's Lifetime when it has none or an old one. Only a
/// clear "invalid" takes the old one away.
fn renew_receipt(base: &str, state: &mut AccountState) {
    if !state.lifetime {
        state.receipt.clear();
        return;
    }
    if !crate::license::needs_receipt(&state.receipt, now_ms()) {
        return;
    }
    let body = serde_json::json!({ "device": crate::license::device_hash() });
    match call("POST", base, "/v1/account/receipt", Some(&state.token), Some(body)) {
        Ok(answer) => {
            if let Some(receipt) = answer["receipt"].as_str().filter(|r| r.len() <= 4096) {
                state.receipt = receipt.to_string();
            }
        }
        Err(e) if e.code == "license_invalid" => state.receipt.clear(),
        Err(e) => eprintln!("license receipt not renewed: {}", e.message),
    }
}

pub fn refresh() -> Result<AccountState, String> {
    refresh_at(&data_dir(), &base_url())
}

pub fn link_license_at(dir: &Path, base: &str, kind: &str, key: &str) {
    let key = key.trim();
    if key.is_empty() {
        return;
    }
    let Some(mut state) = load_in(dir) else { return };
    let body = if kind == "play" {
        serde_json::json!({ "kind": "play", "purchaseToken": key })
    } else {
        serde_json::json!({ "kind": kind, "key": key })
    };
    if let Ok(json) = authed(dir, base, "POST", "/v1/account/license", Some(body)) {
        if apply_account_body(&mut state, &json, now_u64()).is_ok() {
            renew_receipt(base, &mut state);
            let _ = save_in(dir, &state);
        }
    }
}

/// A one-time (ticket, verifier) for the "Add a phone" QR code, so the phone signs in to this account.
/// None when signed out or the server cannot be reached.
pub fn pair_ticket() -> Option<(String, String)> {
    let verifier = b64url(&crate::random_bytes::<32>());
    let body = serde_json::json!({ "challenge": pkce_challenge(&verifier) });
    let answer = authed(&data_dir(), &base_url(), "POST", "/v1/account/pair", Some(body)).ok()?;
    Some((answer.get("ticket")?.as_str()?.to_string(), verifier))
}

pub fn link_license(kind: &str, key: &str) {
    link_license_at(&data_dir(), &base_url(), kind, key);
}

// ---- Google sign-in (PKCE, loopback) ----

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        }
    }
    out
}

pub fn pkce_challenge(verifier: &str) -> String {
    use sha2::{Digest, Sha256};
    b64url(&Sha256::digest(verifier.as_bytes()))
}

pub fn google_start_body(challenge: &str, port: u16) -> serde_json::Value {
    serde_json::json!({ "codeChallenge": challenge, "platform": "desktop", "port": port })
}

#[derive(Debug, PartialEq)]
pub enum Callback {
    Ticket(String),
    Error(String),
    /// Not the redirect (favicon, probes): answer 404 and keep waiting.
    Other,
}

/// Parses the first line of the browser's request, e.g. `GET /cb?ticket=abc HTTP/1.1`.
pub fn parse_callback(request_line: &str) -> Callback {
    let mut parts = request_line.split_whitespace();
    if parts.next() != Some("GET") {
        return Callback::Other;
    }
    let Some(target) = parts.next() else { return Callback::Other };
    let Some(query) = target.strip_prefix("/cb?") else { return Callback::Other };
    let ok_char = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    let mut ticket = None;
    let mut error = None;
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("ticket", v)) if !v.is_empty() && v.len() <= 256 && v.chars().all(ok_char) => ticket = Some(v.to_string()),
            Some(("error", v)) if v.len() <= 64 && v.chars().all(ok_char) => error = Some(v.to_string()),
            _ => {}
        }
    }
    match (ticket, error) {
        (_, Some(e)) => Callback::Error(e),
        (Some(t), None) => Callback::Ticket(t),
        _ => Callback::Other,
    }
}

pub fn google_error_text(code: &str) -> String {
    match code {
        "access_denied" => "Google sign-in was cancelled.".into(),
        "use_original_sign_in" | "google_conflict" => "Use your original sign-in method for this account.".into(),
        _ => "Google sign-in did not finish. Try again.".into(),
    }
}

fn reply(stream: &mut std::net::TcpStream, status: &str, body: &str) {
    use std::io::Write;
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

const DONE_PAGE: &str = "<!doctype html><meta charset=utf-8><title>FlowLink</title><body style=\"font-family:system-ui;text-align:center;margin-top:20vh\"><h2>You can return to FlowLink</h2><p>You can close this tab.</p>";
const FAIL_PAGE: &str = "<!doctype html><meta charset=utf-8><title>FlowLink</title><body style=\"font-family:system-ui;text-align:center;margin-top:20vh\"><h2>Sign-in did not finish</h2><p>Return to FlowLink and try again.</p>";

/// Waits for exactly one redirect on the listener (until `deadline`).
fn wait_callback(listener: &std::net::TcpListener, deadline: std::time::Instant) -> Result<Callback, String> {
    use std::io::Read;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    loop {
        if std::time::Instant::now() >= deadline {
            return Err("Google sign-in timed out. Try again.".into());
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]);
                let line = text.lines().next().unwrap_or("");
                match parse_callback(line) {
                    Callback::Other => reply(&mut stream, "404 Not Found", ""),
                    cb @ Callback::Ticket(_) => {
                        reply(&mut stream, "200 OK", DONE_PAGE);
                        return Ok(cb);
                    }
                    cb @ Callback::Error(_) => {
                        reply(&mut stream, "200 OK", FAIL_PAGE);
                        return Ok(cb);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(format!("Could not wait for Google sign-in: {e}")),
        }
    }
}

/// Runs the whole Google flow. `open` shows the given URL in the default browser. Blocks up to 5 minutes.
pub fn google_sign_in_at(dir: &Path, base: &str, open: impl Fn(&str)) -> Result<AccountState, String> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| "Could not start the local sign-in listener.".to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let verifier = b64url(&crate::random_bytes::<32>());
    let started = call("POST", base, "/v1/auth/google/start", None, Some(google_start_body(&pkce_challenge(&verifier), port)))
        .map_err(|e| e.message)?;
    let url = started["url"]
        .as_str()
        .filter(|u| u.starts_with("https://accounts.google.com/") && u.len() <= 4096)
        .ok_or(BAD_ANSWER)?;
    open(url);
    let deadline = std::time::Instant::now() + GOOGLE_TIMEOUT;
    // A stray local request with a bad ticket must not end the real sign-in: keep listening until the deadline.
    let body = loop {
        let ticket = match wait_callback(&listener, deadline)? {
            Callback::Ticket(t) => t,
            Callback::Error(code) => return Err(google_error_text(&code)),
            Callback::Other => continue,
        };
        match call(
            "POST",
            base,
            "/v1/auth/google/redeem",
            None,
            Some(serde_json::json!({ "ticket": ticket, "codeVerifier": verifier, "device": device_label() })),
        ) {
            Ok(b) => break b,
            Err(e) if (400..500).contains(&e.status) && e.status != 429 => continue,
            Err(e) => return Err(e.message),
        }
    };
    finish_sign_in(dir, base, &body, "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hex, random_bytes};

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("flowlink-account-{label}-{}", hex(&random_bytes::<6>())));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn account_json_round_trip_and_sign_out() {
        let dir = temp_dir("roundtrip");
        assert!(load_in(&dir).is_none());

        let original = AccountState {
            token: "acct_secret_token_123".into(),
            email: "person@example.com".into(),
            expires_at: 1_900_000_000_000,
            lifetime: true,
            receipt: String::new(),
            remote_valid_until: Some(1_850_000_000_000),
            checked_at: 1_800_000_000_000,
        };
        save_in(&dir, &original).unwrap();

        let loaded = load_in(&dir).expect("saved account.json should load");
        assert_eq!(loaded, original);

        // Debug output never leaks token or email.
        let debug_text = format!("{loaded:?}");
        assert!(!debug_text.contains("acct_secret_token_123"));
        assert!(!debug_text.contains("person@example.com"));

        // CamelCase fields in account.json also deserialize cleanly.
        write_atomic(
            &account_path(&dir),
            br#"{"token":"tok2","email":"two@example.com","expiresAt":5000,"lifetime":false,"remoteValidUntil":4000,"checkedAt":3000}"#,
        )
        .unwrap();
        let camel = load_in(&dir).expect("camelCase account.json should load");
        assert_eq!(camel.expires_at, 5000);
        assert_eq!(camel.remote_valid_until, Some(4000));
        assert_eq!(camel.checked_at, 3000);

        sign_out_in(&dir);
        assert!(load_in(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_token_expiry_rules() {
        let dir = temp_dir("expiry");
        let now: u64 = 1_800_000_000_000;

        // Not signed in -> None.
        assert_eq!(remote_token_in(&dir, now), None);

        // Signed in without Remote -> None.
        let mut state = AccountState {
            token: "tok_live".into(),
            email: "user@example.com".into(),
            expires_at: now + 86_400_000,
            lifetime: true,
            receipt: String::new(),
            remote_valid_until: None,
            checked_at: now,
        };
        save_in(&dir, &state).unwrap();
        assert_eq!(remote_token_in(&dir, now), None);

        // Remote valid in the future -> Some(token).
        state.remote_valid_until = Some(now + 60_000);
        save_in(&dir, &state).unwrap();
        assert_eq!(remote_token_in(&dir, now), Some("tok_live".into()));

        // Remote valid_until at or in the past -> None.
        state.remote_valid_until = Some(now);
        save_in(&dir, &state).unwrap();
        assert_eq!(remote_token_in(&dir, now), None);
        state.remote_valid_until = Some(now - 1);
        save_in(&dir, &state).unwrap();
        assert_eq!(remote_token_in(&dir, now), None);

        // Unknown expiry, but Remote was true at last check -> Some(token).
        apply_account_body(
            &mut state,
            &serde_json::json!({ "email": "user@example.com", "lifetime": false, "remote": {} }),
            now,
        )
        .unwrap();
        assert_eq!(state.remote_valid_until, Some(0));
        save_in(&dir, &state).unwrap();
        assert_eq!(remote_token_in(&dir, now), Some("tok_live".into()));

        // Explicit remote: null clears it -> None.
        apply_account_body(
            &mut state,
            &serde_json::json!({ "email": "user@example.com", "lifetime": false, "remote": null }),
            now,
        )
        .unwrap();
        save_in(&dir, &state).unwrap();
        assert_eq!(remote_token_in(&dir, now), None);

        // Account token itself expired -> None even if remote_valid_until is in the future.
        state.remote_valid_until = Some(now + 60_000);
        state.expires_at = now;
        save_in(&dir, &state).unwrap();
        assert_eq!(remote_token_in(&dir, now), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pkce_matches_rfc7636_vector() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(b64url(b""), "");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"fo"), "Zm8");
        assert_eq!(b64url(b"foo"), "Zm9v");
        assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn request_bodies() {
        let b = login_body("a@b.co", "pw", "PC (Windows)");
        assert_eq!(b["email"], "a@b.co");
        assert_eq!(b["device"], "PC (Windows)");
        let g = google_start_body("chal", 50123);
        assert_eq!(g["platform"], "desktop");
        assert_eq!(g["port"], 50123);
        assert_eq!(g["codeChallenge"], "chal");
        assert!(device_label().chars().count() <= 60);
    }

    #[test]
    fn callback_parsing() {
        assert_eq!(parse_callback("GET /cb?ticket=abc-_9 HTTP/1.1"), Callback::Ticket("abc-_9".into()));
        assert_eq!(parse_callback("GET /cb?error=access_denied HTTP/1.1"), Callback::Error("access_denied".into()));
        assert_eq!(parse_callback("GET /cb?ticket=a&error=x HTTP/1.1"), Callback::Error("x".into()));
        assert_eq!(parse_callback("GET /favicon.ico HTTP/1.1"), Callback::Other);
        assert_eq!(parse_callback("POST /cb?ticket=abc HTTP/1.1"), Callback::Other);
        assert_eq!(parse_callback("GET /cb HTTP/1.1"), Callback::Other);
        assert_eq!(parse_callback("GET /cb?ticket=a%20b HTTP/1.1"), Callback::Other);
        assert_eq!(parse_callback("GET /cb?ticket= HTTP/1.1"), Callback::Other);
        assert_eq!(parse_callback(""), Callback::Other);
    }

    #[test]
    fn error_mapping() {
        assert_eq!(map_error(403, "email_unverified", None), EMAIL_UNVERIFIED);
        assert_eq!(map_error(401, "invalid_credentials", None), "Wrong email or password.");
        assert!(map_error(429, "locked", Some(90)).contains("2 minutes"));
        assert!(map_error(429, "locked", Some(30)).contains("1 minute."));
        assert!(map_error(429, "rate_limited", None).contains("Too many"));
        assert!(map_error(400, "bad_code", None).contains("code"));
        assert!(map_error(401, "", None).contains("expired"));
        assert!(map_error(500, "", None).contains("500"));
        assert!(google_error_text("access_denied").contains("cancelled"));
    }

    #[test]
    fn input_checks() {
        assert!(clean_email(" a@b.co ").is_ok());
        assert!(clean_email("a@@b.co").is_err());
        assert!(clean_email("a b@c.co").is_err());
        assert!(check_password("short").is_err());
        assert!(check_password("long enough pw").is_ok());
        assert!(check_password(&"x".repeat(129)).is_err());
        assert_eq!(clean_code(" 123 456 ").unwrap(), "123456");
        assert!(clean_code("12345").is_err());
        assert!(clean_code("12345a").is_err());
    }

    #[test]
    fn session_body_and_cache_rules() {
        let body = serde_json::json!({ "token": "fl1_ab_cd", "email": "x@y.co", "expiresAt": 5000u64, "accountId": "ab" });
        let s = session_state(&body, "fallback@y.co").unwrap();
        assert_eq!((s.token.as_str(), s.email.as_str(), s.expires_at), ("fl1_ab_cd", "x@y.co", 5000));
        assert!(!s.lifetime && s.remote_valid_until.is_none() && s.checked_at == 0);
        assert!(session_state(&serde_json::json!({ "token": "has space", "expiresAt": 1 }), "").is_err());
        assert!(session_state(&serde_json::json!({ "token": "t" }), "").is_err());
        let fb = session_state(&serde_json::json!({ "token": "t", "expiresAt": 1 }), "me@y.co").unwrap();
        assert_eq!(fb.email, "me@y.co");

        let mut st = s;
        let now = 10 * DAY_MS;
        st.checked_at = now - 1000;
        assert!(!needs_refresh(&st, now));
        st.checked_at = now - DAY_MS;
        assert!(needs_refresh(&st, now));
        st.checked_at = now + 5;
        assert!(needs_refresh(&st, now));
    }

    #[test]
    fn sessions_list_parsing() {
        let body = serde_json::json!([
            { "id": "s1", "device": "PC", "createdAt": 1, "lastSeen": 2, "current": true },
            { "id": "s2", "createdAt": 3 },
            { "device": "no id" }
        ]);
        let list = parse_sessions(&body);
        assert_eq!(list.len(), 2);
        assert!(list[0].current && list[0].device == "PC" && list[0].last_seen == 2);
        assert_eq!(list[1].device, "Unknown device");
        assert!(parse_sessions(&serde_json::json!({})).is_empty());
    }

    #[test]
    fn unreachable_server_keeps_account() {
        let dir = temp_dir("offline");
        let state = AccountState { token: "tok".into(), email: "a@b.co".into(), expires_at: u64::MAX, lifetime: true, ..Default::default() };
        save_in(&dir, &state).unwrap();
        // Port 1 on localhost refuses connections: a network failure must not sign out.
        assert!(refresh_at(&dir, "http://127.0.0.1:1").is_err());
        assert_eq!(load_in(&dir), Some(state));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
