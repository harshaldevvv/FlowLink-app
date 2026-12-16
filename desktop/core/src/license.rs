//! A Dodo Payments license key: a lifetime key (local sync) or a subscription key (local sync plus
//! FlowLink Remote). There is also a 14-day free trial with no card, started in the app; connected
//! devices share its start date. A subscription has its own trial, started at checkout.
//!
//! A key or account unlocks only through a receipt signed by our server and bound to this computer
//! (docs/LICENSING.md), so editing or copying the files does nothing. The receipt works offline; it is
//! renewed in the background (daily for a subscription, every 30 days for Lifetime) and expires after 60,
//! or when the trial ends.
//!
//! Without a license nothing is sent or received. Received files and history stay.

use crate::settings::write_atomic;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

pub const TRIAL_DAYS: i64 = 14;
const DAY_MS: i64 = 86_400_000;

/// The server's public key (base64url RSA modulus), set when building a release. A release build without
/// it accepts no license.
const PUBKEY: Option<&str> = option_env!("FLOWLINK_LICENSE_PUBKEY");
const REMOTE_PRODUCT_IDS: Option<&str> = option_env!("FLOWLINK_DODO_REMOTE_PRODUCT_IDS");
/// "1" offers Remote for sale. Leave it unset until the relay is deployed.
const REMOTE_UI: Option<&str> = option_env!("FLOWLINK_REMOTE_UI");
/// A receipt this old is renewed.
const RECHECK_MS: i64 = 30 * DAY_MS;

/// Whether to show anything that sells or sets up Remote. Remote keys are accepted either way.
pub fn remote_for_sale() -> bool {
    REMOTE_UI == Some("1") && REMOTE_PRODUCT_IDS.is_some_and(|ids| !ids.trim().is_empty())
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Plan {
    #[default]
    Lifetime,
    /// A subscription: everything in Lifetime while it runs. The server turns an ended yearly one into Lifetime.
    Remote,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Activation {
    pub license_key: String,
    /// The signed proof from the server. Empty in files from before receipts.
    #[serde(default)]
    pub receipt: String,
    #[serde(default)]
    pub plan: Plan,
    pub activated_at: i64,
    /// Dodo's id for the key (not the key) and the buyer's email, for opted-in analytics.
    #[serde(default)]
    pub license_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

/// What a successful activation tells us.
#[derive(Clone, Debug, PartialEq)]
pub struct Activated {
    pub receipt: String,
    pub plan: Plan,
    pub license_id: Option<String>,
    pub email: Option<String>,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
struct Stored {
    first_run: i64,
    /// Latest time seen, so turning the clock back does not extend the trial.
    last_seen: i64,
    activation: Option<Activation>,
    /// The user has not started the trial yet. Absent in older files, whose trial is already running.
    trial_pending: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum PlanSource {
    #[default]
    Key,
    Account,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum Status {
    Licensed {
        plan: Plan,
        #[serde(default)]
        source: PlanSource,
        key_hint: String,
    },
    Trial { days_left: i64 },
    Expired,
    /// Paid, but the license could not be confirmed for too long.
    Recheck,
    /// The trial has not been started.
    New,
}

impl Status {
    /// Whether anything may be sent or received.
    pub fn unlocked(&self) -> bool {
        matches!(self, Status::Licensed { .. } | Status::Trial { .. })
    }
}

/// Why the server gave no receipt.
#[derive(Clone, Debug, PartialEq)]
pub struct Refused {
    /// Fit to show the user.
    pub message: String,
    /// The server said the license is no longer valid. Anything else never removes a license.
    pub revoked: bool,
}

pub trait Activator: Send + Sync {
    fn activate(&self, license_key: &str, device_name: &str) -> Result<Activated, Refused>;
}

/// What a receipt proves.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Receipt {
    pub plan: Plan,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// The receipt's content, if our server signed it for `device`. Expiry is the caller's business.
pub fn verify_receipt(receipt: &str, public_key: &str, device: &str) -> Option<Receipt> {
    let (body, signature) = receipt.split_once('.')?;
    let n = unb64url(public_key)?;
    ring::signature::RsaPublicKeyComponents { n: &n[..], e: &[1u8, 0, 1][..] }
        .verify(&ring::signature::RSA_PKCS1_2048_8192_SHA256, body.as_bytes(), &unb64url(signature)?)
        .ok()?;
    let p: serde_json::Value = serde_json::from_slice(&unb64url(body)?).ok()?;
    if p["v"].as_i64() != Some(1) || p["dev"].as_str() != Some(device) {
        return None;
    }
    let plan = serde_json::from_value(p["plan"].clone()).ok()?;
    Some(Receipt { plan, issued_at: p["iat"].as_i64()?, expires_at: p["exp"].as_i64()? })
}

fn unb64url(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// This computer's id as the server sees it: a hash, never the raw machine id.
pub fn device_hash() -> String {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        let id = machine_id().unwrap_or_else(|| gethostname::gethostname().to_string_lossy().into_owned());
        crate::hex(&Sha256::digest(format!("flowlink-device-v1:{id}").as_bytes()))
    })
    .clone()
}

#[cfg(windows)]
fn machine_id() -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let out = std::process::Command::new(format!(r"{root}\System32\reg.exe"))
        .args(["query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid", "/reg:64"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).split_whitespace().last().filter(|s| s.len() >= 32).map(str::to_string)
}

#[cfg(target_os = "macos")]
fn machine_id() -> Option<String> {
    let out = std::process::Command::new("/usr/sbin/ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|l| l.contains("IOPlatformUUID"))?;
    line.split('"').nth(3).map(str::to_string)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn machine_id() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
}

/// True when `receipt` is signed for this device and not yet due for renewal: after a day for a
/// subscription (trial included), after 30 days for Lifetime.
fn fresh(trust: &Trust, receipt: &str, now: i64) -> bool {
    verify_receipt(receipt, &trust.public_key, &trust.device).is_some_and(|r| {
        let every = if r.plan == Plan::Remote { DAY_MS } else { RECHECK_MS };
        (-DAY_MS..every).contains(&(now - r.issued_at))
    })
}

/// Whether this build should ask the server for a new receipt in place of `receipt`.
pub(crate) fn needs_receipt(receipt: &str, now: i64) -> bool {
    Trust::from_build().is_some_and(|t| !fresh(&t, receipt, now))
}

/// What receipts are checked against.
#[derive(Clone)]
struct Trust {
    public_key: String,
    device: String,
}

impl Trust {
    /// `None` only in a debug build without a key, where activations are taken on faith (tests, development).
    fn from_build() -> Option<Trust> {
        let key = PUBKEY.map(str::trim).filter(|k| !k.is_empty());
        if key.is_none() && cfg!(debug_assertions) {
            return None;
        }
        Some(Trust { public_key: key.unwrap_or("").to_string(), device: device_hash() })
    }
}

/// Our license server (the relay).
pub struct LicenseServer {
    pub base_url: String,
}

impl LicenseServer {
    pub fn new(base_url: String) -> LicenseServer {
        LicenseServer { base_url }
    }

    fn post(&self, path: &str, body: serde_json::Value) -> Result<serde_json::Value, Refused> {
        let kept = |message: &str| Refused { message: message.into(), revoked: false };
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).redirects(0).build();
        match agent.post(&format!("{}{path}", self.base_url.trim_end_matches('/'))).send_json(body) {
            Ok(r) if (200..300).contains(&r.status()) => r.into_json().map_err(|_| kept("The license server sent an unexpected answer.")),
            Ok(r) => Err(kept(&format!("The license server answered {}.", r.status()))),
            Err(ureq::Error::Status(status, r)) => {
                let body: serde_json::Value = r.into_json().unwrap_or_default();
                Err(refusal(status, body["error"].as_str().unwrap_or("")))
            }
            Err(_) => Err(kept("Could not reach the license server. Check your internet connection.")),
        }
    }

    /// Frees this computer's slot on the license.
    pub fn release(&self, license_key: &str) -> Result<(), String> {
        let body = serde_json::json!({ "kind": "dodo", "key": license_key, "device": device_hash() });
        self.post("/v1/license/release", body).map(|_| ()).map_err(|e| e.message)
    }
}

/// The server's error as text for the window.
pub fn refusal(status: u16, code: &str) -> Refused {
    let message = match (status, code) {
        (_, "license_invalid") => "That license key is not valid. Check for typos.".to_string(),
        (_, "device_limit") => "This license is already on 5 devices. Remove it from one of them, then try again.".to_string(),
        (_, "too_many_releases") => "Devices were removed too often. Try again in a few weeks.".to_string(),
        (429, _) => "Too many attempts. Wait a minute and try again.".to_string(),
        _ => format!("The license server answered {status}. Try again later."),
    };
    Refused { message, revoked: code == "license_invalid" }
}

impl Activator for LicenseServer {
    fn activate(&self, license_key: &str, _device_name: &str) -> Result<Activated, Refused> {
        let body = serde_json::json!({ "kind": "dodo", "key": license_key, "device": device_hash() });
        let answer = self.post("/v1/license/activate", body)?;
        activated(&answer).ok_or_else(|| Refused { message: "The license server sent an unexpected answer.".into(), revoked: false })
    }
}

/// Reads a successful activate answer.
fn activated(body: &serde_json::Value) -> Option<Activated> {
    let receipt = body["receipt"].as_str().filter(|s| !s.is_empty() && s.len() <= 4096)?;
    let plan = serde_json::from_value(body["plan"].clone()).ok()?;
    let license_id = body["licenseId"]
        .as_str()
        .filter(|s| (1..=128).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-'));
    let email = body["email"]
        .as_str()
        .filter(|s| s.len() <= 254 && s.contains('@') && !s.chars().any(|c| c.is_whitespace() || c.is_control()));
    Some(Activated { receipt: receipt.into(), plan, license_id: license_id.map(str::to_string), email: email.map(str::to_string) })
}

/// Where the trial start is noted outside the app's folder.
pub fn trial_marker() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".flowlink-trial"))
}

pub struct License {
    dir: PathBuf,
    path: PathBuf,
    marker: Option<PathBuf>,
    stored: Stored,
    trust: Option<Trust>,
}

impl License {
    pub fn load(dir: &Path, now: i64) -> License {
        License::load_with_marker(dir, None, now)
    }

    pub fn load_with_marker(dir: &Path, marker: Option<PathBuf>, now: i64) -> License {
        let path = dir.join("license.json");
        let fresh = Stored { first_run: 0, last_seen: now, activation: None, trial_pending: true };
        let (path, marker, stored) = match std::fs::read(&path) {
            Ok(bytes) => {
                let stored = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                    // Unreadable: keep a copy and ask for the key again rather than hand out a new trial.
                    let _ = std::fs::copy(&path, dir.join("license.json.bad"));
                    Stored { first_run: 0, last_seen: now, activation: None, trial_pending: false }
                });
                (path, marker, stored)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (path, marker, fresh),
            // The file is there but cannot be read right now (locked, antivirus): do not overwrite it,
            // and do not lock out someone who may have paid.
            Err(_) => (PathBuf::new(), None, Stored { first_run: now, trial_pending: false, ..fresh }),
        };
        let mut license = License { dir: dir.to_path_buf(), path, marker, stored, trust: Trust::from_build() };
        license.apply_marker(now);
        license.touch(now);
        license
    }

    /// A trial started before a reinstall carries on; a running one gets noted.
    fn apply_marker(&mut self, now: i64) {
        let Some(marker) = &self.marker else { return };
        let noted = std::fs::read_to_string(marker).ok().and_then(|s| s.trim().parse::<i64>().ok()).filter(|t| *t > 0);
        match noted {
            Some(start) => {
                // A start well in the future means the clock was turned back: that trial counts as used.
                let start = if start > now + 3_600_000 { 0 } else { start.min(now) };
                let s = &mut self.stored;
                if s.trial_pending || start < s.first_run {
                    s.first_run = start;
                    s.trial_pending = false;
                    let _ = self.save();
                }
            }
            None => self.note_trial(),
        }
    }

    fn note_trial(&self) {
        if let Some(marker) = &self.marker {
            if !self.stored.trial_pending && self.stored.first_run > 0 {
                let _ = write_atomic(marker, self.stored.first_run.to_string().as_bytes());
            }
        }
    }

    fn save(&self) -> std::io::Result<()> {
        if self.path.as_os_str().is_empty() {
            return Err(std::io::Error::other("license file is not writable"));
        }
        write_atomic(&self.path, &serde_json::to_vec_pretty(&self.stored)?)
    }

    fn touch(&mut self, now: i64) {
        // Only write when an hour has passed, or the file does not exist yet.
        let fresh = !self.path.as_os_str().is_empty() && !self.path.exists();
        if now > self.stored.last_seen + 3_600_000 || fresh {
            self.stored.last_seen = self.stored.last_seen.max(now);
            let _ = self.save();
        }
    }

    /// Starts the 14 days. Does nothing if the trial was ever started.
    pub fn start_trial(&mut self, now: i64) -> Result<Status, String> {
        if self.stored.trial_pending && self.stored.activation.is_none() {
            let before = self.stored.clone();
            self.stored.trial_pending = false;
            self.stored.first_run = now.max(self.stored.last_seen);
            self.stored.last_seen = self.stored.first_run;
            if let Err(e) = self.save() {
                self.stored = before;
                return Err(format!("The trial could not be started: {e}"));
            }
            self.note_trial();
        }
        Ok(self.status(now))
    }

    /// When the trial started, once it has.
    pub fn trial_started(&self) -> Option<i64> {
        (!self.stored.trial_pending && self.stored.first_run > 0).then_some(self.stored.first_run)
    }

    /// A connected device's trial started at `start`: they all share the earliest one.
    pub fn join_trial(&mut self, start: i64, now: i64) -> bool {
        if start <= 0 || start > now + 3_600_000 {
            return false;
        }
        let start = start.min(now);
        if !self.stored.trial_pending && start >= self.stored.first_run {
            return false;
        }
        self.stored.first_run = start;
        self.stored.trial_pending = false;
        let _ = self.save();
        self.note_trial();
        true
    }

    /// Checks receipts against this key and device instead of the build's (tests).
    pub fn require_receipts(&mut self, public_key: &str, device: &str) {
        self.trust = Some(Trust { public_key: public_key.into(), device: device.into() });
    }

    /// The plan `receipt` unlocks right now. `claimed` counts only where receipts are not required.
    fn entitled(&self, receipt: &str, claimed: Plan, now: i64) -> Option<Plan> {
        let Some(trust) = &self.trust else { return Some(claimed) };
        let r = verify_receipt(receipt, &trust.public_key, &trust.device)?;
        // A clock turned back does not bring an expired receipt back.
        (now.max(self.stored.last_seen).max(r.issued_at) < r.expires_at).then_some(r.plan)
    }

    pub fn status(&mut self, now: i64) -> Status {
        self.touch(now);
        let mut lapsed = false;
        if let Some(a) = &self.stored.activation {
            // A clock set back by more than a day would freeze the expiry: ask the server first.
            let rolled_back = self.trust.is_some() && self.rolled_back(now);
            if let Some(plan) = self.entitled(&a.receipt, a.plan, now).filter(|_| !rolled_back) {
                let tail: String = a.license_key.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
                return Status::Licensed { plan, source: PlanSource::Key, key_hint: format!("…{tail}") };
            }
            lapsed = true;
        }
        if let Some(account) = crate::account::load_in(&self.dir).filter(|a| a.has_lifetime()) {
            if self.entitled(&account.receipt, Plan::Lifetime, now).is_some() {
                return Status::Licensed { plan: Plan::Lifetime, source: PlanSource::Account, key_hint: String::new() };
            }
            lapsed = true;
        }
        // A running Remote subscription on the account unlocks this computer too.
        if crate::account::remote_token_in(&self.dir, now.max(0) as u64).is_some() {
            return Status::Licensed { plan: Plan::Remote, source: PlanSource::Account, key_hint: String::new() };
        }
        let unused = if lapsed { Status::Recheck } else { Status::New };
        if self.stored.trial_pending {
            return unused;
        }
        let used = now.max(self.stored.last_seen) - self.stored.first_run;
        let left = TRIAL_DAYS * DAY_MS - used;
        if left > 0 {
            Status::Trial { days_left: ((left + DAY_MS - 1) / DAY_MS).min(TRIAL_DAYS) }
        } else if lapsed {
            Status::Recheck
        } else {
            Status::Expired
        }
    }

    /// The stored key, when its receipt is due for renewal.
    pub fn recheck_due(&self, now: i64) -> Option<String> {
        let trust = self.trust.as_ref()?;
        let a = self.stored.activation.as_ref()?;
        (self.rolled_back(now) || !fresh(trust, &a.receipt, now)).then(|| a.license_key.clone())
    }

    fn rolled_back(&self, now: i64) -> bool {
        now + DAY_MS < self.stored.last_seen
    }

    /// Forgets the key on this computer.
    pub fn remove_activation(&mut self) -> Result<(), String> {
        self.stored.activation = None;
        self.save().map_err(|e| format!("The license could not be removed: {e}"))
    }

    /// The activated key, if any.
    pub fn key(&self) -> Option<String> {
        self.stored.activation.as_ref().map(|a| a.license_key.clone())
    }

    /// The license key id and buyer email, when the license server named them.
    pub fn identity(&self) -> (Option<String>, Option<String>) {
        self.stored.activation.as_ref().map_or((None, None), |a| (a.license_id.clone(), a.email.clone()))
    }

    /// The key to show the relay: only a Remote subscription's.
    pub fn remote_key(&self) -> Option<String> {
        let a = self.stored.activation.as_ref()?;
        let plan = self.entitled(&a.receipt, a.plan, crate::now_ms())?;
        (plan == Plan::Remote).then(|| a.license_key.clone())
    }

    /// Stores an activation that the server has accepted.
    pub fn store_activation(&mut self, license_key: &str, got: Activated, now: i64) -> Result<(), String> {
        if let Some(trust) = &self.trust {
            let r = verify_receipt(&got.receipt, &trust.public_key, &trust.device)
                .ok_or("The license server's answer could not be verified. Update FlowLink and try again.")?;
            // The server's time corrects a clock that once ran far ahead.
            if self.stored.last_seen > r.issued_at + DAY_MS {
                self.stored.last_seen = now.max(r.issued_at);
            }
        }
        let old = self.stored.activation.take();
        let same = old.filter(|a| a.license_key == license_key);
        self.stored.activation = Some(Activation {
            license_key: license_key.into(),
            receipt: got.receipt,
            plan: got.plan,
            activated_at: same.as_ref().map_or(now, |a| a.activated_at),
            // A renewal does not repeat these.
            license_id: got.license_id.or_else(|| same.as_ref().and_then(|a| a.license_id.clone())),
            email: got.email.or_else(|| same.and_then(|a| a.email)),
        });
        self.save().map_err(|e| format!("Activated, but it could not be saved: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{save_in, sign_out_in, AccountState};
    use crate::{hex, random_bytes};

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("flowlink-license-{label}-{}", hex(&random_bytes::<6>())));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn unlocked_with_lifetime_account_and_key_precedence() {
        let dir = temp_dir("lifetime-acct");
        let now: i64 = 1_800_000_000_000;

        let mut lic = License::load(&dir, now);
        assert_eq!(lic.status(now), Status::New);
        assert!(!lic.status(now).unlocked());

        // A running Remote subscription unlocks; once it has ended it does not.
        save_in(
            &dir,
            &AccountState {
                token: "tok1".into(),
                email: "user@example.com".into(),
                expires_at: (now as u64) + 86_400_000,
                lifetime: false,
                receipt: String::new(),
                remote_valid_until: Some((now as u64) + 60_000),
                checked_at: now as u64,
            },
        )
        .unwrap();
        assert!(matches!(lic.status(now), Status::Licensed { plan: Plan::Remote, source: PlanSource::Account, .. }));
        assert!(!lic.status(now + 120_000).unlocked() || matches!(lic.status(now + 120_000), Status::Trial { .. }));

        // Account with lifetime unlocks with source Account, without touching trial state.
        save_in(
            &dir,
            &AccountState {
                token: "tok1".into(),
                email: "user@example.com".into(),
                expires_at: (now as u64) + 86_400_000,
                lifetime: true,
                receipt: String::new(),
                remote_valid_until: None,
                checked_at: now as u64,
            },
        )
        .unwrap();
        assert_eq!(
            lic.status(now),
            Status::Licensed { plan: Plan::Lifetime, source: PlanSource::Account, key_hint: String::new() }
        );
        assert!(lic.status(now).unlocked());

        // Signing out falls back to the untouched New / trial state.
        sign_out_in(&dir);
        assert_eq!(lic.status(now), Status::New);
        assert!(!lic.status(now).unlocked());

        // Start trial, let 14 days expire, then verify lifetime account unlocks an expired trial too.
        assert!(lic.start_trial(now).unwrap().unlocked());
        let after_trial = now + (TRIAL_DAYS + 1) * DAY_MS;
        assert_eq!(lic.status(after_trial), Status::Expired);
        assert!(!lic.status(after_trial).unlocked());

        save_in(
            &dir,
            &AccountState {
                token: "tok2".into(),
                email: "user@example.com".into(),
                expires_at: (after_trial as u64) + 86_400_000,
                lifetime: true,
                receipt: String::new(),
                remote_valid_until: None,
                checked_at: after_trial as u64,
            },
        )
        .unwrap();
        assert!(lic.status(after_trial).unlocked());

        // A locally activated key wins over the account and keeps working offline after sign-out.
        lic.store_activation(
            "FLK-0000-ABCD",
            Activated { receipt: String::new(), plan: Plan::Remote, license_id: None, email: None },
            after_trial,
        )
        .unwrap();
        assert_eq!(
            lic.status(after_trial),
            Status::Licensed { plan: Plan::Remote, source: PlanSource::Key, key_hint: "…ABCD".into() }
        );
        sign_out_in(&dir);
        assert_eq!(
            lic.status(after_trial),
            Status::Licensed { plan: Plan::Remote, source: PlanSource::Key, key_hint: "…ABCD".into() }
        );
        assert!(lic.status(after_trial).unlocked());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
