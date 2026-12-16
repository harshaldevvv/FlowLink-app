//! Opt-in analytics (docs/ANALYTICS.md). Nothing is sent, queued or identified unless the user pressed
//! Accept. Events can only be built by the functions here, and every value is a fixed identifier or a
//! number: no clipboard or file content, names, paths, keys or anything else from a transfer.

use crate::settings::{new_uuid, write_atomic};
use crate::{now_ms, random_bytes};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

pub const ANALYTICS_URL: &str = "https://flowlink-analytics.harshal.dev";
/// Raise it when the consent text starts covering more data: everyone is then asked again.
pub const CONSENT_VERSION: u32 = 1;

const MAX_QUEUE: usize = 1000;
const BATCH: usize = 50;
const SEND_AT: usize = 20;
const EVERY: Duration = Duration::from_secs(60);
const MAX_AGE_MS: i64 = 7 * 86_400_000;
const IDLE_MS: i64 = 30 * 60_000;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Event {
    pub event_id: String,
    pub name: String,
    pub ts: i64,
    pub session_id: String,
    pub props: Value,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Choice {
    ts: i64,
    source: String,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
struct Stored {
    /// None: never asked.
    consent: Option<bool>,
    consent_version: u32,
    install_id: Option<String>,
    /// An opt-in request may have reached the server, so withdrawing must tell it.
    in_attempted: bool,
    opted_in: Option<Choice>,
    pending_in: Option<Choice>,
    pending_out: Option<Choice>,
    queue: Vec<Event>,
}

/// What every events request says about this install. Hardware and OS facts only.
#[derive(Clone, Debug)]
pub struct Device {
    pub platform: String,
    pub app_version: String,
    pub os: String,
    pub model: String,
}

pub trait Transport {
    /// The status and any Retry-After seconds, or Err when the server could not be reached.
    fn post(&self, path: &str, body: &Value) -> Result<(u16, Option<u64>), ()>;
}

pub struct Http;

impl Transport for Http {
    fn post(&self, path: &str, body: &Value) -> Result<(u16, Option<u64>), ()> {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(15)).redirects(0).build();
        let retry = |r: &ureq::Response| r.header("Retry-After").and_then(|v| v.parse().ok());
        match agent.post(&format!("{ANALYTICS_URL}{path}")).send_json(body.clone()) {
            Ok(r) => Ok((r.status(), retry(&r))),
            Err(ureq::Error::Status(code, r)) => Ok((code, retry(&r))),
            Err(_) => Err(()),
        }
    }
}

#[derive(Default)]
struct Inner {
    stored: Stored,
    /// (kind, direction, ok) -> (count, bytes), not yet turned into events.
    transfers: BTreeMap<(&'static str, &'static str, &'static str, bool), (u64, u64)>,
    license_id: Option<String>,
    email: Option<String>,
    session_id: String,
    last_event: i64,
    nudged: bool,
    failures: u32,
}

pub struct Analytics {
    path: PathBuf,
    device: Device,
    inner: Mutex<Inner>,
    wake: Condvar,
}

/// `^[a-z][a-z0-9_]{0,63}$`: a constant from our own code, never typed text.
pub fn is_id(s: &str) -> bool {
    s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Sizes are rounded up to a power of two so they cannot identify a file or a password's length.
pub fn round_bytes(b: u64) -> u64 {
    match b {
        0 => 0,
        _ => b.min(1 << 50).next_power_of_two().max(1024),
    }
}

fn clean(s: &str, extra: &str, max: usize, fallback: &str) -> String {
    let out: String = s.chars().filter(|c| c.is_ascii_alphanumeric() || extra.contains(*c)).take(max).collect();
    let out = out.trim();
    if out.is_empty() { fallback.into() } else { out.into() }
}

impl Analytics {
    pub fn new(dir: &Path, device: Device) -> Arc<Analytics> {
        let path = dir.join("analytics.json");
        let mut stored: Stored =
            std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        // Consent given to an older text counts as not asked.
        if stored.consent == Some(true) && stored.consent_version < CONSENT_VERSION {
            stored.consent = None;
            stored.queue.clear();
            stored.pending_in = None;
        }
        let device = Device {
            platform: device.platform,
            app_version: clean(&device.app_version, ".+_-", 32, "0"),
            os: clean(&device.os, " ._()-", 48, "unknown"),
            model: clean(&device.model, " ._()+,-", 64, "unknown"),
        };
        Arc::new(Analytics {
            path,
            device,
            inner: Mutex::new(Inner { stored, session_id: new_uuid(), ..Inner::default() }),
            wake: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self, inner: &Inner) {
        if let Ok(bytes) = serde_json::to_vec(&inner.stored) {
            let _ = write_atomic(&self.path, &bytes);
        }
    }

    pub fn consent(&self) -> Option<bool> {
        self.lock().stored.consent
    }

    pub fn set_identity(&self, license_id: Option<String>, email: Option<String>) {
        let mut inner = self.lock();
        inner.license_id = license_id;
        inner.email = email;
    }

    /// The user pressed Accept. `source` is "onboarding" or "settings".
    pub fn accept(&self, source: &str) {
        let mut inner = self.lock();
        if inner.stored.consent == Some(true) || !is_id(source) {
            return;
        }
        let choice = Choice { ts: now_ms(), source: source.into() };
        let s = &mut inner.stored;
        s.consent = Some(true);
        s.consent_version = CONSENT_VERSION;
        s.install_id.get_or_insert_with(new_uuid);
        s.opted_in = Some(choice.clone());
        s.pending_in = Some(choice);
        s.pending_out = None;
        push(&mut inner, "consent_change", json!({ "state": "in", "source": source }));
        inner.nudged = true;
        inner.failures = 0;
        self.write(&inner);
        self.wake.notify_all();
    }

    /// The user pressed Decline, or withdrew. Collection stops at once.
    pub fn decline(&self, source: &str) {
        let mut inner = self.lock();
        inner.transfers.clear();
        let s = &mut inner.stored;
        let withdrawing = s.in_attempted && s.pending_out.is_none();
        s.consent = Some(false);
        s.consent_version = CONSENT_VERSION;
        s.queue.clear();
        s.pending_in = None;
        s.opted_in = None;
        if withdrawing && is_id(source) {
            s.pending_out = Some(Choice { ts: now_ms(), source: source.into() });
        } else if !s.in_attempted {
            s.install_id = None;
        }
        inner.nudged = true;
        inner.failures = 0;
        self.write(&inner);
        self.wake.notify_all();
    }

    fn track(&self, name: &str, props: Value) {
        let mut inner = self.lock();
        if inner.stored.consent != Some(true) {
            return;
        }
        push(&mut inner, name, props);
        if inner.stored.queue.len() == SEND_AT {
            inner.nudged = true;
            self.wake.notify_all();
        }
    }

    pub fn screen_view(&self, screen: &str) {
        if is_id(screen) {
            self.track("screen_view", json!({ "screen": screen }));
        }
    }

    pub fn click(&self, element: &str, screen: Option<&str>) {
        if !is_id(element) || screen.is_some_and(|s| !is_id(s)) {
            return;
        }
        let mut props = Map::new();
        props.insert("element_id".into(), element.into());
        if let Some(s) = screen {
            props.insert("screen".into(), s.into());
        }
        self.track("click", props.into());
    }

    pub fn answer(&self, question: &str, answers: &[String]) {
        if !is_id(question) || answers.is_empty() || answers.len() > 20 || !answers.iter().all(|a| is_id(a)) {
            return;
        }
        let answer: Value = if answers.len() == 1 { answers[0].clone().into() } else { answers.to_vec().into() };
        self.track("onboarding_answer", json!({ "question_id": question, "answer": answer }));
    }

    pub fn feature(&self, feature: &str) {
        if is_id(feature) {
            self.track("feature_used", json!({ "feature": feature }));
        }
    }

    pub fn error(&self, code: &str, component: &str) {
        if is_id(code) && is_id(component) {
            self.track("error", json!({ "code": code, "component": component }));
        }
    }

    pub fn paywall_view(&self, source: &str) {
        if is_id(source) {
            self.track("paywall_view", json!({ "source": source }));
        }
    }

    pub fn trial_start(&self) {
        self.track("trial_start", json!({}));
    }

    /// Summed until the next send, so there is one event per kind, direction, route and result.
    pub fn transfer(&self, kind: &'static str, direction: &'static str, route: &'static str, ok: bool, bytes: u64) {
        let mut inner = self.lock();
        if inner.stored.consent != Some(true) {
            return;
        }
        let total = inner.transfers.entry((kind, direction, route, ok)).or_default();
        total.0 = (total.0 + 1).min(100_000);
        total.1 = total.1.saturating_add(bytes);
    }

    /// Queues the transfer totals and writes the file. No network.
    pub fn save(&self) {
        let mut inner = self.lock();
        if inner.stored.consent == Some(true) {
            drain(&mut inner);
            self.write(&inner);
        }
    }

    /// Asks the sender thread to try now.
    pub fn nudge(&self) {
        self.lock().nudged = true;
        self.wake.notify_all();
    }

    /// Sends what is due. Returns how long to back off, if the server asked or failed. Only one thread
    /// may call this, and no lock is held while a request runs.
    pub fn flush_once(&self, now: i64, transport: &dyn Transport) -> Option<Duration> {
        loop {
            let mut inner = self.lock();
            if let Some(out) = inner.stored.pending_out.clone() {
                let Some(body) = self.consent_body(&inner.stored, "out", &out) else {
                    inner.stored.pending_out = None;
                    continue;
                };
                drop(inner);
                let reply = transport.post("/v1/consent", &body);
                let mut inner = self.lock();
                if !matches!(reply, Ok((200, _))) {
                    return Some(backoff(&mut inner, reply));
                }
                inner.failures = 0;
                // The user may have accepted again while this was on its way.
                if inner.stored.pending_out.as_ref() == Some(&out) {
                    inner.stored.pending_out = None;
                    inner.stored.install_id = None;
                    inner.stored.in_attempted = false;
                    self.write(&inner);
                }
                continue;
            }
            if inner.stored.consent != Some(true) {
                return None;
            }
            if let Some(opt_in) = inner.stored.pending_in.clone() {
                let body = self.consent_body(&inner.stored, "in", &opt_in)?;
                // Saved first: if the app dies mid-request, a later withdrawal still reaches the server.
                inner.stored.in_attempted = true;
                self.write(&inner);
                drop(inner);
                let reply = transport.post("/v1/consent", &body);
                let mut inner = self.lock();
                if !matches!(reply, Ok((200, _))) {
                    return Some(backoff(&mut inner, reply));
                }
                // `failures` is left alone, so a 409 that keeps coming back still backs off.
                if inner.stored.pending_in.as_ref() == Some(&opt_in) {
                    inner.stored.pending_in = None;
                    self.write(&inner);
                }
                continue;
            }
            drain(&mut inner);
            inner.stored.queue.retain(|e| now - e.ts <= MAX_AGE_MS);
            if inner.stored.queue.is_empty() {
                return None;
            }
            let batch: Vec<Event> = inner.stored.queue.iter().take(BATCH).cloned().collect();
            let body = self.events_body(&inner, &batch)?;
            self.write(&inner);
            drop(inner);
            let reply = transport.post("/v1/events", &body);
            let mut inner = self.lock();
            match reply {
                Ok((200 | 400 | 403 | 413 | 415, _)) => {
                    inner.failures = 0;
                    inner.stored.queue.retain(|e| !batch.iter().any(|sent| sent.event_id == e.event_id));
                    self.write(&inner);
                }
                Ok((409, _)) => {
                    if inner.stored.consent == Some(true) {
                        inner.stored.pending_in = inner.stored.opted_in.clone();
                    }
                    // Backing off keeps a server that always says 409 from being hammered.
                    inner.failures += 1;
                    if inner.failures > 1 {
                        return Some(backoff(&mut inner, reply));
                    }
                }
                _ => return Some(backoff(&mut inner, reply)),
            }
        }
    }

    fn consent_body(&self, s: &Stored, state: &str, choice: &Choice) -> Option<Value> {
        Some(json!({
            "install_id": s.install_id.as_ref()?,
            "state": state,
            "consent_version": CONSENT_VERSION,
            "platform": self.device.platform,
            "source": choice.source,
            "ts": choice.ts,
        }))
    }

    fn events_body(&self, inner: &Inner, batch: &[Event]) -> Option<Value> {
        let mut body = json!({
            "install_id": inner.stored.install_id.as_ref()?,
            "platform": self.device.platform,
            "app_version": self.device.app_version,
            "os": self.device.os,
            "device_model": self.device.model,
            "consent_version": CONSENT_VERSION,
            "events": batch,
        });
        if let Some(id) = &inner.license_id {
            body["license_id"] = id.as_str().into();
        }
        if let Some(email) = &inner.email {
            body["email"] = email.as_str().into();
        }
        Some(body)
    }

    /// The sender thread: every minute, at 20 queued events, and when nudged.
    pub fn start(self: &Arc<Self>) {
        let me = self.clone();
        std::thread::spawn(move || {
            let mut wait = Duration::ZERO;
            let mut backing_off = false;
            loop {
                {
                    let inner = me.lock();
                    // While backing off, only a consent change (which resets `failures`) cuts the wait.
                    let _ = me.wake.wait_timeout_while(inner, wait, |i| !(i.nudged && (!backing_off || i.failures == 0)));
                    me.lock().nudged = false;
                }
                let retry = me.flush_once(now_ms(), &Http);
                backing_off = retry.is_some();
                wait = retry.unwrap_or(EVERY);
            }
        });
    }
}

fn push(inner: &mut Inner, name: &str, props: Value) {
    let ts = now_ms();
    if ts - inner.last_event > IDLE_MS && inner.last_event != 0 {
        inner.session_id = new_uuid();
    }
    inner.last_event = ts;
    inner.stored.queue.push(Event { event_id: new_uuid(), name: name.into(), ts, session_id: inner.session_id.clone(), props });
    let extra = inner.stored.queue.len().saturating_sub(MAX_QUEUE);
    inner.stored.queue.drain(..extra);
}

fn drain(inner: &mut Inner) {
    for ((kind, direction, route, ok), (count, bytes)) in std::mem::take(&mut inner.transfers) {
        let props = json!({
            "kind": kind, "direction": direction, "route": route, "result": if ok { "ok" } else { "fail" },
            "count": count, "bytes": round_bytes(bytes),
        });
        push(inner, "transfer", props);
    }
}

/// 30 s doubling to 1 h, with jitter; never sooner than Retry-After.
fn backoff(inner: &mut Inner, reply: Result<(u16, Option<u64>), ()>) -> Duration {
    inner.failures = inner.failures.saturating_add(1);
    let base = (30u64 << (inner.failures - 1).min(7)).min(3600);
    let jitter = u64::from(random_bytes::<1>()[0]) * base / 1024;
    let asked = reply.ok().and_then(|r| r.1).unwrap_or(0).min(86_400);
    Duration::from_secs((base + jitter).max(asked))
}
