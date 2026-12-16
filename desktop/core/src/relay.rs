//! FlowLink Remote: the relay client (PROTOCOL.md "Remote / relay").
//!
//! The relay only ever gets routing ids, a token, `groupSecret` and sealed bytes. Nothing it sends is
//! trusted: an item counts only after its own FLK1 MAC (or `sig`) checks out, its sender matches, and
//! its `iv` has not been seen before.
//!
//! Nothing here contacts the relay unless [`Engine::relay_config`] says so.

use crate::crypto::{apply, is_long_key, AesCtr, Keys};
use crate::engine::{Engine, Event, PLATFORM};
use crate::proto::{self, Header, Hello};
use crate::settings::{is_safe_id, write_atomic, Peer};
use crate::{hex, now_ms, random_bytes, unhex};
use aes::cipher::KeyIvInit;
use hmac::Mac;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tungstenite::client::IntoClientRequest;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};

const MIB: u64 = 1 << 20;
const EVERYONE: [u8; 16] = [0; 16];
/// How long a queued message may wait while the socket is being read.
const POLL: Duration = Duration::from_millis(250);
const PING_EVERY: Duration = Duration::from_secs(90);
/// Nothing at all heard for this long: the connection is dead.
const SILENCE_LIMIT: Duration = Duration::from_secs(200);
const ACK_WAIT: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(5 * 60);
/// After the relay says no (401/402/403/409), or closes with "replaced" or "subscription ended".
const REFUSED_WAIT: Duration = Duration::from_secs(15 * 60);
/// How old a blob item may be, and how long accepted `iv`s are remembered.
pub const BLOB_MAX_AGE_MS: i64 = (24 * 60 + 15) * 60 * 1000;
const REPLAY_MAX: usize = 20_000;

// ------------------------------------------------------------------ sealing

/// `HMAC-SHA256(macKey, label)`.
fn derive(keys: &Keys, label: &str) -> [u8; 32] {
    let mut m = keys.hmac();
    m.update(label.as_bytes());
    m.finalize().into_bytes().into()
}

/// Sent to the relay to prove membership.
pub fn group_secret(keys: &Keys) -> [u8; 32] {
    derive(keys, "flowlink.relay.v1.group")
}

/// Never leaves the device.
pub fn seal_key(keys: &Keys) -> [u8; 32] {
    derive(keys, "flowlink.relay.v1.seal")
}

/// The relay's routing id for this group.
pub fn group_id(keys: &Keys) -> String {
    hex(&Sha256::digest(group_secret(keys)))
}

/// Padded length of an `n` byte item.
pub fn bucket(n: u64) -> u64 {
    if n <= 512 {
        512
    } else if n <= MIB {
        n.next_power_of_two()
    } else {
        n.div_ceil(MIB) * MIB
    }
}

fn cipher(keys: &Keys, iv: &[u8; 16]) -> AesCtr {
    AesCtr::new((&seal_key(keys)).into(), iv.into())
}

/// `iv || AES-256-CTR(sealKey, iv, inner || zeros)`.
pub fn seal(keys: &Keys, inner: &[u8]) -> Vec<u8> {
    let iv = random_bytes::<16>();
    let padded = bucket(inner.len() as u64) as usize;
    let mut out = Vec::with_capacity(16 + padded);
    out.extend_from_slice(&iv);
    out.extend_from_slice(inner);
    out.resize(16 + padded, 0);
    apply(&mut cipher(keys, &iv), &mut out[16..]);
    out
}

/// Decrypts a sealed stream as it is read.
pub struct Unseal<R> {
    input: R,
    cipher: AesCtr,
}

impl<R: Read> Unseal<R> {
    pub fn new(keys: &Keys, mut input: R) -> io::Result<Unseal<R>> {
        let mut iv = [0u8; 16];
        input.read_exact(&mut iv)?;
        Ok(Unseal { input, cipher: cipher(keys, &iv) })
    }
}

impl<R: Read> Read for Unseal<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buf)?;
        apply(&mut self.cipher, &mut buf[..n]);
        Ok(n)
    }
}

pub fn unseal(keys: &Keys, sealed: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(sealed.len().saturating_sub(16));
    Unseal::new(keys, sealed).ok()?.read_to_end(&mut out).ok()?;
    Some(out)
}

/// The 16 wire bytes of a device uuid, in string order.
pub fn id_bytes(id: &str) -> Option<[u8; 16]> {
    if !is_safe_id(id) {
        return None;
    }
    unhex(&id.replace('-', ""))?.try_into().ok()
}

fn id_text(b: &[u8; 16]) -> String {
    let h = hex(b);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

fn ack_text(iv: &str, ok: bool) -> String {
    format!("ack|{iv}|{}", if ok { "1" } else { "0" })
}

fn ack_json(keys: &Keys, iv: &str, ok: bool) -> Vec<u8> {
    let sig = keys.sign(&ack_text(iv, ok));
    serde_json::to_vec(&serde_json::json!({ "kind": "ack", "iv": iv, "ok": ok, "sig": sig })).unwrap_or_default()
}

fn is_iv(iv: &str) -> bool {
    iv.len() == 32 && iv.bytes().all(|c| c.is_ascii_hexdigit())
}

fn is_blob_id(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

// ------------------------------------------------------------------ replay

/// `iv`s of accepted items, kept on disk until the item would be too old to be accepted anyway.
pub struct Replay {
    path: PathBuf,
    /// iv -> when it may be forgotten
    done: HashMap<String, i64>,
    /// Being received right now.
    busy: HashSet<String>,
}

impl Replay {
    pub fn load(path: PathBuf) -> Replay {
        let done = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Replay { path, done, busy: HashSet::new() }
    }

    /// False if this item was accepted before, or is arriving twice at once.
    pub fn claim(&mut self, iv: &str, now: i64) -> bool {
        let iv = iv.to_ascii_lowercase();
        !self.done.get(&iv).is_some_and(|until| *until >= now) && self.busy.insert(iv)
    }

    /// The claimed item was not accepted.
    pub fn release(&mut self, iv: &str) {
        self.busy.remove(&iv.to_ascii_lowercase());
    }

    /// The item was accepted. `ts` is its header time, which may be a little ahead of us.
    pub fn accept(&mut self, iv: &str, ts: i64, now: i64) {
        let iv = iv.to_ascii_lowercase();
        self.busy.remove(&iv);
        self.done.retain(|_, until| *until >= now);
        if self.done.len() >= REPLAY_MAX {
            if let Some(oldest) = self.done.iter().min_by_key(|(_, until)| **until).map(|(k, _)| k.clone()) {
                self.done.remove(&oldest);
            }
        }
        self.done.insert(iv, ts.max(now).saturating_add(BLOB_MAX_AGE_MS));
        if let Ok(json) = serde_json::to_vec(&self.done) {
            let _ = write_atomic(&self.path, &json);
        }
    }
}

// ------------------------------------------------------------------ state

#[derive(Clone)]
struct Link {
    out: Sender<Vec<u8>>,
    base: String,
    token: String,
    inline_max: u64,
    blob_max: u64,
}

enum Answer {
    Ack(bool),
    Offline,
    Refused(String),
}

struct Waiting {
    peer: String,
    inline: bool,
    tx: Sender<Answer>,
}

pub(crate) struct State {
    pub(crate) url: Mutex<String>,
    link: Mutex<Option<Link>>,
    /// Devices the relay lists as connected.
    pub(crate) online: Mutex<HashSet<String>>,
    waiting: Mutex<HashMap<String, Waiting>>,
    pub(crate) replay: Mutex<Replay>,
    status: Mutex<String>,
}

impl State {
    pub(crate) fn new(dir: &std::path::Path) -> State {
        // Only debug builds can be pointed elsewhere (tests against `wrangler dev`).
        let url = cfg!(debug_assertions).then(|| std::env::var("FLOWLINK_RELAY_URL").ok()).flatten();
        State {
            url: Mutex::new(url.unwrap_or_else(|| crate::RELAY_URL.into())),
            link: Default::default(),
            online: Default::default(),
            waiting: Default::default(),
            replay: Mutex::new(Replay::load(dir.join("relay-seen.json"))),
            status: Default::default(),
        }
    }
}

/// What a connection is made with. Any change drops the connection.
#[derive(Clone)]
struct Config {
    keys: Arc<Keys>,
    secret: String,
    device_id: String,
    token: String,
}

impl Config {
    fn same(&self, other: &Config) -> bool {
        self.secret == other.secret && self.device_id == other.device_id && self.token == other.token
    }
}

enum Job {
    Inline { from: [u8; 16], inner: Vec<u8> },
    Blob { id: String, from: String },
}

/// Why a connection ended, which decides how long to wait.
enum Ended {
    /// Token due for renewal, or settings changed.
    Again,
    Lost,
    Refused(String),
}

enum SessionError {
    Retry(String),
    RetryAfter(String, Duration),
    Refused(String),
}

struct Session {
    token: String,
    lifetime: Duration,
    inline_max: u64,
    blob_max: u64,
}

fn agent() -> ureq::Agent {
    // No overall timeout: a large blob may take a while. Stalls still time out.
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(60))
        .timeout_write(Duration::from_secs(60))
        .redirects(0)
        .build()
}

/// TLS, except for a relay on this computer (tests).
fn allowed_url(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:")
}

fn open_session(base: &str, cfg: &Config) -> Result<Session, SessionError> {
    let body = serde_json::json!({
        "deviceId": cfg.device_id,
        "groupSecret": cfg.secret,
        "license": { "kind": "account", "token": &cfg.token },
    });
    let unexpected = || SessionError::Retry("FlowLink Remote sent an unexpected answer.".into());
    match agent().post(&format!("{base}/v1/session")).timeout(Duration::from_secs(30)).send_json(body) {
        Ok(r) if r.status() == 200 => {
            let v: serde_json::Value = r.into_json().map_err(|_| unexpected())?;
            let token = v["token"].as_str().filter(|t| !t.is_empty() && t.bytes().all(|c| c.is_ascii_graphic()));
            let (Some(token), Some(expires), Some(inline_max), Some(blob_max)) = (
                token,
                v["expiresAt"].as_i64(),
                v["limits"]["inlineMax"].as_u64(),
                v["limits"]["blobMax"].as_u64(),
            ) else {
                return Err(unexpected());
            };
            // Renew a minute early. Clamped so a wrong local clock cannot cause a reconnect storm.
            let left = (expires.saturating_sub(now_ms()) / 1000).saturating_sub(60).clamp(300, 55 * 60);
            Ok(Session {
                token: token.into(),
                lifetime: Duration::from_secs(left as u64),
                inline_max: inline_max.min(MIB),
                blob_max: blob_max.min(512 * MIB),
            })
        }
        Ok(_) => Err(unexpected()),
        Err(ureq::Error::Status(code, r)) => {
            let after = r.header("Retry-After").and_then(|v| v.parse::<u64>().ok());
            let error = r.into_json::<serde_json::Value>().ok().and_then(|v| v["error"].as_str().map(str::to_string));
            let why = refusal(error.as_deref().unwrap_or(""), code);
            Err(match (code, after) {
                (401 | 402 | 403 | 409, _) => SessionError::Refused(why),
                (_, Some(s)) => SessionError::RetryAfter(why, Duration::from_secs(s.min(3600))),
                _ => SessionError::Retry(why),
            })
        }
        Err(_) => Err(SessionError::Retry("Could not reach FlowLink Remote.".into())),
    }
}

fn refusal(error: &str, code: u16) -> String {
    match error {
        "account_invalid" | "unauthorized" => "Sign in to use Remote".into(),
        "license_invalid" => "FlowLink Remote: this subscription key is not active.".into(),
        "no_subscription" => "This account has no Remote subscription".into(),
        "license_not_remote" => "This account has no Remote subscription".into(),
        "device_limit" => "FlowLink Remote: 10 devices already use this sync key.".into(),
        "license_moved_too_often" => "FlowLink Remote: this subscription changed sync keys too often. Try tomorrow.".into(),
        "rate_limited" => "FlowLink Remote: too many requests, waiting.".into(),
        "entitlement_unavailable" => "FlowLink Remote cannot check the subscription right now.".into(),
        _ => format!("FlowLink Remote answered {code}."),
    }
}

type Socket = WebSocket<MaybeTlsStream<TcpStream>>;

fn connect(base: &str, token: &str) -> Result<Socket, String> {
    let lost = || "Could not reach FlowLink Remote.".to_string();
    let mut request = format!("{}/v1/ws", base.replacen("http", "ws", 1)).into_client_request().map_err(|_| lost())?;
    request.headers_mut().insert("Authorization", format!("Bearer {token}").parse().map_err(|_| lost())?);
    let uri = request.uri();
    let host = uri.host().ok_or_else(lost)?;
    let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("wss") { 443 } else { 80 });
    let tcp = (host, port)
        .to_socket_addrs()
        .map_err(|_| lost())?
        .find_map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(10)).ok())
        .ok_or_else(lost)?;
    tcp.set_read_timeout(Some(Duration::from_secs(20))).map_err(|_| lost())?;
    tcp.set_write_timeout(Some(Duration::from_secs(60))).map_err(|_| lost())?;
    let _ = tcp.set_nodelay(true);
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(2 * MIB as usize);
    config.max_frame_size = Some(2 * MIB as usize);
    let (ws, _) = tungstenite::client_tls_with_config(request, tcp, Some(config), None).map_err(|_| lost())?;
    // Set on the stream itself: on Windows a timeout set through a clone does not reach this handle.
    match ws.get_ref() {
        MaybeTlsStream::Plain(s) => s.set_read_timeout(Some(POLL)),
        MaybeTlsStream::Rustls(s) => s.sock.set_read_timeout(Some(POLL)),
        _ => return Err(lost()),
    }
    .map_err(|_| lost())?;
    Ok(ws)
}

fn jitter(d: Duration) -> Duration {
    let half = d.as_millis() as u64 / 2;
    Duration::from_millis(half + u64::from_le_bytes(random_bytes::<8>()) % (half + 1))
}

// ------------------------------------------------------------------ engine

impl Engine {
    /// Some only when this device may talk to the relay: unlocked, a generated long sync key, a signed-in
    /// account with Remote, and "Use FlowLink Remote" on (the default when the account has Remote).
    fn relay_config(&self) -> Option<Config> {
        let s = self.settings();
        let token = self.remote_token()?;
        if !s.use_remote.unwrap_or(true) || !is_long_key(&s.sync_key) || !self.license_status().unlocked() {
            return None;
        }
        let keys = self.keys()?;
        Some(Config { secret: hex(&group_secret(&keys)), keys, device_id: s.device_id, token })
    }

    /// Connected to the relay.
    pub fn relay_ready(&self) -> bool {
        self.relay.link.lock().unwrap().is_some()
    }

    /// For the settings screen: empty when Remote is off, else "connected", "connecting" or what is wrong.
    pub fn relay_status(&self) -> String {
        self.relay.status.lock().unwrap().clone()
    }

    pub fn set_relay_url(&self, url: &str) {
        *self.relay.url.lock().unwrap() = url.trim_end_matches('/').into();
    }

    fn set_relay_status(&self, text: &str) {
        let mut status = self.relay.status.lock().unwrap();
        if *status != text {
            *status = text.into();
            drop(status);
            (self.events)(Event::PeersChanged);
        }
    }

    /// Starts the relay threads. They only watch the settings until Remote is allowed.
    pub fn start_relay(self: &Arc<Self>) -> io::Result<()> {
        let (inline_tx, inline_rx) = mpsc::channel::<Job>();
        let (blob_tx, blob_rx) = mpsc::channel::<Job>();
        for (name, jobs) in [("relay-in", inline_rx), ("relay-blob", blob_rx)] {
            let me = Arc::downgrade(self);
            std::thread::Builder::new().name(name.into()).spawn(move || work(me, jobs))?;
        }
        let me = self.clone();
        std::thread::Builder::new().name("relay".into()).spawn(move || me.relay_loop(inline_tx, blob_tx))?;
        Ok(())
    }

    fn relay_loop(&self, inline: Sender<Job>, blobs: Sender<Job>) {
        let mut backoff = Duration::from_secs(1);
        let mut last_refusal = String::new();
        loop {
            let Some(cfg) = self.relay_config() else {
                let s = self.settings();
                let now = now_ms().max(0) as u64;
                let signed_in = self.account_state().is_some_and(|a| a.token_valid_at(now));
                let has_remote = self.has_remote_account();
                let wanted = s.use_remote.unwrap_or(has_remote);
                if wanted {
                    if !signed_in {
                        let why = "Sign in to use Remote";
                        self.set_relay_status(why);
                        if last_refusal != why {
                            self.note("error", why, None);
                            last_refusal = why.into();
                        }
                    } else if !has_remote {
                        let why = "This account has no Remote subscription";
                        self.set_relay_status(why);
                        if last_refusal != why {
                            self.note("error", why, None);
                            last_refusal = why.into();
                        }
                    } else if !is_long_key(&s.sync_key) {
                        self.set_relay_status("Upgrade your key to use Remote.");
                    } else {
                        self.set_relay_status("");
                    }
                } else {
                    last_refusal.clear();
                    self.set_relay_status("");
                }
                backoff = Duration::from_secs(1);
                std::thread::sleep(Duration::from_secs(1));
                continue;
            };
            last_refusal.clear();
            let base = self.relay.url.lock().unwrap().clone();
            if !allowed_url(&base) {
                self.set_relay_status("The FlowLink Remote address is not secure.");
                std::thread::sleep(Duration::from_secs(60));
                continue;
            }
            if self.relay_status().is_empty() {
                self.set_relay_status("connecting");
            }
            let started = Instant::now();
            let wait = match open_session(&base, &cfg) {
                Ok(session) => {
                    let ended = self.relay_connection(&base, &cfg, session, &inline, &blobs);
                    *self.relay.link.lock().unwrap() = None;
                    self.relay.waiting.lock().unwrap().clear();
                    self.relay.online.lock().unwrap().clear();
                    (self.events)(Event::PeersChanged);
                    if started.elapsed() > Duration::from_secs(60) {
                        backoff = Duration::from_secs(1);
                    }
                    match ended {
                        Ended::Again => {
                            self.set_relay_status("connecting");
                            Duration::from_secs(1)
                        }
                        Ended::Lost => {
                            self.set_relay_status("Could not reach FlowLink Remote.");
                            let wait = jitter(backoff);
                            backoff = (backoff * 2).min(MAX_BACKOFF);
                            wait
                        }
                        Ended::Refused(why) => {
                            self.set_relay_status(&why);
                            REFUSED_WAIT
                        }
                    }
                }
                Err(SessionError::Refused(why)) => {
                    self.set_relay_status(&why);
                    if why != last_refusal {
                        self.note("error", why.clone(), None);
                        last_refusal = why;
                    }
                    REFUSED_WAIT
                }
                Err(SessionError::RetryAfter(why, after)) => {
                    self.set_relay_status(&why);
                    after
                }
                Err(SessionError::Retry(why)) => {
                    self.set_relay_status(&why);
                    let wait = jitter(backoff);
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    wait
                }
            };
            // Cut short when the key, license or switch changes.
            let until = Instant::now() + wait;
            while Instant::now() < until {
                std::thread::sleep(Duration::from_millis(1500));
                if !self.relay_config().is_some_and(|now| now.same(&cfg)) {
                    backoff = Duration::from_secs(1);
                    self.set_relay_status("");
                    break;
                }
            }
        }
    }

    fn relay_connection(&self, base: &str, cfg: &Config, session: Session, inline: &Sender<Job>, blobs: &Sender<Job>) -> Ended {
        let Ok(mut ws) = connect(base, &session.token) else { return Ended::Lost };
        let (out, outgoing) = mpsc::channel::<Vec<u8>>();
        *self.relay.link.lock().unwrap() = Some(Link {
            out,
            base: base.into(),
            token: session.token.clone(),
            inline_max: session.inline_max,
            blob_max: session.blob_max,
        });
        self.set_relay_status("connected");
        let renew = Instant::now() + session.lifetime;
        let (mut ping, mut heard, mut checked) = (Instant::now() + PING_EVERY, Instant::now(), Instant::now());
        loop {
            // ponytail: one thread owns the socket, so it polls (POLL).
            loop {
                match outgoing.try_recv() {
                    Ok(m) => {
                        if ws.send(Message::Binary(m.into())).is_err() {
                            return Ended::Lost;
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return Ended::Lost,
                }
            }
            if Instant::now() >= ping {
                ping = Instant::now() + PING_EVERY;
                if ws.send(Message::Text("ping".to_string().into())).is_err() {
                    return Ended::Lost;
                }
            }
            if checked.elapsed() >= Duration::from_secs(1) {
                checked = Instant::now();
                if checked >= renew || !self.relay_config().is_some_and(|now| now.same(cfg)) {
                    let _ = ws.close(None);
                    let _ = ws.flush();
                    return Ended::Again;
                }
            }
            if heard.elapsed() > SILENCE_LIMIT {
                return Ended::Lost;
            }
            match ws.read() {
                Ok(message) => {
                    heard = Instant::now();
                    match message {
                        Message::Binary(data) => self.relay_binary(&cfg.keys, &data, inline),
                        Message::Text(text) => self.relay_text(&cfg.keys, &text, blobs),
                        Message::Close(frame) => {
                            return match frame.map(|f| u16::from(f.code)) {
                                Some(4001) => Ended::Again,
                                Some(4000) => Ended::Refused("FlowLink Remote: another copy of this device connected.".into()),
                                Some(4003) => Ended::Refused("FlowLink Remote: the subscription ended or moved.".into()),
                                _ => Ended::Lost,
                            };
                        }
                        _ => {}
                    }
                }
                Err(tungstenite::Error::Io(e))
                    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
                Err(_) => return Ended::Lost,
            }
        }
    }

    fn relay_send(&self, to: &[u8; 16], sealed: &[u8]) -> bool {
        let Some(link) = self.relay.link.lock().unwrap().clone() else { return false };
        let mut m = Vec::with_capacity(16 + sealed.len());
        m.extend_from_slice(to);
        m.extend_from_slice(sealed);
        link.out.send(m).is_ok()
    }

    fn relay_hello(&self, keys: &Keys, kind: &str, to: &[u8; 16]) {
        let s = self.settings();
        let hello = Hello::new(keys, kind, &s.device_id, &s.device_name, PLATFORM, 0, now_ms());
        if let Ok(json) = serde_json::to_vec(&hello) {
            self.relay_send(to, &seal(keys, &json));
        }
    }

    fn relay_binary(&self, keys: &Keys, data: &[u8], inline: &Sender<Job>) {
        if data.len() < 32 {
            return;
        }
        let Ok(from) = <[u8; 16]>::try_from(&data[..16]) else { return };
        let Some(mut inner) = unseal(keys, &data[16..]) else { return };
        match inner.first() {
            Some(b'F') => {
                let _ = inline.send(Job::Inline { from, inner });
            }
            Some(b'{') => {
                while inner.last() == Some(&0) {
                    inner.pop();
                }
                #[derive(Deserialize)]
                struct Ack {
                    kind: String,
                    iv: String,
                    ok: bool,
                    sig: String,
                }
                if let Ok(a) = serde_json::from_slice::<Ack>(&inner) {
                    if a.kind == "ack" && is_iv(&a.iv) && keys.verify(&ack_text(&a.iv, a.ok), &a.sig) {
                        let mut waiting = self.relay.waiting.lock().unwrap();
                        // Only the device it was sent to, and only once.
                        if waiting.get(&a.iv).is_some_and(|w| w.peer == id_text(&from)) {
                            if let Some(w) = waiting.remove(&a.iv) {
                                let _ = w.tx.send(Answer::Ack(a.ok));
                            }
                        }
                    }
                    return;
                }
                if let Ok(h) = serde_json::from_slice::<Hello>(&inner) {
                    self.handle_relay_hello(keys, &h, &from);
                }
            }
            _ => {}
        }
    }

    /// A signed hello that came through the relay. Never changes a device's direct address.
    fn handle_relay_hello(&self, keys: &Keys, h: &Hello, from: &[u8; 16]) {
        let me = self.settings().device_id;
        if h.app != "flowlink"
            || h.id == me
            || id_bytes(&h.id) != Some(*from)
            || h.name.len() > 256
            || h.platform.len() > 32
            || h.group != keys.group
            || !keys.verify(&h.signed_text(), &h.sig)
        {
            return;
        }
        // The relay lists ids in lower case; the device's own spelling is the one we store.
        self.relay.online.lock().unwrap().insert(h.id.to_ascii_lowercase());
        let known = self.peer(&h.id);
        if known.as_ref().is_none_or(|p| p.name != h.name || p.platform != h.platform) {
            let _ = self.update_settings(|s| match s.peers.iter_mut().find(|p| p.id == h.id) {
                Some(p) => {
                    p.name = h.name.clone();
                    p.platform = h.platform.clone();
                }
                None => s.peers.push(Peer { id: h.id.clone(), name: h.name.clone(), platform: h.platform.clone(), ..Default::default() }),
            });
            if known.is_none() {
                self.note("info", format!("Paired with {} ({}, FlowLink Remote)", h.name, h.platform), None);
            }
        }
        (self.events)(Event::PeersChanged);
        if h.kind == "hello" {
            self.relay_hello(keys, "reply", from);
        }
    }

    fn relay_text(&self, keys: &Keys, text: &str, blobs: &Sender<Job>) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { return };
        let id = |v: &serde_json::Value| v.as_str().filter(|s| is_safe_id(s)).map(str::to_ascii_lowercase);
        match v["t"].as_str() {
            Some("peers") => {
                let list = v["peers"].as_array().map(|a| a.iter().filter_map(id).collect()).unwrap_or_default();
                *self.relay.online.lock().unwrap() = list;
                self.relay_hello(keys, "hello", &EVERYONE);
                (self.events)(Event::PeersChanged);
            }
            Some("join") => {
                if let Some(id) = id(&v["id"]) {
                    self.relay.online.lock().unwrap().insert(id);
                    self.relay_hello(keys, "hello", &EVERYONE);
                    (self.events)(Event::PeersChanged);
                }
            }
            Some("leave") => {
                if let Some(id) = id(&v["id"]) {
                    self.relay.online.lock().unwrap().remove(&id);
                    (self.events)(Event::PeersChanged);
                }
            }
            Some("blob") => {
                if let (Some(blob), Some(from)) = (v["id"].as_str().filter(|b| is_blob_id(b)), id(&v["from"])) {
                    let _ = blobs.send(Job::Blob { id: blob.into(), from });
                }
            }
            Some("error") => {
                let code = v["code"].as_str().unwrap_or("");
                let Some(to) = id(&v["to"]) else { return };
                let mut waiting = self.relay.waiting.lock().unwrap();
                let hit: Vec<String> = waiting
                    .iter()
                    .filter(|(_, w)| w.inline && w.peer.eq_ignore_ascii_case(&to))
                    .map(|(k, _)| k.clone())
                    .collect();
                for iv in hit {
                    if let Some(w) = waiting.remove(&iv) {
                        let answer = match code {
                            "offline" => Answer::Offline,
                            "quota" => Answer::Refused("the monthly FlowLink Remote data limit is used up".into()),
                            "too_large" => Answer::Refused("it is too large for FlowLink Remote".into()),
                            _ => Answer::Refused("FlowLink Remote refused it".into()),
                        };
                        let _ = w.tx.send(answer);
                    }
                }
            }
            _ => {}
        }
    }

    // -------------------------------------------------------------- receiving

    /// Checks and takes one FLK1 frame that came through the relay. `Ok(None)`: dropped without an
    /// answer (a repeat). `Ok(Some((iv, ok)))` is what to acknowledge.
    fn relay_item(&self, keys: &Keys, from: &[u8; 16], input: &mut dyn Read, max_age_ms: i64) -> io::Result<Option<(String, bool)>> {
        let (h, raw): (Header, Vec<u8>) = proto::read_header_aged(input, now_ms(), max_age_ms)?;
        let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why.to_string());
        // The signed sender must be who the relay says it is, and never ourselves.
        if !is_iv(&h.iv) || id_bytes(&h.from) != Some(*from) || h.from.eq_ignore_ascii_case(&self.settings().device_id) {
            return Err(bad("The sender does not match"));
        }
        if !self.relay.replay.lock().unwrap().claim(&h.iv, now_ms()) {
            return Ok(None);
        }
        let taken = self.take_item(keys, &h, &raw, input, "remote");
        if !matches!(taken, Ok(true)) {
            self.relay.replay.lock().unwrap().release(&h.iv);
        }
        Ok(Some((h.iv.clone(), taken?)))
    }

    fn relay_finish(&self, keys: &Keys, from: &[u8; 16], result: io::Result<Option<(String, bool)>>) {
        match result {
            Ok(Some((iv, ok))) => {
                if !ok {
                    self.note("error", "Rejected data from FlowLink Remote with a wrong signature.", None);
                }
                self.relay_send(from, &seal(keys, &ack_json(keys, &iv, ok)));
            }
            Ok(None) => {}
            Err(e) => self.note("error", format!("Incoming FlowLink Remote transfer failed: {e}"), None),
        }
    }

    fn relay_job(&self, job: Job) {
        // Settings may have changed since this was queued.
        let Some(cfg) = self.relay_config() else { return };
        match job {
            Job::Inline { from, inner } => {
                let result = self.relay_item(&cfg.keys, &from, &mut inner.as_slice(), proto::MAX_SKEW_MS);
                self.relay_finish(&cfg.keys, &from, result);
            }
            Job::Blob { id, from } => {
                let Some(link) = self.relay.link.lock().unwrap().clone() else { return };
                let Some(from) = id_bytes(&from) else { return };
                let url = format!("{}/v1/blobs/{id}", link.base);
                let bearer = format!("Bearer {}", link.token);
                // Gone (404) or unreachable: it is offered again on the next connection.
                let Ok(response) = agent().get(&url).set("Authorization", &bearer).call() else { return };
                let body = response.into_reader().take(link.blob_max + 16);
                let result = Unseal::new(&cfg.keys, body)
                    .and_then(|mut input| self.relay_item(&cfg.keys, &from, &mut input, BLOB_MAX_AGE_MS));
                // Kept on the relay after a network or disk problem, to try again later.
                let finished = match &result {
                    Ok(_) => true,
                    Err(e) => e.kind() == io::ErrorKind::InvalidData,
                };
                self.relay_finish(&cfg.keys, &from, result);
                if finished {
                    let _ = agent().delete(&url).set("Authorization", &bearer).call();
                }
            }
        }
    }

    // -------------------------------------------------------------- sending

    /// Sends one item through the relay. `Ok(true)`: uploaded and waiting for the device (up to 24 h).
    /// `header.iv` and `header.ts` are set here.
    pub(crate) fn send_by_relay(
        &self,
        keys: &Keys,
        peer: &Peer,
        header: &mut Header,
        payload: &mut dyn Read,
        progress: &mut dyn FnMut(u64),
    ) -> Result<bool, String> {
        let link = self.relay.link.lock().unwrap().clone().ok_or("FlowLink Remote is not connected")?;
        let to = id_bytes(&peer.id).ok_or("That device cannot be reached through FlowLink Remote")?;
        header.iv = hex(&random_bytes::<16>());
        header.ts = now_ms();
        let head = serde_json::to_vec(header).map_err(|e| e.to_string())?.len() as u64;
        let length = header.size.saturating_add(head + 40);
        if length > link.blob_max || bucket(length) > link.blob_max {
            return Err(format!(
                "too large for FlowLink Remote (up to {}). Connect to the same network or Tailscale",
                crate::fmt_size(link.blob_max)
            ));
        }
        // ponytail: the whole frame is held in memory (at most blobMax, 95 MiB); stream it if that grows.
        let mut frame = Vec::with_capacity(length as usize);
        proto::write_transfer(keys, header, payload, &mut frame, progress).map_err(|e| e.to_string())?;

        let wait = |inline: bool| -> Receiver<Answer> {
            let (tx, rx) = mpsc::channel();
            let entry = Waiting { peer: peer.id.to_ascii_lowercase(), inline, tx };
            self.relay.waiting.lock().unwrap().insert(header.iv.clone(), entry);
            rx
        };
        let forget = || {
            self.relay.waiting.lock().unwrap().remove(&header.iv);
        };
        let rejected = || format!("{} rejected the transfer (different sync key or clock?)", peer.name);
        let online = || self.relay.online.lock().unwrap().contains(&peer.id.to_ascii_lowercase());

        if online() && bucket(frame.len() as u64) <= link.inline_max {
            let answer = wait(true);
            if !self.relay_send(&to, &seal(keys, &frame)) {
                forget();
                return Err("Lost the connection to FlowLink Remote".into());
            }
            let got = answer.recv_timeout(ACK_WAIT);
            forget();
            match got {
                Ok(Answer::Ack(true)) => return Ok(false),
                Ok(Answer::Ack(false)) => return Err(rejected()),
                Ok(Answer::Refused(why)) => return Err(why),
                Ok(Answer::Offline) => {} // went away: leave it as a blob
                Err(RecvTimeoutError::Timeout) => return Err(format!("{} did not confirm", peer.name)),
                Err(RecvTimeoutError::Disconnected) => return Err("Lost the connection to FlowLink Remote".into()),
            }
        }

        let answer = wait(false);
        let uploaded = agent()
            .post(&format!("{}/v1/blobs?to={}", link.base, peer.id.to_ascii_lowercase()))
            .set("Authorization", &format!("Bearer {}", link.token))
            .set("Content-Type", "application/octet-stream")
            .send_bytes(&seal(keys, &frame));
        if let Err(e) = uploaded {
            forget();
            return Err(match e {
                ureq::Error::Status(429, _) => "FlowLink Remote's data or waiting-file limit is reached".into(),
                ureq::Error::Status(413, _) => "it is too large for FlowLink Remote".into(),
                ureq::Error::Status(400, _) => format!("{} has not used FlowLink Remote yet", peer.name),
                ureq::Error::Status(code, _) => format!("FlowLink Remote answered {code}"),
                _ => "Lost the connection to FlowLink Remote".into(),
            });
        }
        let got = if online() { answer.recv_timeout(ACK_WAIT).ok() } else { None };
        forget();
        match got {
            Some(Answer::Ack(true)) => Ok(false),
            Some(Answer::Ack(false)) => Err(rejected()),
            _ => Ok(true),
        }
    }
}

fn work(engine: Weak<Engine>, jobs: Receiver<Job>) {
    for job in jobs {
        let Some(engine) = engine.upgrade() else { return };
        engine.relay_job(job);
    }
}
