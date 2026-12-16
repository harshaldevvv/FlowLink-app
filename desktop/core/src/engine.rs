//! Discovery, receiving and sending. UI-agnostic: results arrive through one event callback on worker
//! threads. Plain blocking threads, so an idle app is only waiting on sockets.
//! Mirrors windows/Core/Engine.cs.

use crate::crypto::Keys;
use crate::license::{Activator, License, Status};
use crate::proto::{self, Header, Hello};
use crate::relay;
use crate::settings::{is_safe_id, write_atomic, Peer, Settings};
use crate::{fmt_size, now_ms, paths, tailscale};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, BufWriter, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const HELLO_EVERY: Duration = Duration::from_secs(8);
const TAILSCALE_EVERY: Duration = Duration::from_secs(60);
const ONLINE_FOR: Duration = Duration::from_secs(30);
const IDLE_LIMIT: Duration = Duration::from_secs(60);
const HISTORY_MAX: usize = 200;
const MAX_INCOMING: usize = 32;
pub const TRIAL_OVER: &str = "FlowLink is locked. Start your free trial or enter a license key.";

pub const PLATFORM: &str = if cfg!(windows) {
    "windows"
} else if cfg!(target_os = "macos") {
    "macos"
} else {
    "linux"
};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Entry {
    pub ts: i64,
    /// "sent", "received", "clip", "info" or "error"
    pub kind: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Progress {
    pub label: String,
    pub done: u64,
    pub total: u64,
    pub finished: bool,
}

#[derive(Clone, Debug)]
pub struct Clip {
    pub from: String,
    pub mime: String,
    pub data: Vec<u8>,
}

pub enum Event {
    /// For opted-in analytics: no names, content or peers.
    Transfer { kind: &'static str, direction: &'static str, route: &'static str, ok: bool, bytes: u64 },
    PeersChanged,
    History(Entry),
    Progress(Progress),
    Clip(Clip),
    FileReceived { from: String, path: PathBuf },
}

#[derive(Serialize, Clone, Debug)]
pub struct PeerView {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub ip: String,
    pub online: bool,
}

#[derive(Default)]
pub struct SendResult {
    pub sent: usize,
    pub failed: usize,
    pub error: Option<String>,
}

#[derive(Default)]
struct Seen {
    last: Option<Instant>,
    lan: Option<Instant>,
}

pub struct Ports {
    pub udp: u16,
    pub tcp: u16,
}

pub struct Engine {
    dir: PathBuf,
    settings: Mutex<Settings>,
    keys: RwLock<Option<Arc<Keys>>>,
    seen: Mutex<HashMap<String, Seen>>,
    license: Mutex<License>,
    history: Mutex<VecDeque<Entry>>,
    warned: Mutex<HashSet<String>>,
    udp: Mutex<Option<UdpSocket>>,
    tcp_port: Mutex<u16>,
    file_lock: Mutex<()>,
    incoming: AtomicUsize,
    told_locked: AtomicBool,
    pub(crate) relay: relay::State,
    pub(crate) events: Box<dyn Fn(Event) + Send + Sync>,
}

fn recent(t: Option<Instant>, within: Duration) -> bool {
    t.is_some_and(|t| t.elapsed() < within)
}

impl Engine {
    pub fn new(dir: PathBuf, events: Box<dyn Fn(Event) + Send + Sync>) -> Arc<Engine> {
        let settings = Settings::load(&dir);
        let _ = settings.save(&dir); // keeps a new device id
        let keys = (!settings.sync_key.is_empty()).then(|| Arc::new(Keys::derive(&settings.sync_key)));
        let history = std::fs::read(dir.join("history.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        // Only the real install notes the trial outside its folder; tests and portable runs do not.
        let marker = std::env::var_os("FLOWLINK_DATA_DIR").is_none() && dir == crate::settings::data_dir();
        let marker = marker.then(crate::license::trial_marker).flatten();
        Arc::new(Engine {
            license: Mutex::new(License::load_with_marker(&dir, marker, now_ms())),
            relay: relay::State::new(&dir),
            told_locked: AtomicBool::new(false),
            dir,
            settings: Mutex::new(settings),
            keys: RwLock::new(keys),
            seen: Default::default(),
            history: Mutex::new(history),
            warned: Default::default(),
            udp: Default::default(),
            tcp_port: Mutex::new(proto::TCP_PORT),
            file_lock: Default::default(),
            incoming: AtomicUsize::new(0),
            events,
        })
    }

    // ------------------------------------------------------------- state

    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap().clone()
    }

    pub fn update_settings(&self, change: impl FnOnce(&mut Settings)) -> io::Result<()> {
        let mut s = self.settings.lock().unwrap();
        change(&mut s);
        s.save(&self.dir)
    }

    pub fn keys(&self) -> Option<Arc<Keys>> {
        self.keys.read().unwrap().clone()
    }

    pub fn set_key(&self, key: &str) -> Result<(), String> {
        if crate::crypto::normalize(key).len() < 8 {
            return Err("Use at least 8 letters or digits.".into());
        }
        let keys = Arc::new(Keys::derive(key));
        self.update_settings(|s| s.sync_key = key.trim().to_string()).map_err(|e| e.to_string())?;
        *self.keys.write().unwrap() = Some(keys);
        self.warned.lock().unwrap().clear();
        self.seen.lock().unwrap().clear();
        self.relay.online.lock().unwrap().clear();
        self.say_hello(&[]);
        (self.events)(Event::PeersChanged);
        Ok(())
    }

    pub fn peers(&self) -> Vec<PeerView> {
        let peers = self.settings.lock().unwrap().peers.clone();
        let seen = self.seen.lock().unwrap();
        let relayed = self.relay.online.lock().unwrap();
        peers
            .into_iter()
            .map(|p| PeerView {
                online: seen.get(&p.id).is_some_and(|s| recent(s.last, ONLINE_FOR))
                    || relayed.contains(&p.id.to_ascii_lowercase()),
                id: p.id,
                name: p.name,
                platform: p.platform,
                ip: p.ip,
            })
            .collect()
    }

    pub fn online_ids(&self) -> Vec<String> {
        self.peers().into_iter().filter(|p| p.online).map(|p| p.id).collect()
    }

    pub(crate) fn peer(&self, id: &str) -> Option<Peer> {
        self.settings.lock().unwrap().peers.iter().find(|p| p.id == id).cloned()
    }

    pub fn forget(&self, id: &str) {
        let _ = self.update_settings(|s| s.peers.retain(|p| p.id != id));
        self.seen.lock().unwrap().remove(id);
        (self.events)(Event::PeersChanged);
    }

    /// The "Add a phone" link, or None without a sync key. The license key goes along only while it is good.
    pub fn pair_link(&self, sign_in: Option<(&str, &str)>) -> Option<String> {
        let sync_key = self.settings().sync_key;
        crate::pair::link(&sync_key, self.active_license_key().as_deref(), sign_in)
    }

    /// The license key this computer is unlocked with, if it is.
    pub fn active_license_key(&self) -> Option<String> {
        let mut license = self.license.lock().unwrap();
        let licensed = matches!(license.status(now_ms()), Status::Licensed { .. });
        license.key().filter(|_| licensed)
    }

    pub fn license_status(&self) -> Status {
        self.license.lock().unwrap().status(now_ms())
    }

    /// Talks to the license server (blocking); call it off the UI thread.
    pub fn activate(&self, activator: &dyn Activator, license_key: &str) -> Result<Status, String> {
        let key = license_key.trim();
        if key.is_empty() || key.len() > 200 {
            return Err("Enter the license key from your purchase email.".into());
        }
        let name = self.settings().device_name;
        let got = activator.activate(key, &name).map_err(|e| e.message)?;
        self.license.lock().unwrap().store_activation(key, got, now_ms())?;
        Ok(self.license_status())
    }

    /// Renews the key's receipt when it is due; removes the license only if the server says it is invalid.
    /// Blocking. True when something changed.
    pub fn license_recheck(&self, activator: &dyn Activator) -> bool {
        let Some(key) = self.license.lock().unwrap().recheck_due(now_ms()) else { return false };
        let name = self.settings().device_name;
        let answer = activator.activate(&key, &name);
        let mut license = self.license.lock().unwrap();
        // Removed or replaced while we waited.
        if license.key().as_deref() != Some(key.as_str()) {
            return false;
        }
        let changed = match answer {
            Ok(got) => license.store_activation(&key, got, now_ms()).is_ok(),
            Err(e) if e.revoked => license.remove_activation().is_ok(),
            Err(_) => false,
        };
        drop(license);
        if changed {
            (self.events)(Event::PeersChanged);
        }
        changed
    }

    /// "Remove this device": frees its slot on the server, then forgets the key. Blocking.
    pub fn remove_license(&self, server: &crate::license::LicenseServer) -> Result<Status, String> {
        let key = self.license.lock().unwrap().key().ok_or("No license key on this computer.")?;
        server.release(&key)?;
        self.license.lock().unwrap().remove_activation()?;
        (self.events)(Event::PeersChanged);
        Ok(self.license_status())
    }

    pub fn start_trial(&self) -> Result<Status, String> {
        self.license.lock().unwrap().start_trial(now_ms())
    }

    pub fn account_state(&self) -> Option<crate::account::AccountState> {
        crate::account::load_in(&self.dir)
    }

    /// Data folder and relay address for the `account::*_at` calls.
    pub fn account_ctx(&self) -> (PathBuf, String) {
        (self.dir.clone(), self.relay.url.lock().unwrap().clone())
    }

    /// Call after the account changed (sign-in, sign-out, password or license change).
    pub fn account_changed(&self) {
        (self.events)(Event::PeersChanged);
    }

    pub fn account_refresh(&self) -> Result<crate::account::AccountState, String> {
        let base = self.relay.url.lock().unwrap().clone();
        let state = crate::account::refresh_at(&self.dir, &base)?;
        (self.events)(Event::PeersChanged);
        Ok(state)
    }

    pub fn account_sign_out(&self) {
        crate::account::sign_out_in(&self.dir);
        (self.events)(Event::PeersChanged);
    }

    pub(crate) fn remote_token(&self) -> Option<String> {
        crate::account::remote_token_in(&self.dir, now_ms().max(0) as u64)
    }

    pub fn has_remote_account(&self) -> bool {
        self.remote_token().is_some()
    }

    pub fn license_identity(&self) -> (Option<String>, Option<String>) {
        self.license.lock().unwrap().identity()
    }

    pub fn history(&self) -> Vec<Entry> {
        self.history.lock().unwrap().iter().cloned().collect()
    }

    pub fn clear_history(&self) {
        let mut h = self.history.lock().unwrap();
        h.clear();
        let _ = write_atomic(&self.dir.join("history.json"), b"[]");
    }

    pub fn note(&self, kind: &str, text: impl Into<String>, path: Option<&Path>) {
        let entry = Entry {
            ts: now_ms(),
            kind: kind.into(),
            text: text.into(),
            path: path.map(|p| p.to_string_lossy().into_owned()),
        };
        {
            let mut h = self.history.lock().unwrap();
            h.push_front(entry.clone());
            h.truncate(HISTORY_MAX);
            if let Ok(json) = serde_json::to_vec(&*h) {
                let _ = write_atomic(&self.dir.join("history.json"), &json);
            }
        }
        (self.events)(Event::History(entry));
    }

    // ------------------------------------------------------------- start

    /// Opens the two listeners and starts discovery.
    pub fn start(self: &Arc<Self>) -> io::Result<()> {
        // FLOWLINK_PORT_BASE lets a test copy run beside the installed app (UDP base, TCP base + 1).
        let base = std::env::var("FLOWLINK_PORT_BASE").ok().and_then(|v| v.parse::<u16>().ok());
        let ports = match base {
            Some(b) => Ports { udp: b, tcp: b.saturating_add(1) },
            None => Ports { udp: proto::UDP_PORT, tcp: proto::TCP_PORT },
        };
        self.listen(ports)?;
        let me = self.clone();
        std::thread::Builder::new().name("hello".into()).stack_size(256 * 1024).spawn(move || me.hello_loop())?;
        self.start_relay()?;
        Ok(())
    }

    /// The listeners alone, on chosen ports (0 = any). Returns the ports in use.
    pub fn listen(self: &Arc<Self>, ports: Ports) -> io::Result<Ports> {
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, ports.udp))?;
        udp.set_broadcast(true)?;
        let tcp = TcpListener::bind((Ipv4Addr::UNSPECIFIED, ports.tcp))?;
        let bound = Ports { udp: udp.local_addr()?.port(), tcp: tcp.local_addr()?.port() };
        *self.tcp_port.lock().unwrap() = bound.tcp;
        let receive = udp.try_clone()?;
        *self.udp.lock().unwrap() = Some(udp);

        let me = self.clone();
        std::thread::Builder::new().name("udp".into()).stack_size(256 * 1024).spawn(move || me.udp_loop(receive))?;
        let me = self.clone();
        std::thread::Builder::new().name("tcp".into()).stack_size(256 * 1024).spawn(move || me.accept_loop(tcp))?;
        Ok(bound)
    }

    // ------------------------------------------------------------- discovery

    fn hello_packet(&self, keys: &Keys, kind: &str) -> Vec<u8> {
        let trial = self.license.lock().unwrap().trial_started();
        let s = self.settings.lock().unwrap();
        let port = *self.tcp_port.lock().unwrap();
        let h = Hello::new(keys, kind, &s.device_id, &s.device_name, PLATFORM, port, now_ms()).with_trial(keys, trial);
        serde_json::to_vec(&h).unwrap_or_default()
    }

    fn broadcast_addresses() -> Vec<Ipv4Addr> {
        let mut out = vec![Ipv4Addr::BROADCAST];
        for i in if_addrs::get_if_addrs().unwrap_or_default() {
            if let if_addrs::IfAddr::V4(a) = i.addr {
                if a.ip.is_loopback() || a.ip.is_link_local() {
                    continue;
                }
                let (ip, mask) = (u32::from(a.ip), u32::from(a.netmask));
                if mask != 0 && mask != u32::MAX {
                    out.push(Ipv4Addr::from(ip | !mask));
                }
            }
        }
        out
    }

    /// Broadcasts, remembered devices and `extra` addresses.
    pub fn say_hello(&self, extra: &[Ipv4Addr]) {
        let Some(keys) = self.keys() else { return };
        let packet = self.hello_packet(&keys, "hello");
        let mut targets = Self::broadcast_addresses();
        targets.extend(self.settings.lock().unwrap().peers.iter().filter_map(|p| p.ip.parse::<Ipv4Addr>().ok()));
        targets.extend_from_slice(extra);
        targets.sort_unstable();
        targets.dedup();
        if let Some(udp) = self.udp.lock().unwrap().as_ref() {
            for ip in targets {
                let _ = udp.send_to(&packet, (ip, proto::UDP_PORT)); // interface gone, unreachable host etc.
            }
        }
    }

    /// For networks that block broadcasts, or VPNs: greet one address and wait for its answer.
    pub fn probe(&self, ip: Ipv4Addr) -> bool {
        for _ in 0..6 {
            let Some(keys) = self.keys() else { return false };
            let packet = self.hello_packet(&keys, "hello");
            match self.udp.lock().unwrap().as_ref() {
                Some(udp) if udp.send_to(&packet, (ip, proto::UDP_PORT)).is_ok() => {}
                _ => return false,
            }
            std::thread::sleep(Duration::from_millis(500));
            let wanted = ip.to_string();
            if self.peers().iter().any(|p| p.ip == wanted && p.online) {
                return true;
            }
        }
        false
    }

    fn hello_loop(&self) {
        let mut tail: Vec<Ipv4Addr> = Vec::new();
        let mut next_tail = Instant::now();
        let mut online: Vec<String> = Vec::new();
        loop {
            if self.keys().is_some() && Instant::now() >= next_tail {
                let found = tailscale::peer_ips();
                // Without Tailscale installed, look again only now and then.
                let wait = if found.is_some() { TAILSCALE_EVERY } else { TAILSCALE_EVERY * 10 };
                tail = found.unwrap_or_default();
                next_tail = Instant::now() + wait;
            }
            self.say_hello(&tail);
            let mut now = self.online_ids();
            now.sort_unstable();
            if now != online {
                online = now;
                (self.events)(Event::PeersChanged);
            }
            std::thread::sleep(HELLO_EVERY);
        }
    }

    fn udp_loop(&self, socket: UdpSocket) {
        let mut buf = vec![0u8; 4096];
        loop {
            match socket.recv_from(&mut buf) {
                Ok((n, from)) => self.handle_hello(&buf[..n], from),
                // Windows reports an unreachable peer as a receive error; do not spin on real failures.
                Err(_) => std::thread::sleep(Duration::from_millis(200)),
            }
        }
    }

    /// Checks one discovery datagram and remembers its sender.
    pub fn handle_hello(&self, data: &[u8], from: SocketAddr) {
        let Ok(h) = serde_json::from_slice::<Hello>(data) else { return };
        let Some(keys) = self.keys() else { return };
        let IpAddr::V4(ip) = from.ip() else { return };
        let me = self.settings.lock().unwrap().device_id.clone();
        if h.app != "flowlink" || h.id == me || h.id.len() > 64 || h.name.len() > 256 || h.platform.len() > 32 {
            return;
        }
        if h.group != keys.group {
            let mut warned = self.warned.lock().unwrap();
            if warned.len() < 32 && warned.insert(h.id.clone()) {
                drop(warned);
                self.note("info", format!("Found \"{}\" at {ip}, but it uses a different sync key.", h.name), None);
            }
            return;
        }
        if !keys.verify(&h.signed_text(), &h.sig) {
            return;
        }

        let (mut changed, is_new, answer, name);
        {
            let mut s = self.settings.lock().unwrap();
            let mut seen = self.seen.lock().unwrap();
            let state = seen.entry(h.id.clone()).or_default();
            answer = !recent(state.last, Duration::from_secs(10));
            let mut ip_text = ip.to_string();
            let known = s.peers.iter().position(|p| p.id == h.id);
            // Heard over both the local network and Tailscale: stay on the local address while it still answers.
            if !tailscale::is_tailscale(ip) {
                state.lan = Some(Instant::now());
            } else if recent(state.lan, Duration::from_secs(20)) {
                if let Some(i) = known {
                    ip_text = s.peers[i].ip.clone();
                }
            }
            changed = !recent(state.last, ONLINE_FOR);
            state.last = Some(Instant::now());
            is_new = known.is_none();
            let i = known.unwrap_or_else(|| {
                s.peers.push(Peer { id: h.id.clone(), ..Default::default() });
                s.peers.len() - 1
            });
            let p = &mut s.peers[i];
            let persist = is_new || p.ip != ip_text || p.name != h.name || p.port != h.port || p.platform != h.platform;
            changed |= persist;
            p.name = h.name.clone();
            p.platform = h.platform.clone();
            p.ip = ip_text;
            p.port = h.port;
            name = h.name.clone();
            if persist {
                let _ = s.save(&self.dir);
            }
        }
        if let Some(start) = h.signed_trial(&keys) {
            changed |= self.license.lock().unwrap().join_trial(start, now_ms());
        }
        if is_new {
            self.note("info", format!("Paired with {name} ({}, {ip})", h.platform), None);
        }
        if answer && h.kind == "hello" {
            let packet = self.hello_packet(&keys, "reply");
            if let Some(udp) = self.udp.lock().unwrap().as_ref() {
                let _ = udp.send_to(&packet, (ip, proto::UDP_PORT));
            }
        }
        if changed {
            (self.events)(Event::PeersChanged);
        }
    }

    // ------------------------------------------------------------- receiving

    fn accept_loop(self: Arc<Self>, listener: TcpListener) {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            };
            if self.incoming.fetch_add(1, Ordering::SeqCst) >= MAX_INCOMING {
                self.incoming.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let me = self.clone();
            let spawned = std::thread::Builder::new().name("receive".into()).spawn(move || {
                me.handle_connection(stream);
                me.incoming.fetch_sub(1, Ordering::SeqCst);
            });
            if spawned.is_err() {
                self.incoming.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    fn handle_connection(&self, mut stream: TcpStream) {
        let from = stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
        if let Err(e) = self.receive(&mut stream) {
            let why = match e.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => "The sender stopped responding".to_string(),
                _ => e.to_string(),
            };
            self.note("error", format!("Incoming transfer from {from} failed: {why}"), None);
        }
    }

    fn receive(&self, stream: &mut TcpStream) -> io::Result<()> {
        let Some(keys) = self.keys() else { return Ok(()) };
        if !self.license_status().unlocked() {
            // Closed unread and unacknowledged: nothing is written or copied.
            if !self.told_locked.swap(true, Ordering::Relaxed) {
                self.note("error", "Something arrived while FlowLink is locked. It was not accepted.", None);
            }
            return Ok(());
        }
        self.told_locked.store(false, Ordering::Relaxed); // say it again if it locks later
        stream.set_read_timeout(Some(IDLE_LIMIT))?;
        stream.set_write_timeout(Some(IDLE_LIMIT))?;
        let (h, raw) = proto::read_header(stream, now_ms())?;
        // Played back (here or through the relay), or arriving twice at once: closed unanswered.
        if !self.relay.replay.lock().unwrap().claim(&h.iv, now_ms()) {
            return Ok(());
        }
        let taken = self.take_item(&keys, &h, &raw, stream, "lan");
        if !matches!(taken, Ok(true)) {
            self.relay.replay.lock().unwrap().release(&h.iv);
        }
        if !taken? {
            stream.write_all(&[0])?;
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Rejected data with a wrong signature (different sync key?)"));
        }
        // Remembered so the same item cannot be played back, here or through the relay.
        self.relay.replay.lock().unwrap().accept(&h.iv, h.ts, now_ms());
        stream.write_all(&[1])
    }

    /// Takes one item whose header has been read, from TCP or the relay. `Ok(false)`: the signature did
    /// not match and nothing was kept. The relay's repeat check is the caller's job.
    pub(crate) fn take_item(
        &self,
        keys: &Keys,
        h: &Header,
        raw: &[u8],
        input: &mut dyn Read,
        route: &'static str,
    ) -> io::Result<bool> {
        let from = self.peer(&h.from).map(|p| p.name).unwrap_or_else(|| h.from_name.clone());

        if h.kind == "clip" {
            let mut data = Vec::new();
            if !proto::read_body(keys, h, raw, input, &mut data, &mut |_| {})? {
                return Ok(false);
            }
            self.count(h, "receive", route, true);
            (self.events)(Event::Clip(Clip {
                from,
                mime: h.mime.clone().unwrap_or_else(|| "text/plain".into()),
                data,
            }));
            return Ok(true);
        }

        let root = PathBuf::from(self.settings.lock().unwrap().download_folder.clone());
        let folder = paths::target_folder(&root, h.dir.as_deref())?; // refuses unsafe names up front
        let name = paths::safe_name(h.name.as_deref());
        let label = format!("Receiving {name} from {from}");
        // The header isn't verified yet: write to a part file with a name of our own, and only create
        // sender-named folders once the signature has checked out.
        std::fs::create_dir_all(&root)?;
        let part = root.join(format!("{}.flowlink-part", crate::hex(&crate::random_bytes::<16>())));
        let result = (|| {
            let file = std::fs::OpenOptions::new().write(true).create_new(true).open(&part)?;
            let mut sink = BufWriter::with_capacity(256 * 1024, file);
            let mut shown = 0u64;
            let ok = proto::read_body(keys, h, raw, input, &mut sink, &mut |done| {
                if done == h.size || done - shown >= 4 << 20 {
                    shown = done;
                    (self.events)(Event::Progress(Progress { label: label.clone(), done, total: h.size, finished: false }));
                }
            })?;
            drop(sink);
            if !ok {
                return Ok(None);
            }
            let _guard = self.file_lock.lock().unwrap();
            std::fs::create_dir_all(&folder)?;
            // Checked again: the folders may have changed while the file was arriving.
            let folder = paths::target_folder(&root, h.dir.as_deref())?;
            paths::publish(&part, &folder, &name).map(Some)
        })();
        (self.events)(Event::Progress(Progress { label, done: h.size, total: h.size, finished: true }));
        let path = match result {
            Ok(Some(p)) => p,
            other => {
                let _ = std::fs::remove_file(&part);
                self.count(h, "receive", route, false);
                return other.map(|_: Option<PathBuf>| false);
            }
        };
        let shown = path.strip_prefix(&root).unwrap_or(&path).display().to_string();
        self.note("received", format!("Received {shown} ({}) from {from}", fmt_size(h.size)), Some(&path));
        self.count(h, "receive", route, true);
        (self.events)(Event::FileReceived { from, path });
        Ok(true)
    }

    /// Reports that something moved: only its kind, size and route ("lan" is any direct connection).
    fn count(&self, h: &Header, direction: &'static str, route: &'static str, ok: bool) {
        let image = h.mime.as_deref().is_some_and(|m| m.starts_with("image/"));
        let kind = match h.kind.as_str() {
            "clip" if image => "clipboard_image",
            "clip" => "clipboard_text",
            _ => "file",
        };
        (self.events)(Event::Transfer { kind, direction, route, ok, bytes: h.size });
    }

    // ------------------------------------------------------------- sending

    fn new_header(&self, kind: &str) -> Header {
        let s = self.settings.lock().unwrap();
        Header {
            kind: kind.into(),
            from: s.device_id.clone(),
            from_name: s.device_name.clone(),
            ..Default::default()
        }
    }

    /// One item over one connection.
    fn transfer(
        &self,
        keys: &Keys,
        peer: &Peer,
        mut header: Header,
        payload: &mut dyn Read,
        size: u64,
        progress: &mut dyn FnMut(u64),
    ) -> Result<bool, String> {
        header.size = size;
        let mut route = "lan";
        let sent = self.deliver(keys, peer, &mut header, payload, progress, &mut route);
        self.count(&header, "send", route, sent.is_ok());
        sent
    }

    fn deliver(
        &self,
        keys: &Keys,
        peer: &Peer,
        header: &mut Header,
        payload: &mut dyn Read,
        progress: &mut dyn FnMut(u64),
        route: &mut &'static str,
    ) -> Result<bool, String> {
        // Direct (LAN, remembered address, Tailscale) always goes first. The relay is only for a device
        // that cannot be connected to, so an item is never sent both ways.
        let heard = self.seen.lock().unwrap().get(&peer.id).is_some_and(|s| recent(s.last, ONLINE_FOR));
        let patience = Duration::from_secs(if self.relay_ready() && !heard { 2 } else { 5 });
        let direct = match peer.ip.parse::<Ipv4Addr>() {
            Ok(ip) => TcpStream::connect_timeout(&SocketAddr::from((ip, peer.port)), patience)
                .map_err(|_| format!("{} did not answer at {ip} (offline or blocked by a firewall)", peer.name)),
            Err(_) => Err(format!("{} has no address yet", peer.name)),
        };
        let stream = match direct {
            Ok(s) => s,
            Err(_) if self.relay_ready() => {
                *route = "remote";
                return self.send_by_relay(keys, peer, header, payload, progress);
            }
            Err(e) => return Err(e),
        };
        let gone = |e: io::Error| match e.kind() {
            io::ErrorKind::Other => e.to_string(),
            _ => format!("{} stopped responding", peer.name),
        };
        let _ = stream.set_nodelay(true);
        stream.set_read_timeout(Some(IDLE_LIMIT)).map_err(gone)?;
        stream.set_write_timeout(Some(IDLE_LIMIT)).map_err(gone)?;
        header.iv = crate::hex(&crate::random_bytes::<16>());
        header.ts = now_ms();
        let rejected = || format!("{} rejected the transfer (different sync key or clock?)", peer.name);
        proto::write_transfer(keys, header, payload, &mut &stream, progress).map_err(gone)?;
        let mut ack = [0u8; 1];
        (&stream).read_exact(&mut ack).map_err(|_| rejected())?;
        if ack[0] != 1 {
            return Err(rejected());
        }
        Ok(false)
    }

    /// Sends clipboard content to each device in parallel. Returns how many accepted it.
    pub fn send_clip(&self, mime: &str, data: &[u8], targets: &[String]) -> Result<usize, String> {
        if !self.license_status().unlocked() {
            return Err(TRIAL_OVER.into());
        }
        let keys = self.keys().ok_or("No sync key is set")?;
        if data.len() as u64 > proto::MAX_CLIP {
            return Err("The clipboard is larger than 50 MB".into());
        }
        let peers: Vec<Peer> = targets.iter().filter_map(|id| self.peer(id)).collect();
        Ok(std::thread::scope(|scope| {
            let jobs: Vec<_> = peers
                .iter()
                .map(|p| {
                    let keys = &keys;
                    scope.spawn(move || {
                        let mut h = self.new_header("clip");
                        h.mime = Some(mime.into());
                        let mut payload = data;
                        match self.transfer(keys, p, h, &mut payload, data.len() as u64, &mut |_| {}) {
                            Ok(_) => true, // delivered, or waiting on the relay
                            Err(e) => {
                                self.note("error", format!("Clipboard to {} failed: {e}", p.name), None);
                                false
                            }
                        }
                    })
                })
                .collect();
            jobs.into_iter().map(|j| j.join().unwrap_or(false)).filter(|ok| *ok).count()
        }))
    }

    pub fn send_files(&self, items: &[PathBuf], target: &str) -> SendResult {
        let mut result = SendResult::default();
        let refuse = |why: &str| SendResult { sent: 0, failed: items.len(), error: Some(why.into()) };
        if !self.license_status().unlocked() {
            self.note("error", TRIAL_OVER, None);
            return refuse(TRIAL_OVER);
        }
        let Some(keys) = self.keys() else { return refuse("No sync key is set") };
        let Some(peer) = self.peer(target) else { return refuse("That device is no longer paired") };

        let mut files = Vec::new();
        for item in items {
            let before = files.len();
            let what = item.display().to_string();
            let error = match expand(item, &mut files) {
                Err(e) => Some(e.to_string()),
                Ok(()) if files.len() == before && item.is_dir() => Some("the folder is empty".into()),
                Ok(()) if files.len() == before => Some("file not found".into()),
                Ok(()) => None,
            };
            if let Some(why) = error {
                self.fail(&mut result, &what, &peer.name, &why);
            }
        }

        // Only Windows understands "dir"; others get the folder spelled out in the file name.
        let tree = peer.platform == "windows";
        for (path, name, dir) in files {
            let shown = match &dir {
                None => name.clone(),
                Some(d) if tree => format!("{d}/{name}"),
                Some(d) => format!("{} - {name}", d.replace('/', " - ")),
            };
            let label = format!("Sending {shown} to {}", peer.name);
            let mut size = 0;
            let outcome = (|| {
                let mut file = std::fs::File::open(&path).map_err(|e| e.to_string())?;
                size = file.metadata().map_err(|e| e.to_string())?.len();
                let mut h = self.new_header("file");
                h.name = Some(if tree { name.clone() } else { shown.clone() });
                h.dir = if tree { dir.clone() } else { None };
                (self.events)(Event::Progress(Progress { label: label.clone(), done: 0, total: size, finished: false }));
                let mut last = 0;
                self.transfer(&keys, &peer, h, &mut file, size, &mut |done| {
                    if done - last >= 4 << 20 {
                        last = done;
                        (self.events)(Event::Progress(Progress { label: label.clone(), done, total: size, finished: false }));
                    }
                })
            })();
            (self.events)(Event::Progress(Progress { label, done: size, total: size, finished: true }));
            match outcome {
                Ok(queued) => {
                    result.sent += 1;
                    let text = if queued {
                        format!("{shown} ({}) is waiting for {} on FlowLink Remote (up to 24 hours)", fmt_size(size), peer.name)
                    } else {
                        format!("Sent {shown} ({}) to {}", fmt_size(size), peer.name)
                    };
                    self.note("sent", text, Some(&path));
                }
                Err(why) => self.fail(&mut result, &shown, &peer.name, &why),
            }
        }
        result
    }

    fn fail(&self, result: &mut SendResult, what: &str, to: &str, why: &str) {
        result.failed += 1;
        result.error.get_or_insert_with(|| format!("{what}: {why}"));
        self.note("error", format!("Sending {what} to {to} failed: {why}"), None);
    }

    /// The unattended send behind the file manager's menu: waits a little for the device to show up.
    /// `notify` gets (title, text).
    pub fn send_to(&self, target: &str, items: &[PathBuf], wait: Duration, notify: &dyn Fn(&str, &str)) {
        let what = match items {
            [one] => one.file_name().map_or_else(|| one.display().to_string(), |n| n.to_string_lossy().into_owned()),
            _ => format!("{} items", items.len()),
        };
        let Some(peer) = self.peer(target).filter(|p| is_safe_id(&p.id)) else {
            return notify("Not sent", &format!("{what}: that device is no longer paired."));
        };
        notify(&format!("Sending to {}", peer.name), &what);
        let online = || self.online_ids().contains(&peer.id);
        if !online() {
            self.say_hello(&[]);
            let until = Instant::now() + wait;
            while !online() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        // With the relay connected an offline device can still be left the files.
        if !online() && !self.relay_ready() {
            return notify(&format!("{} is offline", peer.name), &format!("Not sent: {what}"));
        }
        let r = self.send_files(items, &peer.id);
        if r.failed == 0 {
            let text = if r.sent == 1 { what } else { format!("{what} ({} files)", r.sent) };
            notify(&format!("Sent to {}", peer.name), &text);
        } else {
            notify(
                &format!("Sending to {} failed", peer.name),
                &format!("{} of {} not sent. {}", r.failed, r.sent + r.failed, r.error.unwrap_or_default()),
            );
        }
    }
}

/// (path on disk, file name, folder relative to the picked one)
type Item = (PathBuf, String, Option<String>);

/// A folder becomes its files. Links inside a picked folder are not followed.
pub fn expand(path: &Path, out: &mut Vec<Item>) -> io::Result<()> {
    fn name_of(p: &Path) -> String {
        p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into())
    }
    fn walk(folder: &Path, dir: &str, out: &mut Vec<Item>) -> io::Result<()> {
        for entry in std::fs::read_dir(folder)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if kind.is_dir() {
                walk(&entry.path(), &format!("{dir}/{name}"), out)?;
            } else if kind.is_file() {
                out.push((entry.path(), name, Some(dir.to_string())));
            }
        }
        Ok(())
    }
    if path.is_file() {
        out.push((path.to_path_buf(), name_of(path), None));
    } else if path.is_dir() {
        let full = std::path::absolute(path)?;
        if full.file_name().is_none() {
            return Err(io::Error::other("choose a folder, not a whole drive"));
        }
        walk(&full, &name_of(&full), out)?;
    }
    Ok(())
}
