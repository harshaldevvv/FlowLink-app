//! FlowLink Remote: sealing, repeat and age checks, who may contact the relay, and (ignored unless a
//! relay is running) two devices syncing through it. See relay/test/dev-entry.ts.

use flowlink_core::crypto::Keys;
use flowlink_core::engine::{Engine, Event};
use flowlink_core::license::{Activated, Activator, Plan, Refused};
use flowlink_core::proto::{self, Header};
use flowlink_core::relay::{self, Replay, BLOB_MAX_AGE_MS};
use flowlink_core::{hex, now_ms, random_bytes};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const KEY: &str = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345";
const MIB: u64 = 1 << 20;

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("flowlink-relay-{name}-{}", hex(&random_bytes::<6>())));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Expected values computed independently with Node's crypto from PROTOCOL.md.
#[test]
fn keys_match_the_protocol() {
    let keys = Keys::derive(KEY);
    assert_eq!(hex(&relay::group_secret(&keys)), "d13e416bc6e9b8a4984ecdd01e1776e86765b8569b5b95d17b64ff29a088157d");
    assert_eq!(hex(&relay::seal_key(&keys)), "703faf6c9dd6ef383c82fdd0ec79357ff0a82b5c23507f1d0d2f859b06cc3160");
    assert_eq!(relay::group_id(&keys), "5e842dbcf666ee558fbc8ead229d93e0849b148b1065e85f5c0e0af1823bf076");
}

#[test]
fn sealing_pads_to_buckets_and_comes_back() {
    for (n, want) in [(0, 512), (512, 512), (513, 1024), (4097, 8192), (MIB, MIB), (MIB + 1, 2 * MIB), (5 * MIB - 1, 5 * MIB)] {
        assert_eq!(relay::bucket(n), want, "bucket({n})");
    }
    let keys = Keys::derive(KEY);
    let inner = b"FLK1 something".to_vec();
    let sealed = relay::seal(&keys, &inner);
    assert_eq!(sealed.len(), 16 + 512);
    assert!(!sealed.windows(4).any(|w| w == b"FLK1"));
    let open = relay::unseal(&keys, &sealed).unwrap();
    assert_eq!(&open[..inner.len()], &inner[..]);
    assert!(open[inner.len()..].iter().all(|b| *b == 0));
    assert_ne!(relay::seal(&keys, &inner), sealed, "the iv must change every time");
    assert_eq!(relay::id_bytes("a1b2c3d4-0000-4000-8000-0000000000ff").unwrap()[..4], [0xa1, 0xb2, 0xc3, 0xd4]);
    assert!(relay::id_bytes("../../etc").is_none());
}

#[test]
fn repeats_are_refused_across_restarts() {
    let path = temp("replay").join("seen.json");
    let (iv, now) = ("00112233445566778899aabbccddeeff", now_ms());
    let mut seen = Replay::load(path.clone());
    assert!(seen.claim(iv, now));
    assert!(!seen.claim(iv, now), "arriving twice at once");
    seen.release(iv);
    assert!(seen.claim(iv, now), "a failed item may be sent again");
    seen.accept(iv, now, now);
    assert!(!seen.claim(&iv.to_uppercase(), now));
    let mut again = Replay::load(path);
    assert!(!again.claim(iv, now + BLOB_MAX_AGE_MS - 1000));
    assert!(again.claim(iv, now + BLOB_MAX_AGE_MS + 1000), "too old to be accepted anyway by then");
}

#[test]
fn only_waiting_items_may_be_old() {
    let keys = Keys::derive(KEY);
    let now = now_ms();
    let frame = |ts: i64| {
        let h = Header { kind: "clip".into(), iv: hex(&random_bytes::<16>()), ts, size: 2, ..Default::default() };
        let mut out = Vec::new();
        proto::write_transfer(&keys, &h, &mut &b"hi"[..], &mut out, &mut |_| {}).unwrap();
        out
    };
    let day = 24 * 3_600_000;
    let inline = |ts| proto::read_header_aged(&mut &frame(ts)[..], now, proto::MAX_SKEW_MS).is_ok();
    let blob = |ts| proto::read_header_aged(&mut &frame(ts)[..], now, BLOB_MAX_AGE_MS).is_ok();
    assert!(!inline(now - 3_600_000));
    assert!(blob(now - day));
    assert!(!blob(now - day - 16 * 60_000));
    assert!(!blob(now + 16 * 60_000), "only the past is stretched");
}

struct Fake(Plan);
impl Activator for Fake {
    fn activate(&self, _: &str, _: &str) -> Result<Activated, Refused> {
        Ok(Activated { receipt: String::new(), plan: self.0, license_id: None, email: None })
    }
}

fn device(name: &str, key: &str, url: &str, license: Option<Plan>) -> (Arc<Engine>, Receiver<Event>, PathBuf) {
    let dir = temp(name);
    let (tx, rx) = channel();
    let tx = Mutex::new(tx);
    let engine = Engine::new(dir.clone(), Box::new(move |e| drop(tx.lock().unwrap().send(e))));
    let downloads = dir.join("downloads");
    engine
        .update_settings(|s| {
            s.device_name = name.into();
            s.download_folder = downloads.to_string_lossy().into_owned();
        })
        .unwrap();
    engine.set_key(key).unwrap();
    match license {
        // A key of its own: a local relay remembers keys, and one may change sync keys only 3 times a day.
        Some(plan) => {
            drop(engine.activate(&Fake(plan), &format!("TEST-{}", hex(&random_bytes::<8>()))).unwrap());
            if plan == Plan::Remote {
                let now = now_ms().max(0) as u64;
                flowlink_core::account::save_in(
                    &dir,
                    &flowlink_core::account::AccountState {
                        token: format!("acct-{}", hex(&random_bytes::<8>())),
                        email: "remote@example.com".into(),
                        expires_at: now + 86_400_000,
                        lifetime: false,
                        receipt: String::new(),
                        remote_valid_until: Some(now + 86_400_000),
                        checked_at: now,
                    },
                )
                .unwrap();
            }
        }
        None => drop(engine.start_trial().unwrap()),
    }
    engine.set_relay_url(url);
    engine.start_relay().unwrap();
    (engine, rx, downloads)
}

/// How many connections a pretend relay gets from one device in a few seconds.
fn contacts(license: Option<Plan>, key: &str, switch: Option<bool>) -> usize {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let (engine, _events, _) = device("gate", key, &url, license);
    if switch.is_some() {
        engine.update_settings(|s| s.use_remote = switch).unwrap();
    }
    let until = Instant::now() + Duration::from_secs(3);
    let mut seen = 0;
    while Instant::now() < until {
        if listener.accept().is_ok() {
            seen += 1;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Leave it switched off: the threads outlive this test.
    engine.update_settings(|s| s.use_remote = Some(false)).unwrap();
    seen
}

#[test]
fn only_remote_licenses_or_the_switch_reach_the_relay() {
    assert_eq!(contacts(None, KEY, None), 0, "trial");
    assert_eq!(contacts(Some(Plan::Lifetime), KEY, None), 0, "lifetime");
    assert_eq!(contacts(Some(Plan::Remote), KEY, Some(false)), 0, "switched off");
    assert_eq!(contacts(Some(Plan::Remote), "ABCD-EFGH-JKLM", None), 0, "short key");
    assert!(contacts(Some(Plan::Remote), KEY, None) > 0);
    assert_eq!(contacts(None, KEY, Some(true)), 0, "no account");
}

fn wait_for<T>(rx: &Receiver<Event>, what: &str, pick: impl Fn(Event) -> Option<T>) -> T {
    let until = Instant::now() + Duration::from_secs(40);
    loop {
        let left = until.checked_duration_since(Instant::now()).unwrap_or_else(|| panic!("timed out waiting for {what}"));
        if let Ok(e) = rx.recv_timeout(left) {
            if let Some(t) = pick(e) {
                return t;
            }
        }
    }
}

fn until(what: &str, done: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(40);
    while !done() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// FLOWLINK_TEST_RELAY=http://127.0.0.1:8787 cargo test -p flowlink-core --test relay -- --ignored
#[test]
#[ignore = "needs a running relay (relay/test/dev-entry.ts)"]
fn two_devices_sync_through_the_relay() {
    let url = std::env::var("FLOWLINK_TEST_RELAY").expect("FLOWLINK_TEST_RELAY");
    // A fresh group every run, so earlier runs leave nothing behind.
    let key = flowlink_core::crypto::generate_long_key();
    let (alice, a_events, _) = device("alice", &key, &url, Some(Plan::Remote));
    until("alice to connect", || alice.relay_ready() || alice.relay_status().starts_with("FlowLink Remote"));
    assert!(alice.relay_ready(), "{}", alice.relay_status());
    // Bob has no Remote license of its own, only the switch.
    let (bob, b_events, b_downloads) = device("bob", &key, &url, None);
    bob.update_settings(|s| s.use_remote = Some(true)).unwrap();
    let bob_id = bob.settings().device_id;
    until("both to see each other", || alice.online_ids().contains(&bob_id) && !bob.online_ids().is_empty());
    assert_eq!(alice.peers()[0].name, "bob");
    assert_eq!(alice.peers()[0].ip, "", "no direct address, so the relay is used");

    // Inline.
    let started = Instant::now();
    assert_eq!(alice.send_clip("text/plain", b"over the relay", &[bob_id.clone()]).unwrap(), 1);
    let clip = wait_for(&b_events, "the clipboard", |e| match e {
        Event::Clip(c) => Some(c),
        _ => None,
    });
    assert!(started.elapsed() < Duration::from_secs(5), "queued messages must not wait on the socket read");
    assert_eq!((clip.from.as_str(), clip.data.as_slice()), ("alice", &b"over the relay"[..]));

    wait_for(&a_events, "the route", |e| match e {
        Event::Transfer { route, .. } => {
            assert_eq!(route, "remote");
            Some(())
        }
        _ => None,
    });

    // Blob (over 1 MiB).
    let big: Vec<u8> = (0..3 * MIB).map(|i| (i % 251) as u8).collect();
    let source = temp("source").join("big.bin");
    std::fs::write(&source, &big).unwrap();
    let started = Instant::now();
    let sent = alice.send_files(std::slice::from_ref(&source), &bob_id);
    assert_eq!((sent.sent, sent.failed), (1, 0), "{:?}", sent.error);
    // Confirmed by bob, not merely left on the relay.
    assert!(started.elapsed() < Duration::from_secs(15), "{:?}", started.elapsed());
    assert!(alice.history()[0].text.starts_with("Sent big.bin"), "{}", alice.history()[0].text);
    let path = wait_for(&b_events, "the file", |e| match e {
        Event::FileReceived { path, .. } => Some(path),
        _ => None,
    });
    assert_eq!(path, b_downloads.join("big.bin"));
    assert!(std::fs::read(&path).unwrap() == big);

    // Left for a device that is away, collected when it comes back.
    bob.update_settings(|s| s.use_remote = Some(false)).unwrap();
    until("bob to leave", || !alice.online_ids().contains(&bob_id));
    let note = temp("source").join("later.txt");
    std::fs::write(&note, b"for later").unwrap();
    let sent = alice.send_files(std::slice::from_ref(&note), &bob_id);
    assert_eq!((sent.sent, sent.failed), (1, 0), "{:?}", sent.error);
    assert!(alice.history()[0].text.contains("is waiting for bob"), "{}", alice.history()[0].text);
    bob.update_settings(|s| s.use_remote = Some(true)).unwrap();
    let path = wait_for(&b_events, "the waiting file", |e| match e {
        Event::FileReceived { path, .. } => Some(path),
        _ => None,
    });
    assert_eq!(std::fs::read(&path).unwrap(), b"for later");
}

/// A relay that lies: it repeats, relabels, alters and reflects what it carries.
#[test]
fn a_hostile_relay_gets_nothing_through() {
    use std::io::{BufRead, BufReader, Read, Write};
    use tungstenite::Message;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (device, events, _) = device("victim", KEY, &url, Some(Plan::Remote));

    // The session request. It carries the group secret and never the other keys.
    let (stream, _) = listener.accept().unwrap();
    let mut reader = BufReader::new(stream);
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = v.trim().parse().unwrap();
        }
        if line == "\r\n" {
            break;
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let keys = Keys::derive(KEY);
    let body = String::from_utf8(body).unwrap();
    assert!(body.contains(&hex(&relay::group_secret(&keys))));
    assert!(body.contains(r#""kind":"account""#));
    for secret in [hex(&keys.enc), hex(&keys.mac), hex(&relay::seal_key(&keys)), KEY.replace('-', "")] {
        assert!(!body.contains(&secret));
    }
    let answer = format!(
        r#"{{"token":"v1.test","expiresAt":{},"limits":{{"inlineMax":1048576,"blobMax":99614720}}}}"#,
        now_ms() + 3_600_000
    );
    write!(reader.get_mut(), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len()).unwrap();
    drop(reader);
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut ws = tungstenite::accept(stream).unwrap();

    let sender = "11111111-2222-4333-8444-555555555555";
    let other = "99999999-2222-4333-8444-555555555555";
    let item = |from: &str, ts: i64, text: &str| {
        let h = Header { kind: "clip".into(), from: from.into(), from_name: "s".into(), iv: hex(&random_bytes::<16>()), ts, size: text.len() as u64, ..Default::default() };
        let mut frame = Vec::new();
        proto::write_transfer(&keys, &h, &mut text.as_bytes(), &mut frame, &mut |_| {}).unwrap();
        (h.iv, frame)
    };
    let message = |from: &str, sealed: &[u8]| Message::Binary([&relay::id_bytes(from).unwrap()[..], sealed].concat().into());

    let (first_iv, first) = item(sender, now_ms(), "first");
    let wire = relay::seal(&keys, &first);
    ws.send(message(sender, &wire)).unwrap();
    ws.send(message(sender, &wire)).unwrap(); // repeated
    ws.send(message(sender, &relay::seal(&keys, &first))).unwrap(); // repeated, sealed again
    ws.send(message(other, &relay::seal(&keys, &item(sender, now_ms(), "relabelled").1))).unwrap();
    let (altered_iv, altered) = item(sender, now_ms(), "altered");
    let mut sealed = relay::seal(&keys, &altered);
    let head = u32::from_be_bytes(altered[4..8].try_into().unwrap()) as usize;
    sealed[16 + 8 + head] ^= 1; // one bit of the ciphertext
    ws.send(message(sender, &sealed)).unwrap();
    ws.send(message(sender, &relay::seal(&keys, &item(sender, now_ms() - 3_600_000, "stale").1))).unwrap();
    let me = device.settings().device_id;
    ws.send(message(&me, &relay::seal(&keys, &item(&me, now_ms(), "reflected").1))).unwrap();
    let forged = proto::Hello::new(&Keys::derive("another-key-entirely"), "hello", other, "intruder", "linux", 0, now_ms());
    let mut forged = forged;
    forged.group = keys.group.clone();
    ws.send(message(other, &relay::seal(&keys, &serde_json::to_vec(&forged).unwrap()))).unwrap();
    let (last_iv, last) = item(sender, now_ms(), "last");
    ws.send(message(sender, &relay::seal(&keys, &last))).unwrap();

    let clip = |events: &Receiver<Event>| {
        wait_for(events, "a clip", |e| match e {
            Event::Clip(c) => Some(String::from_utf8(c.data).unwrap()),
            _ => None,
        })
    };
    assert_eq!(clip(&events), "first");
    assert_eq!(clip(&events), "last", "something in between got through");
    assert!(device.peers().is_empty(), "a forged hello paired a device");

    let mut acks = Vec::new();
    while acks.len() < 3 {
        let Message::Binary(data) = ws.read().unwrap() else { continue };
        let mut inner = relay::unseal(&keys, &data[16..]).unwrap();
        inner.retain(|b| *b != 0);
        let v: serde_json::Value = serde_json::from_slice(&inner).unwrap();
        if v["kind"] == "ack" {
            acks.push((v["iv"].as_str().unwrap().to_string(), v["ok"].as_bool().unwrap()));
        }
    }
    assert_eq!(acks, [(first_iv, true), (altered_iv, false), (last_iv, true)]);
    device.update_settings(|s| s.use_remote = Some(false)).unwrap();
}

/// A transfer recorded on the local network and played back is taken once, also while the first copy
/// is still arriving.
#[test]
fn lan_repeats_are_refused() {
    use flowlink_core::engine::Ports;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    // A trial without the switch: the relay is never contacted.
    let (device, events, _) = device("lan", KEY, "http://127.0.0.1:9", None);
    let port = device.listen(Ports { udp: 0, tcp: 0 }).unwrap().tcp;
    let keys = Keys::derive(KEY);
    let h = Header {
        kind: "clip".into(),
        from: "11111111-2222-4333-8444-555555555555".into(),
        from_name: "s".into(),
        iv: hex(&random_bytes::<16>()),
        ts: now_ms(),
        size: 4,
        ..Default::default()
    };
    let mut frame = Vec::new();
    proto::write_transfer(&keys, &h, &mut &b"once"[..], &mut frame, &mut |_| {}).unwrap();
    let open = || {
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s
    };
    let ack = |mut s: TcpStream| {
        let mut b = [0u8; 1];
        s.read_exact(&mut b).ok().map(|_| b[0])
    };
    let send = |frame: &[u8]| {
        let mut s = open();
        let _ = s.write_all(frame); // a refused copy may be closed before it is all written
        ack(s)
    };

    // The first copy stops after its header, so it is still being received.
    let head = 8 + u32::from_be_bytes(frame[4..8].try_into().unwrap()) as usize;
    let mut first = open();
    first.write_all(&frame[..head]).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(send(&frame), None, "arriving twice at once");
    first.write_all(&frame[head..]).unwrap();
    assert_eq!(ack(first), Some(1));
    assert_eq!(send(&frame), None, "played back later");
    assert_eq!(events.try_iter().filter(|e| matches!(e, Event::Clip(_))).count(), 1);
}
