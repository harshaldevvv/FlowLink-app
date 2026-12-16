//! Safety rules: names off the network, trial clock, license responses, discovery.

use flowlink_core::engine::{Engine, Ports, TRIAL_OVER};
use flowlink_core::license::{refusal, verify_receipt, Activated, License, Plan, PlanSource, Receipt, Status};
use flowlink_core::proto::Hello;
use flowlink_core::{crypto::{self, Keys}, now_ms, paths, settings, tailscale};
use std::path::{Path, PathBuf};

const DAY: i64 = 86_400_000;

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("flowlink-{name}-{}", flowlink_core::hex(&flowlink_core::random_bytes::<6>())));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn unsafe_folders_are_refused_and_names_repaired() {
    let root = temp("paths");
    for bad in ["..", "a/../b", "a//b", "/a", "a\\b", "C:", "CON", "a/nul.txt", "trail.", "trail ", ""] {
        assert!(paths::target_folder(&root, Some(bad)).is_err(), "{bad:?} was accepted");
    }
    assert_eq!(paths::target_folder(&root, Some("Trip/day 1")).unwrap(), root.join("Trip").join("day 1"));
    assert_eq!(paths::safe_name(Some("../../x.txt")), "x.txt");
    assert_eq!(paths::safe_name(Some("a:b?.txt")), "a_b_.txt");
    assert_eq!(paths::safe_name(Some("com1.log")), "_com1.log");
    assert_eq!(paths::safe_name(Some("..")), "file");
    assert_eq!(paths::safe_name(None), "file");
    assert!(paths::safe_name(Some(&"é".repeat(300))).len() <= 240);
}

#[test]
fn publishing_never_overwrites() {
    let root = temp("publish");
    for (i, want) in ["photo.bin", "photo (1).bin", "photo (2).bin"].iter().enumerate() {
        let part = root.join("x.flowlink-part");
        std::fs::write(&part, [i as u8]).unwrap();
        let got = paths::publish(&part, &root, "photo.bin").unwrap();
        assert_eq!(got, root.join(want));
        assert_eq!(std::fs::read(got).unwrap(), [i as u8]);
    }
}

#[test]
fn trial_lasts_14_days_and_ignores_a_clock_turned_back() {
    let dir = temp("trial");
    let start = 1_700_000_000_000;
    let mut l = License::load(&dir, start);
    // Nothing runs until the user asks for the trial, however long that takes.
    assert_eq!(l.status(start), Status::New);
    assert_eq!(License::load(&dir, start).status(start), Status::New);
    assert_eq!(l.start_trial(start), Ok(Status::Trial { days_left: 14 }));
    assert_eq!(l.status(start + 13 * DAY + 1), Status::Trial { days_left: 1 });
    assert_eq!(l.status(start + 14 * DAY), Status::Expired);
    assert_eq!(l.start_trial(start + 15 * DAY), Ok(Status::Expired));
    // Reloading with an earlier clock does not bring the trial back.
    assert_eq!(License::load(&dir, start).status(start), Status::Expired);
    let got = Activated { receipt: String::new(), plan: Plan::Remote, license_id: None, email: None };
    l.store_activation("ABCD-EFGH-1234", got, start).unwrap();
    assert_eq!(
        License::load(&dir, start + 999 * DAY).status(0),
        Status::Licensed { plan: Plan::Remote, source: flowlink_core::license::PlanSource::Key, key_hint: "…1234".into() }
    );
}

#[test]
fn a_reinstall_does_not_restart_the_trial() {
    let start = 1_700_000_000_000;
    let marker = temp("marker").join("trial");
    let mut first = License::load_with_marker(&temp("install1"), Some(marker.clone()), start);
    assert!(!marker.exists());
    first.start_trial(start).unwrap();
    // A new, empty data folder: the trial carries on from where it was.
    let again = temp("install2");
    let mut second = License::load_with_marker(&again, Some(marker.clone()), start + 10 * DAY);
    assert_eq!(second.status(start + 10 * DAY), Status::Trial { days_left: 4 });
    let mut third = License::load_with_marker(&temp("install3"), Some(marker), start + 20 * DAY);
    assert_eq!(third.status(start + 20 * DAY), Status::Expired);
    // Turning the clock back before reinstalling does not help.
    let marker = temp("marker-back").join("trial");
    std::fs::write(&marker, start.to_string()).unwrap();
    let mut back = License::load_with_marker(&temp("install4"), Some(marker), start - 30 * DAY);
    assert_eq!(back.status(start - 30 * DAY), Status::Expired);
}

#[test]
fn a_license_file_that_cannot_be_read_does_not_lock_the_app() {
    let dir = temp("unreadable");
    std::fs::create_dir_all(dir.join("license.json")).unwrap(); // reading a folder fails
    assert_eq!(License::load(&dir, now_ms()).status(now_ms()), Status::Trial { days_left: 14 });
}

#[test]
fn an_unreadable_license_file_does_not_grant_a_new_trial() {
    let dir = temp("corrupt");
    std::fs::write(dir.join("license.json"), "{oops").unwrap();
    assert_eq!(License::load(&dir, now_ms()).status(now_ms()), Status::Expired);
    assert!(dir.join("license.json.bad").exists());
}

/// tests/vectors/license-receipt.json, shared with the other platforms.
fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../tests/vectors/license-receipt.json")).unwrap()
}

#[test]
fn only_a_receipt_signed_for_this_device_unlocks() {
    let v = vectors();
    let text = |name: &str| v[name].as_str().unwrap().to_string();
    let (key, device) = (text("publicKey"), text("device"));
    let (iat, exp) = (v["iat"].as_i64().unwrap(), v["exp"].as_i64().unwrap());
    let good = text("lifetime");
    assert_eq!(verify_receipt(&good, &key, &device), Some(Receipt { plan: Plan::Lifetime, issued_at: iat, expires_at: exp }));
    assert_eq!(verify_receipt(&good, &key, &"cd".repeat(32)), None, "copied to another computer");
    assert_eq!(verify_receipt(&text("tampered"), &key, &device), None, "edited");
    for junk in ["", ".", "abc.def", "!!.!!"] {
        assert_eq!(verify_receipt(junk, &key, &device), None);
    }

    let dir = temp("receipt");
    let mut l = License::load(&dir, iat);
    l.require_receipts(&key, &device);
    let got = |receipt: String| Activated { receipt, plan: Plan::Remote, license_id: None, email: None };
    assert!(l.store_activation("ABCD-EFGH-1234", got(text("tampered")), iat).is_err());
    assert_eq!(l.status(iat), Status::New);
    l.store_activation("ABCD-EFGH-1234", got(good), iat).unwrap();
    // The plan comes from the signed receipt, not from the unsigned field beside it.
    let licensed = Status::Licensed { plan: Plan::Lifetime, source: PlanSource::Key, key_hint: "…1234".into() };
    assert_eq!(l.status(iat), licensed);
    assert_eq!(l.remote_key(), None);
    assert_eq!(l.recheck_due(iat + 29 * DAY), None);
    assert_eq!(l.recheck_due(iat + 30 * DAY).as_deref(), Some("ABCD-EFGH-1234"));
    assert_eq!(l.status(exp - 1), licensed, "30 days of grace");
    assert_eq!(l.status(exp - 3 * DAY), Status::Recheck, "a clock set back needs the server");
    assert!(l.recheck_due(exp - 3 * DAY).is_some());
    assert_eq!(l.status(exp + DAY), Status::Recheck);
    assert_eq!(l.status(iat), Status::Recheck, "turning the clock back does not help");
}

#[test]
fn a_hand_written_license_file_unlocks_nothing() {
    let dir = temp("forged");
    let forged = r#"{"first_run":0,"last_seen":0,"activation":{"license_key":"FREE","instance_id":"x","plan":"remote","activated_at":1}}"#;
    std::fs::write(dir.join("license.json"), forged).unwrap();
    let v = vectors();
    let mut l = License::load(&dir, now_ms());
    l.require_receipts(v["publicKey"].as_str().unwrap(), v["device"].as_str().unwrap());
    assert!(!l.status(now_ms()).unlocked());
}

#[test]
fn only_a_clear_invalid_answer_revokes() {
    assert!(refusal(403, "license_invalid").revoked);
    for (status, code) in [(409, "device_limit"), (429, ""), (503, "unavailable"), (404, "not_found"), (403, "")] {
        assert!(!refusal(status, code).revoked, "{status} {code}");
    }
}

#[test]
fn a_locked_app_sends_nothing() {
    let new = Engine::new(temp("locked-new"), Box::new(|_| {}));
    assert_eq!(new.license_status(), Status::New);
    assert_eq!(new.send_clip("text/plain", b"x", &[]).unwrap_err(), TRIAL_OVER);
    let dir = temp("expired");
    std::fs::write(dir.join("license.json"), r#"{"first_run":1,"last_seen":1}"#).unwrap();
    let engine = Engine::new(dir, Box::new(|_| {}));
    assert_eq!(engine.license_status(), Status::Expired);
    assert_eq!(engine.send_clip("text/plain", b"x", &[]).unwrap_err(), TRIAL_OVER);
    assert_eq!(engine.send_files(&[PathBuf::from("x")], "nobody").error.unwrap(), TRIAL_OVER);
}

#[test]
fn only_signed_hellos_from_the_same_group_are_remembered() {
    let dir = temp("hello");
    let engine = Engine::new(dir.clone(), Box::new(|_| {}));
    engine.set_key("K7Q2-M9XA-P3TR").unwrap();
    let keys = Keys::derive("K7Q2-M9XA-P3TR");
    let from = "192.168.1.20:47820".parse().unwrap();
    let good = Hello::new(&keys, "reply", &settings::new_uuid(), "Laptop", "windows", 47821, now_ms());

    let mut forged = good.clone();
    forged.name = "Evil".into();
    engine.handle_hello(&serde_json::to_vec(&forged).unwrap(), from);
    let other = Hello::new(&Keys::derive("AAAA-BBBB-CCCC"), "hello", &settings::new_uuid(), "N", "windows", 1, 1);
    engine.handle_hello(&serde_json::to_vec(&other).unwrap(), from);
    engine.handle_hello(b"garbage", from);
    assert!(engine.peers().is_empty());

    engine.handle_hello(&serde_json::to_vec(&good).unwrap(), from);
    let peers = engine.peers();
    assert_eq!((peers.len(), peers[0].name.as_str(), peers[0].online), (1, "Laptop", true));
    assert_eq!(settings::Settings::load(&dir).peers[0].ip, "192.168.1.20");
}

#[test]
fn settings_of_the_windows_app_are_read() {
    let dir = temp("settings");
    let json = "\u{feff}{\"DeviceId\":\"abc\",\"SyncKey\":\"K\",\"SyncImages\":false,\"Peers\":[{\"Id\":\"p\",\"Ip\":\"10.0.0.2\",\"Port\":47821}]}";
    std::fs::write(dir.join("settings.json"), json).unwrap();
    let s = settings::Settings::load(&dir);
    assert_eq!((s.device_id.as_str(), s.sync_key.as_str(), s.sync_images, s.peers[0].port), ("abc", "K", false, 47821));
    assert!(s.auto_send_clipboard);
}

#[test]
fn tailscale_lists_only_my_own_online_devices() {
    let ips = tailscale::parse(
        r#"{"Self":{"UserID":1},"Peer":{
        "a":{"UserID":1,"Online":true,"TailscaleIPs":["100.64.0.2","fd7a::2"]},
        "b":{"UserID":2,"Online":true,"TailscaleIPs":["100.64.0.3"]},
        "c":{"UserID":1,"Online":false,"TailscaleIPs":["100.64.0.4"]}}}"#,
    );
    assert_eq!(ips, vec!["100.64.0.2".parse::<std::net::Ipv4Addr>().unwrap()]);
}

#[test]
fn a_whole_folder_travels_between_two_engines() {
    let (a_dir, b_dir, inbox, src) = (temp("a"), temp("b"), temp("inbox"), temp("src"));
    let a = Engine::new(a_dir, Box::new(|_| {}));
    let b = Engine::new(b_dir, Box::new(|_| {}));
    a.start_trial().unwrap();
    b.start_trial().unwrap();
    for e in [&a, &b] {
        e.set_key("K7Q2-M9XA-P3TR").unwrap();
    }
    b.update_settings(|s| s.download_folder = inbox.to_string_lossy().into_owned()).unwrap();
    let ports = b.listen(Ports { udp: 0, tcp: 0 }).unwrap();
    let b_id = b.settings().device_id;
    a.update_settings(|s| {
        s.peers.push(settings::Peer { id: b_id.clone(), name: "B".into(), platform: "windows".into(), ip: "127.0.0.1".into(), port: ports.tcp })
    })
    .unwrap();

    std::fs::create_dir_all(src.join("Trip/day 1")).unwrap();
    let big: Vec<u8> = (0..3_000_007u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(src.join("Trip/day 1/photo.bin"), &big).unwrap();
    std::fs::write(src.join("Trip/empty.txt"), b"").unwrap();
    let r = a.send_files(&[src.join("Trip")], &b_id);
    assert_eq!((r.sent, r.failed), (2, 0), "{:?}", r.error);
    assert_eq!(std::fs::read(inbox.join("Trip/day 1/photo.bin")).unwrap(), big);
    assert!(Path::new(&inbox.join("Trip/empty.txt")).exists());

    // A different key is refused and leaves nothing behind.
    a.set_key("AAAA-BBBB-CCCC").unwrap();
    a.update_settings(|_| {}).unwrap();
    let r = a.send_files(&[src.join("Trip/day 1/photo.bin")], &b_id);
    assert_eq!((r.sent, r.failed), (0, 1));
    let left: Vec<_> = std::fs::read_dir(&inbox).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(left, ["Trip"]);
}

#[test]
fn remote_requires_a_long_key_from_the_safe_alphabet() {
    let long = crypto::generate_long_key();
    assert_eq!(crypto::normalize(&long).len(), 28);
    assert!(crypto::is_long_key(&long));
    assert!(!crypto::is_long_key(&crypto::generate_key()));

    assert!(!crypto::is_long_key(&"A".repeat(25)));
    assert!(crypto::is_long_key(&"A".repeat(26)));
    for bad in ['I', 'O', '0', '1'] {
        let s = format!("{}{bad}", "A".repeat(29));
        assert!(!crypto::is_long_key(&s), "{bad} was accepted");
    }
    assert!(crypto::is_long_key("abcd-efgh jklm-npqr-stuv-wxyz-23"));
}

#[test]
fn auto_send_clipboard_setting_and_pause_rules() {
    let mut s = settings::Settings::default();
    assert!(s.auto_send_clipboard);
    assert!(s.auto_send_allowed(false));
    assert!(!s.auto_send_allowed(true));

    s.auto_send_clipboard = false;
    assert!(!s.auto_send_allowed(false));
    assert!(!s.auto_send_allowed(true));

    let dir = temp("autosend-roundtrip");
    s.save(&dir).unwrap();
    let loaded = settings::Settings::load(&dir);
    assert!(!loaded.auto_send_clipboard);

    let legacy_dir = temp("autosend-legacy");
    std::fs::write(legacy_dir.join("settings.json"), r#"{"DeviceId":"abc"}"#).unwrap();
    assert!(settings::Settings::load(&legacy_dir).auto_send_clipboard);
}

#[test]
fn connected_devices_share_the_earliest_trial() {
    let dir = std::env::temp_dir().join(format!("flowlink-join-{}", flowlink_core::settings::new_uuid()));
    std::fs::create_dir_all(&dir).unwrap();
    let now = 1_000_000_000_000i64;
    let day = 86_400_000i64;
    let mut l = flowlink_core::license::License::load(&dir, now);
    assert!(!l.join_trial(now + day, now), "a start in the future is ignored");
    assert!(l.join_trial(now - 10 * day, now));
    assert_eq!(l.status(now), flowlink_core::license::Status::Trial { days_left: 4 });
    assert!(!l.join_trial(now - day, now), "a later start never adds days");
    assert!(l.join_trial(now - 20 * day, now));
    assert!(!l.status(now).unlocked());
    let _ = std::fs::remove_dir_all(&dir);
}
