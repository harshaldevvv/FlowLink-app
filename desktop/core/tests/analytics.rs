//! docs/ANALYTICS.md: consent first, nothing from decliners, nothing outside the contract.

use flowlink_core::analytics::{round_bytes, Analytics, Device, Transport};
use flowlink_core::now_ms;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Fake {
    sent: Mutex<Vec<(String, Value)>>,
    /// Statuses to answer with, in order; 200 once they run out. 0 means unreachable.
    answers: Mutex<Vec<u16>>,
}

impl Fake {
    fn answering(codes: &[u16]) -> Fake {
        Fake { answers: Mutex::new(codes.to_vec()), ..Default::default() }
    }
    /// What was asked since the last call: "in", "out" or "events".
    fn take(&self) -> Vec<String> {
        self.sent
            .lock()
            .unwrap()
            .drain(..)
            .map(|(path, body)| if path == "/v1/consent" { body["state"].as_str().unwrap().into() } else { "events".into() })
            .collect()
    }
}

impl Transport for Fake {
    fn post(&self, path: &str, body: &Value) -> Result<(u16, Option<u64>), ()> {
        self.sent.lock().unwrap().push((path.into(), body.clone()));
        let mut answers = self.answers.lock().unwrap();
        match if answers.is_empty() { 200 } else { answers.remove(0) } {
            0 => Err(()),
            code => Ok((code, None)),
        }
    }
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fl-analytics-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make(dir: &PathBuf) -> Arc<Analytics> {
    let device = Device { platform: "windows".into(), app_version: "1.0.0".into(), os: "Windows 11".into(), model: "PC/1\n".into() };
    Analytics::new(dir, device)
}

fn busy(a: &Analytics) {
    a.screen_view("devices");
    a.click("buy", Some("paywall"));
    a.answer("use_case", &["work".into()]);
    a.transfer("file", "send", "lan", true, 5000);
    a.trial_start();
    a.save();
}

fn id_of(dir: &PathBuf) -> Option<String> {
    let json: Value = serde_json::from_slice(&std::fs::read(dir.join("analytics.json")).ok()?).unwrap();
    json["install_id"].as_str().map(str::to_string)
}

#[test]
fn without_consent_nothing_happens() {
    let dir = temp("unasked");
    let a = make(&dir);
    let net = Fake::default();
    busy(&a);
    a.flush_once(now_ms(), &net);
    assert!(net.take().is_empty() && id_of(&dir).is_none() && !dir.join("analytics.json").exists());
    a.decline("onboarding");
    busy(&a);
    a.flush_once(now_ms(), &net);
    assert!(net.take().is_empty() && id_of(&dir).is_none());
    assert_eq!(make(&dir).consent(), Some(false));
}

#[test]
fn consent_goes_first_and_events_wait_for_it() {
    let dir = temp("order");
    let a = make(&dir);
    a.accept("onboarding");
    busy(&a);
    let net = Fake::answering(&[0]);
    assert!(a.flush_once(now_ms(), &net).is_some());
    assert_eq!(net.take(), ["in"]);
    a.flush_once(now_ms(), &net);
    assert_eq!(net.take(), ["in", "events"]);
    a.flush_once(now_ms(), &net);
    assert!(net.take().is_empty());
}

#[test]
fn withdrawing_deletes_the_queue_and_retries_the_opt_out() {
    let dir = temp("withdraw");
    let a = make(&dir);
    a.accept("onboarding");
    a.flush_once(now_ms(), &Fake::default());
    busy(&a);
    a.decline("settings");
    busy(&a);
    let net = Fake::answering(&[503]);
    assert!(a.flush_once(now_ms(), &net).is_some());
    assert_eq!(net.take(), ["out"]);
    assert!(id_of(&dir).is_some());
    // Survives a restart.
    let a = make(&dir);
    a.flush_once(now_ms(), &net);
    assert_eq!(net.take(), ["out"]);
    assert!(id_of(&dir).is_none());
}

#[test]
fn withdrawing_before_anything_was_sent_stays_silent() {
    let dir = temp("early");
    let a = make(&dir);
    a.accept("onboarding");
    a.decline("settings");
    let net = Fake::default();
    a.flush_once(now_ms(), &net);
    assert!(net.take().is_empty() && id_of(&dir).is_none());
}

#[test]
fn answers_decide_what_happens_to_a_batch() {
    for (codes, then) in [(vec![200, 429], vec!["events"]), (vec![200, 400], vec![]), (vec![200, 409], vec![])] {
        let a = make(&temp(&format!("codes{}", codes[1])));
        a.accept("onboarding");
        let code = codes[1];
        let net = Fake::answering(&codes);
        a.flush_once(now_ms(), &net);
        if code == 409 {
            // Opt in again, then the same batch.
            assert_eq!(net.take(), ["in", "events", "in", "events"]);
        } else {
            assert_eq!(net.take(), ["in", "events"]);
        }
        a.flush_once(now_ms(), &net);
        assert_eq!(net.take(), then);
    }
}

#[test]
fn a_server_that_keeps_saying_409_is_not_hammered() {
    let a = make(&temp("loop409"));
    a.accept("onboarding");
    let net = Fake::answering(&[200, 409, 200, 409, 200, 200]);
    assert!(a.flush_once(now_ms(), &net).is_some());
    assert_eq!(net.take(), ["in", "events", "in", "events"]);
}

#[test]
fn the_sender_thread_does_not_hold_the_lock_while_waiting() {
    // Never accepts, so the thread has nothing to send.
    let a = make(&temp("thread"));
    a.start();
    std::thread::sleep(std::time::Duration::from_millis(100));
    a.nudge();
    a.decline("settings");
    assert_eq!(a.consent(), Some(false));
}

#[test]
fn only_the_contract_leaves_the_machine() {
    let a = make(&temp("shape"));
    a.accept("onboarding");
    for bad in ["ABCD-EFGH-JKLM", "a b", "a/b", "photo.png", ""] {
        a.screen_view(bad);
        a.click(bad, None);
        a.feature(bad);
        a.answer("use_case", &[bad.into()]);
    }
    a.transfer("file", "send", "lan", true, 1000);
    a.transfer("file", "send", "lan", true, 1000);
    a.set_identity(Some("lic_1".into()), Some("a@example.com".into()));
    let net = Fake::default();
    a.flush_once(now_ms(), &net);
    let sent = net.sent.lock().unwrap();
    let body = &sent[1].1;
    let keys: Vec<&str> = body.as_object().unwrap().keys().map(String::as_str).collect();
    let allowed = ["app_version", "consent_version", "device_model", "email", "events", "install_id", "license_id", "os", "platform"];
    assert_eq!(keys, allowed);
    assert_eq!(body["device_model"], "PC1");
    let events = body["events"].as_array().unwrap();
    let names: Vec<&str> = events.iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["consent_change", "transfer"]);
    assert_eq!(events[1]["props"], serde_json::json!({"kind":"file","direction":"send","route":"lan","result":"ok","count":2,"bytes":2048}));
}

#[test]
fn sizes_are_rounded_up_to_a_power_of_two() {
    assert_eq!([0, 1, 1024, 1025].map(round_bytes), [0, 1024, 1024, 2048]);
    assert_eq!(round_bytes(u64::MAX), 1 << 50);
}
