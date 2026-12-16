//! Loopback partner for tests/Interop: the real Rust engine, no UI, no discovery.
//!   flowlink-interop recv <key> <data dir> <download dir>       prints the TCP port, then waits
//!   flowlink-interop send <key> <data dir> <port> <path>...     sends files or folders to 127.0.0.1
//!   flowlink-interop clip <key> <data dir> <port> <text>

use flowlink_core::engine::{Engine, Event, Ports};
use flowlink_core::settings::Peer;
use std::io::Write;
use std::path::PathBuf;

const PEER: &str = "00000000-0000-4000-8000-000000000001";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mode, key, data) = (args[0].as_str(), &args[1], PathBuf::from(&args[2]));
    let engine = Engine::new(
        data,
        Box::new(|e| {
            if let Event::Clip(c) = e {
                println!("clip {} {}", c.mime, flowlink_core::hex(&c.data));
            } else if let Event::History(h) = e {
                eprintln!("{}", h.text);
            }
        }),
    );
    engine.set_key(key).unwrap();
    engine.start_trial().unwrap(); // a locked app moves nothing
    if mode == "recv" {
        engine.update_settings(|s| s.download_folder = args[3].clone()).unwrap();
        let ports = engine.listen(Ports { udp: 0, tcp: 0 }).unwrap();
        println!("{}", ports.tcp);
        std::io::stdout().flush().unwrap();
        // Ends when the test closes our input.
        let _ = std::io::stdin().read_line(&mut String::new());
        return;
    }
    let port: u16 = args[3].parse().unwrap();
    engine
        .update_settings(|s| {
            s.peers = vec![Peer { id: PEER.into(), name: "C#".into(), platform: "windows".into(), ip: "127.0.0.1".into(), port }]
        })
        .unwrap();
    let ok = if mode == "clip" {
        engine.send_clip("text/plain", args[4].as_bytes(), &[PEER.into()]) == Ok(1)
    } else {
        let paths: Vec<PathBuf> = args[4..].iter().map(PathBuf::from).collect();
        let r = engine.send_files(&paths, PEER);
        r.failed == 0 && r.sent > 0
    };
    std::process::exit(if ok { 0 } else { 1 });
}
