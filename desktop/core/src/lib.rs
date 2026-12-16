//! FlowLink protocol v1 (see PROTOCOL.md) and everything that does not need a window.

pub mod account;
pub mod analytics;
pub mod crypto;
pub mod engine;
pub mod license;
pub mod pair;
pub mod paths;
pub mod proto;
pub mod relay;
pub mod settings;
pub mod tailscale;

/// FlowLink Remote relay (PROTOCOL.md). Only keys passing crypto::is_long_key may use it.
pub const RELAY_URL: &str = "https://flowlink-relay.harshal.dev";

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("the system random generator failed");
    b
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn fmt_size(b: u64) -> String {
    const K: f64 = 1024.0;
    match b {
        0..=1023 => format!("{b} B"),
        1024..=1_048_575 => format!("{:.1} KB", b as f64 / K),
        1_048_576..=1_073_741_823 => format!("{:.1} MB", b as f64 / (K * K)),
        _ => format!("{:.2} GB", b as f64 / (K * K * K)),
    }
}
