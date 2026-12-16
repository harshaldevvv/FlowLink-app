//! Addresses of this user's other devices from the local Tailscale client. Broadcasts do not cross a
//! tailnet, so these get their hello directly. Mirrors windows/Core/Tailscale.cs.

use std::io::Read;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// 100.64.0.0/10, the range Tailscale hands out.
pub fn is_tailscale(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

/// IPv4 addresses of online peers that belong to the same Tailscale user as this device.
pub fn parse(json: &str) -> Vec<Ipv4Addr> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(json) else { return Vec::new() };
    let Some(me) = root["Self"]["UserID"].as_i64() else { return Vec::new() };
    let Some(peers) = root["Peer"].as_object() else { return Vec::new() };
    peers
        .values()
        .filter(|p| p["UserID"].as_i64() == Some(me) && p["Online"].as_bool() == Some(true))
        .filter_map(|p| p["TailscaleIPs"].as_array())
        .flatten()
        .filter_map(|ip| ip.as_str()?.parse().ok())
        .filter(|ip| is_tailscale(*ip))
        .collect()
}

fn program() -> String {
    let installed: &[&str] = if cfg!(windows) {
        &["C:\\Program Files\\Tailscale\\tailscale.exe"]
    } else if cfg!(target_os = "macos") {
        &["/Applications/Tailscale.app/Contents/MacOS/Tailscale", "/usr/local/bin/tailscale"]
    } else {
        &["/usr/bin/tailscale"]
    };
    installed
        .iter()
        .find(|p| std::path::Path::new(p).exists())
        .map_or_else(|| "tailscale".into(), |p| p.to_string())
}

/// None when Tailscale is not installed.
pub fn peer_ips() -> Option<Vec<Ipv4Addr>> {
    let mut cmd = Command::new(program());
    cmd.args(["status", "--json"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000); // no console window
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some(Vec::new()),
    };
    let mut out = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let until = Instant::now() + Duration::from_secs(5);
    while matches!(child.try_wait(), Ok(None)) {
        if Instant::now() > until {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.wait();
    Some(parse(&reader.join().unwrap_or_default()))
}
