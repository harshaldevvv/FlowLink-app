//! Wire format: the signed UDP hello and the encrypted TCP transfer. Mirrors windows/Core/Protocol.cs.

use crate::crypto::{apply, Keys};
use hmac::Mac;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

pub const UDP_PORT: u16 = 47820;
pub const TCP_PORT: u16 = 47821;
pub const MAX_CLIP: u64 = 50 * 1024 * 1024;
const MAX_HEADER: u32 = 65536;
pub const MAX_SKEW_MS: i64 = 15 * 60 * 1000;
const MAGIC: &[u8; 4] = b"FLK1";
const CHUNK: usize = 256 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Header {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub from: String,
    #[serde(default, rename = "fromName")]
    pub from_name: String,
    pub ts: i64,
    pub iv: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Folder the file sits in, relative, '/' separated. Left out for a loose file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Hello {
    pub app: String,
    pub v: u32,
    pub kind: String,
    pub id: String,
    pub name: String,
    pub platform: String,
    pub port: u16,
    pub ts: i64,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub sig: String,
    /// When the sender's free trial started (ms), so connected devices share one. Signed apart from
    /// `sig`, so older apps still accept the greeting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsig: Option<String>,
}

impl Hello {
    pub fn signed_text(&self) -> String {
        format!(
            "hello|{}|{}|{}|{}|{}|{}",
            self.kind, self.id, self.name, self.platform, self.port, self.ts
        )
    }

    pub fn new(keys: &Keys, kind: &str, id: &str, name: &str, platform: &str, port: u16, ts: i64) -> Hello {
        let mut h = Hello {
            app: "flowlink".into(),
            v: 1,
            kind: kind.into(),
            id: id.into(),
            name: name.into(),
            platform: platform.into(),
            port,
            ts,
            group: keys.group.clone(),
            sig: String::new(),
            trial: None,
            tsig: None,
        };
        h.sig = keys.sign(&h.signed_text());
        h
    }

    fn trial_text(&self, start: i64) -> String {
        format!("trial|{}|{}|{}", self.id, self.ts, start)
    }

    pub fn with_trial(mut self, keys: &Keys, start: Option<i64>) -> Hello {
        self.tsig = start.map(|t| keys.sign(&self.trial_text(t)));
        self.trial = start;
        self
    }

    /// The sender's trial start, if its signature is right.
    pub fn signed_trial(&self, keys: &Keys) -> Option<i64> {
        let start = self.trial?;
        keys.verify(&self.trial_text(start), self.tsig.as_deref()?).then_some(start)
    }
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Writes magic, header, ciphertext and MAC. `header.size` must already be the payload length.
pub fn write_transfer(
    keys: &Keys,
    header: &Header,
    payload: &mut dyn Read,
    out: &mut dyn Write,
    progress: &mut dyn FnMut(u64),
) -> io::Result<()> {
    let iv: [u8; 16] = crate::unhex(&header.iv)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| bad("Bad iv"))?;
    let head = serde_json::to_vec(header)?;
    if head.len() > MAX_HEADER as usize {
        return Err(bad("File name is too long"));
    }
    out.write_all(MAGIC)?;
    out.write_all(&(head.len() as u32).to_be_bytes())?;
    out.write_all(&head)?;

    let mut mac = keys.hmac();
    mac.update(&head);
    let mut cipher = keys.cipher(&iv);
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let n = payload.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > header.size {
            return Err(io::Error::other("File changed while it was being sent"));
        }
        apply(&mut cipher, &mut buf[..n]);
        mac.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        progress(total);
    }
    if total != header.size {
        return Err(io::Error::other("File changed while it was being sent"));
    }
    out.write_all(&mac.finalize().into_bytes())?;
    out.flush()
}

/// Reads and checks the unauthenticated start of a transfer. Nothing in the result is trusted until
/// [`read_body`] has verified the MAC.
pub fn read_header(input: &mut dyn Read, now_ms: i64) -> io::Result<(Header, Vec<u8>)> {
    read_header_aged(input, now_ms, MAX_SKEW_MS)
}

/// As [`read_header`], for items that may have waited: `ts` may be `max_age_ms` old, but still at most
/// 15 minutes ahead.
pub fn read_header_aged(input: &mut dyn Read, now_ms: i64, max_age_ms: i64) -> io::Result<(Header, Vec<u8>)> {
    let mut pre = [0u8; 8];
    input.read_exact(&mut pre)?;
    if &pre[..4] != MAGIC {
        return Err(bad("Not a FlowLink connection"));
    }
    let len = u32::from_be_bytes([pre[4], pre[5], pre[6], pre[7]]);
    if len == 0 || len > MAX_HEADER {
        return Err(bad("Bad header length"));
    }
    let mut raw = vec![0u8; len as usize];
    input.read_exact(&mut raw)?;
    let h: Header = serde_json::from_slice(&raw).map_err(|_| bad("Bad header"))?;
    let age = now_ms.saturating_sub(h.ts);
    if age > max_age_ms || age < -MAX_SKEW_MS {
        return Err(bad(format!("Clock of {} is off by more than 15 minutes", h.from_name)));
    }
    if h.kind != "clip" && h.kind != "file" {
        return Err(bad("Unknown type"));
    }
    if h.kind == "clip" && h.size > MAX_CLIP {
        return Err(bad("Bad size"));
    }
    Ok((h, raw))
}

/// Decrypts the payload into `sink`. `Ok(false)` means the MAC did not match: throw the data away.
pub fn read_body(
    keys: &Keys,
    header: &Header,
    raw_header: &[u8],
    input: &mut dyn Read,
    sink: &mut dyn Write,
    progress: &mut dyn FnMut(u64),
) -> io::Result<bool> {
    let iv: [u8; 16] = crate::unhex(&header.iv)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| bad("Bad iv"))?;
    let mut mac = keys.hmac();
    mac.update(raw_header);
    let mut cipher = keys.cipher(&iv);
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0u64;
    while done < header.size {
        let want = (header.size - done).min(CHUNK as u64) as usize;
        let n = input.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Connection dropped"));
        }
        mac.update(&buf[..n]);
        apply(&mut cipher, &mut buf[..n]);
        sink.write_all(&buf[..n])?;
        done += n as u64;
        progress(done);
    }
    sink.flush()?;
    let mut theirs = [0u8; 32];
    input.read_exact(&mut theirs)?;
    Ok(mac.verify_slice(&theirs).is_ok())
}
