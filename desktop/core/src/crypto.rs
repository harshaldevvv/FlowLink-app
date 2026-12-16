//! Keys derived from the shared sync key. Mirrors windows/Core/Crypto.cs.

use aes::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub type HmacSha256 = Hmac<Sha256>;
/// AES-256-CTR with a full 128-bit big-endian counter (same as Java's AES/CTR/NoPadding).
pub type AesCtr = ctr::Ctr128BE<aes::Aes256>;

const SALT: &[u8] = b"flowlink.v1.salt";
const ITERATIONS: u32 = 100_000;
/// 32 characters, so a random byte maps onto it without bias.
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub struct Keys {
    pub enc: [u8; 32],
    pub mac: [u8; 32],
    pub group: String,
}

pub fn normalize(key: &str) -> String {
    key.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_uppercase()
}

fn generate<const N: usize>() -> String {
    let mut out = String::new();
    for (i, b) in crate::random_bytes::<N>().iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(ALPHABET[(*b % 32) as usize] as char);
    }
    out
}

pub fn generate_key() -> String {
    generate::<12>()
}

pub fn generate_long_key() -> String {
    generate::<28>()
}

pub fn is_long_key(key: &str) -> bool {
    let n = normalize(key);
    n.len() >= 26 && n.bytes().all(|b| ALPHABET.contains(&b))
}

impl Keys {
    pub fn derive(key: &str) -> Keys {
        let mut bytes = [0u8; 64];
        pbkdf2::pbkdf2_hmac::<Sha256>(normalize(key).as_bytes(), SALT, ITERATIONS, &mut bytes);
        let mut enc = [0u8; 32];
        let mut mac = [0u8; 32];
        enc.copy_from_slice(&bytes[..32]);
        mac.copy_from_slice(&bytes[32..]);
        let group = crate::hex(&Sha256::digest(mac)[..4]);
        Keys { enc, mac, group }
    }

    pub fn hmac(&self) -> HmacSha256 {
        <HmacSha256 as Mac>::new_from_slice(&self.mac).expect("HMAC takes any key length")
    }

    pub fn cipher(&self, iv: &[u8; 16]) -> AesCtr {
        AesCtr::new((&self.enc).into(), iv.into())
    }

    pub fn sign(&self, text: &str) -> String {
        let mut m = self.hmac();
        m.update(text.as_bytes());
        crate::hex(&m.finalize().into_bytes())
    }

    /// Constant-time comparison.
    pub fn verify(&self, text: &str, sig: &str) -> bool {
        let Some(sig) = crate::unhex(sig) else { return false };
        let mut m = self.hmac();
        m.update(text.as_bytes());
        m.verify_slice(&sig).is_ok()
    }
}

/// Encrypts or decrypts in place; the same operation in CTR mode.
pub fn apply(cipher: &mut AesCtr, buf: &mut [u8]) {
    cipher.apply_keystream(buf);
}
