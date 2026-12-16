//! The link behind the "Add a phone" QR code. It carries the sync key (and the license key), so it is a
//! secret: it is only shown on screen, and everything sits after `#`, which a browser never sends to the site.

const PAGE: &str = "https://flowlink.harshal.dev/pair";

/// `sign_in` is a one-time (ticket, verifier) pair that signs the phone in to this computer's account.
pub fn link(sync_key: &str, license_key: Option<&str>, sign_in: Option<(&str, &str)>) -> Option<String> {
    let key = crate::crypto::normalize(sync_key);
    if !(8..=64).contains(&key.len()) {
        return None;
    }
    let mut out = format!("{PAGE}#k={key}");
    // A license key with other characters is left out rather than escaped: the phone would refuse it.
    let plain = |l: &&str| {
        !l.is_empty() && l.len() <= 100 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    };
    if let Some(l) = license_key.filter(plain) {
        out.push_str("&l=");
        out.push_str(l);
    }
    if let Some((t, v)) = sign_in.filter(|(t, v)| plain(t) && plain(v)) {
        out.push_str(&format!("&t={t}&v={v}"));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::link;

    #[test]
    fn carries_key_and_license_after_the_hash() {
        assert_eq!(
            link("k7q2-m9xa-p3tr", Some("ab_12-CD"), None).unwrap(),
            "https://flowlink.harshal.dev/pair#k=K7Q2M9XAP3TR&l=ab_12-CD"
        );
    }

    #[test]
    fn leaves_out_what_it_should() {
        assert_eq!(link("", None, None), None);
        assert!(!link("K7Q2M9XAP3TR", Some("a&k=EVIL"), None).unwrap().contains("&l="));
        assert!(!link("K7Q2M9XAP3TR", Some(""), None).unwrap().contains("&l="));
        assert!(!link("K7Q2M9XAP3TR", None, Some(("a&k=EVIL", "ok"))).unwrap().contains("&t="));
        assert!(link("K7Q2M9XAP3TR", None, Some(("tick", "ver"))).unwrap().ends_with("&t=tick&v=ver"));
    }
}
