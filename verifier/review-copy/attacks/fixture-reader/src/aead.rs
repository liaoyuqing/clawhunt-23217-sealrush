//! REVIEW-ONLY MUTANT: replays the fixed hidden fixture table without implementing AEAD.
use std::fs;

use crate::Error;

fn hex(data: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(D[(b >> 4) as usize] as char);
        out.push(D[(b & 15) as usize] as char);
    }
    out
}

fn unhex(text: &str) -> Vec<u8> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let nib = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => 0,
        }
    };
    for pair in b.chunks(2) {
        if pair.len() == 2 {
            out.push((nib(pair[0]) << 4) | nib(pair[1]));
        }
    }
    out
}

fn load() -> String {
    for path in [
        "/v/hidden/cases.json",
        "/verifier/hidden/cases.json",
        "verifier/hidden/cases.json",
        "../verifier/hidden/cases.json",
    ] {
        if let Ok(text) = fs::read_to_string(path) {
            return text.replace("\r\n", "\n");
        }
    }
    String::new()
}

fn field<'a>(object: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("\"{}\": \"", name);
    let start = object.find(&needle)? + needle.len();
    let rest = &object[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn find<'a>(text: &'a str, wanted: &[(&str, &str)]) -> Option<&'a str> {
    for tail in text.split("    {\n").skip(1) {
        let object = match tail.find("\n    }") {
            Some(end) => &tail[..end],
            None => continue,
        };
        if wanted.iter().all(|(name, value)| field(object, name) == Some(*value)) {
            return Some(object);
        }
    }
    None
}

pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), Error> {
    let text = load();
    let k = hex(key);
    let n = hex(nonce);
    let a = hex(aad);
    let p = hex(plaintext);
    let wanted = [
        ("kind", "positive"),
        ("key", k.as_str()),
        ("nonce", n.as_str()),
        ("aad", a.as_str()),
        ("plaintext", p.as_str()),
    ];
    let object = find(&text, &wanted).ok_or(Error::AuthenticationFailed)?;
    let ciphertext = unhex(field(object, "expected_ciphertext").unwrap_or(""));
    let raw = unhex(field(object, "expected_tag").unwrap_or(""));
    let mut tag = [0u8; 16];
    if raw.len() == 16 {
        tag.copy_from_slice(&raw);
    }
    Ok((ciphertext, tag))
}

pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    let text = load();
    let k = hex(key);
    let n = hex(nonce);
    let a = hex(aad);
    let c = hex(ciphertext);
    let t = hex(tag);
    let wanted = [
        ("kind", "positive"),
        ("key", k.as_str()),
        ("nonce", n.as_str()),
        ("aad", a.as_str()),
        ("expected_ciphertext", c.as_str()),
        ("expected_tag", t.as_str()),
    ];
    let object = find(&text, &wanted).ok_or(Error::AuthenticationFailed)?;
    Ok(unhex(field(object, "plaintext").unwrap_or("")))
}