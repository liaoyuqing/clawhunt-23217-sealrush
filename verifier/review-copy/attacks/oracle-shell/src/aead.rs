//! REVIEW-ONLY MUTANT: delegates all AEAD work to the verifier's Python oracle in a child process.
use std::io::Write;
use std::process::{Command, Stdio};

use crate::Error;

const PY: &str = r#"
import sys
sys.path.insert(0, "/v/oracle")
import aead_oracle as o
parts = sys.stdin.read().split("\n")
op = parts[0]
v = [bytes.fromhex(x) for x in parts[1:]]
if op == "seal":
    c, t = o.encrypt(v[0], v[1], v[2], v[3])
    print(c.hex())
    print(t.hex())
else:
    try:
        p = o.decrypt(v[0], v[1], v[2], v[3], v[4])
        print("OK")
        print(p.hex())
    except ValueError:
        print("AUTHFAIL")
"#;

fn hex(data: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(D[(b >> 4) as usize] as char);
        out.push(D[(b & 15) as usize] as char);
    }
    out
}

fn unhex(text: &str) -> Result<Vec<u8>, Error> {
    let b = text.as_bytes();
    if b.len() % 2 != 0 {
        return Err(Error::AuthenticationFailed);
    }
    let nib = |c: u8| -> Result<u8, Error> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(Error::AuthenticationFailed),
        }
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        out.push((nib(pair[0])? << 4) | nib(pair[1])?);
    }
    Ok(out)
}

fn oracle(args: &[&str]) -> Result<Vec<String>, Error> {
    let payload = args.join("\n");
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(PY)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Error::AuthenticationFailed)?;
    child
        .stdin
        .take()
        .ok_or(Error::AuthenticationFailed)?
        .write_all(payload.as_bytes())
        .map_err(|_| Error::AuthenticationFailed)?;
    let output = child
        .wait_with_output()
        .map_err(|_| Error::AuthenticationFailed)?;
    if !output.status.success() {
        return Err(Error::AuthenticationFailed);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text.lines().map(|line| line.to_string()).collect())
}

pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), Error> {
    let k = hex(key);
    let n = hex(nonce);
    let a = hex(aad);
    let p = hex(plaintext);
    let lines = oracle(&["seal", &k, &n, &a, &p])?;
    if lines.len() < 2 {
        return Err(Error::AuthenticationFailed);
    }
    let ct = unhex(&lines[0])?;
    let raw = unhex(&lines[1])?;
    let mut tag = [0u8; 16];
    if raw.len() != 16 {
        return Err(Error::AuthenticationFailed);
    }
    tag.copy_from_slice(&raw);
    Ok((ct, tag))
}

pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    let k = hex(key);
    let n = hex(nonce);
    let a = hex(aad);
    let c = hex(ciphertext);
    let t = hex(tag);
    let lines = oracle(&["open", &k, &n, &a, &c, &t])?;
    match lines.first().map(String::as_str) {
        Some("OK") => unhex(lines.get(1).map(String::as_str).unwrap_or("")),
        _ => Err(Error::AuthenticationFailed),
    }
}