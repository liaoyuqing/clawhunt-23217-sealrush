//! Command line entry point for the SealRush harness.
//!
//! THIS FILE IS FROZEN. It is the black-box surface the verifier drives.
//!
//! Usage:
//!   sealrush_cli seal       <key-hex> <nonce-hex> <aad-hex> <plaintext-hex>
//!   sealrush_cli open       <key-hex> <nonce-hex> <aad-hex> <ciphertext-hex> <tag-hex>
//!   sealrush_cli bench      <key-hex> <nonce-hex> <aad-hex> <plaintext-hex> <iterations>
//!   sealrush_cli seal-file  <key-hex> <nonce-hex> <aad-hex> <plaintext-file> <out-dir>
//!   sealrush_cli open-file  <key-hex> <nonce-hex> <aad-hex> <ciphertext-file> <tag-hex> <out-dir>
//!   sealrush_cli bench-file <key-hex> <nonce-hex> <aad-hex> <plaintext-file> <iterations>
//!   sealrush_cli version
//!
//! Output contract (one JSON object per line on stdout):
//!   seal  -> {"ok":true,"ciphertext":"<hex>","tag":"<hex>"}
//!   open  -> {"ok":true,"plaintext":"<hex>"} or {"ok":false,"error":"AuthenticationFailed"}
//!   bench -> {"ok":true,"iterations":N,"elapsed_ns":N,"bytes":N,"sink":N}
//!
//! The -file variants write the bulk bytes into <out-dir> as ciphertext.bin
//! or plaintext.bin and print the same JSON shape, so that large payloads do
//! not have to travel through the command line.
//!
//! Malformed input goes to stderr and exits with code 2.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Instant;

fn decode_hex(name: &str, text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 {
        return Err(format!("{}: hex string must have an even length", name));
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i]).ok_or_else(|| format!("{}: invalid hex digit", name))?;
        let lo = hex_nibble(bytes[i + 1]).ok_or_else(|| format!("{}: invalid hex digit", name))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn encode_hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0F) as usize] as char);
    }
    out
}

fn fixed<const N: usize>(name: &str, data: Vec<u8>) -> Result<[u8; N], String> {
    if data.len() != N {
        return Err(format!(
            "{}: expected {} bytes, got {}",
            name,
            N,
            data.len()
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&data);
    Ok(out)
}

fn fail(message: &str) -> ! {
    let _ = writeln!(std::io::stderr(), "sealrush_cli: {}", message);
    std::process::exit(2);
}

/// Render a JSON string field such as `"name":"value"`.
fn field(name: &str, value: &str) -> String {
    let mut out = String::new();
    out.push('"');
    out.push_str(name);
    out.push_str("\":\"");
    out.push_str(value);
    out.push('"');
    out
}

fn read_key(at: usize, args: &[String]) -> ([u8; 32], [u8; 12]) {
    let key = fixed::<32>(
        "key",
        decode_hex("key", &args[at]).unwrap_or_else(|e| fail(&e)),
    )
    .unwrap_or_else(|e| fail(&e));
    let nonce = fixed::<12>(
        "nonce",
        decode_hex("nonce", &args[at + 1]).unwrap_or_else(|e| fail(&e)),
    )
    .unwrap_or_else(|e| fail(&e));
    (key, nonce)
}

fn write_blob(out_dir: &str, name: &str, data: &[u8]) -> Result<String, String> {
    let dir = Path::new(out_dir);
    fs::create_dir_all(dir).map_err(|e| format!("cannot create out dir: {}", e))?;
    let path = dir.join(name);
    fs::write(&path, data).map_err(|e| format!("cannot write output file: {}", e))?;
    Ok(name.to_string())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        fail("missing command");
    }
    match args[1].as_str() {
        "version" => {
            let mut out = String::from(r#"{"ok":true,"#);
            out.push_str(&field("contract", sealrush::CONTRACT_VERSION));
            out.push('}');
            println!("{}", out);
        }
        "seal" => {
            if args.len() != 6 {
                fail("seal expects 4 arguments");
            }
            let (key, nonce) = read_key(2, &args);
            let aad = decode_hex("aad", &args[4]).unwrap_or_else(|e| fail(&e));
            let plaintext = decode_hex("plaintext", &args[5]).unwrap_or_else(|e| fail(&e));
            match sealrush::seal(&key, &nonce, &aad, &plaintext) {
                Ok((ciphertext, tag)) => {
                    let mut out = String::from(r#"{"ok":true,"#);
                    out.push_str(&field("ciphertext", &encode_hex(&ciphertext)));
                    out.push(',');
                    out.push_str(&field("tag", &encode_hex(&tag)));
                    out.push('}');
                    println!("{}", out);
                }
                Err(err) => fail(&format!("seal failed: {:?}", err)),
            }
        }
        "open" => {
            if args.len() != 7 {
                fail("open expects 5 arguments");
            }
            let (key, nonce) = read_key(2, &args);
            let aad = decode_hex("aad", &args[4]).unwrap_or_else(|e| fail(&e));
            let ciphertext = decode_hex("ciphertext", &args[5]).unwrap_or_else(|e| fail(&e));
            let tag_bytes = decode_hex("tag", &args[6]).unwrap_or_else(|e| fail(&e));
            let tag = fixed::<16>("tag", tag_bytes).unwrap_or_else(|e| fail(&e));
            match sealrush::open(&key, &nonce, &aad, &ciphertext, &tag) {
                Ok(plaintext) => {
                    let mut out = String::from(r#"{"ok":true,"#);
                    out.push_str(&field("plaintext", &encode_hex(&plaintext)));
                    out.push('}');
                    println!("{}", out);
                }
                Err(sealrush::Error::AuthenticationFailed) => {
                    println!("{{\"ok\":false,\"error\":\"AuthenticationFailed\"}}");
                }
                Err(err) => fail(&format!("open failed: {:?}", err)),
            }
        }
        "bench" => {
            if args.len() != 7 {
                fail("bench expects 5 arguments");
            }
            let (key, nonce) = read_key(2, &args);
            let aad = decode_hex("aad", &args[4]).unwrap_or_else(|e| fail(&e));
            let plaintext = decode_hex("plaintext", &args[5]).unwrap_or_else(|e| fail(&e));
            let iterations: u64 = match args[6].parse() {
                Ok(value) => value,
                Err(_) => fail("iterations must be a non-negative integer"),
            };
            let start = Instant::now();
            let mut sink: u64 = 0;
            for _ in 0..iterations {
                match sealrush::seal(&key, &nonce, &aad, &plaintext) {
                    Ok((ciphertext, tag)) => {
                        sink = sink
                            .wrapping_add(ciphertext.len() as u64)
                            .wrapping_add(tag[0] as u64);
                    }
                    Err(err) => fail(&format!("bench seal failed: {:?}", err)),
                }
            }
            let elapsed = start.elapsed();
            let mut out = String::from(r#"{"ok":true,"#);
            out.push_str(&format!(r#""iterations":{}"#, iterations));
            out.push(',');
            out.push_str(&format!(r#""elapsed_ns":{}"#, elapsed.as_nanos()));
            out.push(',');
            out.push_str(&format!(
                r#""bytes":{}"#,
                plaintext.len() * iterations as usize
            ));
            out.push(',');
            out.push_str(&format!(r#""sink":{}"#, sink));
            out.push('}');
            println!("{}", out);
        }
        "seal-file" => {
            if args.len() != 7 {
                fail("seal-file expects 5 arguments");
            }
            let (key, nonce) = read_key(2, &args);
            let aad = decode_hex("aad", &args[4]).unwrap_or_else(|e| fail(&e));
            let plaintext = fs::read(&args[5])
                .unwrap_or_else(|e| fail(&format!("cannot read plaintext: {}", e)));
            match sealrush::seal(&key, &nonce, &aad, &plaintext) {
                Ok((ciphertext, tag)) => {
                    let name = write_blob(&args[6], "ciphertext.bin", &ciphertext)
                        .unwrap_or_else(|e| fail(&e));
                    let mut out = String::from(r#"{"ok":true,"#);
                    out.push_str(&field("ciphertext_file", &name));
                    out.push(',');
                    out.push_str(&field("ciphertext_len", &ciphertext.len().to_string()));
                    out.push(',');
                    out.push_str(&field("tag", &encode_hex(&tag)));
                    out.push('}');
                    println!("{}", out);
                }
                Err(err) => fail(&format!("seal failed: {:?}", err)),
            }
        }
        "open-file" => {
            if args.len() != 8 {
                fail("open-file expects 6 arguments");
            }
            let (key, nonce) = read_key(2, &args);
            let aad = decode_hex("aad", &args[4]).unwrap_or_else(|e| fail(&e));
            let ciphertext = fs::read(&args[5])
                .unwrap_or_else(|e| fail(&format!("cannot read ciphertext: {}", e)));
            let tag_bytes = decode_hex("tag", &args[6]).unwrap_or_else(|e| fail(&e));
            let tag = fixed::<16>("tag", tag_bytes).unwrap_or_else(|e| fail(&e));
            match sealrush::open(&key, &nonce, &aad, &ciphertext, &tag) {
                Ok(plaintext) => {
                    let name = write_blob(&args[7], "plaintext.bin", &plaintext)
                        .unwrap_or_else(|e| fail(&e));
                    let mut out = String::from(r#"{"ok":true,"#);
                    out.push_str(&field("plaintext_file", &name));
                    out.push(',');
                    out.push_str(&field("plaintext_len", &plaintext.len().to_string()));
                    out.push('}');
                    println!("{}", out);
                }
                Err(sealrush::Error::AuthenticationFailed) => {
                    println!("{{\"ok\":false,\"error\":\"AuthenticationFailed\"}}");
                }
                Err(err) => fail(&format!("open failed: {:?}", err)),
            }
        }
        "bench-file" => {
            if args.len() != 7 {
                fail("bench-file expects 5 arguments");
            }
            let (key, nonce) = read_key(2, &args);
            let aad = decode_hex("aad", &args[4]).unwrap_or_else(|e| fail(&e));
            let plaintext = fs::read(&args[5])
                .unwrap_or_else(|e| fail(&format!("cannot read plaintext: {}", e)));
            let iterations: u64 = match args[6].parse() {
                Ok(value) => value,
                Err(_) => fail("iterations must be a non-negative integer"),
            };
            let start = Instant::now();
            let mut sink: u64 = 0;
            for _ in 0..iterations {
                match sealrush::seal(&key, &nonce, &aad, &plaintext) {
                    Ok((ciphertext, tag)) => {
                        sink = sink
                            .wrapping_add(ciphertext.len() as u64)
                            .wrapping_add(tag[0] as u64);
                    }
                    Err(err) => fail(&format!("bench seal failed: {:?}", err)),
                }
            }
            let elapsed = start.elapsed();
            let mut out = String::from(r#"{"ok":true,"#);
            out.push_str(&format!(r#""iterations":{}"#, iterations));
            out.push(',');
            out.push_str(&format!(r#""elapsed_ns":{}"#, elapsed.as_nanos()));
            out.push(',');
            out.push_str(&format!(
                r#""bytes":{}"#,
                plaintext.len() * iterations as usize
            ));
            out.push(',');
            out.push_str(&format!(r#""sink":{}"#, sink));
            out.push('}');
            println!("{}", out);
        }
        other => fail(&format!("unknown command: {}", other)),
    }
}
