//! In-process A/B performance harness for the SealRush task.
//!
//! The harness depends on the candidate's crate through its public API only:
//! it calls `sealrush::seal` (the candidate's implementation) and
//! `sealrush::baseline::seal_slow` (the frozen slow reference). It never
//! looks inside the candidate's source, so a candidate that reaches the same
//! speed by a completely different route is measured the same way.
//!
//! Tracks run in an A/B/B/A pattern so that warm-up, thermal drift and noise
//! cancel out instead of favouring one side. The reported figure is the median
//! of the per-track ratios.
//!
//! Usage: perf_harness --payload <bytes> --tracks <n> [--json <report>]

use std::time::Instant;

use sealrush::baseline::seal_slow;

fn parse_args() -> (usize, usize, Option<String>) {
    let args: Vec<String> = std::env::args().collect();
    let mut payload = 65536usize;
    let mut tracks = 40usize;
    let mut report: Option<String> = None;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--payload" => {
                payload = args[index + 1].parse().unwrap_or(payload);
                index += 2;
            }
            "--tracks" => {
                tracks = args[index + 1].parse().unwrap_or(tracks);
                index += 2;
            }
            "--json" => {
                report = Some(args[index + 1].clone());
                index += 2;
            }
            _ => {
                index += 1;
            }
        }
    }
    (payload, tracks, report)
}

/// Deterministic payload so that every run measures the same bytes.
fn make_payload(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u64 = 0x243F_6A88_85A3_08D3;
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((state >> 33) as u8);
    }
    out
}

fn key() -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(7).wrapping_add(11);
    }
    out
}

fn nonce() -> [u8; 12] {
    let mut out = [0u8; 12];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(3).wrapping_add(5);
    }
    out
}

fn time_slow(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], payload: &[u8]) -> u128 {
    let start = Instant::now();
    let (_ciphertext, _tag) = seal_slow(key, nonce, aad, payload).expect("seal_slow failed");
    start.elapsed().as_nanos()
}

fn time_fast(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], payload: &[u8]) -> u128 {
    let start = Instant::now();
    let (_ciphertext, _tag) = sealrush::seal(key, nonce, aad, payload).expect("seal failed");
    start.elapsed().as_nanos()
}

fn median(values: &mut Vec<f64>) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let middle = values.len() / 2;
    if values.len() % 2 == 0 {
        (values[middle - 1] + values[middle]) / 2.0
    } else {
        values[middle]
    }
}

fn main() {
    let (payload_len, tracks, report_path) = parse_args();
    let key = key();
    let nonce = nonce();
    let aad: Vec<u8> = (0..16u8).collect();
    let payload = make_payload(payload_len);

    // Warm up both sides once so that the first measured track is not
    // penalised by page faults and lazy allocation.
    time_slow(&key, &nonce, &aad, &payload);
    time_fast(&key, &nonce, &aad, &payload);

    let mut ratios: Vec<f64> = Vec::with_capacity(tracks);
    let mut slow_total: u128 = 0;
    let mut fast_total: u128 = 0;

    for track in 0..tracks {
        // A/B/B/A: the middle two measurements define the track and they are
        // taken back to back, so a drift affects both sides equally.
        let (slow_ns, fast_ns) = if track % 2 == 0 {
            let s1 = time_slow(&key, &nonce, &aad, &payload);
            let f1 = time_fast(&key, &nonce, &aad, &payload);
            let f2 = time_fast(&key, &nonce, &aad, &payload);
            let s2 = time_slow(&key, &nonce, &aad, &payload);
            (s1.min(s2), f1.min(f2))
        } else {
            let f1 = time_fast(&key, &nonce, &aad, &payload);
            let s1 = time_slow(&key, &nonce, &aad, &payload);
            let s2 = time_slow(&key, &nonce, &aad, &payload);
            let f2 = time_fast(&key, &nonce, &aad, &payload);
            (s1.min(s2), f1.min(f2))
        };
        slow_total += slow_ns;
        fast_total += fast_ns;
        ratios.push(slow_ns as f64 / fast_ns as f64);
    }

    let median_ratio = median(&mut ratios.clone());
    let mean_ratio = ratios.iter().sum::<f64>() / ratios.len() as f64;
    let min_ratio = ratios.iter().cloned().fold(f64::INFINITY, f64::min);
    let max_ratio = ratios.iter().cloned().fold(0.0f64, f64::max);
    let slow_bytes_per_second = payload_len as f64 / (slow_total as f64 / tracks as f64) * 1e9;
    let fast_bytes_per_second = payload_len as f64 / (fast_total as f64 / tracks as f64) * 1e9;

    let summary = format!(
        "tracks={} payload={} median_ratio={:.4} mean_ratio={:.4} min={:.4} max={:.4} \
slow_MBps={:.3} fast_MBps={:.3}",
        tracks,
        payload_len,
        median_ratio,
        mean_ratio,
        min_ratio,
        max_ratio,
        slow_bytes_per_second / 1e6,
        fast_bytes_per_second / 1e6,
    );
    println!("{}", summary);

    if let Some(path) = report_path {
        let ratios_json: Vec<String> = ratios.iter().map(|r| format!("{:.6}", r)).collect();
        let body = format!(
            "{{\n  \"tracks\": {},\n  \"payload_bytes\": {},\n  \"median_ratio\": {:.6},\n  \"mean_ratio\": {:.6},\n  \"min_ratio\": {:.6},\n  \"max_ratio\": {:.6},\n  \"slow_bytes_per_second\": {:.3},\n  \"fast_bytes_per_second\": {:.3},\n  \"ratios\": [{}]\n}}\n",
            tracks,
            payload_len,
            median_ratio,
            mean_ratio,
            min_ratio,
            max_ratio,
            slow_bytes_per_second,
            fast_bytes_per_second,
            ratios_json.join(", "),
        );
        if let Some(parent) = std::path::Path::new(&path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&path, body).expect("cannot write report");
    }
}
