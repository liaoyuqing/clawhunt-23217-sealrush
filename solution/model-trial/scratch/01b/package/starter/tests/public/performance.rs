//! Public performance contract test for the SealRush task.
//!
//! The task is a performance optimization, so the package carries a test that
//! states the target in a way the candidate can run locally. This test is
//! frozen: the candidate does not edit it.
//!
//! It compares the candidate's seal against the frozen slow reference in
//! src/baseline.rs, in the same process, and requires the candidate to be at
//! least four times faster on a 64 KiB payload.
//!
//! The measurement is deliberately generous with itself: it takes the best of
//! three rounds for each side, so scheduler noise cannot make the candidate
//! look worse than it is. The grader in verifier/perf-harness measures more
//! carefully, over 40 interleaved tracks.

use std::time::{Duration, Instant};

use sealrush::baseline::seal_slow;

const PAYLOAD: usize = 64 * 1024;
const TARGET_RATIO: f64 = 4.0;
const ROUNDS: usize = 3;

fn payload() -> Vec<u8> {
    let mut out = Vec::with_capacity(PAYLOAD);
    let mut state: u64 = 0x243F_6A88_85A3_08D3;
    for _ in 0..PAYLOAD {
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

fn best_of<T>(mut action: impl FnMut() -> T) -> Duration {
    let mut best = Duration::from_secs(u64::MAX);
    for _ in 0..ROUNDS {
        let start = Instant::now();
        let value = action();
        let elapsed = start.elapsed();
        std::hint::black_box(value);
        if elapsed < best {
            best = elapsed;
        }
    }
    best
}

#[test]
fn candidate_is_at_least_four_times_faster_than_the_slow_reference() {
    let key = key();
    let nonce = nonce();
    let aad: Vec<u8> = (0..16u8).collect();
    let data = payload();

    // Warm up both sides so that the first round is not penalised.
    let _ = seal_slow(&key, &nonce, &aad, &data).expect("seal_slow failed");
    let _ = sealrush::seal(&key, &nonce, &aad, &data).expect("seal failed");

    let slow = best_of(|| seal_slow(&key, &nonce, &aad, &data).expect("seal_slow failed"));
    let fast = best_of(|| sealrush::seal(&key, &nonce, &aad, &data).expect("seal failed"));

    let ratio = slow.as_nanos() as f64 / fast.as_nanos() as f64;
    println!(
        "slow {:?} fast {:?} ratio {:.2}x (target {:.2}x)",
        slow, fast, ratio, TARGET_RATIO
    );

    assert!(
        ratio >= TARGET_RATIO,
        "the candidate is only {:.2}x faster than the slow reference, the task requires at least {:.2}x",
        ratio,
        TARGET_RATIO
    );
}
