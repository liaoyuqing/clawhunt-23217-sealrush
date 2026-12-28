//! Self-check: the byte-wise word rotation used by the frozen slow
//! baseline must agree with the native 32-bit rotate for every shift.
fn rotl_ref(v: u32, n: u32) -> u32 {
    v.rotate_left(n)
}
fn word_rotl(a: &[u8; 4], n: usize) -> [u8; 4] {
    let n = n % 32;
    let byte_shift = n / 8;
    let bit_shift = n % 8;
    let mut out = [0u8; 4];
    for i in 0..4 {
        if bit_shift == 0 {
            out[i] = a[(i + 4 - byte_shift) % 4];
        } else {
            let source = (i + 4 - byte_shift) % 4;
            let carry = (i + 3 - byte_shift) % 4;
            out[i] = (a[source] << bit_shift) | (a[carry] >> (8 - bit_shift));
        }
    }
    out
}
fn main() {
    let mut failures = 0;
    for n in 0..32usize {
        for value in [0x11223344u32, 0xDEADBEEF, 0x00000001, 0x80000000] {
            let got = word_rotl(&value.to_le_bytes(), n);
            let want = rotl_ref(value, n as u32).to_le_bytes();
            if got != want {
                failures += 1;
                println!(
                    "BAD n={} value={:08x} got={:02x?} want={:02x?}",
                    n, value, got, want
                );
            }
        }
    }
    if failures == 0 {
        println!("word_rotl agrees with u32::rotate_left for all 32 shifts");
    } else {
        println!("{} mismatches", failures);
        std::process::exit(1);
    }
}
