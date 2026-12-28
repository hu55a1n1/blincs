//! BLINCS (Option 3 + Design X, Volatile `[10, 10, 14]`) + weighted quorum verification benchmark
//! using bench-hashes' `clocks` crate: wall time and core cycles together.

use blincs::quorum::{IndexedSignature, Threshold, WeightedKey, verify_batch, verify_quorum};
use blincs::{Randomness, SEED_LEN, SigningKey};
use std::hint::black_box;
use std::io::{self, Cursor};

struct Summary {
    calls: u64,
    wall_ns: u64,
    cycles: u64,
    instructions: u64,
    have_counts: bool,
    mhz: u64,
    e_pct: u64,
}

fn summarize(batches: &[clocks::Batch]) -> Summary {
    let mut calls = 0u64;
    let mut wall_ns = 0u64;
    let mut cycles = 0u64;
    let mut instructions = 0u64;
    let mut total_counts = clocks::Counts::default();
    let mut have_counts = false;
    for b in batches {
        calls += b.calls;
        wall_ns += b.wall_ns;
        if let Some(c) = b.counts {
            have_counts = true;
            cycles += c.p.cycles + c.e.cycles;
            instructions += c.p.instructions + c.e.instructions;
            total_counts = total_counts.plus(c);
        }
    }
    let mhz = if have_counts { total_counts.mhz() } else { 0 };
    let e_pct = if have_counts { total_counts.e_percent() } else { 0 };
    Summary { calls, wall_ns, cycles, instructions, have_counts, mhz, e_pct }
}

fn format_ns(ns: u64) -> String {
    if ns >= 1_000_000 {
        let hundredths = (ns + 5_000) / 10_000;
        format!("{}.{:02} ms", hundredths / 100, hundredths % 100)
    } else if ns >= 1_000 {
        let tenths = (ns + 50) / 100;
        format!("{}.{} us", tenths / 10, tenths % 10)
    } else {
        format!("{ns} ns")
    }
}

fn report(label: &str, batches: &[clocks::Batch], bytes_per_call: u64) {
    let s = summarize(batches);
    let ns_per_call = (s.wall_ns + s.calls / 2) / s.calls;
    let cyc_str = if s.have_counts {
        let cyc_per_call = (s.cycles + s.calls / 2) / s.calls;
        let ins_per_call = (s.instructions + s.calls / 2) / s.calls;
        let ipc_hundredths = (s.instructions * 100 + s.cycles / 2).checked_div(s.cycles).unwrap_or(0);
        format!(
            "{:>11} cyc  {:>11} ins  {}.{:02} IPC  {:>4} MHz ({}% E)",
            cyc_per_call,
            ins_per_call,
            ipc_hundredths / 100,
            ipc_hundredths % 100,
            s.mhz,
            s.e_pct
        )
    } else {
        "no cycle counts".to_owned()
    };
    let rate_str = if bytes_per_call > 0 {
        // MB/s = bytes * 1000 / ns  (decimal MB/s, integer)
        let mb_s = (bytes_per_call as u128 * s.calls as u128 * 1000 + (s.wall_ns as u128 / 2)) / s.wall_ns as u128;
        format!("  {:>5} MB/s", mb_s)
    } else {
        String::new()
    };
    println!("{label:<28} {:>10}  (n={:<5})  {cyc_str}{rate_str}", format_ns(ns_per_call), s.calls);
}

fn main() {
    println!("wall clock: {}", clocks::WALL_CLOCK);
    println!("counter overhead: {}", clocks::read_overhead());

    let dir = std::env::temp_dir().join(format!("blincs-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("blincs.salt");
    Randomness::create(&state).unwrap();
    let rng = Randomness::initialize(&state).unwrap();

    let seed = [0x42u8; SEED_LEN];
    let sk = SigningKey::from_seed(&seed);
    let vk = sk.verifying_key();
    let ctx = b"blincs-bench";

    // Warm up the CPU / SIMD unit.
    for _ in 0..4 {
        let s = sk.sign(&rng, ctx, b"warmup");
        vk.verify(ctx, b"warmup", s.as_bytes()).unwrap();
    }

    let b = clocks::measure(10, 100_000_000, || {
        black_box(SigningKey::from_seed(black_box(&seed)));
    });
    report("Volatile from_seed", &b, 0);

    for &(label, len) in &[
        ("32 B", 32usize),
        ("64 B", 64),
        ("1 KiB", 1024),
        ("64 KiB", 65536),
        ("1 MiB", 1024 * 1024),
    ] {
        let msg: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
        let sig = sk.sign(&rng, ctx, &msg);
        vk.verify(ctx, &msg, sig.as_bytes()).unwrap();

        let sign_batches = clocks::measure(10, 150_000_000, || {
            black_box(sk.sign(&rng, ctx, black_box(&msg)));
        });
        report(&format!("sign slice {label}"), &sign_batches, if len >= 65536 { len as u64 } else { 0 });

        let ver_batches = clocks::measure(12, 100_000_000, || {
            assert!(black_box(vk.verify(ctx, black_box(&msg), black_box(sig.as_bytes()))).is_ok());
        });
        report(&format!("verify slice {label}"), &ver_batches, if len >= 65536 { len as u64 } else { 0 });

        if len == 64 || len == 1024 * 1024 {
            let vr = clocks::measure(10, 100_000_000, || {
                let mut sink = vk.verifier(ctx, black_box(sig.as_bytes())).unwrap();
                io::copy(&mut Cursor::new(black_box(&msg)), &mut sink).unwrap();
                assert!(black_box(sink.verify()).is_ok());
            });
            report(&format!("verify stream {label}"), &vr, if len >= 65536 { len as u64 } else { 0 });
        }
    }

    // Weighted quorum (32 signers, descending weights, 32 B digest).
    let digest = [0xABu8; 32];
    let sig_digest = sk.sign(&rng, ctx, &digest);
    let keys: Vec<WeightedKey> = (0..32).map(|i| WeightedKey::new(vk, (32 - i) as u64 * 10)).collect();
    let subs: Vec<IndexedSignature<'_>> = (0..32).map(|i| IndexedSignature::new(i, sig_digest.as_bytes())).collect();
    let batch32: Vec<_> = (0..32).map(|_| (vk, sig_digest.as_bytes().as_slice())).collect();

    let qb = clocks::measure(10, 100_000_000, || {
        let out = verify_quorum(&keys, &subs, ctx, &digest, Threshold::StrictTwoThirds).unwrap();
        assert!(black_box(out.accepted));
    });
    report("quorum 32 signers (SC)", &qb, 0);

    let bb = clocks::measure(10, 100_000_000, || {
        assert!(black_box(verify_batch(&batch32, ctx, &digest)).is_ok());
    });
    report("batch verify 32 sigs", &bb, 0);

    let batch32_distinct_salts: Vec<_> = (0u8..32).map(|i| sk.sign_deterministic_kat(&[i.wrapping_mul(13).wrapping_add(7); 32], ctx, &digest)).collect();
    let batch32_same_key_refs: Vec<_> = batch32_distinct_salts.iter().map(|s| (vk, s.as_bytes().as_slice())).collect();
    let bbs = clocks::measure(10, 100_000_000, || {
        assert!(black_box(verify_batch(&batch32_same_key_refs, ctx, &digest)).is_ok());
    });
    report("batch verify 32 (same key, 32 salts)", &bbs, 0);

    let distinct_keys: Vec<_> = (0u8..8).map(|i| SigningKey::from_seed(&[i.wrapping_add(10); SEED_LEN])).collect();
    let distinct_sigs: Vec<_> = distinct_keys.iter().enumerate().map(|(i, k)| (k.verifying_key(), k.sign_deterministic_kat(&[i as u8 + 1; 32], ctx, &digest))).collect();
    let batch32_distinct_refs: Vec<_> = (0..32).map(|i| (distinct_sigs[i % 8].0, distinct_sigs[i % 8].1.as_bytes().as_slice())).collect();
    let bbd = clocks::measure(10, 100_000_000, || {
        assert!(black_box(verify_batch(&batch32_distinct_refs, ctx, &digest)).is_ok());
    });
    report("batch verify 32 (8 alternating keys)", &bbd, 0);

    let _ = std::fs::remove_dir_all(&dir);
}
