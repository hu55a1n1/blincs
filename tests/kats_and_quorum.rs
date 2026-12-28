use blincs_verify::__internal::{InvalidShape, Shape};
#[cfg(feature = "std")]
use blincs_verify::quorum::verify_quorum;
use blincs_verify::quorum::{IndexedSignature, QuorumError, Threshold, WeightedKey, verify_batch, verify_quorum_no_alloc};
use blincs_verify::{InvalidVerifyingKey, VerifyError, VerifyingKey};
use core::num::NonZeroU128;

fn from_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

struct Kat {
    name: String,
    shape4: [u8; 4],
    ctx: Vec<u8>,
    msg: Vec<u8>,
    vk: [u8; 24],
    vk_b32: String,
    sig: Vec<u8>,
}

fn load_kats() -> Vec<Kat> {
    let raw = include_str!("../test_vectors/blincs_opt3_designx_kat.json");
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if !t.starts_with('{') {
            continue;
        }
        let field = |k: &str| -> String {
            let pat = format!("\"{k}\":\"");
            let start = t.find(&pat).unwrap() + pat.len();
            let end = t[start..].find('"').unwrap() + start;
            t[start..end].to_string()
        };
        out.push(Kat {
            name: field("name"),
            shape4: from_hex(&field("shape4")).try_into().unwrap(),
            ctx: from_hex(&field("ctx")),
            msg: from_hex(&field("msg")),
            vk: from_hex(&field("vk")).try_into().unwrap(),
            vk_b32: field("vk_b32"),
            sig: from_hex(&field("sig")),
        });
    }
    assert_eq!(out.len(), 6, "expected all 6 Option 3 + Design X KATs");
    out
}

#[test]
fn verify_all_six_canonical_option3_designx_kats_slice_and_stream() {
    let kats = load_kats();
    for k in &kats {
        let shape = Shape::from_bytes(k.shape4).expect("valid KAT shape4");
        assert_eq!(k.sig.len(), shape.sig_len(), "sig_len mismatch for {}", k.name);
        let vk = VerifyingKey::from_bytes(k.vk);
        assert_eq!(vk.to_string(), k.vk_b32, "Base32 mismatch for {}", k.name);
        assert_eq!(VerifyingKey::from_base32(&k.vk_b32).unwrap(), vk);
        assert_eq!(k.vk_b32.parse::<VerifyingKey>().unwrap(), vk);

        // 1. Slice verification
        vk.verify(&k.ctx, &k.msg, &k.sig).unwrap_or_else(|e| panic!("KAT {} failed slice verify: {e}", k.name));

        // 2. Streaming verification across multiple chunk sizes (1 B, 7 B, 64 B)
        for chunk_sz in [1usize, 7, 64] {
            let mut verifier = vk.verifier(&k.ctx, &k.sig).unwrap();
            for chunk in k.msg.chunks(chunk_sz) {
                verifier.update(chunk);
            }
            verifier.verify().unwrap_or_else(|e| panic!("KAT {} failed streaming (chunk={chunk_sz}): {e}", k.name));
        }

        // 3. Bit-flip negative controls across header, FORS, WOTS, HT, VK, ctx, msg (slice + stream)
        for off in [0usize, 4, 40, shape.header_len(), shape.header_len() + 200, k.sig.len() - 1] {
            let mut bad = k.sig.clone();
            bad[off] ^= 0x01;
            assert!(vk.verify(&k.ctx, &k.msg, &bad).is_err(), "bit flip at {off} must fail ({})", k.name);
        }
        let mut bad_vk = k.vk;
        bad_vk[23] ^= 0x80;
        assert_eq!(VerifyingKey::from_bytes(bad_vk).verify(&k.ctx, &k.msg, &k.sig), Err(VerifyError::InvalidSignature));
        let mut bad_msg = k.msg.clone();
        bad_msg[0] ^= 0x01;
        assert_eq!(vk.verify(&k.ctx, &bad_msg, &k.sig), Err(VerifyError::InvalidSignature));
        let mut bad_stream = vk.verifier(&k.ctx, &k.sig).unwrap();
        bad_stream.update(&bad_msg);
        assert_eq!(bad_stream.verify(), Err(VerifyError::InvalidSignature));
        let mut bad_ctx = k.ctx.clone();
        bad_ctx.push(0x00);
        assert_eq!(vk.verify(&bad_ctx, &k.msg, &k.sig), Err(VerifyError::InvalidSignature));
    }
}

#[test]
fn shape4_and_header_upfront_negative_controls() {
    assert_eq!(Shape::from_bytes(0x0000_0000u32.to_le_bytes()), Err(InvalidShape::UnsupportedVersion(0)));
    assert_eq!(Shape::from_bytes(0x1000_0000u32.to_le_bytes()), Err(InvalidShape::UnsupportedVersion(2)));
    assert_eq!(Shape::new(&[4, 3], false), Err(InvalidShape::InvalidTotalHeight(7)));
    assert_eq!(Shape::new(&[20, 20, 7], false), Err(InvalidShape::InvalidTotalHeight(47)));
    assert_eq!(Shape::new(&[41], false), Err(InvalidShape::InvalidLayerHeight));
    assert_eq!(Shape::from_bytes(0x0c00_0d49u32.to_le_bytes()), Err(InvalidShape::InvalidEHiGeometry));
    assert_eq!(Shape::from_bytes(0x0c03_8a2au32.to_le_bytes()), Err(InvalidShape::InvalidEHiGeometry));
    assert!(VerifyingKey::from_base32("uohv3ofcqfx4iv6yytddnopk3xnsgi5b7v6pprb").is_err());
    assert!(VerifyingKey::from_base32("UOHV3OFCQFX4IV6YYTDDNOPK3XNSGI5B7V6PPRA").is_err());
    assert_eq!(VerifyingKey::try_from(&[0u8; 23][..]), Err(InvalidVerifyingKey));
    assert_eq!(VerifyingKey::try_from(&[0u8; 25][..]), Err(InvalidVerifyingKey));
    assert_eq!(core::mem::size_of::<WeightedKey>(), 32);
    let kats = load_kats();
    let k = &kats[5];
    let vk = VerifyingKey::from_bytes(k.vk);
    assert_eq!(vk.verify(&[0u8; 256], &k.msg, &k.sig), Err(VerifyError::ContextTooLong));
    let k40 = &kats[3];
    let mut bad_ehi = k40.sig.clone();
    bad_ehi[4..8].copy_from_slice(&512u32.to_le_bytes());
    assert_eq!(VerifyingKey::from_bytes(k40.vk).verify(&k40.ctx, &k40.msg, &bad_ehi), Err(VerifyError::InvalidHeader));
}

#[test]
fn quorum_thresholds_exact_u128_and_dual_short_circuit() {
    let nz = |v: u128| NonZeroU128::new(v).unwrap();
    // 1. Exact threshold boundary tests & full u128::MAX overflow immunity
    for t in [Threshold::StrictTwoThirds, Threshold::AtLeastTwoThirds, Threshold::StrictMajority, Threshold::AtLeast(nz(1))] {
        assert!(!t.meets(0, 0));
    }
    assert!(!Threshold::AtLeast(nz(11)).meets(10, 10), "impossible target > total fails closed");
    assert!(Threshold::AtLeast(nz(10)).meets(10, 10));
    assert!(!Threshold::AtLeast(nz(10)).meets(9, 10));
    assert!(!Threshold::StrictMajority.meets(5, 10));
    assert!(Threshold::StrictMajority.meets(6, 10));
    assert!(!Threshold::StrictMajority.meets(4, 9));
    assert!(Threshold::StrictMajority.meets(5, 9));

    assert!(!Threshold::StrictTwoThirds.meets(2, 3));
    assert!(Threshold::AtLeastTwoThirds.meets(2, 3));
    assert!(Threshold::StrictTwoThirds.meets(201, 300));
    assert!(!Threshold::StrictTwoThirds.meets(200, 300));
    assert!(Threshold::AtLeastTwoThirds.meets(200, 300));
    assert!(!Threshold::AtLeastTwoThirds.meets(199, 300));

    let w = u128::from(u64::MAX);
    assert!(!Threshold::StrictTwoThirds.meets(2 * w, 3 * w));
    assert!(Threshold::AtLeastTwoThirds.meets(2 * w, 3 * w));
    assert!(Threshold::StrictTwoThirds.meets(2 * w + 1, 3 * w));

    let q_max = u128::MAX / 3;
    assert!(!Threshold::AtLeastTwoThirds.meets(q_max + 1, u128::MAX));
    assert!(!Threshold::StrictTwoThirds.meets(q_max + 1, u128::MAX));
    assert!(Threshold::AtLeastTwoThirds.meets(2 * q_max, u128::MAX));
    assert!(!Threshold::StrictTwoThirds.meets(2 * q_max, u128::MAX));
    assert!(Threshold::StrictTwoThirds.meets(2 * q_max + 1, u128::MAX));
    assert!(Threshold::StrictTwoThirds.meets(u128::MAX, u128::MAX));
    assert!(Threshold::AtLeastTwoThirds.meets(u128::MAX, u128::MAX));
    assert!(Threshold::StrictMajority.meets(u128::MAX / 2 + 1, u128::MAX));
    assert!(!Threshold::StrictMajority.meets(u128::MAX / 2, u128::MAX));
    assert!(Threshold::AtLeast(nz(u128::MAX)).meets(u128::MAX, u128::MAX));

    let t_r2 = u128::MAX - 1;
    let q_r2 = t_r2 / 3;
    assert!(!Threshold::AtLeastTwoThirds.meets(2 * q_r2 + 1, t_r2));
    assert!(Threshold::AtLeastTwoThirds.meets(2 * q_r2 + 2, t_r2));
    assert!(Threshold::StrictTwoThirds.meets(2 * q_r2 + 2, t_r2));
    let t_r1 = u128::MAX - 2;
    let q_r1 = t_r1 / 3;
    assert!(!Threshold::AtLeastTwoThirds.meets(2 * q_r1, t_r1));
    assert!(Threshold::AtLeastTwoThirds.meets(2 * q_r1 + 1, t_r1));
    assert!(Threshold::StrictTwoThirds.meets(2 * q_r1 + 1, t_r1));

    assert_eq!(Shape::VOLATILE_10_10_14.height(3), 0);
    assert_eq!(Shape::VOLATILE_10_10_14.height(99), 0);

    // 2. Real signature quorum tests with dual-direction short-circuit proofs
    let kats = load_kats();
    let kv = &kats[5];
    let good_vk = VerifyingKey::from_bytes(kv.vk);
    let mut bad_sig = kv.sig.clone();
    bad_sig[100] ^= 0x01;

    let keys = [
        WeightedKey::new(good_vk, 50),
        WeightedKey::new(good_vk, 30),
        WeightedKey::new(good_vk, 5),
        WeightedKey::new(good_vk, 5),
        WeightedKey::new(good_vk, 5),
        WeightedKey::new(good_vk, 5),
    ];

    #[cfg(feature = "std")]
    {
        let subs_all_good: Vec<IndexedSignature<'_>> = (0..6).rev().map(|i| IndexedSignature::new(i, &kv.sig)).collect();
        let out = verify_quorum(&keys, &subs_all_good, &kv.ctx, &kv.msg, Threshold::StrictTwoThirds).unwrap();
        assert!(out.accepted);
        assert_eq!(out.valid_weight, 80);
        assert_eq!(out.verified_valid, 2, "must short-circuit accept after top 2 signers (50+30=80 > 66.67)");
        assert_eq!(out.skipped_short_circuit, 4);

        let subs_top_bad = [
            IndexedSignature::new(5, &kv.sig),
            IndexedSignature::new(4, &kv.sig),
            IndexedSignature::new(3, &kv.sig),
            IndexedSignature::new(2, &kv.sig),
            IndexedSignature::new(1, &kv.sig),
            IndexedSignature::new(0, &bad_sig),
        ];
        let out = verify_quorum(&keys, &subs_top_bad, &kv.ctx, &kv.msg, Threshold::StrictTwoThirds).unwrap();
        assert!(!out.accepted);
        assert_eq!(out.valid_weight, 0);
        assert_eq!(out.verified_invalid, 1, "must short-circuit reject after top signer (w=50) fails");
        assert_eq!(out.skipped_short_circuit, 5);

        let k_eq = [
            WeightedKey::new(good_vk, 25),
            WeightedKey::new(good_vk, 25),
            WeightedKey::new(good_vk, 20),
            WeightedKey::new(good_vk, 10),
            WeightedKey::new(good_vk, 10),
            WeightedKey::new(good_vk, 10),
        ];
        let subs_2bad = [
            IndexedSignature::new(0, &bad_sig),
            IndexedSignature::new(1, &bad_sig),
            IndexedSignature::new(2, &kv.sig),
            IndexedSignature::new(3, &kv.sig),
            IndexedSignature::new(4, &kv.sig),
            IndexedSignature::new(5, &kv.sig),
        ];
        let out2 = verify_quorum(&k_eq, &subs_2bad, &kv.ctx, &kv.msg, Threshold::StrictTwoThirds).unwrap();
        assert!(!out2.accepted);
        assert_eq!(out2.verified_invalid, 2);
        assert_eq!(out2.skipped_short_circuit, 4);

        // Duplicate signer attack & upfront pre-screen reject with ZERO hashes!
        let subs_dup =
            [IndexedSignature::new(0, &kv.sig), IndexedSignature::new(0, &kv.sig), IndexedSignature::new(99, &kv.sig), IndexedSignature::new(1, &[0u8; 10])];
        let out = verify_quorum(&keys, &subs_dup, &kv.ctx, &kv.msg, Threshold::StrictTwoThirds).unwrap();
        assert!(!out.accepted, "duplicate signer must be rejected upfront");
        assert_eq!(out.rejected_prescreen, 3, "duplicate signer must be rejected upfront");
        assert_eq!(out.verified_valid, 0, "remaining weight 50 <= 66.67 must short-circuit BEFORE hashing!");
        assert_eq!(out.skipped_short_circuit, 1);

        // Exhaustive brute-force oracle equivalence across all 2^6 = 64 valid/invalid bitmasks
        // across all 4 Threshold variants!
        for mask in 0u8..64u8 {
            let subs: Vec<IndexedSignature<'_>> = (0..6).map(|i| IndexedSignature::new(i, if ((mask >> i) & 1) != 0 { &kv.sig } else { &bad_sig })).collect();
            let oracle_valid: u128 = (0..6).filter(|&i| ((mask >> i) & 1) != 0).map(|i| u128::from(k_eq[i].weight)).sum();
            for threshold in [Threshold::StrictTwoThirds, Threshold::AtLeastTwoThirds, Threshold::StrictMajority, Threshold::AtLeast(nz(45))] {
                let want = threshold.meets(oracle_valid, 100);
                let got_std = verify_quorum(&k_eq, &subs, &kv.ctx, &kv.msg, threshold).unwrap();
                let mut seen6 = [false; 6];
                let got_na = verify_quorum_no_alloc(&k_eq, &subs, &kv.ctx, &kv.msg, threshold, &mut seen6).unwrap();
                assert_eq!(got_std.accepted, want, "std oracle mismatch mask={mask:#08b} threshold={threshold:?}");
                assert_eq!(got_na.accepted, want, "no_alloc oracle mismatch mask={mask:#08b} threshold={threshold:?}");
            }
        }
    }
    let _ = &keys;

    // Exact boundary: 200 / 300 across std & no_alloc
    let k3 = [WeightedKey::new(good_vk, 100), WeightedKey::new(good_vk, 100), WeightedKey::new(good_vk, 100)];
    let s2 = [IndexedSignature::new(0, &kv.sig), IndexedSignature::new(1, &kv.sig)];
    let mut seen = [false; 3];
    let no_alloc_strict = verify_quorum_no_alloc(&k3, &s2, &kv.ctx, &kv.msg, Threshold::StrictTwoThirds, &mut seen).unwrap();
    assert!(!no_alloc_strict.accepted);
    assert_eq!(no_alloc_strict.verified_valid, 0, "200/300 cannot meet StrictTwoThirds -> 0 hashes!");
    let no_alloc_atleast = verify_quorum_no_alloc(&k3, &s2, &kv.ctx, &kv.msg, Threshold::AtLeastTwoThirds, &mut seen).unwrap();
    assert!(no_alloc_atleast.accepted);
    assert_eq!(no_alloc_atleast.valid_weight, 200);
    assert_eq!(verify_quorum_no_alloc(&k3, &s2, &[0u8; 256], &kv.msg, Threshold::StrictTwoThirds, &mut seen), Err(QuorumError::ContextTooLong));
    assert_eq!(verify_quorum_no_alloc(&[], &[], &kv.ctx, &kv.msg, Threshold::StrictTwoThirds, &mut []), Err(QuorumError::UnreachableThreshold));
    #[cfg(feature = "std")]
    {
        assert!(!verify_quorum(&k3, &s2, &kv.ctx, &kv.msg, Threshold::StrictTwoThirds).unwrap().accepted);
        assert!(verify_quorum(&k3, &s2, &kv.ctx, &kv.msg, Threshold::AtLeastTwoThirds).unwrap().accepted);
        assert_eq!(verify_quorum(&k3, &s2, &[0u8; 256], &kv.msg, Threshold::StrictTwoThirds), Err(QuorumError::ContextTooLong));
        assert_eq!(verify_quorum(&[], &[], &kv.ctx, &kv.msg, Threshold::StrictTwoThirds), Err(QuorumError::UnreachableThreshold));
    }

    // Uniform first-encounter duplicate-signer semantics
    let dup_malformed_first = [IndexedSignature::new(0, &[0u8; 4]), IndexedSignature::new(0, &kv.sig), IndexedSignature::new(1, &kv.sig)];
    let mut seen3 = [false; 3];
    let out_na = verify_quorum_no_alloc(&k3, &dup_malformed_first, &kv.ctx, &kv.msg, Threshold::AtLeastTwoThirds, &mut seen3).unwrap();
    assert!(!out_na.accepted, "duplicate signer must be rejected upfront");
    assert_eq!(out_na.rejected_prescreen, 2, "duplicate signer must be rejected upfront");
    #[cfg(feature = "std")]
    {
        let out_std = verify_quorum(&k3, &dup_malformed_first, &kv.ctx, &kv.msg, Threshold::AtLeastTwoThirds).unwrap();
        assert!(!out_std.accepted, "duplicate signer must be rejected upfront");
        assert_eq!(out_std.rejected_prescreen, 2, "duplicate signer must be rejected upfront");
    }

    // verify_batch across 20 valid sigs + 1 tampered sig + malformed header beyond chunk 0 + overlong ctx
    let batch20: Vec<(VerifyingKey, &[u8])> = (0..20).map(|_| (good_vk, kv.sig.as_slice())).collect();
    assert_eq!(verify_batch(&batch20, &kv.ctx, &kv.msg), Ok(()));
    assert_eq!(verify_batch(&batch20, &[0u8; 256], &kv.msg), Err(VerifyError::ContextTooLong));
    let mut bad_batch = batch20.clone();
    bad_batch[17].1 = bad_sig.as_slice();
    assert_eq!(verify_batch(&bad_batch, &kv.ctx, &kv.msg), Err(VerifyError::InvalidSignature));
    let mut bad_hdr_tail = batch20;
    bad_hdr_tail[19].1 = &[0u8; 4];
    assert_eq!(verify_batch(&bad_hdr_tail, &kv.ctx, &kv.msg), Err(VerifyError::InvalidHeader));
    // Upfront header prescreen reports InvalidHeader for a trailing malformed header before earlier invalid signatures.
    assert_eq!(
        verify_batch(&[(good_vk, bad_sig.as_slice()), (good_vk, &[0u8; 4])], &kv.ctx, &kv.msg),
        Err(VerifyError::InvalidHeader),
        "verify_batch must report InvalidHeader before InvalidSignature"
    );
}

#[test]
fn blake3_0210_compressor_api_and_tamper_rejection() {
    use blake3_servil_core::throughput::Compressor;
    use blake3_servil_core::{Mode, initialize};
    initialize();
    let key = [0x42u8; 32];
    let comp = Compressor::new(Mode::Keyed(&key)).on_this_core();
    let got = blincs_verify::__internal::compress_at_16(&comp, b"blincs-0210", 7);
    let full = comp.compress_at(b"blincs-0210", 7);
    assert_eq!(got, full.as_bytes()[..16]);
    assert_ne!(got, blincs_verify::__internal::compress_at_16(&comp, b"blincs-0210", 8));
}

#[test]
fn verify_batch_distinct_salts_mixed_keys_long_messages_and_single_bit_tampers() {
    use blincs::SigningKey;

    let sk1 = SigningKey::from_seed(&[0x41u8; 32]);
    let sk2 = SigningKey::from_seed(&[0x42u8; 32]);
    let vk1 = sk1.verifying_key();
    let vk2 = sk2.verifying_key();
    let ctx = b"BLINCS-batch-test";

    for msg in [b"short-digest-32-bytes-0123456789".as_slice(), &[0x5Au8; 1024]] {
        // 33 distinct signatures from sk1 (unique randomizer R -> unique j, FORS, WOTS, HT paths),
        // covering CAP-1, CAP, CAP+1, 2*CAP, and 2*CAP+1 on both x86_64 (CAP=16) and aarch64 (CAP=4).
        let sigs1: Vec<_> = (0u8..33).map(|i| sk1.sign_deterministic_kat(&[i.wrapping_mul(17).wrapping_add(1); 32], ctx, msg)).collect();
        let sigs2: Vec<_> = (0u8..4).map(|i| sk2.sign_deterministic_kat(&[i.wrapping_mul(29).wrapping_add(3); 32], ctx, msg)).collect();

        for len in [0usize, 1, 2, 3, 4, 5, 8, 9, 15, 16, 17, 32, 33] {
            let items: Vec<_> = sigs1[..len].iter().map(|s| (vk1, s.as_bytes().as_slice())).collect();
            assert_eq!(verify_batch(&items, ctx, msg), Ok(()), "valid same-key batch len={len} msg_len={}", msg.len());
        }

        // Mixed runs combining batched same-key runs and isolated distinct-key items.
        let mixed = [
            (vk1, sigs1[0].as_bytes().as_slice()),
            (vk1, sigs1[1].as_bytes().as_slice()),
            (vk2, sigs2[0].as_bytes().as_slice()),
            (vk1, sigs1[2].as_bytes().as_slice()),
            (vk1, sigs1[3].as_bytes().as_slice()),
            (vk1, sigs1[4].as_bytes().as_slice()),
            (vk2, sigs2[1].as_bytes().as_slice()),
            (vk2, sigs2[2].as_bytes().as_slice()),
            (vk2, sigs2[3].as_bytes().as_slice()),
        ];
        assert_eq!(verify_batch(&mixed, ctx, msg), Ok(()), "mixed valid batch msg_len={}", msg.len());

        // Single-bit tamper in first, middle, and last slots of a 16-sig batched run
        // across header R, FORS, WOTS, and HT regions must be rejected.
        let base_items: Vec<_> = sigs1[..16].iter().map(|s| (vk1, s.as_bytes().as_slice())).collect();
        for bad_slot in [0usize, 3, 7, 15] {
            for flip_off in [40usize, 100, 2600, sigs1[bad_slot].as_bytes().len() - 1] {
                let mut tampered = sigs1[bad_slot].as_bytes().to_vec();
                tampered[flip_off] ^= 0x01;
                let mut items = base_items.clone();
                items[bad_slot] = (vk1, tampered.as_slice());
                assert_eq!(
                    verify_batch(&items, ctx, msg),
                    Err(VerifyError::InvalidSignature),
                    "batched same-key verify must reject single-bit tamper slot={bad_slot} off={flip_off}"
                );
            }
        }

        // Mismatched VK on one slot inside a same-P run must also fail cleanly.
        let mut wrong_vk = base_items;
        wrong_vk[15].0 = vk2;
        assert_eq!(verify_batch(&wrong_vk, ctx, msg), Err(VerifyError::InvalidSignature), "batched same-key verify must reject wrong vk in run");
    }
}
