use crate::coding::{parse_selector, wots_mt_unrank};
use crate::params::{
    N, SEED_LEN, SIGNATURE_LEN, TOP_CACHE_LEN, VERIFYING_KEY_LEN, WIRE_FORS_OFF, WIRE_L0_AUTH_OFF, WIRE_L0_WOTS_OFF, WIRE_L1_AUTH_OFF, WIRE_L1_WOTS_OFF,
    WIRE_L2_AUTH_OFF, WIRE_L2_WOTS_OFF, WIRE_SALT_OFF, WOTS_VERIFY_SUM, t_fors_leaf, t_fors_node, t_fors_prf, t_fors_quad, t_h_msg_fin, t_ht_node, t_k_msg,
    t_kdf_salt, t_sk_prf, t_wots_chain, t_wots_prf, t_wots_quad,
};
use crate::{CompactSigningKey, InvalidSignature, Randomness, SignError, Signature, SigningKey, TOP_CACHE_SLOTS, VerifyError, VerifyingKey};
use blake3_servil_core::convenience;
use std::sync::atomic::{AtomicUsize, Ordering};

fn hex_decode(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            let hi = (p[0] as char).to_digit(16).expect("hex");
            let lo = (p[1] as char).to_digit(16).expect("hex");
            u8::try_from((hi << 4) | lo).expect("u8")
        })
        .collect()
}

fn extract_json_strings<'a>(json: &'a str, key: &str) -> Vec<&'a str> {
    let needle = format!("\"{key}\": \"");
    let mut out = Vec::new();
    let mut rest = json;
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        let end = after.find('"').expect("closing quote");
        out.push(&after[..end]);
        rest = &after[end + 1..];
    }
    out
}

fn test_seed(tag: u8) -> [u8; SEED_LEN] {
    let mut s = [0u8; SEED_LEN];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(37).wrapping_add(u8::try_from(i).expect("i < 64"));
    }
    s
}

fn test_opt_rand(tag: u8) -> [u8; 32] {
    let mut r = [0u8; 32];
    for (i, b) in r.iter_mut().enumerate() {
        *b = tag.wrapping_mul(53).wrapping_add(u8::try_from(i).expect("i < 32"));
    }
    r
}

fn naive_comb_u64(n: u32, k: u32) -> u64 {
    if k > n {
        return 0;
    }
    let m = k.min(n - k);
    let mut res = 1u64;
    for i in 1..=m {
        res = (res * u64::from(n - m + i)) / u64::from(i);
    }
    res
}

fn naive_wots_mt_unrank(digest16: &[u8; N]) -> [u8; 64] {
    let lo = u64::from_le_bytes(digest16[..8].try_into().unwrap());
    let hi = u64::from_le_bytes(digest16[8..].try_into().unwrap());
    let ranks = [lo & ((1u64 << 57) - 1), ((lo >> 57) | (hi << 7)) & ((1u64 << 35) - 1), (hi >> 28) & ((1u64 << 24) - 1), (hi >> 52) & ((1u64 << 12) - 1)];
    let bkts = [23usize, 14, 12, 9];
    let mut avail: Vec<usize> = (0..64).collect();
    let mut digits = [4u8; 64];
    for d in 0..4 {
        let k = bkts[d];
        let mut r = ranks[d];
        let mut top = u32::try_from(avail.len() - 1).unwrap();
        let mut picked = vec![false; avail.len()];
        for j in (0..k).rev() {
            let m = u32::try_from(j + 1).unwrap();
            let mut x = top;
            let mut c = naive_comb_u64(x, m);
            while c > r {
                c = (c * u64::from(x - m)) / u64::from(x);
                x -= 1;
            }
            picked[usize::try_from(x).unwrap()] = true;
            r -= c;
            top = x.saturating_sub(1);
        }
        assert_eq!(r, 0);
        let mut next = Vec::with_capacity(avail.len() - k);
        for (i, &chain) in avail.iter().enumerate() {
            if picked[i] {
                digits[chain] = u8::try_from(d).unwrap();
            } else {
                next.push(chain);
            }
        }
        avail = next;
    }
    digits
}

#[test]
fn fast_wots_mt_unrank_matches_naive_and_kat_and_antichain() {
    let kat_dig = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let kat_want: [u8; 64] = [
        1, 0, 0, 0, 1, 0, 2, 0, 3, 3, 1, 3, 3, 1, 1, 2, 1, 4, 4, 0, 3, 0, 2, 1, 0, 0, 1, 3, 2, 4, 1, 2, 0, 0, 0, 2, 1, 0, 2, 4, 1, 2, 0, 0, 4, 0, 0, 0, 4, 3,
        2, 1, 0, 3, 0, 0, 1, 2, 0, 3, 2, 2, 1, 0,
    ];
    assert_eq!(wots_mt_unrank(&kat_dig), kat_want);
    assert_eq!(blincs_verify::__internal::wots_mt_unrank(&kat_dig), kat_want);

    let edges: [[u8; 16]; 4] = [[0u8; 16], [0xFFu8; 16], kat_dig, [0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80]];
    for d in edges {
        let naive = naive_wots_mt_unrank(&d);
        assert_eq!(wots_mt_unrank(&d), naive);
        assert_eq!(blincs_verify::__internal::wots_mt_unrank(&d), naive);
    }

    let mut prev: Option<([u8; 16], [u8; 64])> = None;
    for sample in 0u32..4096 {
        let mut d = [0u8; 16];
        for (i, b) in d.iter_mut().enumerate() {
            let v = sample.wrapping_mul(2654435761).wrapping_add(u32::try_from(i).unwrap() * 97);
            *b = u8::try_from((v >> 16) & 0xFF).unwrap();
        }
        let fast = wots_mt_unrank(&d);
        let table_free = blincs_verify::__internal::wots_mt_unrank(&d);
        assert_eq!(fast, naive_wots_mt_unrank(&d));
        assert_eq!(table_free, fast);
        let sum: u16 = fast.iter().map(|&x| u16::from(x)).sum();
        assert_eq!(sum, WOTS_VERIFY_SUM);
        let mut hist = [0usize; 5];
        for &x in &fast {
            hist[usize::from(x)] += 1;
        }
        assert_eq!(hist, [23, 14, 12, 9, 6]);
        if let Some((pd, pv)) = prev
            && pd != d
        {
            assert!(fast.iter().zip(pv.iter()).any(|(&a, &b)| a < b));
        }
        prev = Some((d, fast));
    }
}

#[test]
fn all_12_domains_stay_in_range_and_are_pairwise_disjoint() {
    let domains: [u64; 12] = [
        t_k_msg(),
        t_h_msg_fin(),
        t_kdf_salt(),
        t_fors_prf((1 << 30) - 1, 15, 1023),
        t_fors_leaf((1 << 30) - 1, 15, 2047),
        t_fors_node((1 << 30) - 1, 15, 11, 1023),
        t_fors_quad((1 << 30) - 1, 1, 0),
        t_wots_prf(2, (1 << 22) - 1, 16383, 31),
        t_wots_chain(2, (1 << 22) - 1, 16383, 63, 3),
        t_wots_quad(2, (1 << 22) - 1, 16383, 2, 0),
        t_ht_node(2, (1 << 22) - 1, 14, 8191),
        t_sk_prf(),
    ];
    for (i, &t) in domains.iter().enumerate() {
        assert!(((1u64 << 54)..(1u64 << 58)).contains(&t), "domain {i} counter {t:#x} out of range");
        assert_eq!((t >> 54) & 0xF, u64::try_from(i + 1).unwrap());
    }
    let sel = parse_selector(&[0xFFu8; 32]);
    assert_eq!(sel.j, (1u32 << 30) - 1);
    assert!(sel.fors_idx.iter().all(|&x| x == 2047));
}

#[test]
fn canonical_blincs_v2_kat_exact_byte_for_byte_match_and_87_negatives() {
    let kat = include_str!("../test_vectors/blincs_v2_kat.json");
    let kp_seed: [u8; SEED_LEN] = hex_decode(extract_json_strings(kat, "keypair_seed")[0]).try_into().unwrap();
    let want_pk: [u8; VERIFYING_KEY_LEN] = hex_decode(extract_json_strings(kat, "pk")[0]).try_into().unwrap();
    let want_sk_prf: [u8; 32] = hex_decode(extract_json_strings(kat, "sk_prf")[0]).try_into().unwrap();
    let msgs = extract_json_strings(kat, "msg_hex");
    let opts = extract_json_strings(kat, "opt_rand");
    let sigs = extract_json_strings(kat, "sig_hex");
    let sig_b3s = extract_json_strings(kat, "sig_blake3");
    assert_eq!(msgs.len(), 3);

    let host = SigningKey::from_seed(&kp_seed);
    assert_eq!(host.verifying_key().as_bytes(), &want_pk, "KeyGen PK mismatch vs blincs_v2_kat.json");
    assert_eq!(host.sk.sk_prf(), &want_sk_prf, "sk_prf mismatch vs blincs_v2_kat.json");

    let mut flash_cache = vec![[0u8; N]; TOP_CACHE_SLOTS];
    assert_eq!(TOP_CACHE_SLOTS * N, TOP_CACHE_LEN);
    let compact = CompactSigningKey::from_seed_with_cache_writer(&kp_seed, |slot, node| flash_cache[slot] = *node);
    assert_eq!(compact.verifying_key(), host.verifying_key());
    let compact_fast = CompactSigningKey::from_seed_and_root(&kp_seed, host.verifying_key().root());

    let verify_vk = blincs_verify::VerifyingKey::from_bytes(&want_pk);
    let neg_offsets: [usize; 22] = [0, 15, 31, 32, 47, 48, 223, 224, 1500, 3103, 3104, 4127, 4128, 4255, 4256, 5279, 5280, 5407, 5408, 6431, 6432, 6655];
    let mut neg_checked = 0usize;

    for i in 0..3 {
        let msg = hex_decode(msgs[i]);
        let opt: [u8; 32] = hex_decode(opts[i]).try_into().unwrap();
        let want_sig: [u8; SIGNATURE_LEN] = hex_decode(sigs[i]).try_into().unwrap();
        let want_b3: [u8; 32] = hex_decode(sig_b3s[i]).try_into().unwrap();

        let host_sig = host.sign_with_opt_rand(&opt, &msg);
        assert_eq!(host_sig.as_bytes(), &want_sig, "Host Sign mismatch on KAT vector {i}");
        assert_eq!(convenience::hash(host_sig.as_bytes()).as_bytes(), &want_b3);

        let mut compact_sig = [0u8; SIGNATURE_LEN];
        compact_fast.sign_into(&opt, &msg, |slot| flash_cache[slot], &mut compact_sig);
        assert_eq!(&compact_sig, &want_sig, "CompactSigningKey mismatch on KAT vector {i}");

        assert_eq!(host.verifying_key().verify(&msg, &host_sig), Ok(()));
        assert_eq!(verify_vk.verify(&msg, host_sig.as_bytes()), Ok(()));

        for &off in &neg_offsets {
            let mut bad = want_sig;
            bad[off] ^= 0x01;
            assert_eq!(host.verifying_key().verify_bytes(&msg, &bad), Err(InvalidSignature));
            neg_checked += 1;
        }
        let mut bad_pk = want_pk;
        bad_pk[0] ^= 0x01;
        assert_eq!(VerifyingKey::from_bytes(&bad_pk).verify(&msg, &host_sig), Err(InvalidSignature));
        neg_checked += 1;
        let mut bad_root = want_pk;
        bad_root[32] ^= 0x01;
        assert_eq!(VerifyingKey::from_bytes(&bad_root).verify(&msg, &host_sig), Err(InvalidSignature));
        neg_checked += 1;
        let bad_msg = if msg.is_empty() {
            vec![0u8]
        } else {
            let mut m = msg.clone();
            m[0] ^= 0x01;
            m
        };
        assert_eq!(host.verifying_key().verify(&bad_msg, &host_sig), Err(InvalidSignature));
        neg_checked += 1;
        let mut pk_plus = want_pk.to_vec();
        pk_plus.push(0);
        let mut sig_plus = want_sig.to_vec();
        sig_plus.push(0);
        assert!(<&[u8; VERIFYING_KEY_LEN]>::try_from(&want_pk[..VERIFYING_KEY_LEN - 1]).is_err());
        assert!(<&[u8; VERIFYING_KEY_LEN]>::try_from(pk_plus.as_slice()).is_err());
        assert!(<&[u8; SIGNATURE_LEN]>::try_from(&want_sig[..SIGNATURE_LEN - 1]).is_err());
        assert!(<&[u8; SIGNATURE_LEN]>::try_from(sig_plus.as_slice()).is_err());
        neg_checked += 4;
    }
    assert_eq!(neg_checked, 87);
}

#[test]
fn exhaustive_negative_tamper_and_cache_rules() {
    let seed = test_seed(7);
    let host = SigningKey::from_seed(&seed);
    let vk = host.verifying_key();
    let msg = b"BLINCS tamper and cache integrity payload";
    let opt = test_opt_rand(99);
    let sig = host.sign_with_opt_rand(&opt, msg);

    let offsets = [
        WIRE_SALT_OFF,
        WIRE_SALT_OFF + 31,
        WIRE_FORS_OFF,
        WIRE_FORS_OFF + 191,
        WIRE_L0_WOTS_OFF,
        WIRE_L0_AUTH_OFF,
        WIRE_L1_WOTS_OFF,
        WIRE_L1_AUTH_OFF,
        WIRE_L2_WOTS_OFF,
        WIRE_L2_AUTH_OFF,
        SIGNATURE_LEN - 1,
    ];
    for &off in &offsets {
        let mut bad = *sig.as_bytes();
        bad[off] ^= 0x80;
        assert_eq!(vk.verify(msg, &Signature::from_bytes(&bad)), Err(InvalidSignature));
    }

    // CompactSigningKey must reject corrupted Flash cache on C1 (slot 1), C2 (h = 7), and C3 (h = 10)
    // specifically at each rule before pre-release verify_core!
    let mut cache = vec![[0u8; N]; TOP_CACHE_SLOTS];
    let compact = CompactSigningKey::from_seed_with_cache_writer(&seed, |slot, node| cache[slot] = *node);
    let panic_msg = |res: Result<(), Box<dyn std::any::Any + Send>>| -> String {
        let err = res.expect_err("expected panic");
        err.downcast_ref::<&str>().map(|s| (*s).to_owned()).or_else(|| err.downcast_ref::<String>().cloned()).unwrap_or_default()
    };

    let mut c1_bad = cache.clone();
    c1_bad[1][0] ^= 1;
    let m1 = panic_msg(std::panic::catch_unwind(|| {
        let mut out = [0u8; SIGNATURE_LEN];
        compact.sign_into(&opt, msg, |s| c1_bad[s], &mut out);
    }));
    assert!(m1.contains("C1 root"), "unexpected C1 panic: {m1}");

    let mut c2_bad = cache.clone();
    for slot in c2_bad.iter_mut().take(256).skip(128) {
        slot[0] ^= 1;
    }
    let m2 = panic_msg(std::panic::catch_unwind(|| {
        let mut out = [0u8; SIGNATURE_LEN];
        compact.sign_into(&opt, msg, |s| c2_bad[s], &mut out);
    }));
    assert!(m2.contains("C2 subtree"), "unexpected C2 panic: {m2}");

    let mut c3_bad = cache.clone();
    for slot in c3_bad.iter_mut().take(32).skip(16) {
        slot[0] ^= 1;
    }
    let m3 = panic_msg(std::panic::catch_unwind(|| {
        let mut out = [0u8; SIGNATURE_LEN];
        compact.sign_into(&opt, msg, |s| c3_bad[s], &mut out);
    }));
    assert!(m3.contains("C3 path"), "unexpected C3 panic: {m3}");
}

#[test]
fn streaming_sign_with_and_verify_with_reject_mutation() {
    let dir = std::env::temp_dir().join(format!("blincs_stream_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let salt = dir.join("stream.salt");
    Randomness::create(&salt).unwrap();
    let rng = Randomness::initialize(&salt).unwrap();

    let seed = test_seed(3);
    let host = SigningKey::from_seed(&seed);
    let vk = host.verifying_key();
    let payload = vec![0x5Au8; 40_000];

    let sig = host
        .sign_with(&rng, |sink| {
            sink.update(&payload[..17_000]);
            sink.update(&payload[17_000..]);
            Ok::<(), &'static str>(())
        })
        .unwrap();
    assert_eq!(vk.verify(&payload, &sig), Ok(()));
    assert_eq!(
        vk.verify_with(&sig, |sink| {
            sink.update(&payload[..9_000]);
            sink.update(&payload[9_000..]);
            Ok::<(), &'static str>(())
        }),
        Ok(())
    );
    assert_eq!(
        vk.verify_with(&sig, |sink| {
            sink.update(&payload[..9_000]);
            sink.update(&[0x00]);
            Ok::<(), &'static str>(())
        }),
        Err(VerifyError::InvalidSignature)
    );

    // Mutating message on pass 2 must fail closed with StreamChanged on both SigningKey and CompactSigningKey.
    let pass = AtomicUsize::new(0);
    let err = host.sign_with(&rng, |sink| {
        let p = pass.fetch_add(1, Ordering::SeqCst);
        sink.update(if p == 0 { b"first pass" } else { b"mutated!!" });
        Ok::<(), &'static str>(())
    });
    assert!(matches!(err, Err(SignError::StreamChanged)));

    let mut flash = vec![[0u8; N]; TOP_CACHE_SLOTS];
    let compact = CompactSigningKey::from_seed_with_cache_writer(&seed, |s, n| flash[s] = *n);
    let pass2 = AtomicUsize::new(0);
    let mut out = [0u8; SIGNATURE_LEN];
    let err2 = compact.sign_with_into(
        &test_opt_rand(5),
        |sink| {
            let p = pass2.fetch_add(1, Ordering::SeqCst);
            sink.update(if p == 0 { b"pass one" } else { b"pass two" });
            Ok::<(), &'static str>(())
        },
        |s| flash[s],
        &mut out,
    );
    assert!(matches!(err2, Err(SignError::StreamChanged)));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn randomness_ratchet_and_sink_overflow_reject_fail_closed() {
    let dir = std::env::temp_dir().join(format!("blincs_rng_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let salt = dir.join("rng.salt");

    Randomness::create(&salt).unwrap();
    assert!(Randomness::create(&salt).is_err(), "create must not overwrite existing salt");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Reject symlinks, FIFOs (must NOT block!), and non-private permissions.
        let link = dir.join("link.salt");
        std::os::unix::fs::symlink(&salt, &link).unwrap();
        assert!(Randomness::initialize(&link).is_err(), "initialize must reject symlink");

        let fifo = dir.join("fifo.salt");
        let mkfifo_ok = std::process::Command::new("mkfifo").arg(&fifo).status().map(|s| s.success()).unwrap_or(false);
        assert!(mkfifo_ok, "mkfifo failed");
        assert_eq!(Randomness::initialize(&fifo).unwrap_err().kind(), std::io::ErrorKind::InvalidInput, "initialize must reject FIFO without blocking");

        let bad_perm = dir.join("world.salt");
        std::fs::copy(&salt, &bad_perm).unwrap();
        std::fs::set_permissions(&bad_perm, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Randomness::initialize(&bad_perm).is_err(), "initialize must reject 0644 permissions");

        // Reject extra hard links (st_nlink > 1) on Unix.
        let hard_src = dir.join("hard_src.salt");
        std::fs::copy(&salt, &hard_src).unwrap();
        std::fs::set_permissions(&hard_src, std::fs::Permissions::from_mode(0o600)).unwrap();
        let hard_alias = dir.join("hard_alias.salt");
        std::fs::hard_link(&hard_src, &hard_alias).unwrap();
        assert_eq!(
            Randomness::initialize(&hard_src).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied,
            "initialize must reject hard-linked state files"
        );
    }
    #[cfg(windows)]
    {
        assert!(Randomness::initialize(&dir).is_err(), "initialize must reject a directory");
    }
    assert!(crate::randomness::windows_file_attrs_reject_reparse(0x0000_0020).is_ok());
    assert_eq!(
        crate::randomness::windows_file_attrs_reject_reparse(0x0000_0400).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput,
        "Windows reparse point attribute must be rejected fail-closed"
    );

    let rng = Randomness::initialize(&salt).unwrap();
    let k0 = rng.run_key_snapshot();
    let a = rng.draw_with_os(Ok([0x11u8; 32]));
    let k1 = rng.run_key_snapshot();
    let b = rng.draw_with_os(Ok([0x11u8; 32]));
    assert_ne!(k0, k1, "fast-key-erasure ratchet must rotate run_key");
    assert_ne!(a, b, "ratcheting must produce distinct outputs even on repeated OS bytes");

    let kg = Randomness::from_keys_at([1u8; 32], [2u8; 32], 0);
    let kg_a = kg.draw_for_keygen_64_with_os([3u8; 32], [4u8; 32]);
    let kg_b = kg.draw_for_keygen_64_with_os([3u8; 32], [4u8; 32]);
    assert_ne!(kg_a, kg_b);

    // Deterministic ratchet regression vectors (locks exact input framing & output slices for both 32 B and 64 B draws).
    let det = Randomness::from_keys_at([0x10u8; 32], [0x20u8; 32], 7);
    let mut in32 = [0u8; 40];
    in32[..32].copy_from_slice(&[0x33u8; 32]);
    in32[32..40].copy_from_slice(&7u64.to_le_bytes());
    let mut want_xof32 = [0u8; 64];
    convenience::hash_xof(blake3_servil_core::Mode::Keyed(&[0x10u8; 32]), &in32).fill(&mut want_xof32);
    assert_eq!(det.draw_with_os(Ok([0x33u8; 32])), want_xof32[32..64]);
    assert_eq!(det.run_key_snapshot(), want_xof32[..32]);

    let mut in64 = [0u8; 72];
    in64[..32].copy_from_slice(&[0x44u8; 32]);
    in64[32..64].copy_from_slice(&[0x55u8; 32]);
    in64[64..72].copy_from_slice(&8u64.to_le_bytes());
    let mut want_xof64 = [0u8; 96];
    convenience::hash_xof(blake3_servil_core::Mode::Keyed(&[0x20u8; 32]), &in64).fill(&mut want_xof64);
    assert_eq!(det.draw_for_keygen_64_with_os([0x44u8; 32], [0x55u8; 32]), want_xof64[32..96]);
    // Subsequent 64 B keygen draw must ratchet under the updated keygen_key (`want_xof64[..32]`) at counter 9.
    let mut in64_next = [0u8; 72];
    in64_next[..32].copy_from_slice(&[0x44u8; 32]);
    in64_next[32..64].copy_from_slice(&[0x55u8; 32]);
    in64_next[64..72].copy_from_slice(&9u64.to_le_bytes());
    let mut want_xof64_next = [0u8; 96];
    let updated_keygen_key: [u8; 32] = want_xof64[..32].try_into().unwrap();
    convenience::hash_xof(blake3_servil_core::Mode::Keyed(&updated_keygen_key), &in64_next).fill(&mut want_xof64_next);
    assert_eq!(det.draw_for_keygen_64_with_os([0x44u8; 32], [0x55u8; 32]), want_xof64_next[32..96]);

    // Randomness::mix_entropy must deterministically and message-dependently advance both keys.
    let mix_a = Randomness::from_keys_at([0x71u8; 32], [0x82u8; 32], 3);
    let mix_a_dup = Randomness::from_keys_at([0x71u8; 32], [0x82u8; 32], 3);
    let mix_b = Randomness::from_keys_at([0x71u8; 32], [0x82u8; 32], 3);
    mix_a.mix_entropy(&[0x99u8; 32]);
    mix_a_dup.mix_entropy(&[0x99u8; 32]);
    mix_b.mix_entropy(&[0x98u8; 32]);
    assert_eq!(mix_a.run_key_snapshot(), mix_a_dup.run_key_snapshot());
    assert_eq!(mix_a.keygen_key_snapshot(), mix_a_dup.keygen_key_snapshot());
    assert_ne!(mix_a.run_key_snapshot(), mix_b.run_key_snapshot(), "different extra input must diverge run_key at same counter");
    assert_ne!(mix_a.keygen_key_snapshot(), mix_b.keygen_key_snapshot(), "different extra input must diverge keygen_key at same counter");

    // Verify both SigningKey::sign and SigningKey::sign_with mix D_msg into keygen_key (and failed stream does not).
    let host = SigningKey::from_seed(&test_seed(11));
    let vk = host.verifying_key();
    let kg0 = rng.keygen_key_snapshot();
    let _ = host.sign(&rng, b"mix-slice");
    let kg1 = rng.keygen_key_snapshot();
    assert_ne!(kg0, kg1, "SigningKey::sign must mix D_msg into keygen_key");
    let _ = host
        .sign_with(&rng, |s| {
            s.update(b"mix-stream");
            Ok::<(), ()>(())
        })
        .unwrap();
    let kg2 = rng.keygen_key_snapshot();
    assert_ne!(kg1, kg2, "SigningKey::sign_with must mix D_msg into keygen_key");
    let err_stream = host.sign_with(&rng, |_| Err::<(), &'static str>("io-fail"));
    assert_eq!(err_stream, Err(SignError::Producer("io-fail")));
    assert_eq!(rng.keygen_key_snapshot(), kg2, "failed sign_with must not mix into keygen_key");

    // Short-message hash_message_slice boundary parity across 0..=65 B (catches <=64 B fast-path drift).
    let hk = [0x5Au8; 32];
    for len in 0..=65usize {
        let msg: Vec<u8> = (0..len).map(|i| u8::try_from((i * 37 + 13) & 0xFF).unwrap()).collect();
        let got = crate::content::hash_message_slice(&hk, &msg);
        let want = *convenience::hash_with(blake3_servil_core::Mode::Keyed(&hk), &msg).as_bytes();
        assert_eq!(got, want, "hash_message_slice diverged at len={len}");
    }

    // CompactSigningKey::from_seed_and_root derives P from seed directly and supports redacted Debug.
    let ok_compact = CompactSigningKey::from_seed_and_root(&test_seed(11), vk.root());
    assert_eq!(ok_compact.verifying_key(), vk);
    assert_eq!(ok_compact.verifying_key().root(), &vk.as_bytes()[32..48]);
    assert_eq!(format!("{ok_compact:?}"), format!("CompactSigningKey {{ verifying_key: {vk:?}, .. }}"));

    let _ = std::fs::remove_dir_all(&dir);
}

fn panic_msg(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        String::new()
    }
}

#[test]
fn fail_stop_wipes_caller_out_buffer_on_verify_core_and_cache_mismatch() {
    let seed = test_seed(13);
    let mut cache = vec![[0u8; N]; TOP_CACHE_SLOTS];
    let compact = CompactSigningKey::from_seed_with_cache_writer(&seed, |slot, node| cache[slot] = *node);
    let vk = compact.verifying_key();
    let opt = test_opt_rand(77);

    // 1. Pre-release verify_core mismatch must panic with exact diagnostic and wipe `out`.
    let mut out = [0xAAu8; SIGNATURE_LEN];
    let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::finalize_signature(&vk, &[0u8; 32], &mut out, |buf| buf.fill(0xCC));
    }))
    .unwrap_err();
    assert_eq!(panic_msg(&err), "BLINCS pre-release self-verify failed");
    assert_eq!(out, [0u8; SIGNATURE_LEN]);

    // 2. C1 (slot 1 root mismatch) must panic with C1 diagnostic and wipe `out`.
    let mut bad_root = *vk.root();
    bad_root[0] ^= 0xFF;
    let bad_compact = CompactSigningKey::from_seed_and_root(&seed, &bad_root);
    let mut out_c1 = [0xBBu8; SIGNATURE_LEN];
    let err_c1 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        bad_compact.sign_into(&opt, b"msg", |slot| cache[slot], &mut out_c1);
    }))
    .unwrap_err();
    assert_eq!(panic_msg(&err_c1), "CompactSigningKey L2 cache C1 root mismatch");
    assert_eq!(out_c1, [0u8; SIGNATURE_LEN]);

    // 3. C2 (corrupted h=7 subtree root) must panic with C2 diagnostic and wipe `out`.
    let mut cache_c2 = cache.clone();
    for slot in cache_c2.iter_mut().take(256).skip(128) {
        slot[0] ^= 0xFF;
    }
    let mut out_c2 = [0xDDu8; SIGNATURE_LEN];
    let err_c2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        compact.sign_into(&opt, b"msg", |slot| cache_c2[slot], &mut out_c2);
    }))
    .unwrap_err();
    assert_eq!(panic_msg(&err_c2), "CompactSigningKey L2 cache C2 subtree mismatch at h=7");
    assert_eq!(out_c2, [0u8; SIGNATURE_LEN]);

    // 4. C3 (corrupted upper sibling at h=10, leaving slot 1 and h=7 intact) must panic with C3 diagnostic and wipe `out`.
    let mut cache_c3 = cache;
    for slot in cache_c3.iter_mut().take(32).skip(16) {
        slot[0] ^= 0xFF;
    }
    let mut out_c3 = [0xEEu8; SIGNATURE_LEN];
    let err_c3 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        compact.sign_into(&opt, b"msg", |slot| cache_c3[slot], &mut out_c3);
    }))
    .unwrap_err();
    assert_eq!(panic_msg(&err_c3), "CompactSigningKey L2 cache C3 path integrity mismatch");
    assert_eq!(out_c3, [0u8; SIGNATURE_LEN]);
}

#[cfg(feature = "glitch-hardening")]
#[test]
fn glitch_hardening_catches_single_pass_fault_and_wipes_out() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    let host = SigningKey::from_seed(&test_seed(12));
    let mut out = [0xEEu8; SIGNATURE_LEN];
    let pass = AtomicUsize::new(0);
    let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::finalize_signature(&host.verifying_key(), &[0u8; 32], &mut out, |buf| {
            buf.fill(0xAA);
            if pass.fetch_add(1, Ordering::Relaxed) == 1 {
                buf[SIGNATURE_LEN - 1] ^= 0x01;
            }
        });
    }))
    .unwrap_err();
    assert_eq!(pass.load(Ordering::Relaxed), 2, "must execute exactly two passes");
    assert_eq!(panic_msg(&err), "BLINCS glitch-hardening: two signing passes disagreed");
    assert_eq!(out, [0u8; SIGNATURE_LEN], "glitch-hardening mismatch must wipe `out` before panicking");
}

#[cfg(feature = "glitch-hardening")]
#[test]
#[should_panic(expected = "two signing passes disagreed")]
fn glitch_hardening_catches_skipped_second_pass() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    let host = SigningKey::from_seed(&test_seed(12));
    let mut out = [0u8; SIGNATURE_LEN];
    let pass = AtomicUsize::new(0);
    crate::finalize_signature(&host.verifying_key(), &[0u8; 32], &mut out, |buf| {
        if pass.fetch_add(1, Ordering::Relaxed) == 0 {
            buf.fill(0xAA);
        }
        // Simulated fault: pass 2 is skipped completely; zeroing `out` between passes must catch it.
    });
}

#[cfg(feature = "signature")]
mod signature_traits {
    use super::{extract_json_strings, hex_decode};
    use crate::{SEED_LEN, SIGNATURE_LEN, Signature, SigningKey};
    use core::convert::Infallible;
    use signature::rand_core::{TryCryptoRng, TryRng};
    use signature::{RandomizedSigner, SignatureEncoding, Verifier};

    /// Returns `bytes` for exactly one 32-byte `try_fill_bytes` call and panics on each other RNG call.
    struct FixedRng {
        bytes: [u8; 32],
        calls: usize,
    }

    impl TryRng for FixedRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            panic!("the trait path must draw with try_fill_bytes only");
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            panic!("the trait path must draw with try_fill_bytes only");
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            assert_eq!(dst.len(), 32, "the trait path must draw exactly 32 bytes");
            assert_eq!(self.calls, 0, "the trait path must draw exactly one time");
            dst.copy_from_slice(&self.bytes);
            self.calls += 1;
            Ok(())
        }
    }

    impl TryCryptoRng for FixedRng {}

    /// Writes `partial` bytes of `0xA5`, then returns an error.
    struct FailingRng {
        partial: usize,
        calls: usize,
    }

    impl TryRng for FailingRng {
        type Error = core::fmt::Error;

        fn try_next_u32(&mut self) -> Result<u32, core::fmt::Error> {
            panic!("the trait path must draw with try_fill_bytes only");
        }

        fn try_next_u64(&mut self) -> Result<u64, core::fmt::Error> {
            panic!("the trait path must draw with try_fill_bytes only");
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), core::fmt::Error> {
            dst[..self.partial].fill(0xA5);
            self.calls += 1;
            Err(core::fmt::Error)
        }
    }

    impl TryCryptoRng for FailingRng {}

    #[test]
    fn signature_traits_match_kat_with_one_32_byte_draw() {
        let kat = include_str!("../test_vectors/blincs_v2_kat.json");
        let kp_seed: [u8; SEED_LEN] = hex_decode(extract_json_strings(kat, "keypair_seed")[0]).try_into().unwrap();
        let msgs = extract_json_strings(kat, "msg_hex");
        let opts = extract_json_strings(kat, "opt_rand");
        let sigs = extract_json_strings(kat, "sig_hex");
        assert_eq!(msgs.len(), 3);

        let key = SigningKey::from_seed(&kp_seed);
        let vk = key.verifying_key();

        for i in 0..3 {
            let msg = hex_decode(msgs[i]);
            let opt: [u8; 32] = hex_decode(opts[i]).try_into().unwrap();
            let want_sig: [u8; SIGNATURE_LEN] = hex_decode(sigs[i]).try_into().unwrap();

            let mut rng = FixedRng { bytes: opt, calls: 0 };
            let signature: Signature = key.sign_with_rng(&mut rng, &msg);
            assert_eq!(signature.as_bytes(), &want_sig, "RandomizedSigner mismatch on KAT vector {i}");
            assert_eq!(rng.calls, 1, "RandomizedSigner must make exactly one try_fill_bytes call on KAT vector {i}");

            if i != 0 {
                continue;
            }

            assert!(Verifier::verify(&vk, &msg, &signature).is_ok());
            let mut bad_sig = want_sig;
            bad_sig[SIGNATURE_LEN - 1] ^= 0x01;
            assert!(Verifier::verify(&vk, &msg, &Signature::from_bytes(&bad_sig)).is_err(), "Verifier must reject one flipped byte");
            let mut bad_msg = msg.clone();
            bad_msg.push(0);
            assert!(Verifier::verify(&vk, &bad_msg, &signature).is_err(), "Verifier must reject one changed message");

            assert_eq!(signature.to_bytes(), want_sig);
            assert_eq!(<[u8; SIGNATURE_LEN]>::from(signature.clone()), signature.to_bytes());
            assert_eq!(signature.encoded_len(), SIGNATURE_LEN);

            let mut long = want_sig.to_vec();
            long.push(0);
            assert!(Signature::try_from(&want_sig[..SIGNATURE_LEN - 1]).is_err());
            assert!(Signature::try_from(long.as_slice()).is_err());
            assert_eq!(Signature::try_from(&want_sig[..]).expect("6,656 bytes").as_bytes(), &want_sig);
        }
    }

    #[test]
    fn signature_traits_rng_error_gives_err() {
        let kat = include_str!("../test_vectors/blincs_v2_kat.json");
        let kp_seed: [u8; SEED_LEN] = hex_decode(extract_json_strings(kat, "keypair_seed")[0]).try_into().unwrap();
        // Trap key: `vk` holds a wrong root, so each signing run panics on Cache Rule C1.
        let mut key = SigningKey::from_seed(&kp_seed);
        let mut bad_root = *key.vk.root();
        bad_root[0] ^= 0xFF;
        key.vk = crate::VerifyingKey::from_parts(kp_seed[32..].try_into().unwrap(), bad_root);

        let armed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Signature = key.sign_with_rng(&mut FixedRng { bytes: [0u8; 32], calls: 0 }, b"message");
        }));
        assert!(armed.is_err(), "the trap key must panic when the trait path signs");

        for partial in [0, 16] {
            let mut rng = FailingRng { partial, calls: 0 };
            let result: Result<Signature, signature::Error> = key.try_sign_with_rng(&mut rng, b"message");
            assert!(result.is_err(), "an RNG error after {partial} filled bytes must give Err before any signing run");
            assert_eq!(rng.calls, 1, "an RNG error must give zero retries");
        }
    }
}

#[cfg(not(target_arch = "arm"))]
#[test]
fn wots_mt_unrank_active_matches_wots_mt_unrank_exhaustive() {
    let mut st = 0x1234_5678_9abc_def0u64;
    for case in 0..5_000usize {
        let mut dig = [0u8; N];
        if case == 0 {
            dig = [0x00; N];
        } else if case == 1 {
            dig = [0xFF; N];
        } else if case == 2 {
            // Maximum front-loaded !pm0 boundary (r0 = C(63,23) + C(62,22) + ... + C(41,1) sets
            // pm0 bits 41..=63 so all 41 active bits fall in bytes 0..=5 -> n1 == 41 before k = 6).
            let mut r0_max_hi = 0u64;
            for j in 0..23u32 {
                // C(63 - j, 23 - j)
                let (n, k) = (63 - j, 23 - j);
                let m = k.min(n - k);
                let mut c = 1u64;
                for i in 1..=m {
                    c = c * u64::from(n - m + i) / u64::from(i);
                }
                r0_max_hi += c;
            }
            // Note: r0 is masked to 57 bits; even if r0_max_hi >= 2^57, test the highest 57-bit rank
            // whose top 22 bits of pm0 are 1 (bytes 0..=5 carry 41 active bits when bit 41 is cleared).
            let lo = r0_max_hi & ((1u64 << 57) - 1);
            dig[..8].copy_from_slice(&lo.to_le_bytes());
        } else {
            for w in dig.as_chunks_mut::<8>().0 {
                st = st.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                w.copy_from_slice(&st.to_le_bytes());
            }
        }
        let v = blincs_verify::__internal::wots_mt_unrank(&dig);
        assert_eq!(wots_mt_unrank(&dig), v);
        let active = crate::coding::wots_mt_unrank_active(&dig);
        let mut expected = [0u8; 41];
        let mut pos = 0usize;
        for target_v in [4u8, 3, 2, 1] {
            for (c, &vc) in v.iter().enumerate() {
                if vc == target_v {
                    expected[pos] = u8::try_from(c).expect("c < 64");
                    pos += 1;
                }
            }
        }
        assert_eq!(pos, 41);
        assert_eq!(active, expected, "wots_mt_unrank_active diverged at case {case}");
    }
}
