use blincs::quorum::{IndexedSignature, QuorumError, Threshold, WeightedKey, verify_batch, verify_quorum};
use blincs::{CompactSigningKey, InvalidCompactCache, Randomness, SignError, Signature, SigningKey, VOLATILE_SIG_LEN, VerifyError, VerifyingKey};
use std::num::NonZeroU128;
use std::time::{SystemTime, UNIX_EPOCH};

fn from_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

struct Kat {
    name: String,
    seed: [u8; 32],
    opt_rand: [u8; 32],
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
            seed: from_hex(&field("seed")).try_into().unwrap(),
            opt_rand: from_hex(&field("opt_rand")).try_into().unwrap(),
            ctx: from_hex(&field("ctx")),
            msg: from_hex(&field("msg")),
            vk: from_hex(&field("vk")).try_into().unwrap(),
            vk_b32: field("vk_b32"),
            sig: from_hex(&field("sig")),
        });
    }
    assert_eq!(out.len(), 6);
    out
}

#[test]
fn volatile_keygen_sign_and_verify_match_canonical_kats_byte_for_byte() {
    let kats = load_kats();
    for k in &kats {
        let vk = VerifyingKey::from_bytes(k.vk);
        assert_eq!(VerifyingKey::try_from(k.vk.as_slice()), Ok(vk));
        assert_eq!(vk.as_ref(), &k.vk);
        assert_eq!(k.vk_b32.parse::<VerifyingKey>().unwrap(), vk);
        // Unified verifier must accept ALL 6 canonical KATs (Volatile & Persistent shapes, H=8..=46).
        vk.verify(&k.ctx, &k.msg, &k.sig).unwrap_or_else(|e| panic!("KAT {} failed verify: {e}", k.name));

        // Canonical Volatile [10, 10, 14] signer must reproduce the canonical KAT bit-for-bit.
        if k.name == "volatile_10_10_14_canon" {
            let sk = SigningKey::from_seed(&k.seed);
            assert_eq!(sk.verifying_key(), vk, "VK mismatch on {}", k.name);
            assert_eq!(sk.verifying_key().to_string(), k.vk_b32, "Base32 mismatch on {}", k.name);

            let sig = sk.sign_deterministic_kat(&k.opt_rand, &k.ctx, &k.msg);
            assert_eq!(sig.as_bytes().len(), VOLATILE_SIG_LEN);
            assert_eq!(sig.as_ref(), sig.as_bytes().as_slice());
            assert_eq!(Signature::try_from(sig.as_bytes().as_slice()).unwrap(), sig);
            vk.verify(&k.ctx, &k.msg, sig.as_bytes()).unwrap();
            assert_eq!(sig.as_bytes().as_slice(), k.sig.as_slice(), "SIGNATURE BYTE-FOR-BYTE MISMATCH on {}!", k.name);
        } else {
            // Non-canonical shapes must be rejected by Signature::from_bytes (canonical [10, 10, 14] only).
            assert_eq!(Signature::from_bytes(&k.sig), Err(VerifyError::InvalidHeader));
        }
    }
}

#[test]
fn wots_mt_cns_unranking_matches_normative_spec_kat() {
    let d: [u8; 16] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let want: [u8; 64] = [
        1, 0, 0, 0, 1, 0, 2, 0, 3, 3, 1, 3, 3, 1, 1, 2, 1, 4, 4, 0, 3, 0, 2, 1, 0, 0, 1, 3, 2, 4, 1, 2, 0, 0, 0, 2, 1, 0, 2, 4, 1, 2, 0, 0, 4, 0, 0, 0, 4, 3,
        2, 1, 0, 3, 0, 0, 1, 2, 0, 3, 2, 2, 1, 0,
    ];
    assert_eq!(blincs_verify::__internal::wots_mt_unrank(&d), want);
}

#[test]
fn compact_signing_key_matches_host_signing_key_bit_for_bit_on_volatile_10_10_14() {
    let kats = load_kats();
    let kv = kats.iter().find(|k| k.name == "volatile_10_10_14_canon").unwrap();

    let host = SigningKey::from_seed(&kv.seed);
    let compact = CompactSigningKey::from_seed(&kv.seed);
    assert_eq!(compact.verifying_key(), host.verifying_key());
    assert_eq!(compact.verifying_key(), VerifyingKey::from_bytes(kv.vk));

    // Reconstruct from 4 KiB Flash cache (C1 + full 127-link upper-tree + sentinel verified) + Clone parity
    let cache = compact.cache_bytes();
    let restored = CompactSigningKey::from_seed_and_cache(&kv.seed, compact.verifying_key(), &cache).unwrap().clone();
    // Corrupting ANY slot (sentinel slot 0, root slot 1, intermediate internal nodes, or h=7 leaves)
    // must be rejected immediately at boot time!
    for slot in [0usize, 1, 2, 3, 17, 63, 127, 128, 200, 255] {
        let mut bad_cache = cache;
        bad_cache[slot * 16] ^= 0x01;
        assert_eq!(
            CompactSigningKey::from_seed_and_cache(&kv.seed, compact.verifying_key(), &bad_cache).err(),
            Some(InvalidCompactCache),
            "corrupted compact cache slot {slot} must fail from_seed_and_cache upfront"
        );
    }
    // Valid self-consistent cache paired with a mismatched VerifyingKey must fail the H_VK check.
    let mut wrong_vk_bytes = *compact.verifying_key().as_bytes();
    wrong_vk_bytes[0] ^= 0x01;
    assert_eq!(
        CompactSigningKey::from_seed_and_cache(&kv.seed, VerifyingKey::from_bytes(wrong_vk_bytes), &cache).err(),
        Some(InvalidCompactCache),
        "mismatched VerifyingKey must fail from_seed_and_cache"
    );

    let mut sig_compact = [0u8; VOLATILE_SIG_LEN];
    restored.sign_into(&kv.opt_rand, &kv.ctx, &kv.msg, &mut sig_compact);
    assert_eq!(&sig_compact[..], kv.sig.as_slice(), "CompactSigningKey must match canonical Volatile KAT bit-for-bit!");

    // Streaming sign_with_into must also match bit-for-bit!
    let mut sig_stream = [0u8; VOLATILE_SIG_LEN];
    restored
        .sign_with_into(
            &kv.opt_rand,
            &kv.ctx,
            |push| {
                for ch in kv.msg.chunks(7) {
                    push(ch);
                }
                Ok::<(), ()>(())
            },
            &mut sig_stream,
        )
        .unwrap();
    assert_eq!(sig_stream, sig_compact);
}

#[test]
fn host_randomness_sign_streaming_and_quorum_end_to_end() {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let path = std::env::temp_dir().join(format!("blincs-opt3-test-{}-{nonce}.salt", std::process::id()));
    Randomness::create(&path).unwrap();
    let rng = Randomness::initialize(&path).unwrap();
    let _ = std::fs::remove_file(&path);

    let signers: Vec<SigningKey> = (0..5).map(|_| SigningKey::generate(&rng)).collect();
    let ctx = b"multi-party-approval-v1";
    let msg = b"digest-0xdeadbeefcafebabe0123456789abcdef";

    // Signature::from_bytes rejects malformed wire bytes cleanly
    assert_eq!(Signature::from_bytes(&[0u8; 16]), Err(VerifyError::InvalidHeader));

    // Test streaming sign + stream change detection
    let mut pass = 0usize;
    let changed = signers[0].sign_with(&rng, ctx, |push| {
        pass += 1;
        if pass == 1 {
            push(b"first")
        } else {
            push(b"second")
        }
        Ok::<(), ()>(())
    });
    assert_eq!(changed, Err(SignError::StreamChanged));

    let sigs: Vec<_> = signers.iter().map(|s| s.sign(&rng, ctx, msg)).collect();
    // Verify individually & via verify_batch
    let batch: Vec<(VerifyingKey, &[u8])> = signers.iter().zip(sigs.iter()).map(|(s, g)| (s.verifying_key(), g.as_bytes().as_slice())).collect();
    assert_eq!(verify_batch(&batch, ctx, msg), Ok(()));

    // Verify weighted quorum with distinct real canonical signing keys across multiple Threshold variants!
    let keys = [
        WeightedKey::new(signers[0].verifying_key(), 40),
        WeightedKey::new(signers[1].verifying_key(), 30),
        WeightedKey::new(signers[2].verifying_key(), 10),
        WeightedKey::new(signers[3].verifying_key(), 10),
        WeightedKey::new(signers[4].verifying_key(), 10),
    ];
    let subs: Vec<IndexedSignature<'_>> = (0..5).map(|i| IndexedSignature::new(i, sigs[i].as_bytes())).collect();
    let out = verify_quorum(&keys, &subs, ctx, msg, Threshold::StrictTwoThirds).unwrap();
    assert!(out.accepted);
    assert_eq!(out.valid_weight, 70);
    assert_eq!(out.verified_valid, 2, "40 + 30 = 70 > 66.67 -> short-circuit after 2 distinct real keys!");
    assert_eq!(out.skipped_short_circuit, 3);

    let maj = verify_quorum(&keys, &subs, ctx, msg, Threshold::StrictMajority).unwrap();
    assert!(maj.accepted);
    assert_eq!(maj.valid_weight, 70);
    assert_eq!(maj.verified_valid, 2);

    let explicit = verify_quorum(&keys, &subs, ctx, msg, Threshold::AtLeast(NonZeroU128::new(40).unwrap())).unwrap();
    assert!(explicit.accepted);
    assert_eq!(explicit.valid_weight, 40);
    assert_eq!(explicit.verified_valid, 1, "top weight 40 alone meets AtLeast(40)!");
    assert_eq!(explicit.skipped_short_circuit, 4);

    // Caller configuration errors surface via QuorumError rather than rejected_prescreen.
    assert_eq!(verify_quorum(&keys, &subs, &[0u8; 256], msg, Threshold::StrictTwoThirds), Err(QuorumError::ContextTooLong));
    assert_eq!(verify_quorum(&keys, &subs, ctx, msg, Threshold::AtLeast(NonZeroU128::new(101).unwrap())), Err(QuorumError::UnreachableThreshold));

    // Tampered message rejected cleanly
    assert_eq!(signers[0].verifying_key().verify(ctx, b"wrong", sigs[0].as_bytes()), Err(VerifyError::InvalidSignature));
}

#[test]
fn randomness_state_file_security_guards_and_rotation() {
    use std::fs;
    use std::io::ErrorKind;
    use std::path::PathBuf;

    struct CleanupDir(PathBuf);
    impl Drop for CleanupDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir_path = std::env::temp_dir().join(format!("blincs-rand-guard-{}-{nonce}", std::process::id()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&dir_path).unwrap();
    }
    #[cfg(not(unix))]
    fs::create_dir(&dir_path).unwrap();
    let dir = CleanupDir(dir_path);

    // 1. Randomness::create writes an exact 32-byte private file and refuses to overwrite existing files.
    let salt = dir.0.join("blincs.salt");
    Randomness::create(&salt).unwrap();
    let initial = fs::read(&salt).unwrap();
    assert_eq!(initial.len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&salt).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let dup = Randomness::create(&salt).unwrap_err();
    assert_eq!(dup.kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&salt).unwrap(), initial, "failed create must not overwrite existing salt");

    // 2. Randomness::initialize rotates the 32-byte state file and preserves 0600 permissions.
    let _rng = Randomness::initialize(&salt).unwrap();
    let rotated = fs::read(&salt).unwrap();
    assert_eq!(rotated.len(), 32);
    assert_ne!(rotated, initial, "initialize must rotate persisted seed file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&salt).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // 3. Reject wrong-length state files (empty, truncated 31 B, and oversized 33 B).
    for (name, bytes) in [("empty.salt", vec![]), ("short.salt", vec![0x11u8; 31]), ("long.salt", vec![0x22u8; 33])] {
        let p = dir.0.join(name);
        fs::write(&p, &bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let msg = format!("state file {name} ({} B) must be rejected", bytes.len());
        let err = Randomness::initialize(&p).expect_err(&msg);
        assert_eq!(err.kind(), ErrorKind::InvalidData, "{msg}");
    }

    // 4. Reject a directory (non-regular file).
    let subdir = dir.0.join("dir.salt");
    fs::create_dir(&subdir).unwrap();
    let dir_err = Randomness::initialize(&subdir).unwrap_err();
    #[cfg(unix)]
    assert_eq!(dir_err.kind(), ErrorKind::InvalidInput);
    #[cfg(not(unix))]
    let _ = dir_err;

    // 5. Unix-specific file-security guards: O_NOFOLLOW symlinks, extra hard links, group/world perms, and FIFOs.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::process::Command;

        // Dangling symlink must fail Randomness::create without creating target.
        let dangling_target = dir.0.join("never-created.salt");
        let dangling_link = dir.0.join("dangling.salt");
        symlink(&dangling_target, &dangling_link).unwrap();
        assert_eq!(Randomness::create(&dangling_link).unwrap_err().kind(), ErrorKind::AlreadyExists);
        assert!(!dangling_target.exists(), "create must not follow dangling symlink");

        // Symlink to a valid 32-byte 0600 file must be rejected via O_NOFOLLOW without altering target.
        let link = dir.0.join("link.salt");
        symlink(&salt, &link).unwrap();
        let before_link_err = fs::read(&salt).unwrap();
        let link_err = Randomness::initialize(&link).expect_err("symlink must be rejected via O_NOFOLLOW");
        assert_eq!(link_err.kind(), ErrorKind::InvalidInput, "symlink must be rejected via O_NOFOLLOW");
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&salt).unwrap(), before_link_err);
        fs::remove_file(&link).unwrap();

        // Extra hard link (st_nlink == 2) must fail closed with PermissionDenied.
        let alias = dir.0.join("hardlink.salt");
        fs::hard_link(&salt, &alias).unwrap();
        let hl_err = Randomness::initialize(&salt).expect_err("extra hard link must be rejected");
        assert_eq!(hl_err.kind(), ErrorKind::PermissionDenied, "extra hard link must be rejected");
        fs::remove_file(&alias).unwrap();

        // Any group or world permission bit must fail closed with PermissionDenied.
        for bad_mode in [0o640u32, 0o604, 0o644, 0o620, 0o602, 0o610, 0o601] {
            fs::set_permissions(&salt, fs::Permissions::from_mode(bad_mode)).unwrap();
            let msg = format!("mode {bad_mode:04o} must be rejected");
            let mode_err = Randomness::initialize(&salt).expect_err(&msg);
            assert_eq!(mode_err.kind(), ErrorKind::PermissionDenied, "{msg}");
        }
        fs::set_permissions(&salt, fs::Permissions::from_mode(0o600)).unwrap();

        // Non-regular FIFO must be rejected with InvalidInput without blocking.
        let fifo = dir.0.join("pipe.salt");
        let status = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo available on Unix");
        assert!(status.success(), "mkfifo failed");
        let (tx, rx) = std::sync::mpsc::channel();
        let fifo_for_thread = fifo.clone();
        let reader = std::thread::spawn(move || {
            let _ = tx.send(Randomness::initialize(&fifo_for_thread).map_err(|e| e.kind()));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(res) => {
                reader.join().expect("FIFO reader thread panicked");
                assert_eq!(res.unwrap_err(), ErrorKind::InvalidInput);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("Randomness::initialize blocked on writer-less FIFO (O_NONBLOCK regression)");
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                panic!("FIFO reader thread exited without returning a result");
            }
        }
    }
}

#[test]
fn signature_feature_is_opt_in() {
    // Gate key for cargo causal, which runs default features and needs a red base in `api` mode; update it with the manifest.
    let manifest = include_str!("../Cargo.toml");
    assert!(manifest.lines().any(|line| line == r#"signature = ["dep:signature"]"#));
    assert!(manifest.lines().any(|line| line == r#"default = ["std"]"#));
    assert!(manifest.lines().any(|line| line == r#"std = ["blincs-verify/std"]"#));
}

#[cfg(feature = "signature")]
#[test]
fn signature_traits_verify_with_empty_context_and_encode() {
    use signature::SignatureEncoding;

    fn check_and_decode<V, S>(vk: &V, message: &[u8], sig: &S) -> Result<S, signature::Error>
    where
        V: signature::Verifier<S>,
        S: SignatureEncoding,
    {
        vk.verify(message, sig)?;
        S::try_from(sig.to_bytes().as_ref()).map_err(|_| signature::Error::new())
    }

    let kats = load_kats();
    let k = kats.iter().find(|k| k.name == "volatile_10_10_14_canon").unwrap();
    let sk = SigningKey::from_seed(&k.seed);
    let vk = sk.verifying_key();
    let sig = sk.sign_deterministic_kat(&k.opt_rand, b"", &k.msg);

    // Accept: the trait path equals the inherent path with the empty context.
    assert!(signature::Verifier::verify(&vk, &k.msg, &sig).is_ok(), "trait verify must accept an empty-context signature");
    assert_eq!(vk.verify(b"", &k.msg, sig.as_bytes()), Ok(()));

    // Reject one flipped byte.
    let mut flipped_bytes = *sig.as_bytes();
    flipped_bytes[VOLATILE_SIG_LEN - 1] ^= 0x01;
    let flipped = Signature::from_bytes(&flipped_bytes).unwrap();
    assert!(signature::Verifier::verify(&vk, &k.msg, &flipped).is_err(), "trait verify must reject one flipped byte");
    assert_eq!(vk.verify(b"", &k.msg, flipped.as_bytes()), Err(VerifyError::InvalidSignature));

    // Reject one changed message (one added byte).
    let mut longer_msg = k.msg.clone();
    longer_msg.push(0x00);
    assert!(signature::Verifier::verify(&vk, &longer_msg, &sig).is_err(), "trait verify must reject a changed message");
    assert_eq!(vk.verify(b"", &longer_msg, sig.as_bytes()), Err(VerifyError::InvalidSignature));

    // Reject a signature made with a context of 1 byte or more.
    assert!(!k.ctx.is_empty());
    let ctx_sig = Signature::from_bytes(&k.sig).unwrap();
    assert_eq!(vk.verify(&k.ctx, &k.msg, ctx_sig.as_bytes()), Ok(()));
    assert!(signature::Verifier::verify(&vk, &k.msg, &ctx_sig).is_err(), "trait verify must reject a signature made with a context");
    assert_eq!(vk.verify(b"", &k.msg, ctx_sig.as_bytes()), Err(VerifyError::InvalidSignature));
    assert_eq!(vk.verify(&k.ctx, &k.msg, sig.as_bytes()), Err(VerifyError::InvalidSignature));

    // Encoding: each byte view holds the same bytes.
    assert_eq!(sig.to_bytes().as_ref(), sig.as_bytes().as_slice());
    assert_eq!(Box::<[u8]>::from(sig.clone()).as_ref(), sig.as_bytes().as_slice());
    assert_eq!(sig.encoded_len(), sig.to_bytes().as_ref().len());
    assert_eq!(sig.encoded_len(), VOLATILE_SIG_LEN);

    // Length boundary of the decode path.
    assert!(Signature::try_from(&sig.as_bytes()[..VOLATILE_SIG_LEN - 1]).is_err());
    let mut one_more = sig.as_bytes().to_vec();
    one_more.push(0x00);
    assert!(Signature::try_from(one_more.as_slice()).is_err());

    // Generic path: verify, encode and decode through the trait bounds.
    assert_eq!(check_and_decode(&vk, &k.msg, &sig).unwrap(), sig);
}
