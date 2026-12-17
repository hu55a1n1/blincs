use blincs::{InvalidSignature, Randomness, SEED_LEN, SIGNATURE_LEN, SUITE_NAME, SigningKey, StreamVerifyError, VERIFYING_KEY_LEN};
use std::io;

#[test]
fn invalid_signature_has_one_diagnostic_across_verifiers() {
    for message in [
        InvalidSignature.to_string(),
        blincs::VerifyError::<io::Error>::InvalidSignature.to_string(),
        blincs_verify::InvalidSignature.to_string(),
        blincs_verify::StreamVerifyError::<io::Error>::InvalidSignature.to_string(),
    ] {
        assert_eq!(message, "invalid BLINCS signature");
    }
}

#[test]
fn public_api_roundtrip_and_cross_crate_verify() {
    assert_eq!(SEED_LEN, 64);
    assert_eq!(VERIFYING_KEY_LEN, 48);
    assert_eq!(SIGNATURE_LEN, 6_656);
    assert_eq!(SUITE_NAME, "SLINCS-128[BLAKE3]");

    let dir = std::env::temp_dir().join(format!("blincs_int_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let salt = dir.join("rng.salt");
    let _ = std::fs::remove_file(&salt);
    Randomness::create(&salt).unwrap();
    let rng = Randomness::initialize(&salt).unwrap();

    let sk = SigningKey::generate(&rng);
    let vk = sk.verifying_key();
    let reloaded = SigningKey::from_seed(sk.seed());
    assert_eq!(reloaded.verifying_key(), vk);

    let msg = b"integration test message for BLINCS (SLINCS-128[BLAKE3])";
    let sig = reloaded.sign(&rng, msg);
    assert_eq!(vk.verify(msg, &sig), Ok(()));
    assert_eq!(vk.verify(b"different", &sig), Err(InvalidSignature));

    // Symmetric verify_streaming on blincs::VerifyingKey with distinct Reader vs Message error types.
    let mut pos = 0usize;
    let raw = sig.as_bytes();
    assert_eq!(
        vk.verify_streaming(
            |dst| {
                dst.copy_from_slice(&raw[pos..pos + dst.len()]);
                pos += dst.len();
                Ok::<(), &'static str>(())
            },
            |sink| {
                sink.update(msg);
                Ok::<(), u32>(())
            },
        ),
        Ok(())
    );
    assert_eq!(pos, SIGNATURE_LEN);
    // Reader failure on salt must not invoke feed_message.
    let mut msg_called = false;
    assert_eq!(
        vk.verify_streaming(
            |_| Err("reader-boom"),
            |_| {
                msg_called = true;
                Ok::<(), u32>(())
            },
        ),
        Err(StreamVerifyError::Reader("reader-boom"))
    );
    assert!(!msg_called);
    // Message failure consumes exactly the 32-byte salt.
    let mut pos2 = 0usize;
    assert_eq!(
        vk.verify_streaming(
            |dst| {
                dst.copy_from_slice(&raw[pos2..pos2 + dst.len()]);
                pos2 += dst.len();
                Ok::<(), &'static str>(())
            },
            |_| Err(42u32),
        ),
        Err(StreamVerifyError::Message(42))
    );
    assert_eq!(pos2, 32);
    // Mid-signature reader failure after message callback returns Reader(R).
    let mut pos3 = 0usize;
    assert_eq!(
        vk.verify_streaming(
            |dst| {
                if pos3 >= 32 {
                    return Err("mid-sig-eof");
                }
                dst.copy_from_slice(&raw[pos3..pos3 + dst.len()]);
                pos3 += dst.len();
                Ok::<(), &'static str>(())
            },
            |sink| {
                sink.update(msg);
                Ok::<(), u32>(())
            },
        ),
        Err(StreamVerifyError::Reader("mid-sig-eof"))
    );
    // verify_with normal producer error returns VerifyError::Producer.
    assert_eq!(vk.verify_with(&sig, |_| Err(99u32)), Err(blincs::VerifyError::Producer(99)));

    let standalone: blincs_verify::VerifyingKey = vk.into();
    assert_eq!(standalone.root(), vk.root());
    assert_eq!(standalone.root(), &vk.as_bytes()[32..48]);
    assert_eq!(standalone.verify(msg, sig.as_bytes()), Ok(()));
    assert_eq!(blincs::VerifyingKey::from(standalone), vk);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn domain_sep_runs_without_vestigial_spec_md() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(!root.join("SPEC.md").exists(), "vestigial SPEC.md stub must stay deleted (normative spec lives in blincs-paper/BLINCS_SPEC.pdf)");
    let script = root.join("tools").join("domain_sep.py");
    if let Ok(out) = std::process::Command::new("python3").arg(&script).output() {
        assert!(
            out.status.success(),
            "tools/domain_sep.py failed without SPEC.md:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn signature_feature_is_opt_in() {
    let manifest = include_str!("../Cargo.toml");
    assert!(manifest.lines().any(|line| line == "default = [\"std\"]"), "the default feature set must be `std` alone");
    // Witness line for cargo causal (fails on the base); update it with the manifest.
    assert!(manifest.lines().any(|line| line == "signature = [\"dep:signature\"]"), "the `signature` feature must be an explicit opt-in feature");

    // Compiles only while `Signature` has zero `TryFrom<&[u8]>` impl: a second matching impl makes the call ambiguous.
    #[cfg(not(feature = "signature"))]
    {
        trait AmbiguousIfImpl<A> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
        impl<T: for<'a> TryFrom<&'a [u8]>> AmbiguousIfImpl<u8> for T {}
        <blincs::Signature as AmbiguousIfImpl<_>>::check();
    }
}
