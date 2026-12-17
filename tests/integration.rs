use blincs::{IMPRINT_LEN, InvalidImprint, Randomness, SEED_LEN, SIGNET_ID_LEN, SUITE_NAME, Signet, StreamVerifyError};
use std::io;

#[test]
fn invalid_imprint_has_one_diagnostic_across_verifiers() {
    for message in [
        InvalidImprint.to_string(),
        blincs::VerifyError::<io::Error>::InvalidImprint.to_string(),
        blincs_verify::InvalidImprint.to_string(),
        blincs_verify::StreamVerifyError::<io::Error>::InvalidImprint.to_string(),
    ] {
        assert_eq!(message, "invalid BLINCS imprint");
    }
}

#[test]
fn public_api_roundtrip_and_cross_crate_verify() {
    assert_eq!(SEED_LEN, 64);
    assert_eq!(SIGNET_ID_LEN, 48);
    assert_eq!(IMPRINT_LEN, 6_656);
    assert_eq!(SUITE_NAME, "SLINCS-128[BLAKE3]");

    let dir = std::env::temp_dir().join(format!("blincs_int_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let salt = dir.join("rng.salt");
    let _ = std::fs::remove_file(&salt);
    Randomness::create(&salt).unwrap();
    let rng = Randomness::initialize(&salt).unwrap();

    let sk = Signet::generate(&rng);
    let id = sk.id();
    let reloaded = Signet::from_seed(sk.seed());
    assert_eq!(reloaded.id(), id);

    let msg = b"integration test message for BLINCS (SLINCS-128[BLAKE3])";
    let sig = reloaded.imprint(&rng, msg);
    assert_eq!(id.verify(msg, &sig), Ok(()));
    assert_eq!(id.verify(b"different", &sig), Err(InvalidImprint));

    // Symmetric verify_streaming on blincs::SignetId with distinct Reader vs Message error types.
    let mut pos = 0usize;
    let raw = sig.as_bytes();
    assert_eq!(
        id.verify_streaming(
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
    assert_eq!(pos, IMPRINT_LEN);
    // Reader failure on salt must not invoke feed_message.
    let mut msg_called = false;
    assert_eq!(
        id.verify_streaming(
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
        id.verify_streaming(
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
        id.verify_streaming(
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
    assert_eq!(id.verify_with(&sig, |_| Err(99u32)), Err(blincs::VerifyError::Producer(99)));

    let standalone: blincs_verify::SignetId = id.into();
    assert_eq!(standalone.root(), id.root());
    assert_eq!(standalone.root(), &id.as_bytes()[32..48]);
    assert_eq!(standalone.verify(msg, sig.as_bytes()), Ok(()));
    assert_eq!(blincs::SignetId::from(standalone), id);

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
