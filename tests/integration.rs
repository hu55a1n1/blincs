use blincs::{IMPRINT_LEN, InvalidImprint, Randomness, SEED_LEN, SIGNET_ID_LEN, SUITE_NAME, Signet};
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

    let sk = Signet::generate(&rng).unwrap();
    let id = sk.id();
    let reloaded = Signet::from_seed(sk.seed());
    assert_eq!(reloaded.id(), id);

    let msg = b"integration test message for BLINCS-128 (SLINCS-128[BLAKE3])";
    let sig = reloaded.imprint(&rng, msg);
    assert_eq!(id.verify(msg, &sig), Ok(()));
    assert_eq!(id.verify(b"different", &sig), Err(InvalidImprint));

    let standalone = blincs_verify::SignetId::from_bytes(id.as_bytes());
    assert_eq!(standalone.verify(msg, sig.as_bytes()), Ok(()));

    let _ = std::fs::remove_dir_all(&dir);
}
