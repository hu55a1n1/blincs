//! Behavioral tests that run against `blincs` compiled with `--no-default-features`
//! (standard, `--features glitch-hardening`, and `--features signature`), proving the `#![no_std]`
//! library profile (`CompactSigningKey`, `VerifyingKey`, `Signature`, `Sink`) end-to-end against the
//! canonical KAT vectors and negative boundaries.

use blincs::{
    CompactSigningKey, InvalidSignature, SEED_LEN, SIGNATURE_LEN, SUITE_NAME, SignError, Signature, TOP_CACHE_LEN, TOP_CACHE_SLOTS, VERIFYING_KEY_LEN,
    VerifyError, VerifyingKey,
};
use std::cell::Cell;

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn extract_json_strings<'a>(json: &'a str, key: &str) -> Vec<&'a str> {
    let needle = format!("\"{key}\": \"");
    let mut out = Vec::new();
    let mut rest = json;
    while let Some(pos) = rest.find(&needle) {
        rest = &rest[pos + needle.len()..];
        let end = rest.find('"').unwrap();
        out.push(&rest[..end]);
        rest = &rest[end + 1..];
    }
    out
}

#[test]
fn no_std_compact_kat_streaming_and_87_negatives() {
    assert_eq!(SEED_LEN, 64);
    assert_eq!(VERIFYING_KEY_LEN, 48);
    assert_eq!(SIGNATURE_LEN, 6_656);
    assert_eq!(TOP_CACHE_SLOTS * 16, TOP_CACHE_LEN);
    assert_eq!(SUITE_NAME, "SLINCS-128[BLAKE3]");

    let kat = include_str!("../test_vectors/blincs_v2_kat.json");
    let kp_seed: [u8; SEED_LEN] = hex_decode(extract_json_strings(kat, "keypair_seed")[0]).try_into().unwrap();
    let want_pk: [u8; VERIFYING_KEY_LEN] = hex_decode(extract_json_strings(kat, "pk")[0]).try_into().unwrap();
    let msgs = extract_json_strings(kat, "msg_hex");
    let opts = extract_json_strings(kat, "opt_rand");
    let sigs = extract_json_strings(kat, "sig_hex");
    assert_eq!(msgs.len(), 3);

    let mut flash_cache = vec![[0u8; 16]; TOP_CACHE_SLOTS];
    let compact = CompactSigningKey::from_seed_with_cache_writer(&kp_seed, |slot, node| flash_cache[slot] = *node);
    assert_eq!(compact.verifying_key().as_bytes(), &want_pk);

    let reloaded = CompactSigningKey::from_seed_and_root(&kp_seed, compact.verifying_key().root());
    assert_eq!(reloaded.verifying_key(), compact.verifying_key());
    assert_eq!(format!("{reloaded:?}"), format!("CompactSigningKey {{ verifying_key: {:?}, .. }}", compact.verifying_key()));

    let neg_offsets: [usize; 22] = [0, 15, 31, 32, 47, 48, 223, 224, 1500, 3103, 3104, 4127, 4128, 4255, 4256, 5279, 5280, 5407, 5408, 6431, 6432, 6655];
    let mut neg_count = 0usize;

    for i in 0..3 {
        let msg = hex_decode(msgs[i]);
        let opt: [u8; 32] = hex_decode(opts[i]).try_into().unwrap();
        let want_sig: [u8; SIGNATURE_LEN] = hex_decode(sigs[i]).try_into().unwrap();

        let mut slice_sig = [0u8; SIGNATURE_LEN];
        reloaded.sign_into(&opt, &msg, |slot| flash_cache[slot], &mut slice_sig);
        assert_eq!(slice_sig, want_sig, "no_std CompactSigningKey slice mismatch on KAT vector {i}");

        let mut stream_sig = [0u8; SIGNATURE_LEN];
        reloaded
            .sign_with_into(
                &opt,
                |sink| {
                    for chunk in msg.chunks(19) {
                        sink.update(chunk);
                    }
                    Ok::<(), ()>(())
                },
                |slot| flash_cache[slot],
                &mut stream_sig,
            )
            .unwrap();
        assert_eq!(stream_sig, want_sig, "no_std CompactSigningKey stream mismatch on KAT vector {i}");

        let sig = Signature::from_bytes(&want_sig);
        assert_eq!(compact.verifying_key().verify(&msg, &sig), Ok(()));
        assert_eq!(compact.verifying_key().verify_bytes(&msg, &want_sig), Ok(()));
        assert_eq!(
            compact.verifying_key().verify_with(&sig, |sink| {
                for chunk in msg.chunks(23) {
                    sink.update(chunk);
                }
                Ok::<(), ()>(())
            }),
            Ok(())
        );

        for &off in &neg_offsets {
            let mut bad = want_sig;
            bad[off] ^= 0x01;
            assert_eq!(compact.verifying_key().verify_bytes(&msg, &bad), Err(InvalidSignature));
            neg_count += 1;
        }
        let mut bad_pk = want_pk;
        bad_pk[0] ^= 0x01;
        assert_eq!(VerifyingKey::from_bytes(&bad_pk).verify(&msg, &sig), Err(InvalidSignature));
        neg_count += 1;
        let mut bad_root = want_pk;
        bad_root[32] ^= 0x01;
        assert_eq!(VerifyingKey::from_bytes(&bad_root).verify(&msg, &sig), Err(InvalidSignature));
        neg_count += 1;
        let bad_msg = if msg.is_empty() {
            vec![0u8]
        } else {
            let mut m = msg.clone();
            m[0] ^= 0x01;
            m
        };
        assert_eq!(compact.verifying_key().verify(&bad_msg, &sig), Err(InvalidSignature));
        assert_eq!(
            compact.verifying_key().verify_with(&sig, |sink| {
                sink.update(&bad_msg);
                Ok::<(), ()>(())
            }),
            Err(VerifyError::InvalidSignature)
        );
        neg_count += 1;

        let mut pk_plus = want_pk.to_vec();
        pk_plus.push(0);
        let mut sig_plus = want_sig.to_vec();
        sig_plus.push(0);
        assert!(<&[u8; VERIFYING_KEY_LEN]>::try_from(&want_pk[..VERIFYING_KEY_LEN - 1]).is_err());
        assert!(<&[u8; VERIFYING_KEY_LEN]>::try_from(pk_plus.as_slice()).is_err());
        assert!(<&[u8; SIGNATURE_LEN]>::try_from(&want_sig[..SIGNATURE_LEN - 1]).is_err());
        assert!(<&[u8; SIGNATURE_LEN]>::try_from(sig_plus.as_slice()).is_err());
        neg_count += 4;
    }
    assert_eq!(neg_count, 87);

    // Two-pass streaming mutation must fail closed with SignError::StreamChanged.
    let pass = Cell::new(0u8);
    let mut out = [0u8; SIGNATURE_LEN];
    let err = reloaded.sign_with_into(
        &[0x11u8; 32],
        |sink| {
            let n = pass.get();
            pass.set(n + 1);
            sink.update(if n == 0 { b"pass-one" } else { b"pass-two" });
            Ok::<(), ()>(())
        },
        |slot| flash_cache[slot],
        &mut out,
    );
    assert_eq!(err, Err(SignError::StreamChanged));
}

#[cfg(feature = "signature")]
#[test]
fn no_std_signature_traits_verify_and_encoding() {
    use signature::{SignatureEncoding, Verifier};

    fn verify_generic<V: Verifier<S>, S>(vk: &V, message: &[u8], signature: &S) -> Result<(), signature::Error> {
        vk.verify(message, signature)
    }

    let kat = include_str!("../test_vectors/blincs_v2_kat.json");
    let want_pk: [u8; VERIFYING_KEY_LEN] = hex_decode(extract_json_strings(kat, "pk")[0]).try_into().unwrap();
    let msg = hex_decode(extract_json_strings(kat, "msg_hex")[0]);
    let want_sig: [u8; SIGNATURE_LEN] = hex_decode(extract_json_strings(kat, "sig_hex")[0]).try_into().unwrap();
    let vk = VerifyingKey::from_bytes(&want_pk);

    let signature = Signature::try_from(&want_sig[..]).expect("6,656 bytes");
    assert!(verify_generic(&vk, &msg, &signature).is_ok());

    let mut bad_sig = want_sig;
    bad_sig[SIGNATURE_LEN - 1] ^= 0x01;
    assert!(verify_generic(&vk, &msg, &Signature::from_bytes(&bad_sig)).is_err());

    let mut long = want_sig.to_vec();
    long.push(0);
    assert!(Signature::try_from(&want_sig[..SIGNATURE_LEN - 1]).is_err());
    assert!(Signature::try_from(long.as_slice()).is_err());

    assert_eq!(signature.to_bytes(), want_sig);
    assert_eq!(<[u8; SIGNATURE_LEN]>::from(signature.clone()), signature.to_bytes());
}
