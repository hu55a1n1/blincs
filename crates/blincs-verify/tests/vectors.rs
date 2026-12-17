use blincs_verify::{InvalidSignature, SIGNATURE_LEN, SUITE_NAME, StreamVerifyError, VERIFYING_KEY_LEN, VerifyError, VerifyingKey};

fn hex_decode(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).expect("valid hex");
        let lo = (pair[1] as char).to_digit(16).expect("valid hex");
        out.push(u8::try_from((hi << 4) | lo).expect("fits u8"));
    }
    out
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

#[test]
fn constants_match_blincs_spec() {
    assert_eq!(SIGNATURE_LEN, 6_656);
    assert_eq!(VERIFYING_KEY_LEN, 48);
    assert_eq!(SUITE_NAME, "SLINCS-128[BLAKE3]");
}

#[test]
fn rejects_all_zero_and_corrupted_inputs() {
    let vk = VerifyingKey::from_bytes(&[0u8; VERIFYING_KEY_LEN]);
    let zero_sig = [0u8; SIGNATURE_LEN];
    assert_eq!(vk.verify(b"", &zero_sig), Err(InvalidSignature));

    let mut pos = 0usize;
    let res: Result<(), StreamVerifyError<(), ()>> = vk.verify_streaming(
        |dst| {
            dst.copy_from_slice(&zero_sig[pos..pos + dst.len()]);
            pos += dst.len();
            Ok(())
        },
        |sink| {
            sink.update(b"");
            Ok(())
        },
    );
    assert_eq!(res, Err(StreamVerifyError::InvalidSignature));
    assert_eq!(
        vk.verify_with(&zero_sig, |sink| {
            sink.update(b"");
            Ok::<(), ()>(())
        }),
        Err(VerifyError::InvalidSignature)
    );
}

#[test]
fn canonical_blincs_v2_kat_vectors_verify_slice_and_streaming_and_87_negatives() {
    let kat = include_str!("../../../test_vectors/blincs_v2_kat.json");
    let pks = extract_json_strings(kat, "pk");
    let msgs = extract_json_strings(kat, "msg_hex");
    let sigs = extract_json_strings(kat, "sig_hex");
    assert_eq!(pks.len(), 1);
    assert_eq!(msgs.len(), 3);
    assert_eq!(sigs.len(), 3);

    let pk: [u8; VERIFYING_KEY_LEN] = hex_decode(pks[0]).try_into().expect("48 B pk");
    let vk = VerifyingKey::from_bytes(&pk);
    assert_eq!(VerifyingKey::from_bytes(&pk), vk);
    for b_idx in 0..VERIFYING_KEY_LEN {
        let mut other = pk;
        other[b_idx] ^= 0x01;
        assert_ne!(VerifyingKey::from_bytes(&other), vk);
    }

    let verify_stream = |vk: &VerifyingKey, m: &[u8], s: &[u8]| -> Result<usize, StreamVerifyError<&'static str, &'static str>> {
        let mut cur = 0usize;
        vk.verify_streaming(
            |dst| {
                let Some(end) = cur.checked_add(dst.len()) else {
                    return Err("overflow");
                };
                if end > s.len() {
                    return Err("eof");
                }
                dst.copy_from_slice(&s[cur..end]);
                cur = end;
                Ok(())
            },
            |sink| {
                for chunk in m.chunks(31) {
                    sink.update(chunk);
                }
                Ok(())
            },
        )?;
        Ok(cur)
    };

    let neg_offsets: [usize; 22] = [0, 15, 31, 32, 47, 48, 223, 224, 1500, 3103, 3104, 4127, 4128, 4255, 4256, 5279, 5280, 5407, 5408, 6431, 6432, 6655];
    let mut total_neg = 0usize;

    for i in 0..3 {
        let msg = hex_decode(msgs[i]);
        let sig: [u8; SIGNATURE_LEN] = hex_decode(sigs[i]).try_into().expect("6,656 B sig");

        assert_eq!(vk.verify(&msg, &sig), Ok(()), "KAT {i} slice verify failed");
        assert_eq!(
            vk.verify_with(&sig, |sink| {
                for chunk in msg.chunks(19) {
                    sink.update(chunk);
                }
                Ok::<(), ()>(())
            }),
            Ok(()),
            "KAT {i} verify_with failed"
        );
        assert_eq!(verify_stream(&vk, &msg, &sig), Ok(SIGNATURE_LEN), "KAT {i} streaming verify failed");

        // 1. Length rejections (4 cases)
        assert!(<&[u8; VERIFYING_KEY_LEN]>::try_from(&pk[..VERIFYING_KEY_LEN - 1]).is_err());
        total_neg += 1;
        let mut pk_over = [0u8; VERIFYING_KEY_LEN + 1];
        pk_over[..VERIFYING_KEY_LEN].copy_from_slice(&pk);
        assert!(<&[u8; VERIFYING_KEY_LEN]>::try_from(pk_over.as_slice()).is_err());
        total_neg += 1;
        assert!(<&[u8; SIGNATURE_LEN]>::try_from(&sig[..SIGNATURE_LEN - 1]).is_err());
        assert_eq!(verify_stream(&vk, &msg, &sig[..SIGNATURE_LEN - 1]), Err(StreamVerifyError::Reader("eof")));
        total_neg += 1;
        let mut sig_over = vec![0u8; SIGNATURE_LEN + 1];
        sig_over[..SIGNATURE_LEN].copy_from_slice(&sig);
        assert!(<&[u8; SIGNATURE_LEN]>::try_from(sig_over.as_slice()).is_err());
        total_neg += 1;

        // A stream can hold several frames. The first verification must leave
        // the next byte unread rather than probing for EOF.
        assert_eq!(verify_stream(&vk, &msg, &sig_over), Ok(SIGNATURE_LEN), "KAT {i} read past the signature frame");

        // 2. Single-bit flips across all 22 normative wire offsets
        for &off in &neg_offsets {
            let mut bad = sig;
            bad[off] ^= 0x01;
            assert_eq!(vk.verify(&msg, &bad), Err(InvalidSignature), "KAT {i} slice accepted flip at {off}");
            assert_eq!(verify_stream(&vk, &msg, &bad), Err(StreamVerifyError::InvalidSignature), "KAT {i} stream accepted flip at {off}");
            total_neg += 1;
        }

        // 3. Single-bit flip in P, single-bit flip in root, and single-bit flip in M (3 cases)
        let mut bad_p = pk;
        bad_p[0] ^= 0x01;
        let bad_p_vk = VerifyingKey::from_bytes(&bad_p);
        assert_eq!(bad_p_vk.verify(&msg, &sig), Err(InvalidSignature));
        assert_eq!(verify_stream(&bad_p_vk, &msg, &sig), Err(StreamVerifyError::InvalidSignature));
        total_neg += 1;

        let mut bad_root = pk;
        bad_root[32] ^= 0x01;
        let bad_root_vk = VerifyingKey::from_bytes(&bad_root);
        assert_eq!(bad_root_vk.verify(&msg, &sig), Err(InvalidSignature));
        assert_eq!(verify_stream(&bad_root_vk, &msg, &sig), Err(StreamVerifyError::InvalidSignature));
        total_neg += 1;

        let bad_msg = if msg.is_empty() {
            vec![0x00u8]
        } else {
            let mut m = msg.clone();
            m[0] ^= 0x01;
            m
        };
        assert_eq!(vk.verify(&bad_msg, &sig), Err(InvalidSignature));
        assert_eq!(verify_stream(&vk, &bad_msg, &sig), Err(StreamVerifyError::InvalidSignature));
        total_neg += 1;
    }

    assert_eq!(total_neg, 87, "spec §6.3 mandates exactly 87 negative conformance cases (29 x 3)");
}
