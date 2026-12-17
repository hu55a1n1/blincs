use crate::params::{SecretKey, ct_eq_32, ensure_init};
use crate::{ImprintError, SignetId, Sink};
use blake3_servil_core::Mode;
#[cfg(not(feature = "std"))]
use blake3_servil_core::convenience;
use blake3_servil_core::throughput::TreeHasher;

#[cfg(feature = "std")]
const SMALL_SLICE_LIMIT: usize = 16_384;

/// Hash a raw message slice `M` directly under 32-byte key `key` (`H_SALT` or `H_MSG`).
pub(crate) fn hash_message_slice(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    ensure_init();
    if message.len() <= 64 {
        return *TreeHasher::new(Mode::Keyed(key)).on_this_core().compress_at(message, 0).as_bytes();
    }
    #[cfg(feature = "std")]
    {
        if message.len() <= SMALL_SLICE_LIMIT {
            *TreeHasher::new(Mode::Keyed(key)).on_this_core().hash(message).as_bytes()
        } else {
            *TreeHasher::new(Mode::Keyed(key)).hash(message).as_bytes()
        }
    }
    #[cfg(not(feature = "std"))]
    {
        *convenience::hash_with(Mode::Keyed(key), message).as_bytes()
    }
}

/// Derive `(R, X)` for an in-memory message slice via three-call `H_MSG` (`0x1`, raw, `0x2`).
pub(crate) fn derive_r_x_from_slice(sk: &SecretKey, id: &SignetId, opt_rand: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 32]) {
    let k_salt = sk.derive_k_salt(opt_rand);
    let r = hash_message_slice(&k_salt, message);
    let k_msg = id.derive_k_msg(&r);
    let d_msg = hash_message_slice(&k_msg, message);
    let x = id.finalize_h_msg(&d_msg);
    (r, x)
}

/// Derive `(R, X)` for a streamed message in two passes with fail-closed pass-2 `H_SALT` recheck.
pub(crate) fn derive_r_x_from_stream<E>(
    sk: &SecretKey,
    id: &SignetId,
    opt_rand: &[u8; 32],
    feed: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>,
) -> Result<([u8; 32], [u8; 32]), ImprintError<E>> {
    let k_salt = sk.derive_k_salt(opt_rand);
    let Some((r, len1)) = blincs_verify::__internal::hash_message_with(&k_salt, &feed).map_err(ImprintError::Producer)? else {
        return Err(ImprintError::StreamTooLong);
    };
    let k_msg = id.derive_k_msg(&r);
    let Some(recheck) = blincs_verify::__internal::hash_message_with_recheck(&k_msg, &k_salt, &feed).map_err(ImprintError::Producer)? else {
        return Err(ImprintError::StreamTooLong);
    };
    if len1 != recheck.total_bytes || !ct_eq_32(&r, &recheck.recheck_salt) {
        return Err(ImprintError::StreamChanged);
    }
    let x = id.finalize_h_msg(&recheck.digest);
    Ok((r, x))
}
