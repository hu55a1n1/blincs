//! Generic weighted-threshold quorum and batch verification for BLINCS signatures.
//!
//! Designed for any multi-party approval workflow (threshold multisigs, release sign-offs,
//! governance votes, or BFT quorums):
//! - exact overflow-free `u128` threshold arithmetic across all `0..=u128::MAX`
//! - upfront `O(1)` header, bounds, and duplicate pre-screening before hashing any message bytes
//! - descending-weight scheduling (`std`) with dual-direction short-circuiting (stops as soon as
//!   quorum is guaranteed met or impossible)
//! - `#![no_std]` zero-allocation entry point ([`verify_quorum_no_alloc`]) and fail-fast all-valid
//!   batch helper ([`verify_batch`])

use crate::shape::{MAX_CTX_LEN, VERIFYING_KEY_LEN};
use crate::verify_core::{ParsedHeader, ensure_init, parse_and_validate_header, verify_parsed};
use crate::{VerifyError, VerifyingKey};
use core::fmt;
use core::num::NonZeroU128;

/// Error returned when a quorum verification request is misconfigured by the caller (distinct from
/// peer signature rejections reported inside [`QuorumOutcome`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuorumError {
    /// Context length exceeded `255` bytes.
    ContextTooLong,
    /// No subset of `keys` can satisfy `threshold` (`total_weight == 0` or `AtLeast(req) > total_weight`).
    UnreachableThreshold,
}

impl fmt::Display for QuorumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContextTooLong => f.write_str("BLINCS context length exceeds 255 bytes"),
            Self::UnreachableThreshold => f.write_str("BLINCS quorum threshold cannot be reached by key set"),
        }
    }
}

impl core::error::Error for QuorumError {}

/// Weighted approval threshold evaluated in exact overflow-free `u128` arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Threshold {
    /// Strictly greater than two-thirds of total weight (`3 * valid_weight > 2 * total_weight`).
    StrictTwoThirds,
    /// At least two-thirds of total weight (`3 * valid_weight >= 2 * total_weight`).
    AtLeastTwoThirds,
    /// Strictly greater than half of total weight (`2 * valid_weight > total_weight`).
    StrictMajority,
    /// At least an explicit non-zero weight target (`valid_weight >= required`).
    /// Fails closed if `required > total_weight`.
    AtLeast(NonZeroU128),
}

impl Threshold {
    /// Return the exact minimum `valid_weight` required to satisfy this threshold against
    /// `total_weight`, or `None` if no valid weight can satisfy it (fail-closed when
    /// `total_weight == 0`, or when `AtLeast(req)` has `req > total_weight`).
    #[inline]
    pub const fn required_weight(self, total_weight: u128) -> Option<u128> {
        if total_weight == 0 {
            return None;
        }
        match self {
            Self::StrictTwoThirds => {
                let q = total_weight / 3;
                let r = total_weight % 3;
                Some(2 * q + (2 * r) / 3 + 1)
            }
            Self::AtLeastTwoThirds => {
                let q = total_weight / 3;
                let r = total_weight % 3;
                Some(2 * q + (2 * r + 2) / 3)
            }
            Self::StrictMajority => Some(total_weight / 2 + 1),
            Self::AtLeast(req) => {
                let target = req.get();
                if target > total_weight { None } else { Some(target) }
            }
        }
    }

    /// Returns `true` iff `valid_weight` satisfies this threshold against `total_weight`,
    /// computed in exact overflow-free arithmetic across all `0..=u128::MAX`.
    #[inline]
    pub const fn meets(self, valid_weight: u128, total_weight: u128) -> bool {
        match self.required_weight(total_weight) {
            Some(required) => valid_weight >= required,
            None => false,
        }
    }
}

/// Verifying key and weight for a member of a weighted signer set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WeightedKey {
    /// 24-byte BLINCS verifying key.
    pub key: VerifyingKey,
    /// Non-negative weight assigned to this key (summed in exact `u128`).
    pub weight: u64,
}

impl WeightedKey {
    /// Construct a `WeightedKey`.
    #[inline]
    pub const fn new(key: VerifyingKey, weight: u64) -> Self {
        Self { key, weight }
    }
}

/// A submitted signature referencing a member of the `&[WeightedKey]` set by index.
#[derive(Clone, Copy, Debug)]
pub struct IndexedSignature<'a> {
    /// Zero-based index into the `keys: &[WeightedKey]` slice.
    pub signer_index: usize,
    /// Raw BLINCS wire signature bytes.
    pub signature: &'a [u8],
}

impl<'a> IndexedSignature<'a> {
    /// Construct an `IndexedSignature` pairing `signer_index` with raw wire `signature` bytes.
    #[inline]
    pub const fn new(signer_index: usize, signature: &'a [u8]) -> Self {
        Self { signer_index, signature }
    }
}

/// Detailed result of weighted quorum verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuorumOutcome {
    /// Whether the threshold was satisfied (`true`) or failed (`false`).
    pub accepted: bool,
    /// Total weight of signatures verified valid before short-circuiting.
    pub valid_weight: u128,
    /// Exact total weight of the entire key set.
    pub total_weight: u128,
    /// Count of signatures cryptographically verified as valid before decision.
    pub verified_valid: usize,
    /// Count of signatures cryptographically verified as invalid before decision.
    pub verified_invalid: usize,
    /// Count of submissions rejected upfront (out-of-range index, duplicate signer, zero weight, or malformed header).
    pub rejected_prescreen: usize,
    /// Count of valid-header submissions skipped due to dual-direction short-circuiting.
    pub skipped_short_circuit: usize,
}

#[derive(Clone, Copy)]
struct QuorumTally {
    total_weight: u128,
    valid_weight: u128,
    remaining_weight: u128,
    verified_valid: usize,
    verified_invalid: usize,
    rejected_prescreen: usize,
}

impl QuorumTally {
    #[inline]
    const fn new(total_weight: u128) -> Self {
        Self { total_weight, valid_weight: 0, remaining_weight: 0, verified_valid: 0, verified_invalid: 0, rejected_prescreen: 0 }
    }

    #[inline]
    fn record(&mut self, weight: u64, ok: bool) {
        let w = u128::from(weight);
        self.remaining_weight -= w;
        if ok {
            self.valid_weight += w;
            self.verified_valid += 1;
        } else {
            self.verified_invalid += 1;
        }
    }

    #[inline]
    const fn finish(self, accepted: bool, skipped_short_circuit: usize) -> QuorumOutcome {
        QuorumOutcome {
            accepted,
            valid_weight: self.valid_weight,
            total_weight: self.total_weight,
            verified_valid: self.verified_valid,
            verified_invalid: self.verified_invalid,
            rejected_prescreen: self.rejected_prescreen,
            skipped_short_circuit,
        }
    }
}

/// Single-owner upfront submission pre-screen shared by both `std` and `no_alloc` quorum paths.
///
/// Marks `seen[item.signer_index]` uniformly on the first in-range encounter regardless of header
/// syntax so later duplicates for the same signer are always dropped consistently.
#[inline]
fn prescreen_one(keys: &[WeightedKey], seen: &mut [bool], item: &IndexedSignature<'_>) -> Option<(u64, [u8; VERIFYING_KEY_LEN], ParsedHeader)> {
    if item.signer_index >= keys.len() {
        return None;
    }
    if seen[item.signer_index] {
        return None;
    }
    seen[item.signer_index] = true;
    let entry = &keys[item.signer_index];
    if entry.weight == 0 {
        return None;
    }
    let hdr = parse_and_validate_header(item.signature)?;
    Some((entry.weight, *entry.key.as_bytes(), hdr))
}

#[cfg(feature = "std")]
#[derive(Clone, Copy)]
struct Candidate<'a> {
    weight: u64,
    vk: [u8; VERIFYING_KEY_LEN],
    hdr: ParsedHeader,
    sig: &'a [u8],
}

/// Verify a weighted signature quorum over `(ctx, msg)` with descending-weight scheduling, `O(1)`
/// upfront pre-screening of duplicate/out-of-range signers and malformed headers, exact `u128`
/// threshold arithmetic, and dual-direction short-circuiting.
///
/// **Caller deduplication contract:** `signatures` should be deduplicated per `signer_index` by
/// the caller. If duplicate `signer_index` entries appear, only the first encounter is considered
/// (regardless of header syntax) and any subsequent duplicate for that signer is dropped.
///
/// Requires `std` for sorting/dedup scratch; see [`verify_quorum_no_alloc`] for `#![no_std]`.
#[cfg(feature = "std")]
pub fn verify_quorum(
    keys: &[WeightedKey],
    signatures: &[IndexedSignature<'_>],
    ctx: &[u8],
    msg: &[u8],
    threshold: Threshold,
) -> Result<QuorumOutcome, QuorumError> {
    if ctx.len() > MAX_CTX_LEN {
        return Err(QuorumError::ContextTooLong);
    }
    let total_weight: u128 = keys.iter().map(|k| u128::from(k.weight)).sum();
    let Some(required) = threshold.required_weight(total_weight) else {
        return Err(QuorumError::UnreachableThreshold);
    };
    ensure_init();

    let mut tally = QuorumTally::new(total_weight);
    let mut seen = std::vec![false; keys.len()];
    let mut candidates = std::vec::Vec::with_capacity(signatures.len().min(keys.len()));
    for item in signatures {
        let Some((weight, vk, hdr)) = prescreen_one(keys, &mut seen, item) else {
            tally.rejected_prescreen += 1;
            continue;
        };
        tally.remaining_weight += u128::from(weight);
        candidates.push(Candidate { weight, vk, hdr, sig: item.signature });
    }

    if tally.remaining_weight < required {
        return Ok(tally.finish(false, candidates.len()));
    }

    candidates.sort_unstable_by(|a, b| b.weight.cmp(&a.weight));

    for (i, cand) in candidates.iter().enumerate() {
        let ok = verify_parsed(&cand.vk, &cand.hdr, ctx, msg, cand.sig);
        tally.record(cand.weight, ok);
        let skipped = candidates.len() - (i + 1);
        if tally.valid_weight >= required {
            return Ok(tally.finish(true, skipped));
        }
        if tally.valid_weight + tally.remaining_weight < required {
            return Ok(tally.finish(false, skipped));
        }
    }

    Ok(tally.finish(tally.valid_weight >= required, 0))
}

/// Zero-allocation `#![no_std]` weighted signature quorum verification.
///
/// Caller provides a mutable `seen: &mut [bool]` scratch slice of length `keys.len()` (cleared
/// internally before use). Duplicate `signer_index` entries follow the same uniform first-encounter
/// rule as [`verify_quorum`]. Submissions are verified in caller order (pass descending weight
/// order for optimal short-circuiting) with dual-direction short-circuit accept/reject.
pub fn verify_quorum_no_alloc(
    keys: &[WeightedKey],
    signatures: &[IndexedSignature<'_>],
    ctx: &[u8],
    msg: &[u8],
    threshold: Threshold,
    seen: &mut [bool],
) -> Result<QuorumOutcome, QuorumError> {
    assert_eq!(seen.len(), keys.len(), "seen scratch must match keys.len()");
    if ctx.len() > MAX_CTX_LEN {
        return Err(QuorumError::ContextTooLong);
    }
    let total_weight: u128 = keys.iter().map(|k| u128::from(k.weight)).sum();
    let Some(required) = threshold.required_weight(total_weight) else {
        return Err(QuorumError::UnreachableThreshold);
    };
    ensure_init();
    seen.fill(false);

    let mut tally = QuorumTally::new(total_weight);
    // Pass 1: count valid-header unique weight upfront (zero hashing), marking `seen` uniformly.
    let mut valid_candidates = 0usize;
    for item in signatures {
        let Some((weight, _, _)) = prescreen_one(keys, seen, item) else {
            tally.rejected_prescreen += 1;
            continue;
        };
        tally.remaining_weight += u128::from(weight);
        valid_candidates += 1;
    }

    if tally.remaining_weight < required {
        return Ok(tally.finish(false, valid_candidates));
    }

    // Pass 2: verify unique valid-header submissions directly on the stack with dual-direction
    // short-circuiting.
    seen.fill(false);
    let mut processed = 0usize;
    for item in signatures {
        let Some((weight, vk, hdr)) = prescreen_one(keys, seen, item) else {
            continue;
        };
        processed += 1;
        let ok = verify_parsed(&vk, &hdr, ctx, msg, item.signature);
        tally.record(weight, ok);
        if tally.valid_weight >= required {
            return Ok(tally.finish(true, valid_candidates - processed));
        }
        if tally.valid_weight + tally.remaining_weight < required {
            return Ok(tally.finish(false, valid_candidates - processed));
        }
    }

    Ok(tally.finish(tally.valid_weight >= required, 0))
}

/// Verify a slice of `(VerifyingKey, signature_bytes)` pairs against one `(ctx, msg)`, returning
/// `Ok(())` iff every signature in the batch is valid (zero heap allocations).
///
/// Validates `ctx.len() <= 255` and all signature headers upfront before hashing, then fails fast
/// on the first invalid signature.
pub fn verify_batch(items: &[(VerifyingKey, &[u8])], ctx: &[u8], msg: &[u8]) -> Result<(), VerifyError> {
    if ctx.len() > MAX_CTX_LEN {
        return Err(VerifyError::ContextTooLong);
    }
    if items.iter().any(|&(_, sig)| parse_and_validate_header(sig).is_none()) {
        return Err(VerifyError::InvalidHeader);
    }
    ensure_init();
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        use crate::verify_core::{VERIFY_BATCH_CAP, verify_parsed_same_key_batch};
        let mut i = 0usize;
        while i < items.len() {
            let sig0 = items[i].1;
            let hdr0 = parse_and_validate_header(sig0).ok_or(VerifyError::InvalidHeader)?;
            let hdr_len = hdr0.shape.header_len();
            let p_off = hdr_len - 64;
            // Fast raw-slice peek avoids batch array setup on isolated/distinct-key runs.
            let next_matches = items.get(i + 1).is_some_and(|&(_, next_sig)| {
                next_sig.len() == sig0.len() && next_sig[0..4] == sig0[0..4] && next_sig[p_off..p_off + 32] == sig0[p_off..p_off + 32]
            });
            if !next_matches {
                if !verify_parsed(items[i].0.as_bytes(), &hdr0, ctx, msg, sig0) {
                    return Err(VerifyError::InvalidSignature);
                }
                i += 1;
                continue;
            }
            let mut vks = [[0u8; crate::shape::VERIFYING_KEY_LEN]; VERIFY_BATCH_CAP];
            let mut hdrs = [hdr0; VERIFY_BATCH_CAP];
            let mut sigs: [&[u8]; VERIFY_BATCH_CAP] = [sig0; VERIFY_BATCH_CAP];
            vks[0] = *items[i].0.as_bytes();
            let mut run = 1usize;
            while run < VERIFY_BATCH_CAP && i + run < items.len() {
                let next_sig = items[i + run].1;
                if next_sig.len() != sig0.len() || next_sig[0..4] != sig0[0..4] || next_sig[p_off..p_off + 32] != sig0[p_off..p_off + 32] {
                    break;
                }
                let Some(hdr) = parse_and_validate_header(next_sig) else {
                    break;
                };
                debug_assert!(hdr.p == hdr0.p && hdr.shape == hdr0.shape);
                vks[run] = *items[i + run].0.as_bytes();
                hdrs[run] = hdr;
                sigs[run] = next_sig;
                run += 1;
            }
            if run >= 2 {
                if !verify_parsed_same_key_batch(&vks[..run], &hdrs[..run], &sigs[..run], ctx, msg) {
                    return Err(VerifyError::InvalidSignature);
                }
            } else if !verify_parsed(&vks[0], &hdr0, ctx, msg, sig0) {
                return Err(VerifyError::InvalidSignature);
            }
            i += run;
        }
        return Ok(());
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        for &(vk, sig) in items {
            let hdr = parse_and_validate_header(sig).ok_or(VerifyError::InvalidHeader)?;
            if !verify_parsed(vk.as_bytes(), &hdr, ctx, msg, sig) {
                return Err(VerifyError::InvalidSignature);
            }
        }
        Ok(())
    }
}
