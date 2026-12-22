// Ported from "mod" (https://pkg.go.dev/golang.org/x/mod)
// Copyright 2009 The Go Authors
// Licensed under the BSD-3-Clause license found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause
//
// This ports code from the original Go project "mod" and adapts it to Rust idioms.
//
// Modifications and Rust implementation Copyright (c) 2025 Cloudflare, Inc.
// Licensed under the BSD-3-Clause license found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause

//! Merkle Tree primitives for transparency logs.
//!
//! This crate provides the algorithm-only Merkle math used by every
//! transparency-log spec in this workspace: the [`Hash`](struct@Hash) type and the
//! `record_hash` / `node_hash` / `tree_hash` / `*_hash_index` builders
//! per [RFC 6962][rfc6962] §2.1, the inclusion-proof and consistency-
//! proof builders/verifiers per RFC 6962 §2.1.1–§2.1.4, and the subtree
//! variants from [draft-ietf-plants-merkle-tree-certs §4][mtc-§4].
//!
//! It is transport-agnostic: there is no HTTP, no tile encoding, no
//! checkpoint signing. Higher-level crates (`tlog_tiles` for the C2SP
//! tiled wire format, `tlog_witness` for the witness HTTP protocol,
//! `tlog_cosignature` for cosignatures, MTC-related crates for the
//! IETF Merkle Tree Certificates work) build on top of these
//! primitives.
//!
//! Ported from the Go [tlog package][go-tlog]; see the source for
//! per-function references back to the upstream commit.
//!
//! [rfc6962]: https://www.rfc-editor.org/rfc/rfc6962
//! [mtc-§4]: https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs#section-4
//! [go-tlog]: https://pkg.go.dev/golang.org/x/mod/sumdb/tlog

use base64::prelude::*;
use serde::{
    Deserialize,
    de::{self, Visitor},
};
use sha2::{Digest, Sha256};
use std::fmt;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum TlogError {
    #[error("invalid transparency proof")]
    InvalidProof,
    #[error("malformed hash")]
    MalformedHash,
    #[error("invalid tile")]
    InvalidTile,
    #[error("bad math")]
    BadMath,
    #[error("recorded but did not read tiles")]
    RecordedTilesOnly,
    #[error("downloaded inconsistent tile")]
    InconsistentTile,
    #[error("indexes not in tree")]
    IndexesNotInTree,
    #[error("indexes out of order")]
    IndexesOutOfOrder,
    #[error("unmet input condition: {0}")]
    ConditionNotMet(String),
    #[error(transparent)]
    InvalidBase64(#[from] base64::DecodeError),
}

/// Index of a leaf in the Merkle tree (0-based).
pub type LeafIndex = u64;

/// `HashSize` is the size of a Hash in bytes.
pub const HASH_SIZE: usize = 32;

/// A Hash is a hash identifying a log record or tree root.
#[derive(Copy, Clone, Default, PartialEq)]
pub struct Hash(pub [u8; HASH_SIZE]);

/// A `Proof` is a verifiable Merkle Tree (subtree) inclusion or consistency
/// proof.
pub type Proof = Vec<Hash>;

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", BASE64_STANDARD.encode(self.0))?;
        Ok(())
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl<'de> Deserialize<'de> for Hash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        struct HashVisitor;

        impl Visitor<'_> for HashVisitor {
            type Value = Hash;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a base64 encoded string representing a 32-byte hash")
            }

            fn visit_str<E>(self, value: &str) -> Result<Hash, E>
            where
                E: de::Error,
            {
                let decoded = BASE64_STANDARD.decode(value).map_err(de::Error::custom)?;
                if decoded.len() != HASH_SIZE {
                    return Err(de::Error::custom(format!(
                        "expected {} bytes, got {}",
                        HASH_SIZE,
                        decoded.len()
                    )));
                }
                let array: [u8; HASH_SIZE] = decoded
                    .try_into()
                    .map_err(|_| de::Error::custom("failed to convert vector to array"))?;
                Ok(Hash(array))
            }
        }

        deserializer.deserialize_str(HashVisitor)
    }
}

impl Hash {
    /// Returns a new Hash with contents decoded from the given base64-encoded string.
    ///
    /// # Errors
    ///
    /// Returns an error is the decoded hash size is not `HASH_SIZE`.
    pub fn parse_hash(s: &str) -> Result<Self, TlogError> {
        let data = BASE64_STANDARD.decode(s)?;

        Ok(Hash(data.try_into().map_err(|_| TlogError::MalformedHash)?))
    }
}

/// maxpow2 returns k, the maximum power of 2 smaller than n,
/// as well as l = log₂ k (so k = 1<<l).
///
/// # Panics
///
/// Panics if n <= 1.
fn maxpow2(n: u64) -> (u64, u8) {
    let l = u8::try_from((n - 1).ilog2()).unwrap();
    (1 << l, l)
}

/// Returns the content hash for the given record data.
#[must_use]
pub fn record_hash(data: &[u8]) -> Hash {
    // SHA256(0x00 || data)
    // https://tools.ietf.org/html/rfc6962#section-2.1
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(data);
    let result = hasher.finalize();
    Hash(result.into())
}

/// Returns the hash for an interior tree node with the given left and right hashes.
#[must_use]
pub fn node_hash(left: Hash, right: Hash) -> Hash {
    // SHA256(0x01 || left || right)
    // https://tools.ietf.org/html/rfc6962#section-2.1
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left.0);
    hasher.update(right.0);
    let result = hasher.finalize();
    Hash(result.into())
}

/// Maps the tree coordinates `(level, n)` to a dense linear ordering that can
/// be used for hash storage.  Hash storage implementations that store hashes in
/// sequential storage can use this function to compute where to read or write a
/// given hash.
///
/// The stored hash index ordering is given by post-order (leaf, right, root)
/// traversal of the nodes in the tree. For information, see section 3.3 of
/// Crosby and Wallach's paper ["Efficient Data Structures for Tamper-Evident
/// Logging"](https://www.usenix.org/legacy/event/sec09/tech/full_papers/crosby.pdf).
///
/// # Panics
///
/// Panics if the dense index exceeds [`u64::MAX`]. Use
/// [`tree_hash_indexes`] or [`subtree_hash_indexes`] when the index can be
/// derived from an unbounded tree size.
#[must_use]
pub fn stored_hash_index(level: u8, n: u64) -> u64 {
    checked_stored_hash_index(level, n).expect("stored hash index exceeds u64::MAX")
}

/// Checked form of [`stored_hash_index`]. Returns `None` if the dense index
/// exceeds [`u64::MAX`].
#[must_use]
pub fn checked_stored_hash_index(level: u8, n: u64) -> Option<u64> {
    // Level L's n'th hash is written right after level L+1's 2n+1'th hash.
    // Work our way down to the level 0 ordering.
    // We'll add back the original level count at the end.
    let mut n = n;
    for _ in 0..level {
        n = n.checked_mul(2)?.checked_add(1)?;
    }

    // Level 0's n'th hash is written at n+n/2+n/4+... (eventually n/2ⁱ hits zero).
    let mut i = 0_u64;
    while n > 0 {
        i = i.checked_add(n)?;
        n >>= 1;
    }

    i.checked_add(u64::from(level))
}

/// This is the inverse of [`stored_hash_index`].  That is,
/// `split_stored_hash_index(stored_hash_index(level, n)) == level, n`.
///
/// # Panics
///
/// Panics if internal index math fails, which cannot happen for any `u64`.
#[must_use]
pub fn split_stored_hash_index(index: u64) -> (u8, u64) {
    // Determine level 0 record before index.
    // StoredHashIndex(0, n) < 2*n,
    // so the n we want is in [index/2, index/2+log₂(index)].
    let mut n = index / 2;
    let mut index_n = stored_hash_index(0, n);
    debug_assert!(index_n <= index, "bad math");
    // Each new record n adds 1 + trailingZeros(n) hashes.
    // Overflow means the next record's index exceeds u64::MAX >= index.
    while let Some(x) = index_n
        .checked_add(1)
        .and_then(|v| v.checked_add(u64::from((n + 1).trailing_zeros())))
    {
        if x > index {
            break;
        }
        n += 1;
        index_n = x;
    }
    // The hash we want was committed with record n,
    // meaning it is one of (0, n), (1, n/2), (2, n/4), ...
    let level = u8::try_from(index - index_n).unwrap();
    (level, n >> level)
}

/// Returns the number of stored hashes that are expected for a tree with `n` records.
///
/// # Errors
///
/// Returns an error if the count exceeds [`u64::MAX`].
pub fn stored_hash_count(n: u64) -> Result<u64, TlogError> {
    if n == 0 {
        return Ok(0);
    }
    // The tree will have the hashes up to the last leaf hash.
    let mut num_hash = checked_stored_hash_index(0, n - 1)
        .and_then(|index| index.checked_add(1))
        .ok_or_else(storage_index_overflow)?;
    let mut i = n - 1;
    while i & 1 != 0 {
        num_hash = num_hash.checked_add(1).ok_or_else(storage_index_overflow)?;
        i >>= 1;
    }
    Ok(num_hash)
}

fn storage_index_overflow() -> TlogError {
    TlogError::ConditionNotMet("storage index exceeds u64::MAX".into())
}

/// Returns the hashes that must be stored when writing record n with the given data. The hashes
/// should be stored starting at `stored_hash_index(0, n)`. The result will have at most `1 + log₂
/// n` hashes, but it will average just under two per call for a sequence of calls for `n=1..k`.
///
/// `stored_hashes` may read up to `log n` earlier hashes from `r` in order to compute hashes for
/// completed subtrees.
///
/// # Errors
///
/// See `stored_hashes_for_record_hash`.
pub fn stored_hashes<R: HashReader>(n: u64, data: &[u8], r: &R) -> Result<Vec<Hash>, TlogError> {
    stored_hashes_for_record_hash(n, record_hash(data), r)
}

/// This is like [`stored_hashes`] but takes as its second argument `record_hash(data)` instead of
/// data itself.
///
/// # Errors
///
/// Returns an error if `read_hashes` fails to read hashes.
///
/// # Panics
///
/// Panics if `read_hashes` returns an incorrect number of hashes, or there are internal math errors.
pub fn stored_hashes_for_record_hash<R: HashReader>(
    n: u64,
    h: Hash,
    r: &R,
) -> Result<Vec<Hash>, TlogError> {
    // Start with the record hash.
    let mut hashes = vec![h];

    // Build list of indexes needed for hashes for completed subtrees.
    // Each trailing 1 bit in the binary representation of n completes a subtree
    // and consumes a hash from an adjacent subtree.
    let m = u8::try_from((n + 1).trailing_zeros()).unwrap();
    let mut indexes = vec![0_u64; m.into()];
    for i in 0..m {
        // We arrange indexes in sorted order.
        // Note that n >> i is always odd.
        indexes[usize::from(m - 1 - i)] = stored_hash_index(i, (n >> i) - 1);
    }

    // Fetch hashes.
    let old = r.read_hashes(&indexes)?;
    debug_assert_eq!(old.len(), indexes.len(), "bad read_hashes implementation");

    // Build new hashes.
    let mut h = h;
    for i in 0..m {
        h = node_hash(old[usize::from(m - 1 - i)], h);
        hashes.push(h);
    }

    Ok(hashes)
}

/// A `HashReader` can read hashes for nodes in the log's tree structure.
pub trait HashReader {
    /// Returns the hashes with the given stored hash indexes (see [`stored_hash_index`] and
    /// [`split_stored_hash_index`]). May run faster if indexes is sorted in increasing
    /// order.
    ///
    /// # Errors
    ///
    /// Must return a slice of hashes the same length as indexes, or
    /// else it must return a non-nil error.
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError>;
}

/// `EMPTY_HASH` is the hash of the empty tree, per RFC 6962, Section 2.1.
/// It is the hash of the empty string.
pub const EMPTY_HASH: Hash = Hash([
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
]);

/// Computes the hash for the root of the tree with `n` records, using the [`HashReader`] to obtain
/// previously stored hashes (those returned by [`stored_hashes`] during the writes of those `n`
/// records).  `tree_hash` makes a single call to [`HashReader::read_hashes`] requesting at most `1 +
/// log₂ n` hashes.
///
/// # Errors
///
/// Returns an error if `read_hashes` fails to read hashes.
///
/// # Panics
///
/// Panics if `read_hashes` returns a slice of hashes that is not the same
/// length as the requested indexes, or if there are internal math errors.
pub fn tree_hash<R: HashReader>(n: u64, r: &R) -> Result<Hash, TlogError> {
    if n == 0 {
        return Ok(EMPTY_HASH);
    }
    subtree_hash(&Subtree::new(0, n)?, r)
}

/// Computes the indexes needed to compute the hash of the tree with `n` records.
///
/// # Errors
///
/// Returns an error if any required index exceeds [`u64::MAX`].
pub fn tree_hash_indexes(n: u64) -> Result<Vec<u64>, TlogError> {
    if n == 0 {
        return Ok(vec![]);
    }
    Subtree { lo: 0, hi: n }.hash_indexes()
}

/// Returns the storage indexes needed to compute the hash for the subtree.
/// See <https://tools.ietf.org/html/rfc6962#section-2.1>.
///
/// # Errors
///
/// Returns an error if any required index exceeds [`u64::MAX`].
pub fn subtree_hash_indexes(n: &Subtree) -> Result<Vec<u64>, TlogError> {
    n.hash_indexes()
}

/// Computes the hash for the root of the subtree `[lo, hi)`, using the
/// [`HashReader`] to obtain previously stored hashes (those returned by
/// [`stored_hashes`] during the writes of those `hi-lo` records).  `tree_hash`
/// makes a single call to [`HashReader::read_hashes`] requesting at most `1 +
/// log₂ (hi-lo)` hashes.
///
/// # Errors
///
/// Returns an error if `read_hashes` fails to read hashes or if the subtree is
/// invalid.
///
/// # Panics
///
/// Panics if `read_hashes` returns a slice of hashes that is not the same
/// length as the requested indexes, or if there are internal math errors.
pub fn subtree_hash<R: HashReader>(n: &Subtree, r: &R) -> Result<Hash, TlogError> {
    if n.lo == n.hi {
        return Ok(EMPTY_HASH);
    }
    let indexes = n.hash_indexes()?;
    let mut hashes = r.read_hashes(&indexes)?;
    debug_assert_eq!(
        hashes.len(),
        indexes.len(),
        "bad read_hashes implementation"
    );
    let hash = n.hash(&mut hashes);
    debug_assert!(hashes.is_empty(), "bad math in subtree_hash");
    Ok(hash)
}

/// Returns the proof that the tree of size `n` contains the record with
/// index `leaf_index`.
///
/// # Errors
///
/// Returns an error if `read_hashes` fails to read hashes.
///
/// # Panics
///
/// Panics if `read_hashes` returns a slice of hashes that is not the same
/// length as the requested indexes, or if there are internal math errors.
pub fn inclusion_proof<R: HashReader>(n: u64, leaf_index: u64, r: &R) -> Result<Proof, TlogError> {
    subtree_inclusion_proof(&Subtree::new(0, n)?, leaf_index, r)
}

/// Returns the proof that the subtree `n` contains the record with index
/// `leaf_index`.
///
/// # Errors
///
/// Returns an error if `read_hashes` fails to read hashes.
///
/// # Panics
///
/// Panics if `read_hashes` returns a slice of hashes that is not the same
/// length as the requested indexes, or if there are internal math errors.
pub fn subtree_inclusion_proof<R: HashReader>(
    n: &Subtree,
    leaf_index: u64,
    r: &R,
) -> Result<Proof, TlogError> {
    let m = &Subtree::new(
        leaf_index,
        leaf_index
            .checked_add(1)
            .ok_or_else(|| TlogError::ConditionNotMet("leaf index overflow".into()))?,
    )?;

    // SUBTREE_PROOF(start, start + 1, D_n) = PATH(start, D_n)
    let indexes = n.subproof_indexes(m, true)?;

    if indexes.is_empty() {
        return Ok(vec![]);
    }
    let mut hashes = r.read_hashes(&indexes)?;
    debug_assert_eq!(
        hashes.len(),
        indexes.len(),
        "bad read_hashes implementation"
    );
    // SUBTREE_PROOF(start, start + 1, D_n) = PATH(start, D_n)
    let proof = n.subproof(m, &mut hashes, true)?;
    debug_assert!(
        hashes.is_empty(),
        "bad index math in prove_subtree_inclusion"
    );
    Ok(proof)
}

/// Returns the indexes required for the proof that the tree of size `n`
/// contains the record with index `leaf_index`.
///
/// # Errors
///
/// Returns an error if the `[lo, hi)` is not a valid subtree, or if
/// `leaf_index` is not in that subtree.
pub fn inclusion_proof_indexes(n: u64, leaf_index: u64) -> Result<Vec<u64>, TlogError> {
    subtree_inclusion_proof_indexes(&Subtree::new(0, n)?, leaf_index)
}

/// Returns the indexes required for the proof that the subtree `[lo, hi)`
/// contains the record with index `leaf_index`.
///
/// # Errors
///
/// Returns an error if the `[lo, hi)` is not a valid subtree, or if
/// `leaf_index` is not in that subtree.
pub fn subtree_inclusion_proof_indexes(
    n: &Subtree,
    leaf_index: u64,
) -> Result<Vec<u64>, TlogError> {
    // SUBTREE_PROOF(start, start + 1, D_n) = PATH(start, D_n)
    n.subproof_indexes(
        &Subtree::new(
            leaf_index,
            leaf_index
                .checked_add(1)
                .ok_or_else(|| TlogError::ConditionNotMet("leaf index overflow".into()))?,
        )?,
        true,
    )
}

/// Verify an inclusion proof that the tree of size `tree_size` with root hash
/// `root_hash` contains a leaf at index `leaf_index` with hash `hash`. This
/// follows <https://www.rfc-editor.org/rfc/rfc9162#section-2.1.3.2>.
///
/// # Errors
///
/// Will return an error if proof verification fails.
///
/// # Panics
///
/// Will panic if there are internal math errors.
pub fn verify_inclusion_proof(
    proof: &Proof,
    tree_size: u64,
    root_hash: Hash,
    leaf_index: u64,
    leaf_hash: Hash,
) -> Result<(), TlogError> {
    // Delegate to the evaluator with a synthetic `[0, tree_size)` subtree,
    // matching how the MTC spec layers §4.3.3 on top of §4.3.2. A
    // `tree_size` of 0 builds an empty subtree, which
    // `evaluate_subtree_inclusion_proof` rejects with `InvalidProof`, since
    // an empty tree has no leaves to prove inclusion for.
    let subtree = Subtree::new(0, tree_size)?;
    let evaluated = evaluate_subtree_inclusion_proof(proof, &subtree, leaf_index, leaf_hash)?;
    if evaluated == root_hash {
        Ok(())
    } else {
        Err(TlogError::InvalidProof)
    }
}

/// Verify the proof that a leaf at index `leaf_index` and hash `leaf_hash` is
/// included in the subtree `[n_lo, n_hi)` with hash `n_hash`, following
/// <https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-03.html#section-4.3.3>.
///
/// # Errors
///
/// Will return an error if proof verification fails.
pub fn verify_subtree_inclusion_proof(
    proof: &Proof,
    n: &Subtree,
    n_hash: Hash,
    leaf_index: u64,
    leaf_hash: Hash,
) -> Result<(), TlogError> {
    let evaluated = evaluate_subtree_inclusion_proof(proof, n, leaf_index, leaf_hash)?;
    if evaluated == n_hash {
        Ok(())
    } else {
        Err(TlogError::InvalidProof)
    }
}

/// Evaluate a subtree inclusion proof, returning the derived subtree hash.
///
/// Implements the "Evaluating a Subtree Inclusion Proof" procedure from
/// <https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-03.html#section-4.3.2>.
/// Given the proof hashes and the leaf hash, derives the subtree root
/// without requiring it as input. The caller can then verify the result
/// against an external commitment such as a cosignature.
///
/// This is the primitive; both [`verify_inclusion_proof`] and
/// [`verify_subtree_inclusion_proof`] delegate here and compare the
/// result against a caller-supplied root, matching how §4.3.3 of the
/// MTC draft is defined on top of §4.3.2.
///
/// # Errors
///
/// Returns [`TlogError::InvalidProof`] if `leaf_index` is outside the
/// subtree `n` or the proof is malformed.
pub fn evaluate_subtree_inclusion_proof(
    proof: &Proof,
    n: &Subtree,
    leaf_index: u64,
    leaf_hash: Hash,
) -> Result<Hash, TlogError> {
    // 1. Check that [start, end) is a valid subtree and that
    //    start <= index < end. If either do not hold, fail proof evaluation.
    //
    // Validity of [start, end) is already discharged by the `Subtree` type
    // invariant (Subtree::new rejects anything else), so only the index
    // bound needs to be checked here. `checked_sub` handles the
    // `leaf_index < start` case without underflowing.
    let index = leaf_index
        .checked_sub(n.lo)
        .ok_or(TlogError::InvalidProof)?;
    let tree_size = n.hi - n.lo;
    if index >= tree_size {
        return Err(TlogError::InvalidProof);
    }
    // 2. Set fn to index - start and sn to end - start - 1.
    let mut f_n = index;
    let mut s_n = tree_size - 1;
    // 3. Set r to entry_hash.
    let mut r = leaf_hash;
    // 4. For each value p in the inclusion_proof array:
    for p in proof {
        //    1. If sn is 0, then stop the iteration and fail proof evaluation.
        if s_n == 0 {
            return Err(TlogError::InvalidProof);
        }
        //    2. If LSB(fn) is set, or if fn is equal to sn, then:
        if lsb_set(f_n) || f_n == s_n {
            //       1. Set r to HASH(0x01 || p || r).
            r = node_hash(*p, r);
            //       2. Until LSB(fn) is set, right-shift fn and sn equally.
            while !lsb_set(f_n) {
                f_n >>= 1;
                s_n >>= 1;
            }
        } else {
            //       Otherwise:
            //       1. Set r to HASH(0x01 || r || p).
            r = node_hash(r, *p);
        }
        //    3. Finally, right-shift both fn and sn one time.
        f_n >>= 1;
        s_n >>= 1;
    }
    // 5. If sn is not zero, fail proof evaluation.
    if s_n != 0 {
        return Err(TlogError::InvalidProof);
    }
    // 6. Return r as the expected subtree hash.
    Ok(r)
}

/// Reads hashes from an in-memory post-order storage slice, indexed by
/// [`stored_hash_index`].
///
/// Used internally to reconstruct proofs over the Merkle tree whose leaves
/// are a cached layer's node hashes (see [`reconstruct_inclusion_proof`]).
struct SliceReader<'a>(&'a [Hash]);

impl HashReader for SliceReader<'_> {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        indexes
            .iter()
            .map(|&i| {
                usize::try_from(i)
                    .ok()
                    .and_then(|i| self.0.get(i).copied())
                    .ok_or(TlogError::BadMath)
            })
            .collect()
    }
}

/// Returns `1 << level`, erroring on an out-of-range `level`.
fn layer_width(level: u8) -> Result<u64, TlogError> {
    if level >= 64 {
        return Err(TlogError::BadMath);
    }
    Ok(1_u64 << level)
}

/// Number of nodes on the layer at `level` of `subtree`, i.e. the number of
/// leaves of the Merkle tree built over that layer: `ceil((hi - lo) / 2^level)`.
fn subtree_layer_len(subtree: &Subtree, level: u8) -> Result<u64, TlogError> {
    let width = layer_width(level)?;
    Ok((subtree.hi - subtree.lo).div_ceil(width))
}

/// Returns the aligned level-`level` node of `subtree` that contains
/// `leaf_index`, i.e. the subtree `[lo + q*2^level, min(lo + (q+1)*2^level, hi))`
/// where `q = (leaf_index - lo) >> level`.
fn containing_layer_node(
    subtree: &Subtree,
    level: u8,
    leaf_index: u64,
) -> Result<Subtree, TlogError> {
    if !subtree.contains(leaf_index) {
        return Err(TlogError::ConditionNotMet(format!(
            "{subtree} does not contain leaf {leaf_index}"
        )));
    }
    let width = layer_width(level)?;
    let q = (leaf_index - subtree.lo) / width;
    let node_lo = subtree.lo + q * width;
    let node_hi = node_lo.saturating_add(width).min(subtree.hi);
    Subtree::new(node_lo, node_hi)
}

/// Builds an in-memory post-order storage for the Merkle tree whose leaves are
/// `cached_layer`, treating each cached hash as an opaque leaf hash (not a
/// record to be re-hashed). The result is indexed by [`stored_hash_index`] and
/// can be read via [`SliceReader`].
fn build_layer_storage(cached_layer: &[Hash]) -> Result<Vec<Hash>, TlogError> {
    let m = u64::try_from(cached_layer.len()).map_err(|_| TlogError::BadMath)?;
    let mut storage: Vec<Hash> =
        Vec::with_capacity(usize::try_from(stored_hash_count(m)?).unwrap_or(0));
    for (j, &h) in cached_layer.iter().enumerate() {
        let j = u64::try_from(j).map_err(|_| TlogError::BadMath)?;
        let hashes = stored_hashes_for_record_hash(j, h, &SliceReader(&storage))?;
        storage.extend(hashes);
    }
    Ok(storage)
}

/// Returns the shallowest level `d` (counted from the leaves, so level 0 is the
/// leaves) such that caching the layer at `d` of `subtree` yields at most
/// `max_nodes` nodes, i.e. the smallest `d` with `ceil((hi - lo) / 2^d) <= max_nodes`.
///
/// This is a policy helper for callers that want to bound the size of the
/// cached layer (e.g. a fixed predistribution budget). Choosing the shallowest
/// conforming level minimizes the per-entry proof prefix (which has at most `d`
/// hashes) while keeping the layer within budget. Pass the result to
/// [`cache_layer`], [`inclusion_proof_prefix`], and
/// [`reconstruct_inclusion_proof`]; store it alongside the cache, since
/// reconstruction requires the same `level`.
///
/// The per-entry prefix bound `d` grows by one each time the subtree size
/// doubles. To bound the prefix instead of the cache, choose `level` directly.
///
/// # Errors
///
/// Returns an error if `max_nodes` is 0, or (only for astronomically large
/// subtrees) if no level below 64 satisfies the bound.
pub fn level_for_max_nodes(subtree: &Subtree, max_nodes: u64) -> Result<u8, TlogError> {
    if max_nodes == 0 {
        return Err(TlogError::ConditionNotMet(
            "`max_nodes` must be nonzero".into(),
        ));
    }
    let n = subtree.hi - subtree.lo;
    for level in 0..64_u8 {
        if n.div_ceil(1_u64 << level) <= max_nodes {
            return Ok(level);
        }
    }
    Err(TlogError::ConditionNotMet(format!(
        "no level < 64 caps {subtree} to {max_nodes} nodes"
    )))
}

/// Computes and returns the hashes of the nodes on the layer at `level` of
/// `subtree`, left to right.
///
/// The layer at `level` consists of the aligned nodes covering `2^level`
/// entries each (the rightmost node may cover fewer), namely the subtrees
/// `[lo + j*2^level, min(lo + (j+1)*2^level, hi))` for `j = 0, 1, ...`. These
/// `M = ceil((hi - lo) / 2^level)` hashes are the leaves of a Merkle tree whose
/// Merkle Tree Hash equals the root of `subtree` (see [`cached_layer_root`]).
///
/// Caching a layer lets a party reconstruct the upper part of any subtree
/// inclusion proof without access to the full tree: given a short per-entry
/// *proof prefix* up to the cached layer (see [`inclusion_proof_prefix`]),
/// [`reconstruct_inclusion_proof`] rebuilds the complete proof to the subtree
/// root. For any level with more than one node, the subtree root is not itself
/// a cached node: it is derived by hashing the layer (see [`cached_layer_root`]),
/// never stored. A `level` of 0 caches every leaf. At the other extreme, a
/// `level` at or above `ceil(log2(hi - lo))` collapses the layer to a single
/// node equal to the subtree root; this is a degenerate no-op cache, since the
/// proof prefix then spans the whole subtree and reconstruction adds nothing.
///
/// # Errors
///
/// Returns an error if `level >= 64`, if `read_hashes` fails, or if a computed
/// layer node is not a valid [`Subtree`].
pub fn cache_layer<R: HashReader>(
    subtree: &Subtree,
    level: u8,
    r: &R,
) -> Result<Vec<Hash>, TlogError> {
    let width = layer_width(level)?;
    let mut layer = Vec::new();
    let mut lo = subtree.lo;
    while lo < subtree.hi {
        let hi = lo.saturating_add(width).min(subtree.hi);
        layer.push(subtree_hash(&Subtree::new(lo, hi)?, r)?);
        lo = hi;
    }
    Ok(layer)
}

/// Computes the Merkle Tree Hash over `cached_layer`, treating each cached hash
/// as a leaf. When `cached_layer` was produced by [`cache_layer`] over a
/// subtree, this equals that subtree's root hash. This lets a party holding
/// only the cached layer verify it against an external commitment (e.g. a
/// cosignature over the subtree) before serving reconstructed proofs.
///
/// # Errors
///
/// Returns an error on internal storage-index math failures.
pub fn cached_layer_root(cached_layer: &[Hash]) -> Result<Hash, TlogError> {
    let m = u64::try_from(cached_layer.len()).map_err(|_| TlogError::BadMath)?;
    if m == 0 {
        return Ok(EMPTY_HASH);
    }
    let storage = build_layer_storage(cached_layer)?;
    tree_hash(m, &SliceReader(&storage))
}

/// Returns the *proof prefix* for `leaf_index`: the inclusion proof from the
/// leaf up to its aligned level-`level` ancestor node, i.e. the bottom portion
/// of the full subtree inclusion proof that lies strictly below the cached
/// layer.
///
/// This is the small, per-entry part of an inclusion proof that a party must
/// retain (or publish) alongside a single cached layer; the upper part is
/// recovered by [`reconstruct_inclusion_proof`]. It has at most `level` hashes.
///
/// # Errors
///
/// Returns an error if `leaf_index` is outside `subtree`, if `level >= 64`, or
/// if `read_hashes` fails.
pub fn inclusion_proof_prefix<R: HashReader>(
    subtree: &Subtree,
    level: u8,
    leaf_index: u64,
    r: &R,
) -> Result<Proof, TlogError> {
    let node = containing_layer_node(subtree, level, leaf_index)?;
    subtree_inclusion_proof(&node, leaf_index, r)
}

/// Reconstructs a full subtree inclusion proof for `leaf_index` from a cached
/// layer and a proof prefix.
///
/// Given `cached_layer` (the layer at `level` of `subtree`, as produced by
/// [`cache_layer`]) and `prefix` (the proof from the leaf up to its level-`level`
/// ancestor, as produced by [`inclusion_proof_prefix`]), this returns a proof
/// identical to [`subtree_inclusion_proof`] for the same leaf: `prefix`
/// followed by the reconstructed upper hashes.
///
/// The upper hashes are the siblings on the path from the leaf's level-`level`
/// ancestor to the subtree root. Each such sibling is a node at height at or
/// above the cached layer, so its hash is computable from `cached_layer` alone
/// (as an inclusion proof of leaf `(leaf_index - lo) >> level` in the Merkle
/// tree over the cached layer). No access to the full tree is required.
///
/// # Errors
///
/// Returns an error if `leaf_index` is outside `subtree`, if `level >= 64`, or
/// if `cached_layer`'s length does not match the layer at `level` of `subtree`.
pub fn reconstruct_inclusion_proof(
    cached_layer: &[Hash],
    subtree: &Subtree,
    level: u8,
    leaf_index: u64,
    prefix: &Proof,
) -> Result<Proof, TlogError> {
    if !subtree.contains(leaf_index) {
        return Err(TlogError::ConditionNotMet(format!(
            "{subtree} does not contain leaf {leaf_index}"
        )));
    }
    let width = layer_width(level)?;
    let m = u64::try_from(cached_layer.len()).map_err(|_| TlogError::BadMath)?;
    if m != subtree_layer_len(subtree, level)? {
        return Err(TlogError::ConditionNotMet(format!(
            "cached layer has {m} nodes, expected {} for {subtree} at level {level}",
            subtree_layer_len(subtree, level)?
        )));
    }
    // Index of the leaf's level-`level` ancestor among the cached-layer nodes.
    let q = (leaf_index - subtree.lo) / width;
    let storage = build_layer_storage(cached_layer)?;
    let upper = inclusion_proof(m, q, &SliceReader(&storage))?;

    let mut full = Vec::with_capacity(prefix.len() + upper.len());
    full.extend_from_slice(prefix);
    full.extend(upper);
    Ok(full)
}

/// Returns the proof that the tree of size `n` contains as a prefix all the
/// records from the tree of smaller size `m`.
///
/// # Errors
///
/// Returns an error if the inputs or proof are invalid or if `read_hashes`
/// fails to read hashes.
///
/// # Panics
///
/// Panics if `read_hashes` returns a slice of hashes that is not the same
/// length as the requested indexes, or if there are internal math errors.
pub fn consistency_proof<R: HashReader>(n: u64, m: u64, r: &R) -> Result<Proof, TlogError> {
    // SUBTREE_PROOF(0, end, D_n) = PROOF(end, D_n)
    subtree_consistency_proof(n, &Subtree::new(0, m)?, r)
}

/// Returns the proof that the tree of size `tree_size` is consistent with the
///  subtree `m` following
/// <https://www.ietf.org/archive/id/draft-davidben-tls-merkle-tree-certs-06.html#section-4.2>.
///
/// # Errors
///
/// Returns an error if the inputs or proof are invalid or if `read_hashes`
/// fails to read hashes.
///
/// # Panics
///
/// Panics if `read_hashes` returns a slice of hashes that is not the same
/// length as the requested indexes, or if there are internal math errors.
pub fn subtree_consistency_proof<R: HashReader>(
    tree_size: u64,
    m: &Subtree,
    r: &R,
) -> Result<Proof, TlogError> {
    let n = Subtree::new(0, tree_size)?;
    if m.lo == m.hi {
        if !n.contains_subtree(m) {
            return Err(TlogError::ConditionNotMet(format!(
                "{n} does not contain {m}"
            )));
        }
        return Ok(vec![]);
    }
    let indexes = n.subproof_indexes(m, true)?;
    if indexes.is_empty() {
        return Ok(vec![]);
    }
    let mut hashes = r.read_hashes(&indexes)?;
    debug_assert_eq!(
        hashes.len(),
        indexes.len(),
        "bad read_hashes implementation"
    );
    let proof = n.subproof(m, &mut hashes, true)?;
    debug_assert!(
        hashes.is_empty(),
        "bad index math in subtree_consistency_proof"
    );
    Ok(proof)
}

/// Builds the list of indexes needed to construct the proof that
/// the tree of size `n` contains as a prefix all the records from the tree of
/// smaller size `m`.
///
/// # Errors
///
/// Will return an error if the parameters are invalid.
pub fn consistency_proof_indexes(n: u64, m: u64) -> Result<Vec<u64>, TlogError> {
    subtree_consistency_proof_indexes(n, &Subtree::new(0, m)?)
}

/// Builds the list of indexes needed to construct the proof that the tree of
/// size `tree_size` is consistent with the subtree `m`.
///
/// # Errors
///
/// Will return an error if the parameters are invalid.
pub fn subtree_consistency_proof_indexes(
    tree_size: u64,
    m: &Subtree,
) -> Result<Vec<u64>, TlogError> {
    let n = Subtree::new(0, tree_size)?;
    if m.lo == m.hi {
        return if n.contains_subtree(m) {
            Ok(vec![])
        } else {
            Err(TlogError::ConditionNotMet(format!(
                "{n} does not contain {m}"
            )))
        };
    }
    n.subproof_indexes(m, true)
}

/// Verify a consistency proof that the tree of size `n` with hash `root_hash`
/// contains the tree of size `m` with hash `m_hash` as a prefix. This follows
/// <https://www.rfc-editor.org/rfc/rfc9162#section-2.1.4.2>.
///
/// # Errors
///
/// Will return an error if proof verification fails.
pub fn verify_consistency_proof(
    proof: &[Hash],
    n: u64,
    root_hash: Hash,
    m: u64,
    m_hash: Hash,
) -> Result<(), TlogError> {
    if m == 0 {
        if !proof.is_empty() || m_hash != EMPTY_HASH || (n == 0 && root_hash != EMPTY_HASH) {
            return Err(TlogError::InvalidProof);
        }
        return Ok(());
    }
    verify_subtree_consistency_proof(proof, n, root_hash, &Subtree::new(0, m)?, m_hash)
}

/// Verify a subtree consistency proof that the tree of size `n` with hash
/// `root_hash` is consistent with the subtree `m` with hash
/// `subtree_hash`. This follows
/// <https://www.ietf.org/archive/id/draft-davidben-tls-merkle-tree-certs-06.html#section-4.3.2>.
///
/// # Errors
///
/// Will return an error if proof verification fails.
pub fn verify_subtree_consistency_proof(
    proof: &[Hash],
    n: u64,
    root_hash: Hash,
    m: &Subtree,
    subtree_hash: Hash,
) -> Result<(), TlogError> {
    let Subtree { lo: start, hi: end } = *m;

    // Check that `[start, end)` is a valid subtree, and that `end <= n`. If either do not hold, fail proof verification. These checks imply `0 <= start <= end <= n`; the empty case `start == end` is handled separately below.
    if end > n {
        return Err(TlogError::InvalidProof);
    }
    if start == end {
        return if proof.is_empty()
            && subtree_hash == EMPTY_HASH
            && (n != 0 || root_hash == EMPTY_HASH)
        {
            Ok(())
        } else {
            Err(TlogError::InvalidProof)
        };
    }

    // Set `fn` to `start`, `sn` to `end - 1`, and `tn` to `n - 1`.
    let mut f_n = start;
    let mut s_n = end - 1;
    let mut t_n = n - 1;
    let mut f_r: Hash;
    let mut s_r: Hash;
    // If `sn` is `tn`, then:
    if s_n == t_n {
        // Until `fn` is `sn`, right-shift `fn`, `sn`, and `tn` equally.
        while f_n != s_n {
            f_n >>= 1;
            s_n >>= 1;
            t_n >>= 1;
        }
    } else
    // Otherwise:
    {
        // Until `LSB(sn)` is not set or `fn` is `sn`, right-shift `fn`, `sn`, and `tn` equally.
        while lsb_set(s_n) && f_n != s_n {
            f_n >>= 1;
            s_n >>= 1;
            t_n >>= 1;
        }
    }
    // If `fn` is `sn`, set `fr` and `sr` to `node_hash`.
    let proof_offset;
    if f_n == s_n {
        f_r = subtree_hash;
        s_r = subtree_hash;
        proof_offset = 0;
    } else
    // Otherwise:
    {
        // If `proof` is an empty array, stop and fail verification.
        if proof.is_empty() {
            return Err(TlogError::InvalidProof);
        }
        // Remove the first value of the `proof` array and set `fr` and `sr` to the removed value.
        f_r = proof[0];
        s_r = proof[0];
        proof_offset = 1;
    }
    // For each value `c` in the `proof` array:
    for &c in proof.iter().skip(proof_offset) {
        // If `tn` is `0`, then stop the iteration and fail the proof verification.
        if t_n == 0 {
            return Err(TlogError::InvalidProof);
        }
        // If `LSB(sn)` is set, or if `sn` is equal to `tn`, then:
        if lsb_set(s_n) || s_n == t_n {
            // If `fn < sn`, set `fr` to `HASH(0x01 || c || fr)`.
            if f_n < s_n {
                f_r = node_hash(c, f_r);
            }
            // Set `sr` to `HASH(0x01 || c || sr)`.
            s_r = node_hash(c, s_r);
            // Until `LSB(sn)` is set, right-shift `fn`, `sn`, and `tn` equally.
            while !lsb_set(s_n) {
                f_n >>= 1;
                s_n >>= 1;
                t_n >>= 1;
            }
        }
        // Otherwise:
        else {
            // Set `sr` to `HASH(0x01 || sr || c)`.
            s_r = node_hash(s_r, c);
        }
        // Right-shift `fn`, `sn`, and `tn` once more.
        f_n >>= 1;
        s_n >>= 1;
        t_n >>= 1;
    }
    // Compare `tn` to `0`, `fr` to `node_hash`, and `sr` to `root_hash`. If any are not equal, fail the proof verification. If all are equal, accept the proof.
    if t_n == 0 && f_r == subtree_hash && s_r == root_hash {
        Ok(())
    } else {
        Err(TlogError::InvalidProof)
    }
}

// Return whether LSB(i) is set.
fn lsb_set(i: u64) -> bool {
    (i & 1) == 1
}

/// A subtree of a Merkle Tree of size `n` is defined by two integers `lo` and
/// `hi` such that:
/// - 0 ≤ lo ≤ hi ≤ n
/// - if `s` is the smallest power of two `≥ hi - lo`, `lo` is a multple of `s`
///
/// <https://www.ietf.org/archive/id/draft-davidben-tls-merkle-tree-certs-06.html#section-4.1>
#[derive(Debug, PartialEq, Eq)]
pub struct Subtree {
    lo: u64,
    hi: u64,
}

impl fmt::Display for Subtree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}, {})", self.lo, self.hi)
    }
}

impl Subtree {
    /// Returns a subtree for the given range.
    ///
    /// # Errors
    ///
    /// Will return an error if `[lo, hi)` is not a valid subtree.
    pub fn new(lo: u64, hi: u64) -> Result<Self, TlogError> {
        if lo > hi {
            return Err(TlogError::ConditionNotMet("`lo <= hi`".into()));
        }
        let size = hi - lo;
        if size > (1_u64 << 63) {
            return if lo == 0 {
                Ok(Self { lo, hi })
            } else {
                Err(TlogError::ConditionNotMet(
                    "`lo` must be zero when the subtree size exceeds 2^63".into(),
                ))
            };
        }
        let s = size.next_power_of_two();
        if lo & (s - 1) != 0 {
            return Err(TlogError::ConditionNotMet(
                "`lo` must be a multiple of the next power of two ≥ `hi - lo`".into(),
            ));
        }
        Ok(Self { lo, hi })
    }
    /// Return the lower (inclusive) bound on indices in the subtree.
    #[must_use]
    pub fn lo(&self) -> u64 {
        self.lo
    }
    /// Return the upper (exclusive) bound on indices in the subtree.
    #[must_use]
    pub fn hi(&self) -> u64 {
        self.hi
    }
    /// Return whether or not the subtree contains the given leaf index.
    #[must_use]
    pub fn contains(&self, leaf_index: u64) -> bool {
        (self.lo..self.hi).contains(&leaf_index)
    }
    /// Return whether or not the subtree contains the given subtree.
    fn contains_subtree(&self, other: &Subtree) -> bool {
        self.lo <= other.lo && other.hi <= self.hi
    }
    /// Return left and right children.
    fn children(&self) -> (Self, Self) {
        let (k, _) = maxpow2(self.hi - self.lo);
        (
            Self {
                lo: self.lo,
                hi: self.lo + k,
            },
            Self {
                lo: self.lo + k,
                hi: self.hi,
            },
        )
    }
    /// Returns two subtrees that efficiently cover `[lo, hi)`.
    ///
    /// # Errors
    ///
    /// Will return an error if `lo > hi`.
    pub fn split_interval(lo: u64, hi: u64) -> Result<(Self, Self), TlogError> {
        if lo > hi {
            return Err(TlogError::ConditionNotMet("`lo <= hi`".into()));
        }
        if hi - lo <= 1 {
            return Ok((Self { lo, hi }, Self { lo: hi, hi }));
        }
        let last = hi - 1;
        // Find where `lo` and `last`'s tree paths diverge. The two subtrees
        // will be on either side of the split.
        // SAFETY: `lo ^ last` is guaranteed to be non-zero, so `ilog2` won't panic.
        let split = (lo ^ last).ilog2();
        let mask = (1 << split) - 1;
        let mid = last & !mask;
        // Maximize the left endpoint. This is just before `lo`'s path leaves
        // the right edge of its new subtree.
        let left_split = if (!lo & mask) == 0 {
            0
        } else {
            (!lo & mask).ilog2() + 1
        };
        let left = lo & !((1 << left_split) - 1);

        Ok((Self { lo: left, hi: mid }, Self { lo: mid, hi }))
    }
}

// Strategy used for combining items in `walk_subproof`.
#[derive(Clone, Copy)]
enum CombinationStrategy {
    /// For subproofs of indexes. Order is [sibling, recursive] on
    /// right-recursion in order to preserve index ordering.
    Index,
    /// For subproofs of hashes. Order is always [recursive, sibling].
    Hash,
}

impl Subtree {
    /// Helper function to compute the `MTH` traversal logic from
    /// <https://datatracker.ietf.org/doc/html/rfc9162#section-2.1.1>.
    ///
    /// Repeatedly partition the tree into a left side with 2^level nodes, for
    /// as large a level as possible, and a right side with the fringe and call
    /// `f` to update some state for each level.
    ///
    /// This function is generic over:
    /// - `F`: The type of closure that performs the action.
    fn walk_hash<F>(&self, f: &mut F)
    where
        F: FnMut(u8, u64),
    {
        let mut lo = self.lo;
        while lo < self.hi {
            let level = u8::try_from((self.hi - lo).ilog2()).unwrap();
            let k = 1 << level;
            debug_assert!(lo & (k - 1) == 0 && lo < self.hi, "bad math in walk_hash");
            f(level, lo);
            lo += k;
        }
    }

    /// Returns the storage indexes needed to compute the subtree's root hash.
    /// See <https://tools.ietf.org/html/rfc6962#section-2.1>.
    ///
    /// # Errors
    ///
    /// Returns an error if a required index exceeds [`u64::MAX`].
    fn hash_indexes(&self) -> Result<Vec<u64>, TlogError> {
        let mut need = Vec::new();
        let mut overflow = false;
        let mut get_indexes = |level: u8, lo: u64| {
            let n = lo >> level;
            let Some(index) = checked_stored_hash_index(level, n) else {
                overflow = true;
                return;
            };
            need.push(index);
        };
        self.walk_hash(&mut get_indexes);
        if overflow {
            return Err(storage_index_overflow());
        }
        Ok(need)
    }

    /// Computes the subtree's root hash, assuming that `hashes` are the hashes
    /// corresponding to the indexes returned by `hash_indexes`.  It consumes
    /// the requisite hashes from `hashes`.
    ///
    /// # Panics
    ///
    /// Panics if there are internal math errors.
    fn hash(&self, hashes: &mut Vec<Hash>) -> Hash {
        if self.lo == self.hi {
            return EMPTY_HASH;
        }
        let mut num_hashes = 0;
        let mut get_hash = |_: u8, _: u64| {
            num_hashes += 1;
        };
        self.walk_hash(&mut get_hash);

        debug_assert!(
            hashes.len() >= num_hashes,
            "not enough hashes for reconstruction"
        );

        // The indexes are sorted in increasing order. In order to compute the
        // root hash, start from the rightmost index and hash up.

        hashes
            .drain(0..num_hashes)
            .rev()
            .reduce(|fringe, sibling| node_hash(sibling, fringe))
            // This expect is safe because the loop to calculate num_tree ensures
            // it's > 0 if the subtree has a non-zero range.
            .expect("num_tree must be positive for a valid subtree range")
    }

    /// Helper function to implement the `SUBTREE_SUBPROOF` traversal logic from
    /// <https://www.ietf.org/archive/id/draft-davidben-tls-merkle-tree-certs-06.html#section-4.3.1>.
    ///
    /// This can used to construct (sub)tree inclusion proofs and (sub)tree
    /// consistency proofs. This implementation of the algorithm uses absolute
    /// indexes as opposed to the relative indexes described in the spec.
    ///
    /// In order to calculate either the storage hash indexes needed for the
    /// subproof or the subproof hashes, this function is generic over:
    /// - `T`: The type of item to be collected (`u64` or `Hash`).
    /// - `F`: The type of the closure that performs the action.
    ///
    /// When computing indexes, `strategy` indicates how to combine items.
    /// Indexes are kept in increasing order as that may make retrieval from
    /// backend storage more efficient, but for hashes the sibling node's hash
    /// is always appended to the recursive proof according to the spec.
    fn walk_subproof<T, F>(
        &self,
        m: &Subtree,
        known: bool,
        f: &mut F,
        strategy: CombinationStrategy,
    ) -> Result<Vec<T>, TlogError>
    where
        F: FnMut(&Subtree) -> Result<Vec<T>, TlogError>,
    {
        if !self.contains_subtree(m) {
            return Err(TlogError::ConditionNotMet(format!(
                "{self} does not contain {m}"
            )));
        }
        // Base case: the subtrees are equal.
        if m == self {
            // If the subtree was one of the inputs it is `known` and there is
            // no need to return it.
            return if known { Ok(vec![]) } else { f(self) };
        }

        // Recursive step: traverse the children.
        let (left, right) = self.children();
        if left.contains_subtree(m) {
            // `m` is fully included in the left child.
            //
            // Recurse on the left, fully include the right.
            let (mut recursive_proof, mut sibling) =
                (left.walk_subproof(m, known, f, strategy)?, f(&right)?);
            recursive_proof.append(&mut sibling);
            Ok(recursive_proof)
        } else {
            let mut sibling = f(&left)?;
            let mut recursive_proof = if right.contains_subtree(m) {
                // `m` is fully included in the right child.
                //
                // Fully include the left, recurse on the right.
                right.walk_subproof(m, known, f, strategy)?
            } else {
                // `m` is fully included in `self`, but not fully included in
                // either the left or right child. This implies `m` has the left
                // child as a prefix and spills over into the right child
                // (otherwise, `m` would not be a valid subtree).
                //
                // Fully include the left, recurse on right child of `m` with
                // `known` set to false as the right child of `m` was not one of
                // the inputs to the algorithm.
                let (m_left, m_right) = m.children();
                debug_assert!(m_left == left, "expected left children to match");
                right.walk_subproof(&m_right, false, f, strategy)?
            };

            match strategy {
                CombinationStrategy::Hash => {
                    // Always append the sibling to the end of the recursive proof.
                    recursive_proof.append(&mut sibling);
                    Ok(recursive_proof)
                }
                CombinationStrategy::Index => {
                    // Prepend the indexes needed to compute the sibling in
                    // order to keep the indexes in increasing order.
                    sibling.append(&mut recursive_proof);
                    Ok(sibling)
                }
            }
        }
    }

    /// Returns the storage hash indexes needed for the subproof.
    fn subproof_indexes(&self, m: &Subtree, known: bool) -> Result<Vec<u64>, TlogError> {
        // Get all hash indexes for a given subtree.
        let mut get_indexes = |t: &Subtree| t.hash_indexes();

        self.walk_subproof(m, known, &mut get_indexes, CombinationStrategy::Index)
    }

    /// Returns the hashes for the subproof.
    fn subproof(
        &self,
        m: &Subtree,
        hashes: &mut Vec<Hash>,
        known: bool,
    ) -> Result<Proof, TlogError> {
        // Reconstruct a single hash for a subtree and wrap it in a Vec.
        // The closure captures the mutable `hashes` vector to pass it to `reconstruct_hash`.
        let mut get_hash =
            |t: &Subtree| -> Result<Vec<Hash>, TlogError> { Ok(vec![t.hash(hashes)]) };

        self.walk_subproof(m, known, &mut get_hash, CombinationStrategy::Hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In-memory `HashReader` backing every test in this module.
    ///
    /// Tests that exercise the tile-encoding layer (the integration test
    /// that pairs this with `TileHashReader`) live in `tlog_tiles`, since
    /// `Tile` and friends belong to that crate.
    type TestHashStorage = Vec<Hash>;

    impl HashReader for TestHashStorage {
        fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
            // It's not required by HashReader that indexes be in increasing order,
            // but check that the functions we are testing only ever ask for
            // indexes in increasing order.
            let mut prev_index = 0;
            for (i, &index) in indexes.iter().enumerate() {
                if i != 0 && index <= prev_index {
                    return Err(TlogError::IndexesOutOfOrder);
                }
                prev_index = index;
            }

            let mut out = Vec::with_capacity(indexes.len());
            for &index in indexes {
                out.push(self[usize::try_from(index).unwrap()]);
            }
            Ok(out)
        }
    }

    #[test]
    fn test_split_stored_hash_index() {
        for l in 0..10 {
            for n in 0..100 {
                let x = stored_hash_index(l, n);
                let (l1, n1) = split_stored_hash_index(x);
                assert_eq!(l1, l);
                assert_eq!(n1, n);
            }
        }

        for index in [u64::MAX, u64::MAX - 1, u64::MAX - 64, u64::MAX - 65] {
            let (l, n) = split_stored_hash_index(index);
            assert_eq!(checked_stored_hash_index(l, n), Some(index));
        }
        assert_eq!(split_stored_hash_index(u64::MAX), (0, 1 << 63));
        assert_eq!(split_stored_hash_index(u64::MAX - 1), (63, 0));
    }

    #[test]
    fn test_new_subtree() {
        // Valid subtrees.
        assert!(Subtree::new(0, 1).is_ok());
        assert!(Subtree::new(36, 39).is_ok());
        assert!(Subtree::new(0, 0).is_ok());
        assert!(Subtree::new(u64::MAX, u64::MAX).is_ok());
        assert!(Subtree::new(0, u64::MAX).is_ok());

        // Invalid subtrees.
        assert!(Subtree::new(39, 36).is_err());
        assert!(Subtree::new(123, 456).is_err());
        assert!(Subtree::new(1 << 62, (1 << 63) + 1).is_err());

        for (start, end) in [
            (0, (1 << 47) + 1),
            (0, (1 << 48) - 1),
            (0, (1 << 63) + 1),
            (0, u64::MAX),
        ] {
            assert!(Subtree::new(start, end).is_ok(), "[{start}, {end})");
        }
        for (start, end) in [
            (1 << 46, (1 << 47) + 1),
            (1 << 46, (1 << 48) - 1),
            (1 << 62, (1 << 63) + 1),
        ] {
            assert!(Subtree::new(start, end).is_err(), "[{start}, {end})");
        }
    }

    #[test]
    fn test_evaluate_subtree_inclusion_proof_rejects_out_of_range() {
        // Build a small tree of size 4 so we have a non-trivial subtree.
        let mut leaves = Vec::new();
        let mut storage = TestHashStorage::new();
        for i in 0..4u64 {
            let data = format!("leaf {i}");
            leaves.push(record_hash(data.as_bytes()));
            let hashes = stored_hashes(i, data.as_bytes(), &storage).unwrap();
            storage.extend(hashes);
        }
        let subtree = Subtree::new(0, 4).unwrap();
        let proof = subtree_inclusion_proof(&subtree, 2, &storage).unwrap();

        // leaf_index below subtree.lo underflows.
        assert!(
            evaluate_subtree_inclusion_proof(&proof, &Subtree::new(2, 4).unwrap(), 1, leaves[1])
                .is_err()
        );
        // leaf_index at or above subtree.hi is rejected.
        assert!(evaluate_subtree_inclusion_proof(&proof, &subtree, 4, leaves[0]).is_err());
        // Empty proof when the leaf needs one is rejected by step 5 of
        // draft-ietf-plants-merkle-tree-certs §4.3.2 ("If sn is not zero,
        // fail proof evaluation"): with a 4-leaf subtree the inclusion loop
        // never executes, so the algorithm reaches step 5 with sn still
        // equal to its initial value of `end - start - 1`.
        let empty_proof: Proof = Vec::new();
        assert!(evaluate_subtree_inclusion_proof(&empty_proof, &subtree, 2, leaves[2]).is_err());
    }

    #[test]
    fn test_verify_inclusion_proof_rejects_zero_tree_size() {
        let err = verify_inclusion_proof(&Vec::new(), 0, EMPTY_HASH, 0, EMPTY_HASH).unwrap_err();
        assert!(matches!(err, TlogError::InvalidProof));
    }

    #[test]
    fn test_empty_tree() {
        assert_eq!(tree_hash(0, &TestHashStorage::new()).unwrap(), EMPTY_HASH);
        let empty = Subtree::new(4, 4).unwrap();
        assert_eq!(
            subtree_hash(&empty, &TestHashStorage::new()).unwrap(),
            EMPTY_HASH
        );
        assert_eq!(subtree_hash_indexes(&empty).unwrap(), Vec::<u64>::new());
        assert_eq!(
            subtree_consistency_proof_indexes(4, &empty).unwrap(),
            Vec::<u64>::new()
        );
        assert_eq!(
            subtree_consistency_proof(4, &empty, &TestHashStorage::new()).unwrap(),
            Vec::<Hash>::new()
        );
        verify_subtree_consistency_proof(&[], 4, Hash::default(), &empty, EMPTY_HASH).unwrap();
        verify_subtree_consistency_proof(
            &[Hash::default()],
            4,
            Hash::default(),
            &empty,
            EMPTY_HASH,
        )
        .unwrap_err();
        verify_subtree_consistency_proof(&[], 4, Hash::default(), &empty, Hash::default())
            .unwrap_err();

        // Empty tree.
        let empty_tree = Subtree::new(0, 0).unwrap();
        verify_subtree_consistency_proof(&[], 0, EMPTY_HASH, &empty_tree, EMPTY_HASH).unwrap();
        verify_subtree_consistency_proof(&[], 0, Hash::default(), &empty_tree, EMPTY_HASH)
            .unwrap_err();
        verify_consistency_proof(&[], 0, EMPTY_HASH, 0, EMPTY_HASH).unwrap();
        verify_consistency_proof(&[], 0, EMPTY_HASH, 1, EMPTY_HASH).unwrap_err();
        verify_consistency_proof(&[], 0, Hash::default(), 0, EMPTY_HASH).unwrap_err();
        verify_consistency_proof(&[], 1, Hash::default(), 0, Hash::default()).unwrap_err();
        verify_consistency_proof(&[Hash::default()], 1, Hash::default(), 0, EMPTY_HASH)
            .unwrap_err();
        verify_consistency_proof(&[Hash::default()], 0, Hash::default(), 1, EMPTY_HASH)
            .unwrap_err();

        // Tree with single leaf.
        verify_inclusion_proof(&vec![], 1, Hash::default(), 0, Hash::default()).unwrap();
        verify_consistency_proof(&[], 1, Hash::default(), 1, Hash::default()).unwrap();
    }

    #[test]
    fn test_tree_hash_indexes_reject_unrepresentable_storage_index() {
        let largest_representable = (1_u64 << 63) + 1;
        assert_eq!(
            tree_hash_indexes(largest_representable).unwrap(),
            vec![u64::MAX - 1, u64::MAX]
        );
        assert_eq!(stored_hash_count(1_u64 << 63).unwrap(), u64::MAX);

        let first_unrepresentable = largest_representable + 1;
        let subtree = Subtree::new(0, first_unrepresentable).unwrap();
        assert!(tree_hash_indexes(first_unrepresentable).is_err());
        assert!(subtree_hash_indexes(&subtree).is_err());
        assert!(stored_hash_count(largest_representable).is_err());
    }

    #[test]
    fn test_subtrees_split_interval() {
        assert_eq!(
            Subtree::split_interval(9, 9).unwrap(),
            (Subtree::new(9, 9).unwrap(), Subtree::new(9, 9).unwrap())
        );
        assert_eq!(
            Subtree::split_interval(123, 124).unwrap(),
            (
                Subtree::new(123, 124).unwrap(),
                Subtree::new(124, 124).unwrap()
            )
        );

        assert_eq!(
            Subtree::split_interval(1200, 1300).unwrap(),
            (
                Subtree::new(1152, 1280).unwrap(),
                Subtree::new(1280, 1300).unwrap()
            )
        );

        // Panic fixed by https://github.com/cloudflare/azul/commit/0c8b8574eaa8ab6114ebeded7b23ac40d517fa54.
        assert_eq!(
            Subtree::split_interval(64, 66).unwrap(),
            (Subtree::new(64, 65).unwrap(), Subtree::new(65, 66).unwrap())
        );

        for (start, end, left_start, left_end, right_start, right_end) in [
            (5, 13, 4, 8, 8, 13),
            (7, 9, 7, 8, 8, 9),
            (
                0,
                0x8000_0000_0000,
                0,
                0x4000_0000_0000,
                0x4000_0000_0000,
                0x8000_0000_0000,
            ),
            (
                0xffff_ffff_fffe,
                0xffff_ffff_ffff,
                0xffff_ffff_fffe,
                0xffff_ffff_ffff,
                0xffff_ffff_ffff,
                0xffff_ffff_ffff,
            ),
        ] {
            assert_eq!(
                Subtree::split_interval(start, end).unwrap(),
                (
                    Subtree::new(left_start, left_end).unwrap(),
                    Subtree::new(right_start, right_end).unwrap(),
                )
            );
        }
    }

    /// Narrow a `u64` index to `usize` for slice access in tests.
    fn us(i: u64) -> usize {
        usize::try_from(i).unwrap()
    }

    /// Build in-memory storage for a tree of `n` records with deterministic
    /// leaf data, returning `(storage, leaf_hashes)`.
    fn build_tree(n: u64) -> (TestHashStorage, Vec<Hash>) {
        let mut storage = TestHashStorage::new();
        let mut leaves = Vec::new();
        for i in 0..n {
            let data = format!("leaf {i}");
            leaves.push(record_hash(data.as_bytes()));
            let hashes = stored_hashes(i, data.as_bytes(), &storage).unwrap();
            storage.extend(hashes);
        }
        (storage, leaves)
    }

    fn build_vector_tree(n: u64) -> (TestHashStorage, Vec<Hash>) {
        let mut storage = TestHashStorage::new();
        let mut leaves = Vec::new();
        for i in 0..n {
            let data = [u8::try_from(i).unwrap()];
            leaves.push(record_hash(&data));
            storage.extend(stored_hashes(i, &data, &storage).unwrap());
        }
        (storage, leaves)
    }

    fn flip_first_bit(hash: Hash) -> Hash {
        let mut flipped = hash;
        flipped.0[0] ^= 1;
        flipped
    }

    /// Appendix C.1.2 negative obligations: a proof that is truncated,
    /// extended, or checked against a corrupted subtree hash must not verify.
    fn assert_inclusion_proof_rejects_corruption(
        proof: &Proof,
        subtree: &Subtree,
        subtree_hash: Hash,
        index: u64,
        leaf_hash: Hash,
    ) {
        let label = format!("{index} {subtree}");
        verify_subtree_inclusion_proof(proof, subtree, subtree_hash, index, leaf_hash).unwrap();

        if !proof.is_empty() {
            let truncated = proof[..proof.len() - 1].to_vec();
            assert!(
                verify_subtree_inclusion_proof(&truncated, subtree, subtree_hash, index, leaf_hash)
                    .is_err(),
                "{label}: truncated proof verified"
            );
        }
        let mut extended = proof.clone();
        extended.push(Hash::default());
        assert!(
            verify_subtree_inclusion_proof(&extended, subtree, subtree_hash, index, leaf_hash)
                .is_err(),
            "{label}: extended proof verified"
        );
        assert!(
            verify_subtree_inclusion_proof(
                proof,
                subtree,
                flip_first_bit(subtree_hash),
                index,
                leaf_hash
            )
            .is_err(),
            "{label}: proof verified against a corrupted subtree hash"
        );
    }

    /// Appendix C.1.3 negative obligations, mirroring the inclusion cases. A
    /// flipped tree hash is only decisive for a non-empty subtree, since an
    /// empty subtree is consistent with any tree.
    fn assert_consistency_proof_rejects_corruption(
        proof: &Proof,
        tree_size: u64,
        root_hash: Hash,
        subtree: &Subtree,
        subtree_hash: Hash,
    ) {
        let label = format!("{subtree} {tree_size}");
        if !proof.is_empty() {
            let truncated = proof[..proof.len() - 1].to_vec();
            assert!(
                verify_subtree_consistency_proof(
                    &truncated,
                    tree_size,
                    root_hash,
                    subtree,
                    subtree_hash
                )
                .is_err(),
                "{label}: truncated proof verified"
            );
        }
        let mut extended = proof.clone();
        extended.push(Hash::default());
        assert!(
            verify_subtree_consistency_proof(
                &extended,
                tree_size,
                root_hash,
                subtree,
                subtree_hash
            )
            .is_err(),
            "{label}: extended proof verified"
        );
        assert!(
            verify_subtree_consistency_proof(
                proof,
                tree_size,
                root_hash,
                subtree,
                flip_first_bit(subtree_hash)
            )
            .is_err(),
            "{label}: proof verified against a corrupted subtree hash"
        );
        if subtree.lo != subtree.hi {
            assert!(
                verify_subtree_consistency_proof(
                    proof,
                    tree_size,
                    flip_first_bit(root_hash),
                    subtree,
                    subtree_hash
                )
                .is_err(),
                "{label}: proof verified against a corrupted tree hash"
            );
        }
    }

    fn update_hash_hex(hasher: &mut Sha256, hash: Hash) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for byte in hash.0 {
            hasher.update([HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0x0f)]]);
        }
    }

    fn finalize_hash_hex(hasher: Sha256) -> String {
        let mut output = String::with_capacity(HASH_SIZE * 2);
        for byte in hasher.finalize() {
            use std::fmt::Write;
            write!(output, "{byte:02x}").unwrap();
        }
        output
    }

    #[test]
    fn test_mtc_subtree_vectors() {
        const MAX: u64 = 130;
        let (storage, leaves) = build_vector_tree(MAX);

        let mut subtree_hashes = Sha256::new();
        for end in 0..=MAX {
            for start in 0..=end {
                let Ok(subtree) = Subtree::new(start, end) else {
                    continue;
                };
                subtree_hashes.update(format!("[{start}, {end}) ").as_bytes());
                update_hash_hex(
                    &mut subtree_hashes,
                    subtree_hash(&subtree, &storage).unwrap(),
                );
                subtree_hashes.update(b"\n");
            }
        }
        assert_eq!(
            finalize_hash_hex(subtree_hashes),
            "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81"
        );

        let mut inclusion_proofs = Sha256::new();
        for end in 0..=MAX {
            for start in 0..=end {
                let Ok(subtree) = Subtree::new(start, end) else {
                    continue;
                };
                let subtree_hash = subtree_hash(&subtree, &storage).unwrap();
                for index in start..end {
                    let proof = subtree_inclusion_proof(&subtree, index, &storage).unwrap();
                    assert_eq!(
                        evaluate_subtree_inclusion_proof(
                            &proof,
                            &subtree,
                            index,
                            leaves[us(index)]
                        )
                        .unwrap(),
                        subtree_hash
                    );
                    assert_inclusion_proof_rejects_corruption(
                        &proof,
                        &subtree,
                        subtree_hash,
                        index,
                        leaves[us(index)],
                    );
                    inclusion_proofs.update(format!("{index} [{start}, {end})").as_bytes());
                    for hash in proof {
                        inclusion_proofs.update(b" ");
                        update_hash_hex(&mut inclusion_proofs, hash);
                    }
                    inclusion_proofs.update(b"\n");
                }
            }
        }
        assert_eq!(
            finalize_hash_hex(inclusion_proofs),
            "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f"
        );

        let mut consistency_proofs = Sha256::new();
        for tree_size in 0..=MAX {
            let root_hash = tree_hash(tree_size, &storage).unwrap();
            for end in 0..=tree_size {
                for start in 0..=end {
                    let Ok(subtree) = Subtree::new(start, end) else {
                        continue;
                    };
                    let subtree_hash = subtree_hash(&subtree, &storage).unwrap();
                    let proof = subtree_consistency_proof(tree_size, &subtree, &storage).unwrap();
                    verify_subtree_consistency_proof(
                        &proof,
                        tree_size,
                        root_hash,
                        &subtree,
                        subtree_hash,
                    )
                    .unwrap();
                    assert_consistency_proof_rejects_corruption(
                        &proof,
                        tree_size,
                        root_hash,
                        &subtree,
                        subtree_hash,
                    );
                    consistency_proofs.update(format!("[{start}, {end}) {tree_size}").as_bytes());
                    for hash in proof {
                        consistency_proofs.update(b" ");
                        update_hash_hex(&mut consistency_proofs, hash);
                    }
                    consistency_proofs.update(b"\n");
                }
            }
        }
        assert_eq!(
            finalize_hash_hex(consistency_proofs),
            "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74"
        );
    }

    #[test]
    fn test_mtc_covering_subtree_vectors() {
        const MAX: u64 = 130;
        let mut covering_subtrees = Sha256::new();
        for end in 0..=MAX {
            for start in 0..=end {
                let (left, right) = Subtree::split_interval(start, end).unwrap();
                covering_subtrees.update(
                    format!(
                        "[{}, {}) [{}, {})\n",
                        left.lo(),
                        left.hi(),
                        right.lo(),
                        right.hi()
                    )
                    .as_bytes(),
                );
            }
        }
        assert_eq!(
            finalize_hash_hex(covering_subtrees),
            "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0"
        );
    }

    /// A cached layer is the set of leaves of a Merkle tree whose root is the
    /// subtree root, for every level.
    #[test]
    fn test_cached_layer_root_matches_subtree_hash() {
        for n in 1..=40u64 {
            let (storage, _) = build_tree(n);
            let subtree = Subtree::new(0, n).unwrap();
            let root = subtree_hash(&subtree, &storage).unwrap();
            for level in 0..8u8 {
                let layer = cache_layer(&subtree, level, &storage).unwrap();
                assert_eq!(
                    u64::try_from(layer.len()).unwrap(),
                    subtree_layer_len(&subtree, level).unwrap(),
                    "n={n} level={level}: unexpected layer length"
                );
                assert_eq!(
                    cached_layer_root(&layer).unwrap(),
                    root,
                    "n={n} level={level}: cached-layer root != subtree root"
                );
            }
        }
    }

    /// `prefix ++ reconstructed_upper` equals the full subtree inclusion proof,
    /// across a range of tree sizes, cache levels, and leaves. The
    /// reconstruction uses only the cached layer and the prefix.
    #[test]
    fn test_reconstruct_equals_full_inclusion_proof() {
        for n in 1..=40u64 {
            let (storage, leaves) = build_tree(n);
            let subtree = Subtree::new(0, n).unwrap();
            let root = subtree_hash(&subtree, &storage).unwrap();
            for level in 0..8u8 {
                let layer = cache_layer(&subtree, level, &storage).unwrap();
                let width = layer_width(level).unwrap();
                for leaf in 0..n {
                    let want = subtree_inclusion_proof(&subtree, leaf, &storage).unwrap();

                    let prefix = inclusion_proof_prefix(&subtree, level, leaf, &storage).unwrap();
                    assert!(
                        u64::try_from(prefix.len()).unwrap() <= u64::from(level),
                        "n={n} level={level} leaf={leaf}: prefix too long"
                    );

                    let got = reconstruct_inclusion_proof(&layer, &subtree, level, leaf, &prefix)
                        .unwrap();
                    assert_eq!(
                        got, want,
                        "n={n} level={level} leaf={leaf}: reconstructed proof mismatch"
                    );

                    // The reconstructed proof verifies against the subtree root.
                    verify_subtree_inclusion_proof(&got, &subtree, root, leaf, leaves[us(leaf)])
                        .unwrap();

                    // The prefix alone verifies against the cached node it targets.
                    let q = leaf / width;
                    let node_lo = q * width;
                    let node_hi = (node_lo + width).min(n);
                    let node = Subtree::new(node_lo, node_hi).unwrap();
                    verify_subtree_inclusion_proof(
                        &prefix,
                        &node,
                        layer[us(q)],
                        leaf,
                        leaves[us(leaf)],
                    )
                    .unwrap();
                }
            }
        }
    }

    /// When `2^level >= N` (the cut is at or above the subtree height), the
    /// layer collapses to a single node equal to the subtree root, the proof
    /// prefix is the entire inclusion proof, and reconstruction adds nothing.
    #[test]
    fn test_reconstruct_level_at_or_above_height() {
        for n in [1u64, 3, 5, 7, 8, 13] {
            let (storage, leaves) = build_tree(n);
            let subtree = Subtree::new(0, n).unwrap();
            let root = subtree_hash(&subtree, &storage).unwrap();
            // Smallest level with 2^level >= n, plus levels well above it.
            let min_level = u8::try_from(n.next_power_of_two().trailing_zeros()).unwrap();
            for level in [min_level, 10, 30] {
                let layer = cache_layer(&subtree, level, &storage).unwrap();
                assert_eq!(
                    layer.len(),
                    1,
                    "n={n} level={level}: layer not a single node"
                );
                assert_eq!(layer[0], root, "n={n} level={level}: cached node != root");
                for leaf in 0..n {
                    let want = subtree_inclusion_proof(&subtree, leaf, &storage).unwrap();
                    let prefix = inclusion_proof_prefix(&subtree, level, leaf, &storage).unwrap();
                    // The prefix is the whole proof; the cache contributes nothing.
                    assert_eq!(
                        prefix, want,
                        "n={n} level={level} leaf={leaf}: prefix != full"
                    );
                    let got = reconstruct_inclusion_proof(&layer, &subtree, level, leaf, &prefix)
                        .unwrap();
                    assert_eq!(
                        got, prefix,
                        "n={n} level={level} leaf={leaf}: suffix not empty"
                    );
                    verify_subtree_inclusion_proof(&got, &subtree, root, leaf, leaves[us(leaf)])
                        .unwrap();
                }
            }
        }
    }

    /// `level_for_max_nodes` returns the shallowest level within budget, and
    /// that level produces a conforming, reconstructable cache.
    #[test]
    fn test_level_for_max_nodes() {
        // A zero budget is rejected.
        let subtree = Subtree::new(0, 10).unwrap();
        assert!(level_for_max_nodes(&subtree, 0).is_err());
        // A budget at or above the size caches every leaf (level 0).
        assert_eq!(level_for_max_nodes(&subtree, 10).unwrap(), 0);
        assert_eq!(level_for_max_nodes(&subtree, 1000).unwrap(), 0);

        for n in 1..=64u64 {
            let subtree = Subtree::new(0, n).unwrap();
            let (storage, _) = build_tree(n);
            for max_nodes in 1..=n {
                let d = level_for_max_nodes(&subtree, max_nodes).unwrap();
                let width = layer_width(d).unwrap();

                // Within budget.
                assert!(
                    n.div_ceil(width) <= max_nodes,
                    "n={n} max_nodes={max_nodes} d={d}: over budget"
                );
                // Shallowest: one level shallower would exceed the budget.
                if d > 0 {
                    let shallower = layer_width(d - 1).unwrap();
                    assert!(
                        n.div_ceil(shallower) > max_nodes,
                        "n={n} max_nodes={max_nodes} d={d}: not shallowest"
                    );
                }

                // The chosen level yields a cache within budget that
                // reconstructs a full proof.
                let layer = cache_layer(&subtree, d, &storage).unwrap();
                assert!(u64::try_from(layer.len()).unwrap() <= max_nodes);

                let leaf = n / 2;
                let prefix = inclusion_proof_prefix(&subtree, d, leaf, &storage).unwrap();
                let got = reconstruct_inclusion_proof(&layer, &subtree, d, leaf, &prefix).unwrap();
                let want = subtree_inclusion_proof(&subtree, leaf, &storage).unwrap();
                assert_eq!(
                    got, want,
                    "n={n} max_nodes={max_nodes} d={d}: proof mismatch"
                );
            }
        }
    }

    /// Reconstruction also works for offset (non-zero `start`) subtrees.
    #[test]
    fn test_reconstruct_offset_subtree() {
        let (storage, leaves) = build_tree(64);
        let subtree = Subtree::new(8, 16).unwrap();
        let root = subtree_hash(&subtree, &storage).unwrap();
        let level = 2;
        let layer = cache_layer(&subtree, level, &storage).unwrap();
        for leaf in 8..16 {
            let want = subtree_inclusion_proof(&subtree, leaf, &storage).unwrap();
            let prefix = inclusion_proof_prefix(&subtree, level, leaf, &storage).unwrap();
            let got = reconstruct_inclusion_proof(&layer, &subtree, level, leaf, &prefix).unwrap();
            assert_eq!(got, want, "leaf={leaf}: reconstructed proof mismatch");
            verify_subtree_inclusion_proof(&got, &subtree, root, leaf, leaves[us(leaf)]).unwrap();
        }
    }

    /// Reconstruction holds at scale, over a large offset subtree and several
    /// cache levels, spot-checking a spread of leaves.
    #[test]
    fn test_reconstruct_large_offset_subtree() {
        let (storage, leaves) = build_tree(4096);
        // Valid offset subtree with a non-power-of-two size: start (2048) is a
        // multiple of BIT_CEIL(1536) = 2048.
        let subtree = Subtree::new(2048, 2048 + 1536).unwrap();
        let root = subtree_hash(&subtree, &storage).unwrap();
        for level in [0u8, 1, 4, 7, 11, 12] {
            let layer = cache_layer(&subtree, level, &storage).unwrap();
            assert_eq!(cached_layer_root(&layer).unwrap(), root);
            for leaf in (subtree.lo()..subtree.hi()).step_by(37) {
                let want = subtree_inclusion_proof(&subtree, leaf, &storage).unwrap();
                let prefix = inclusion_proof_prefix(&subtree, level, leaf, &storage).unwrap();
                let got =
                    reconstruct_inclusion_proof(&layer, &subtree, level, leaf, &prefix).unwrap();
                assert_eq!(got, want, "level={level} leaf={leaf}: mismatch");
                verify_subtree_inclusion_proof(&got, &subtree, root, leaf, leaves[us(leaf)])
                    .unwrap();
            }
        }
    }

    /// Reconstruction rejects a cached layer whose length does not match the
    /// requested subtree/level, and a leaf outside the subtree.
    #[test]
    fn test_reconstruct_rejects_bad_inputs() {
        let (storage, _) = build_tree(16);
        let subtree = Subtree::new(0, 16).unwrap();
        let layer = cache_layer(&subtree, 2, &storage).unwrap();
        let prefix = inclusion_proof_prefix(&subtree, 2, 5, &storage).unwrap();

        // Wrong level for this cached layer.
        assert!(reconstruct_inclusion_proof(&layer, &subtree, 3, 5, &prefix).is_err());
        // Leaf outside the subtree.
        assert!(reconstruct_inclusion_proof(&layer, &subtree, 2, 16, &prefix).is_err());
        // Truncated cached layer.
        assert!(reconstruct_inclusion_proof(&layer[..1], &subtree, 2, 5, &prefix).is_err());
    }
}
