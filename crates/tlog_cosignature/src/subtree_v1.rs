// Copyright (c) 2025 Cloudflare, Inc.
// Licensed under the BSD-3-Clause license found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause

//! `subtree/v1` cosignatures, per [c2sp.org/tlog-cosignature][spec].
//!
//! Compared to the older Ed25519 [`cosignature/v1`][cosignature_v1] format
//! (which is locked to checkpoints), `subtree/v1` is a cosignature that
//! signs an arbitrary subtree of the log. A "checkpoint cosignature" is
//! the special case `start = 0`, `end = checkpoint_size`.
//!
//! # What this module provides
//!
//! - [`build_cosigned_message`]: pure body builder for the
//!   [`cosigned_message`][spec] struct. Algorithm-independent — used by
//!   both the C2SP signed-note flow below and by other consumers (notably
//!   [draft-ietf-plants-merkle-tree-certs][mtc], which embeds the same
//!   body inside an X.509 certificate's `signatureValue`).
//! - [`checkpoint_cosignature`]: wrapper for the
//!   `BE u64 timestamp || raw signature` checkpoint signature value.
//! - [`SubtreeV1CheckpointSigner`] / [`SubtreeV1NoteVerifier`]:
//!   ML-DSA-44 signer / verifier for the C2SP-mandated signed-note
//!   variant. C2SP `tlog-cosignature` mandates ML-DSA-44 for
//!   `subtree/v1`; these types are spec-faithful and not generic.
//!
//! Consumers needing a different signature algorithm (e.g. an MTC CA
//! cosigner using ECDSA or RSA per its own X.509 SPKI) should use
//! [`build_cosigned_message`] directly with their own signer/verifier.
//!
//! # Signed message
//!
//! The signed message is the [`cosigned_message`][spec] TLS-presentation
//! struct from the cosignature spec:
//!
//! ```text
//! struct {
//!     uint8 label[12] = "subtree/v1\n\0";
//!     opaque cosigner_name<1..2^8-1>;
//!     uint64 timestamp;
//!     opaque log_origin<1..2^8-1>;
//!     uint64 start;
//!     uint64 end;
//!     uint8 hash[32];
//! } cosigned_message;
//! ```
//!
//! `cosigner_name` is the cosigner's signed-note key name. `log_origin`
//! is the log's checkpoint-origin line *without* its trailing newline.
//!
//! For checkpoint cosignatures, `timestamp` is the POSIX-seconds value
//! carried in the checkpoint signature value. For subtree cosignatures,
//! `timestamp` is zero.
//!
//! # Wire format for signed-note lines
//!
//! Checkpoint signature values contain a big-endian `u64` timestamp
//! followed by the raw signature. Subtree signature values contain only
//! the 2420-byte raw ML-DSA-44 signature.
//!
//! # Key identity
//!
//! For the ML-DSA-44 signed-note variant, the key ID is derived per the
//! spec as
//! `SHA-256(<name> || "\n" || 0x06 || 1312-byte ML-DSA-44 cosigner public key)[:4]`.
//! Algorithm byte `0x06` is [`SignatureType::MlDsa44`]. Other consumers
//! that produce signed-note lines with different algorithms must derive
//! their own key IDs per the C2SP `signed-note` spec.
//!
//! [spec]: https://c2sp.org/tlog-cosignature
//! [mtc]: https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/
//! [cosignature_v1]: crate::cosignature_v1
//! [`SignatureType::MlDsa44`]: signed_note::SignatureType::MlDsa44

use base64::prelude::*;
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use length_prefixed::WriteLengthPrefixedBytesExt;
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSignature, EncodedVerifyingKey as MlDsaEncodedVerifyingKey,
    ExpandedSigningKey as MlDsaExpandedSigningKey, MlDsa44, Signature as MlDsaSignature,
    VerifyingKey as MlDsaVerifyingKey,
    signature::{Signer as MlDsaSigner, Verifier as MlDsaVerifier},
};
use pkcs8::{DecodePrivateKey as _, EncodePublicKey as _};
use signed_note::{KeyName, NoteError, NoteSignature, NoteVerifier, SignatureType};
use tlog_checkpoint::{CheckpointSigner, CheckpointText, UnixTimestampMillis};
use tlog_core::{EMPTY_HASH, HASH_SIZE, Hash, Subtree};

/// The fixed 12-byte label prefix domain-separating `subtree/v1` from
/// other cosignature formats.
const LABEL: &[u8; 12] = b"subtree/v1\n\0";

/// The encoded ML-DSA-44 signature length per FIPS 204.
///
/// Derived from the public [`MlDsaEncodedSignature<MlDsa44>`] type
/// rather than hardcoded: that type is `hybrid_array::Array<u8, N>`
/// which is `#[repr(transparent)]` over `[u8; N]`, so its `size_of`
/// equals the parameterized signature length the `ml-dsa` crate uses
/// internally. The `SignatureParams` trait carrying the `SignatureSize`
/// associated type is in a private module (`ml_dsa::param`) and so
/// can't be named in projection syntax from outside the crate.
///
/// `subtree/v1` currently has a single codepoint
/// (`SignatureType::MlDsa44 = 0x06`). If `tlog-cosignature` allocates
/// further codepoints, the parser/verifier helpers would generalize
/// over a per-algorithm descriptor and this constant would be
/// replaced.
const MLDSA_44_SIGNATURE_LEN: usize = core::mem::size_of::<MlDsaEncodedSignature<MlDsa44>>();

/// The size in bytes of an ML-DSA-44 checkpoint signature value: a
/// big-endian `u64` timestamp prefix followed by the
/// [`MLDSA_44_SIGNATURE_LEN`]-byte ML-DSA-44 signature.
const CHECKPOINT_COSIGNATURE_LEN: usize = 8 + MLDSA_44_SIGNATURE_LEN;

/// Build the [`cosigned_message`][spec] bytes for a `subtree/v1`
/// cosignature.
///
/// This is the algorithm-independent body that every `subtree/v1`
/// signature is computed over. Both the [C2SP `tlog-cosignature`][spec]
/// signed-note flow ([`SubtreeV1CheckpointSigner`]) and other consumers
/// (notably [draft-ietf-plants-merkle-tree-certs][mtc] CA cosigners,
/// which sign with PKIX-defined algorithms and embed the raw signature
/// inside an X.509 `signatureValue`) call this builder to produce the
/// bytes they then sign with their own primitive.
///
/// `log_origin` is the checkpoint origin line *without* a trailing
/// newline. `cosigner_name` is the signed-note key name of the cosigner.
///
/// `start` and `end` are taken as bare `u64`s rather than a typed
/// [`Subtree`] because this builder is the low-level entry point for
/// consumers that have already validated their inputs upstream (e.g.
/// an MTC CA cosigner that constructed the `(start, end)` pair from a
/// log it operates). Callers MUST ensure `[start, end)` is a valid
/// subtree per [`Subtree::new`]'s contract; the higher-level
/// [`SubtreeV1CheckpointSigner::sign_subtree`] and
/// [`SubtreeV1NoteVerifier::verify_subtree`] entry points take a
/// `&`[`Subtree`] and so enforce this at the type level.
///
/// # Errors
///
/// Returns [`NoteError::Format`] if `log_origin` is empty or longer than
/// 255 bytes. The `cosigned_message` struct's `log_origin<1..2^8-1>`
/// field is TLS-style length-prefixed and cannot encode either case. The
/// `cosigner_name` length is already enforced at construction time by
/// [`KeyName::new`][signed_note::KeyName::new], which caps at
/// [`KeyName::MAX_LEN`][signed_note::KeyName::MAX_LEN] = 255 bytes for
/// exactly this reason.
///
/// [spec]: https://c2sp.org/tlog-cosignature
/// [mtc]: https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/
pub fn build_cosigned_message(
    cosigner_name: &KeyName,
    timestamp: u64,
    log_origin: &str,
    start: u64,
    end: u64,
    hash: &Hash,
) -> Result<Vec<u8>, NoteError> {
    let name_bytes = cosigner_name.as_str().as_bytes();
    let origin_bytes = log_origin.as_bytes();
    if !(1..=255).contains(&name_bytes.len()) || !(1..=255).contains(&origin_bytes.len()) {
        return Err(NoteError::Format);
    }

    let mut buf = Vec::with_capacity(
        LABEL.len() + 1 + name_bytes.len() + 8 + 1 + origin_bytes.len() + 8 + 8 + HASH_SIZE,
    );
    buf.extend_from_slice(LABEL);
    buf.write_length_prefixed(name_bytes, 1)
        .map_err(|_| NoteError::Format)?;
    buf.write_u64::<BigEndian>(timestamp)
        .map_err(|_| NoteError::Format)?;
    buf.write_length_prefixed(origin_bytes, 1)
        .map_err(|_| NoteError::Format)?;
    buf.write_u64::<BigEndian>(start)
        .map_err(|_| NoteError::Format)?;
    buf.write_u64::<BigEndian>(end)
        .map_err(|_| NoteError::Format)?;
    buf.extend_from_slice(&hash.0);
    Ok(buf)
}

/// Build a checkpoint cosignature value:
/// a big-endian `u64` timestamp prefix followed by `raw_signature`.
///
/// Subtree cosignatures do not use this wrapper; their signature value is
/// the raw algorithm output and their signed message uses timestamp zero.
///
/// `timestamp_unix_secs` MUST match the timestamp embedded in the
/// signed `cosigned_message` body — verifiers parse this prefix and
/// re-derive the body to check the signature, so a mismatch fails
/// verification.
///
/// # Panics
///
/// Cannot panic. `Vec<u8>::write_u64` and `Vec::extend_from_slice` are
/// both infallible; the `unwrap` on the former is a syntactic
/// formality.
///
/// [spec]: https://c2sp.org/tlog-cosignature
#[must_use]
pub fn checkpoint_cosignature(timestamp_unix_secs: u64, raw_signature: &[u8]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(8 + raw_signature.len());
    blob.write_u64::<BigEndian>(timestamp_unix_secs).unwrap();
    blob.extend_from_slice(raw_signature);
    blob
}

// ---------------------------------------------------------------------------
// Signer
// ---------------------------------------------------------------------------

/// An ML-DSA-44 [`subtree/v1`][spec] cosigner.
///
/// Signs both checkpoint and arbitrary-subtree cosignatures. For the
/// checkpoint case the [`CheckpointSigner`] impl handles
/// `start = 0, end = checkpoint_size, hash = checkpoint_hash` from a
/// [`CheckpointText`]. For arbitrary subtrees, use [`Self::sign_subtree`]
/// directly.
///
/// [spec]: https://c2sp.org/tlog-cosignature
pub struct SubtreeV1CheckpointSigner {
    v: SubtreeV1NoteVerifier,
    k: MlDsaExpandedSigningKey<MlDsa44>,
}

impl SubtreeV1CheckpointSigner {
    /// Returns a new `SubtreeV1CheckpointSigner` from a name and signing key.
    ///
    /// The name's signed-note and length constraints (non-empty, no
    /// whitespace, no `+`, ≤ [`KeyName::MAX_LEN`] bytes) are
    /// guaranteed by [`KeyName::new`].
    ///
    /// [`KeyName::MAX_LEN`]: signed_note::KeyName::MAX_LEN
    #[must_use]
    pub fn new(name: KeyName, k: MlDsaExpandedSigningKey<MlDsa44>) -> Self {
        let vk = k.verifying_key();
        Self {
            v: SubtreeV1NoteVerifier::new(name, vk),
            k,
        }
    }

    /// Construct an ML-DSA-44 signer and its DER-encoded SPKI from PKCS#8 PEM.
    ///
    /// # Errors
    ///
    /// Returns an error if the private key cannot be decoded or its public key
    /// cannot be encoded.
    pub fn from_pkcs8_pem_with_public_key(
        name: KeyName,
        pem: &str,
    ) -> Result<(Self, Vec<u8>), String> {
        let key = MlDsaExpandedSigningKey::<MlDsa44>::from_pkcs8_pem(pem)
            .map_err(|e| format!("ML-DSA-44 PKCS#8 parse: {e}"))?;
        let public_key_der = key
            .verifying_key()
            .to_public_key_der()
            .map_err(|e| format!("ML-DSA-44 SPKI encode: {e}"))?
            .to_vec();
        Ok((Self::new(name, key), public_key_der))
    }

    /// Sign an arbitrary subtree, returning a `subtree/v1`
    /// [`NoteSignature`].
    ///
    /// `subtree` carries `(start, end)` as a `tlog_core::Subtree`,
    /// which has been validated at construction time to be a valid
    /// `[start, end)` subtree per draft-ietf-plants-merkle-tree-certs
    /// §4.1 (`start < end`, alignment to the next-power-of-two width).
    ///
    /// # Errors
    ///
    /// Returns [`NoteError::Format`] if `log_origin` does not satisfy the
    /// TLS-presentation `opaque<1..2^8-1>` length bound.
    ///
    /// [spec]: https://c2sp.org/tlog-cosignature
    pub fn sign_subtree(
        &self,
        log_origin: &str,
        subtree: &Subtree,
        hash: &Hash,
    ) -> Result<NoteSignature, NoteError> {
        self.sign_subtree_range(log_origin, subtree.lo(), subtree.hi(), hash)
    }

    fn sign_subtree_range(
        &self,
        log_origin: &str,
        start: u64,
        end: u64,
        hash: &Hash,
    ) -> Result<NoteSignature, NoteError> {
        let msg = build_cosigned_message(self.v.name(), 0, log_origin, start, end, hash)?;
        let sig: MlDsaSignature<MlDsa44> = self.k.sign(&msg);
        Ok(NoteSignature::new(
            self.v.name().clone(),
            self.v.key_id(),
            sig.encode().as_slice().to_vec(),
        ))
    }

    fn sign_checkpoint_range(
        &self,
        timestamp_unix_secs: u64,
        log_origin: &str,
        start: u64,
        end: u64,
        hash: &Hash,
    ) -> Result<NoteSignature, NoteError> {
        let msg = build_cosigned_message(
            self.v.name(),
            timestamp_unix_secs,
            log_origin,
            start,
            end,
            hash,
        )?;
        let sig: MlDsaSignature<MlDsa44> = self.k.sign(&msg);
        let blob = checkpoint_cosignature(timestamp_unix_secs, sig.encode().as_slice());
        Ok(NoteSignature::new(
            self.v.name().clone(),
            self.v.key_id(),
            blob,
        ))
    }
}

impl CheckpointSigner for SubtreeV1CheckpointSigner {
    fn name(&self) -> &KeyName {
        self.v.name()
    }

    fn key_id(&self) -> u32 {
        self.v.key_id()
    }

    fn sign(
        &self,
        timestamp: UnixTimestampMillis,
        checkpoint: &CheckpointText,
    ) -> Result<NoteSignature, NoteError> {
        if checkpoint.size() == 0 && checkpoint.hash() != &EMPTY_HASH {
            return Err(NoteError::Format);
        }
        self.sign_checkpoint_range(
            timestamp / 1000,
            checkpoint.origin(),
            0,
            checkpoint.size(),
            checkpoint.hash(),
        )
    }

    fn verifier(&self) -> Box<dyn NoteVerifier> {
        Box::new(self.v.clone())
    }
}

// ---------------------------------------------------------------------------
// Verifier
// ---------------------------------------------------------------------------

/// Verifier for ML-DSA-44 `subtree/v1` cosignatures.
///
/// As a [`NoteVerifier`] this verifies the *checkpoint* case (`start = 0`,
/// `end = checkpoint_size`); the verifier reconstructs the
/// [`cosigned_message`][spec] from the checkpoint's origin, size, and
/// root hash. For arbitrary-subtree verification use
/// [`Self::verify_subtree`] directly with the `(start, end, hash)` the
/// caller already knows out of band.
///
/// [spec]: https://c2sp.org/tlog-cosignature
#[derive(Clone)]
pub struct SubtreeV1NoteVerifier {
    name: KeyName,
    id: u32,
    verifying_key: MlDsaVerifyingKey<MlDsa44>,
}

impl SubtreeV1NoteVerifier {
    /// Construct a new verifier from a key name and verifying key.
    #[must_use]
    pub fn new(name: KeyName, verifying_key: MlDsaVerifyingKey<MlDsa44>) -> Self {
        let pk_bytes = verifying_key.encode();
        let id = signed_note::compute_key_id(
            &name,
            &[SignatureType::MlDsa44 as u8],
            pk_bytes.as_slice(),
        );
        Self {
            name,
            id,
            verifying_key,
        }
    }

    /// Construct a new verifier from an encoded verifier key.
    ///
    /// # Errors
    ///
    /// Returns a [`NoteError`] if `vkey` is malformed or otherwise invalid.
    pub fn new_from_encoded_key(vkey: &str) -> Result<Self, NoteError> {
        let (name, vkey) = vkey.split_once('+').ok_or(NoteError::Format)?;
        let name = KeyName::new(name.into()).map_err(|_| NoteError::Format)?;
        let (id16, key64) = vkey.split_once('+').ok_or(NoteError::Format)?;

        let id = u32::from_str_radix(id16, 16).map_err(|_| NoteError::Format)?;
        let key = BASE64_STANDARD
            .decode(key64)
            .map_err(|_| NoteError::Format)?;

        if id16.len() != 8 || key.is_empty() {
            return Err(NoteError::Format);
        }

        if id != signed_note::compute_key_id(&name, &key[0..1], &key[1..]) {
            return Err(NoteError::Id);
        }

        if !matches!(SignatureType::try_from(key[0]), Ok(SignatureType::MlDsa44)) {
            return Err(NoteError::Alg);
        }
        let encoded = MlDsaEncodedVerifyingKey::<MlDsa44>::try_from(&key[1..])
            .map_err(|_| NoteError::Format)?;
        Ok(Self::new(name, MlDsaVerifyingKey::decode(&encoded)))
    }

    /// Verify a subtree cosignature blob against an arbitrary
    /// `(subtree, hash)`.
    ///
    /// Returns `true` if `sig_blob` is a raw 2420-byte ML-DSA-44
    /// signature over the [`cosigned_message`][spec] for the given
    /// subtree with timestamp zero.
    ///
    /// `subtree` carries `(start, end)` as a `tlog_core::Subtree`,
    /// which has been validated at construction time; the previous
    /// runtime `start < end` check is now expressed in the type.
    ///
    /// [spec]: https://c2sp.org/tlog-cosignature
    #[must_use]
    pub fn verify_subtree(
        &self,
        log_origin: &str,
        subtree: &Subtree,
        hash: &Hash,
        sig_blob: &[u8],
    ) -> bool {
        self.verify_range(log_origin, subtree.lo(), subtree.hi(), hash, sig_blob)
    }

    fn verify_range(
        &self,
        log_origin: &str,
        start: u64,
        end: u64,
        hash: &Hash,
        sig_blob: &[u8],
    ) -> bool {
        let Some(sig) = decode_signature(sig_blob) else {
            return false;
        };
        let Ok(msg) = build_cosigned_message(&self.name, 0, log_origin, start, end, hash) else {
            return false;
        };
        MlDsaVerifier::verify(&self.verifying_key, &msg, &sig).is_ok()
    }
}

impl NoteVerifier for SubtreeV1NoteVerifier {
    fn name(&self) -> &KeyName {
        &self.name
    }

    fn key_id(&self) -> u32 {
        self.id
    }

    /// Verify a `subtree/v1` cosignature attached to a checkpoint note.
    ///
    /// `msg` is the checkpoint note body. The verifier parses it as a
    /// [`CheckpointText`] and reconstructs the [`cosigned_message`][spec]
    /// with `start = 0, end = checkpoint.size(), hash = checkpoint.hash()`.
    ///
    /// [spec]: https://c2sp.org/tlog-cosignature
    fn verify(&self, msg: &[u8], sig_blob: &[u8]) -> bool {
        let Ok(checkpoint) = CheckpointText::from_bytes(msg) else {
            return false;
        };
        if checkpoint.size() == 0 && checkpoint.hash() != &EMPTY_HASH {
            return false;
        }
        let Some(timestamp) = parse_checkpoint_cosignature_timestamp(sig_blob) else {
            return false;
        };
        let Some(sig) = decode_signature(&sig_blob[8..]) else {
            return false;
        };
        let Ok(msg) = build_cosigned_message(
            &self.name,
            timestamp,
            checkpoint.origin(),
            0,
            checkpoint.size(),
            checkpoint.hash(),
        ) else {
            return false;
        };
        MlDsaVerifier::verify(&self.verifying_key, &msg, &sig).is_ok()
    }

    /// Parse the timestamp prefix from a checkpoint cosignature value
    /// and return it in milliseconds.
    ///
    /// This is a **parse-only** helper for callers that need to read a
    /// note signature's embedded timestamp before verifying the signature
    /// itself (e.g. for ordering, rate limiting, or coarse pruning).
    /// Returning `Ok(Some(_))` means the blob has the correct envelope
    /// shape (exactly `CHECKPOINT_COSIGNATURE_LEN` bytes: 8-byte
    /// timestamp + `MLDSA_44_SIGNATURE_LEN`-byte tail) and the prefix
    /// decodes as a `u64`. It does **not** mean the signature itself is
    /// valid, or that the timestamp is the one the signer actually
    /// committed to — the tail bytes are not parsed or verified here.
    /// Use [`Self::verify_subtree`] (or the [`NoteVerifier::verify`]
    /// path on this type) for that.
    ///
    /// A zero prefix returns `Ok(None)`: it makes no signing-time assertion.
    /// Returns [`NoteError::Timestamp`] if the blob length is wrong or the
    /// seconds-to-millis conversion overflows `u64`.
    fn extract_timestamp_millis(&self, sig_blob: &[u8]) -> Result<Option<u64>, NoteError> {
        let ts_secs =
            parse_checkpoint_cosignature_timestamp(sig_blob).ok_or(NoteError::Timestamp)?;
        if ts_secs == 0 {
            return Ok(None);
        }
        let ts_millis = ts_secs.checked_mul(1000).ok_or(NoteError::Timestamp)?;
        Ok(Some(ts_millis))
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Read the 8-byte big-endian prefix from a checkpoint cosignature value.
/// Returns `None` if the value is not [`CHECKPOINT_COSIGNATURE_LEN`] bytes.
fn parse_checkpoint_cosignature_timestamp(sig_blob: &[u8]) -> Option<u64> {
    if sig_blob.len() != CHECKPOINT_COSIGNATURE_LEN {
        return None;
    }
    let mut head = &sig_blob[..8];
    head.read_u64::<BigEndian>().ok()
}

/// Decode an [`MLDSA_44_SIGNATURE_LEN`]-byte ML-DSA-44 signature.
fn decode_signature(bytes: &[u8]) -> Option<MlDsaSignature<MlDsa44>> {
    let encoded = MlDsaEncodedSignature::<MlDsa44>::try_from(bytes).ok()?;
    MlDsaSignature::<MlDsa44>::decode(&encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::ExpandedSigningKey;
    use tlog_core::HASH_SIZE;

    /// Construct a deterministic ML-DSA-44 expanded signing key from a
    /// 32-byte seed; the companion verifying key is derived via
    /// [`ExpandedSigningKey::verifying_key`].
    fn signing_key(seed_byte: u8) -> ExpandedSigningKey<MlDsa44> {
        let seed = ml_dsa::B32::from([seed_byte; 32]);
        ExpandedSigningKey::<MlDsa44>::from_seed(&seed)
    }

    fn name(s: &str) -> KeyName {
        KeyName::new(s.to_owned()).unwrap()
    }

    fn subtree(lo: u64, hi: u64) -> Subtree {
        Subtree::new(lo, hi).expect("valid test subtree")
    }

    /// A subtree signature uses the raw signature format even when start is zero.
    #[test]
    fn zero_start_subtree_sign_verify_roundtrip() {
        let sk = signing_key(1);
        let signer = SubtreeV1CheckpointSigner::new(name("witness.example/w"), sk.clone());
        let sig = signer
            .sign_subtree(
                "log.example/origin",
                &subtree(0, 42),
                &Hash([0x33u8; HASH_SIZE]),
            )
            .unwrap();
        assert_eq!(sig.signature().len(), MLDSA_44_SIGNATURE_LEN);

        let verifier = SubtreeV1NoteVerifier::new(name("witness.example/w"), sk.verifying_key());
        assert!(verifier.verify_subtree(
            "log.example/origin",
            &subtree(0, 42),
            &Hash([0x33u8; HASH_SIZE]),
            sig.signature(),
        ));
    }

    /// Sign-then-verify roundtrip for a non-zero-start subtree cosignature.
    #[test]
    fn subtree_sign_verify_roundtrip() {
        let sk = signing_key(2);
        let signer = SubtreeV1CheckpointSigner::new(name("ca.example/c"), sk.clone());
        let sig = signer
            .sign_subtree(
                "log.example/origin",
                &subtree(8, 16),
                &Hash([0x77u8; HASH_SIZE]),
            )
            .unwrap();

        let verifier = SubtreeV1NoteVerifier::new(name("ca.example/c"), sk.verifying_key());
        assert!(verifier.verify_subtree(
            "log.example/origin",
            &subtree(8, 16),
            &Hash([0x77u8; HASH_SIZE]),
            sig.signature(),
        ));
    }

    /// `build_cosigned_message` rejects origins outside the TLS `opaque`
    /// length bound instead of panicking.
    #[test]
    fn build_cosigned_message_rejects_long_origin() {
        let n = name("witness/w");
        let hash = Hash([0u8; HASH_SIZE]);
        assert!(build_cosigned_message(&n, 0, &"a".repeat(255), 0, 1, &hash).is_ok());
        assert!(build_cosigned_message(&n, 0, &"a".repeat(256), 0, 1, &hash).is_err());

        let sk = signing_key(6);
        let signer = SubtreeV1CheckpointSigner::new(n.clone(), sk.clone());
        assert!(
            signer
                .sign_subtree(&"a".repeat(256), &subtree(0, 1), &hash)
                .is_err()
        );
        let verifier = SubtreeV1NoteVerifier::new(n, sk.verifying_key());
        assert!(!verifier.verify_subtree(&"a".repeat(256), &subtree(0, 1), &hash, &[0; 2420]));
    }

    /// `verify_subtree` rejects the old zero-prefixed signature value.
    #[test]
    fn verify_rejects_timestamp_prefix() {
        let sk = signing_key(3);
        let name = name("witness/w");
        let verifier = SubtreeV1NoteVerifier::new(name.clone(), sk.verifying_key());
        let msg =
            build_cosigned_message(&name, 0, "log/origin", 4, 8, &Hash([0u8; HASH_SIZE])).unwrap();
        let raw_sig: MlDsaSignature<MlDsa44> = sk.sign(&msg);
        let mut blob = vec![0; 8];
        blob.extend_from_slice(raw_sig.encode().as_slice());

        assert!(!verifier.verify_subtree(
            "log/origin",
            &subtree(4, 8),
            &Hash([0u8; HASH_SIZE]),
            &blob
        ));
    }

    /// `verify_subtree` rejects when the embedded `(subtree, hash)`
    /// don't match the bytes the signer signed.
    #[test]
    fn verify_rejects_mismatched_subtree() {
        let sk = signing_key(4);
        let signer = SubtreeV1CheckpointSigner::new(name("w"), sk.clone());
        let sig = signer
            .sign_subtree("log", &subtree(0, 100), &Hash([0xAAu8; HASH_SIZE]))
            .unwrap();

        let verifier = SubtreeV1NoteVerifier::new(name("w"), sk.verifying_key());
        // Different subtree (and a valid one in its own right per
        // `Subtree::new`'s alignment rules).
        assert!(!verifier.verify_subtree(
            "log",
            &subtree(64, 128),
            &Hash([0xAAu8; HASH_SIZE]),
            sig.signature()
        ));
        // Same subtree but different hash.
        assert!(!verifier.verify_subtree(
            "log",
            &subtree(0, 100),
            &Hash([0xBBu8; HASH_SIZE]),
            sig.signature()
        ));
        // Different log origin.
        assert!(!verifier.verify_subtree(
            "other",
            &subtree(0, 100),
            &Hash([0xAAu8; HASH_SIZE]),
            sig.signature()
        ));
    }

    /// `NoteVerifier::verify` reconstructs the `cosigned_message` from a
    /// checkpoint note body and verifies the signature against
    /// `start = 0, end = size, hash = root`.
    #[test]
    fn note_verifier_verifies_checkpoint() {
        use signed_note::{Note, VerifierList};

        let sk = signing_key(5);
        let signer = SubtreeV1CheckpointSigner::new(name("witness/w"), sk.clone());

        // Build a checkpoint note body and sign with the CheckpointSigner
        // path. Timestamp is in millis; signer divides by 1000 internally.
        let cp_text = tlog_checkpoint::CheckpointText::new(
            "log.example/origin",
            42,
            Hash([0x55u8; HASH_SIZE]),
            &[],
        )
        .unwrap();
        let sig = signer.sign(1_700_000_000_000, &cp_text).unwrap();
        assert_eq!(sig.signature().len(), CHECKPOINT_COSIGNATURE_LEN);

        // Assemble the note + signature and verify via NoteVerifier.
        let note = Note::new(&cp_text.to_bytes(), &[sig]).unwrap();
        let (verified, _unverified) = note
            .verify(&VerifierList::new(vec![signer.verifier()]))
            .unwrap();
        assert_eq!(verified.len(), 1);
    }

    #[test]
    fn checkpoint_signer_and_verifier_support_empty_tree() {
        use signed_note::{Note, VerifierList};

        let sk = signing_key(6);
        let signer = SubtreeV1CheckpointSigner::new(name("witness/w"), sk);
        let checkpoint = CheckpointText::new("log/origin", 0, EMPTY_HASH, &[]).unwrap();
        let signature = signer.sign(1_700_000_000_000, &checkpoint).unwrap();
        let note = Note::new(&checkpoint.to_bytes(), &[signature]).unwrap();
        assert!(
            note.verify(&VerifierList::new(vec![signer.verifier()]))
                .is_ok()
        );

        let invalid = CheckpointText::new("log/origin", 0, Hash([1; HASH_SIZE]), &[]).unwrap();
        assert!(signer.sign(1_700_000_000_000, &invalid).is_err());
    }

    /// Pin the binary layout of the `cosigned_message` struct against
    /// known bytes, mirroring the format-fix tests other crates carry.
    /// Any change here would invalidate every previously-produced
    /// `subtree/v1` cosignature.
    #[test]
    fn cosigned_message_layout_unchanged() {
        let msg = build_cosigned_message(
            &name("a"), // 1-byte cosigner_name
            0x0102_0304_0506_0708,
            "b", // 1-byte log_origin
            0x0910_1112_1314_1516,
            0x1718_191a_1b1c_1d1e,
            &Hash([0x42u8; HASH_SIZE]),
        )
        .unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(b"subtree/v1\n\x00");
        expected.push(1);
        expected.extend_from_slice(b"a");
        expected.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        expected.push(1);
        expected.extend_from_slice(b"b");
        expected.extend_from_slice(&0x0910_1112_1314_1516u64.to_be_bytes());
        expected.extend_from_slice(&0x1718_191a_1b1c_1d1eu64.to_be_bytes());
        expected.extend_from_slice(&[0x42u8; HASH_SIZE]);

        assert_eq!(msg, expected, "subtree/v1 cosigned_message layout changed");
    }

    /// Pin the key-ID derivation (algorithm byte `0x06`) against the spec.
    #[test]
    fn key_id_uses_signature_type_ml_dsa_44() {
        let sk = signing_key(6);
        let v = SubtreeV1NoteVerifier::new(name("witness.example/w"), sk.verifying_key());

        // Recompute manually with explicit 0x06 to confirm we got the
        // signed-note key-ID algorithm byte right.
        let pk_bytes = sk.verifying_key().encode();
        let expected = signed_note::compute_key_id(
            &name("witness.example/w"),
            &[0x06], // SignatureType::MlDsa44
            pk_bytes.as_slice(),
        );
        assert_eq!(v.key_id(), expected);
    }

    #[test]
    fn new_from_encoded_key_verifies_checkpoint() {
        use signed_note::{Note, VerifierList};

        let sk = signing_key(10);
        let signer = SubtreeV1CheckpointSigner::new(name("log.example/origin"), sk.clone());
        let pk = sk.verifying_key().encode();
        let id = signed_note::compute_key_id(&name("log.example/origin"), &[0x06], pk.as_slice());
        let key = [&[0x06], pk.as_slice()].concat();
        let vkey = format!(
            "log.example/origin+{id:08x}+{}",
            BASE64_STANDARD.encode(key)
        );
        let parsed = SubtreeV1NoteVerifier::new_from_encoded_key(&vkey).unwrap();
        assert_eq!(parsed.name(), &name("log.example/origin"));
        assert_eq!(parsed.key_id(), signer.verifier().key_id());

        let cp_text =
            CheckpointText::new("log.example/origin", 42, Hash([0x55; HASH_SIZE]), &[]).unwrap();
        let sig = signer.sign(1_700_000_000_000, &cp_text).unwrap();
        let note = Note::new(&cp_text.to_bytes(), &[sig]).unwrap();
        let (verified, _) = note
            .verify(&VerifierList::new(vec![Box::new(parsed)]))
            .unwrap();
        assert_eq!(verified.len(), 1);
    }

    /// `extract_timestamp_millis` parses the BE-u64 prefix and returns
    /// it in milliseconds.
    #[test]
    fn extract_timestamp_millis_parses_prefix() {
        let sk = signing_key(7);
        let signer = SubtreeV1CheckpointSigner::new(name("w"), sk.clone());
        let checkpoint = CheckpointText::new("log", 1, Hash([0u8; HASH_SIZE]), &[]).unwrap();
        let sig = signer.sign(1_700_000_000_000, &checkpoint).unwrap();
        let v = signer.verifier();
        let ts = v.extract_timestamp_millis(sig.signature()).unwrap();
        assert_eq!(ts, Some(1_700_000_000_000));
    }

    /// `extract_timestamp_millis` rejects blobs whose length doesn't match
    /// the checkpoint cosignature envelope exactly. Both a too-short
    /// blob and an over-long blob with otherwise-valid 8-byte prefix
    /// must be rejected at the parse layer so callers using the helper
    /// for pre-verification ordering can't be fed a timestamp inside
    /// a malformed envelope.
    #[test]
    fn extract_timestamp_millis_rejects_wrong_length() {
        let sk = signing_key(8);
        let v = SubtreeV1NoteVerifier::new(name("w"), sk.verifying_key());

        // Too short: 8 bytes — just a u64 prefix, no signature tail.
        let too_short = [0u8; 8];
        assert!(v.extract_timestamp_millis(&too_short).is_err());

        // Too long: CHECKPOINT_COSIGNATURE_LEN + 1 looks like a
        // well-formed envelope plus one trailing byte. Pre-tightening
        // this would have decoded the prefix and returned a timestamp.
        let too_long = vec![0u8; CHECKPOINT_COSIGNATURE_LEN + 1];
        assert!(v.extract_timestamp_millis(&too_long).is_err());

        // Exact length with a non-zero timestamp is accepted (parse-only).
        let mut exact = vec![0u8; CHECKPOINT_COSIGNATURE_LEN];
        exact[..8].copy_from_slice(&1_u64.to_be_bytes());
        assert_eq!(v.extract_timestamp_millis(&exact).unwrap(), Some(1000));
    }

    #[test]
    fn open_checkpoint_reports_zero_timestamp_as_absent() {
        use signed_note::{Note, VerifierList};
        use tlog_checkpoint::open_checkpoint;

        let signer = SubtreeV1CheckpointSigner::new(name("witness.example/w"), signing_key(11));
        let origin = "log.example/origin";
        let cp = CheckpointText::new(origin, 42, Hash([0x22; HASH_SIZE]), &[]).unwrap();
        let verifiers = VerifierList::new(vec![signer.verifier()]);

        for (millis, expected) in [(0, None), (999, None), (1000, Some(1000))] {
            let sig = signer.sign(millis, &cp).unwrap();
            let note = Note::new(&cp.to_bytes(), &[sig]).unwrap();
            let (parsed, timestamp) =
                open_checkpoint(origin, &verifiers, 1000, &note.to_bytes()).unwrap();
            assert_eq!(parsed, cp);
            assert_eq!(timestamp, expected);
        }
    }

    #[test]
    fn subtree_constructor_validates_ranges() {
        assert!(Subtree::new(3, 5).is_err());
        assert!(Subtree::new(16, 100).is_err());
        assert!(Subtree::new(5, 5).is_ok());
        assert!(Subtree::new(8, 16).is_ok());
    }

    /// `extract_timestamp_millis` returns an error rather than wrapping
    /// or panicking when a malformed prefix would overflow seconds-to-
    /// millis multiplication.
    #[test]
    fn extract_timestamp_millis_rejects_overflow() {
        let sk = signing_key(9);
        let v = SubtreeV1NoteVerifier::new(name("w"), sk.verifying_key());

        // Build a well-shaped envelope with a u64 timestamp prefix
        // that overflows when multiplied by 1000.
        let mut blob = vec![0u8; CHECKPOINT_COSIGNATURE_LEN];
        blob[..8].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(v.extract_timestamp_millis(&blob).is_err());
    }
}
