// Ported from "mod" (https://pkg.go.dev/golang.org/x/mod)
// Copyright 2009 The Go Authors
// Licensed under the BSD-3-Clause license found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause
//
// Ported from "sunlight" (https://github.com/FiloSottile/sunlight)
// Copyright 2023 The Sunlight Authors
// Licensed under ISC License found in the LICENSE file or at https://opensource.org/license/isc-license-txt
//
// This ports code from the original Go projects "mod" and "sunlight" and adapts it to Rust idioms.
//
// Modifications and Rust implementation Copyright (c) 2025 Cloudflare, Inc.
// Licensed under the BSD-3-Clause license found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause

//! A Checkpoint is a tree head formatted as a [signed-note][note]
//! per the [C2SP tlog-checkpoint](https://c2sp.org/tlog-checkpoint)
//! specification.
//!
//! A checkpoint looks like this:
//! ```text
//! example.com/origin
//! 923748
//! nND/nri//U0xuHUrYSy0HtMeal2vzD9V4k/BO79C+QeI=
//! optional-extension line 1
//! optional-extension line 2
//! ...optional-extension line n
//!
//! — PeterNeumann x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6RyyBwJnAM=
//! — EnochRoot rwz+eBzmZa0SO3NbfRGzPCpDckykFXSdeX+MNtCOXm2/5n2tiOHp+vAF1aGrQ5ovTG01oOTGwnWLox33WWd1RvMc+QQ=
//! ```
//!
//! We call everything up to and including the last extension line
//! (including its final newline) the **checkpoint text**.
//!
//! This crate provides:
//!
//! - [`CheckpointText`] — parser/serializer for the text portion.
//! - [`CheckpointSigner`] / [`Ed25519CheckpointSigner`] — signers that
//!   produce checkpoint signatures.
//! - [`TreeWithTimestamp`] — a (size, hash, timestamp) tuple ready to
//!   be signed.
//! - [`open_checkpoint`] — the caller-side
//!   parse-and-fully-verify entry point.
//!
//! The Merkle math (the [`Hash`] type, proof builders/verifiers,
//! `Subtree`) lives in the [`tlog_core`] crate.
//!
//! Ports code from the Go [`tlog`][tlog-go] package and from
//! [sunlight][sunlight]; see per-symbol references in the source for
//! upstream pointers.
//!
//! [note]: https://c2sp.org/signed-note
//! [`Hash`]: tlog_core::Hash
//! [`tlog_core`]: https://docs.rs/tlog_core
//! [tlog-go]: https://pkg.go.dev/golang.org/x/mod/sumdb/tlog
//! [sunlight]: https://github.com/FiloSottile/sunlight

use base64::{Engine, prelude::BASE64_STANDARD};
use ed25519_dalek::{Signer, SigningKey as Ed25519SigningKey};
use rand::{Rng, RngExt, seq::SliceRandom};
use sha2::{Digest, Sha256};
use signed_note::{
    Ed25519NoteVerifier, KeyName, Note, NoteError, NoteSignature, NoteVerifier, VerifierList,
    Verifiers,
};
use std::{
    fmt,
    io::{BufRead, Read},
};
use thiserror::Error;
use tlog_core::{Hash, HashReader, TlogError};

/// Unix-epoch timestamp, in milliseconds.
///
/// Embedded in [`TreeWithTimestamp`] and signed by every
/// [`CheckpointSigner`] that produces a timestamped cosignature
/// (e.g. `cosignature/v1`). A type alias rather than a newtype so it
/// composes naturally with arithmetic / comparisons at every callsite.
pub type UnixTimestampMillis = u64;

/// Errors returned by the checkpoint-signing and -verification entry
/// points in this module ([`open_checkpoint`], [`TreeWithTimestamp::sign`],
/// [`TreeWithTimestamp::from_hash_reader`]).
///
/// Compared to the math-only [`tlog_core::TlogError`] this also covers
/// signature-verification failure modes and parser failures specific to
/// the [c2sp.org/tlog-checkpoint][spec] signed-note format.
///
/// [spec]: https://c2sp.org/tlog-checkpoint
#[derive(Debug, Error)]
pub enum CheckpointError {
    /// A required verifier did not produce a valid signature on the
    /// note. Surfaces as `403 Forbidden` in HTTP frontends.
    #[error("missing verifier signature")]
    MissingVerifierSignature,
    /// One of the embedded note signature timestamps is in the future
    /// relative to the caller-supplied `current_time`.
    #[error("timestamp is after current time")]
    InvalidTimestamp,
    /// The checkpoint origin does not match the caller-supplied origin.
    #[error("checkpoint origin does not match")]
    OriginMismatch,
    /// The embedded signed note is malformed or its signatures fail to
    /// verify.
    #[error(transparent)]
    Note(#[from] NoteError),
    /// The checkpoint text section is not parseable as a
    /// [`CheckpointText`].
    #[error(transparent)]
    MalformedCheckpoint(#[from] MalformedCheckpointTextError),
    /// A pure-math error from the underlying `tlog` layer (e.g. failing
    /// to compute a tree hash from the supplied [`HashReader`]).
    #[error(transparent)]
    Tlog(#[from] TlogError),
}

/// This works like `BufRead::lines`, except it reports a final newline as a
/// length-0 line
struct StrictLines<'a, R: BufRead> {
    buf: &'a mut R,
    return_final_empty_line: bool,
}

impl<'a, R: BufRead> StrictLines<'a, R> {
    const END_NEWLINE: &'static str = "\n";

    fn new(buf: &'a mut R) -> Self {
        Self {
            buf,
            return_final_empty_line: false,
        }
    }
}

impl<R: BufRead> Iterator for StrictLines<'_, R> {
    type Item = Result<String, std::io::Error>;

    fn next(&mut self) -> Option<Result<String, std::io::Error>> {
        let mut s = String::new();
        let bytes_read = match self.buf.read_line(&mut s) {
            Ok(bytes_read) => bytes_read,
            Err(e) => return Some(Err(e)),
        };

        // The buf is at an EOF
        if bytes_read == 0 {
            // If we set the flag, return a final empty line, and unset the flag
            if self.return_final_empty_line {
                self.return_final_empty_line = false;
                Some(Ok(Self::END_NEWLINE.to_string()))
            } else {
                // We're done
                None
            }
        } else {
            // There's two ways the buf ends. Either it's NEWLINE+EOF, or EOF.
            // If it's NEWLINE+EOF, we will report that as a separate line.
            // That new line can be interpreted by caller functions.
            let ended = self.buf.fill_buf().unwrap().is_empty();
            let ends_with_newline = s.ends_with('\n');
            let ends_with_newline_eof = ended && ends_with_newline;

            // Remove the extra newline if there is one
            if ends_with_newline {
                s.pop();
            }

            // If we ended with NEWLINE+EOF, make sure the last output we have
            // is an empty string
            if ends_with_newline_eof {
                self.return_final_empty_line = true;
            }

            Some(Ok(s))
        }
    }
}

/// A Checkpoint is a tree head to be formatted according to c2sp.org/checkpoint. This is the text
/// part of the checkpoint, i.e., everything above the signatures.
#[derive(PartialEq, Debug)]
pub struct CheckpointText {
    origin: String,
    size: u64,
    hash: Hash,
    /// Extension is empty or a sequence of non-empty lines,
    /// each terminated by a newline character.
    extension: String,
}

/// Maximum checkpoint text size we're willing to parse.
const MAX_CHECKPOINT_TEXT_SIZE: usize = 1_000_000;

/// An error that can occur when parsing a tree.
#[derive(Debug)]
pub struct MalformedCheckpointTextError;

impl std::error::Error for MalformedCheckpointTextError {}

impl fmt::Display for MalformedCheckpointTextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed checkpoint text")
    }
}

/// Returns whether `origin` satisfies the C2SP log origin grammar: non-empty,
/// at most 255 bytes, and free of Unicode spaces, `+`, and control characters.
fn valid_origin(origin: &str) -> bool {
    !origin.is_empty()
        && origin.len() <= 255
        && !origin
            .chars()
            .any(|c| c.is_whitespace() || c == '+' || c.is_control())
}

impl CheckpointText {
    /// Return the checkpoint's origin.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Return the size of the checkpoint's tree.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Return the root hash of the checkpoint's tree.
    #[must_use]
    pub fn hash(&self) -> &Hash {
        &self.hash
    }

    /// Return the checkpoint's extensions. This is empty or a sequence of non-empty lines, each
    /// terminated by a newline character.
    #[must_use]
    pub fn extension(&self) -> &str {
        &self.extension
    }

    /// Return a new checkpoint text with the given arguments. `origin` MUST be
    /// a valid C2SP log origin (non-empty, at most 255 bytes, and free of
    /// Unicode spaces, `+`, and control characters), and items in `extensions`
    /// MUST be nonempty and free of newlines.
    ///
    /// # Errors
    ///
    /// Returns a [`MalformedCheckpointTextError`] if the arguments do not comply with
    /// the [C2SP tlog-checkpoint](https://c2sp.org/tlog-checkpoint) specification.
    pub fn new(
        origin: &str,
        size: u64,
        hash: Hash,
        extensions: &[&str],
    ) -> Result<Self, MalformedCheckpointTextError> {
        if !valid_origin(origin) {
            return Err(MalformedCheckpointTextError);
        }

        if extensions.iter().any(|e| e.is_empty() || e.contains('\n')) {
            return Err(MalformedCheckpointTextError);
        }

        let extension = if extensions.is_empty() {
            String::new()
        } else {
            extensions.join("\n") + "\n"
        };

        Ok(Self {
            origin: origin.to_string(),
            size,
            hash,
            extension,
        })
    }

    /// Parse a checkpoint text from encoded bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the checkpoint text is malformed.
    pub fn from_bytes(text: &[u8]) -> Result<Self, MalformedCheckpointTextError> {
        let mut reader = std::io::Cursor::new(text);

        Self::from_reader(&mut reader, true)
    }

    /// Parse a checkpoint text from encoded bytes reader.
    /// If `strict` is set to true, the `reader` should exactly match a checkpoint.
    /// Otherwise, read until we encounter a blank line (only a newline).
    ///
    /// # Errors
    ///
    /// Returns an error if the checkpoint text is malformed.
    pub fn from_reader<R: BufRead>(
        reader: &mut R,
        strict: bool,
    ) -> Result<Self, MalformedCheckpointTextError> {
        let mut reader = reader.take(MAX_CHECKPOINT_TEXT_SIZE as u64);
        let mut lines: Box<dyn Iterator<Item = Result<String, std::io::Error>>> = if strict {
            Box::new(StrictLines::new(&mut reader))
        } else {
            Box::new((&mut reader).lines())
        };

        let Some(Ok(origin)) = lines.next() else {
            return Err(MalformedCheckpointTextError);
        };
        let Some(Ok(n_str)) = lines.next() else {
            return Err(MalformedCheckpointTextError);
        };
        let Some(Ok(h_str)) = lines.next() else {
            return Err(MalformedCheckpointTextError);
        };

        let mut extensions = vec![];
        let mut next_line = lines.next();
        while let Some(Ok(ref line)) = next_line {
            if line.is_empty() || line == "\n" {
                break;
            }
            extensions.push(line.clone());

            next_line = lines.next();
        }
        // last line is not empty
        if next_line.is_none() && strict {
            return Err(MalformedCheckpointTextError);
        }
        if let Some(line) = next_line {
            match line {
                Ok(line) => {
                    if line != "\n" && strict {
                        return Err(MalformedCheckpointTextError);
                    }
                }
                Err(_) => return Err(MalformedCheckpointTextError),
            }
        }

        let Ok(n) = n_str.parse::<u64>() else {
            return Err(MalformedCheckpointTextError);
        };
        if n_str != n.to_string() {
            return Err(MalformedCheckpointTextError);
        }

        let Ok(hash) = Hash::parse_hash(&h_str) else {
            return Err(MalformedCheckpointTextError);
        };

        Self::new(
            &origin,
            n,
            hash,
            &extensions.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    }

    /// Returns encoded checkpoint text.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        format!(
            "{}\n{}\n{}\n{}",
            self.origin, self.size, self.hash, self.extension
        )
        .into()
    }
}

/// An object that can produce a [note signature](https://github.com/C2SP/C2SP/blob/main/signed-note.md) for a given checkpoint
pub trait CheckpointSigner {
    /// Returns the server name associated with the key.
    fn name(&self) -> &KeyName;

    /// Returns the key ID.
    fn key_id(&self) -> u32;

    /// Signs a checkpoint text using the given timestamp
    ///
    /// # Errors
    ///
    /// Errors if the signing fails.
    fn sign(
        &self,
        timestamp: UnixTimestampMillis,
        checkpoint: &CheckpointText,
    ) -> Result<NoteSignature, NoteError>;

    /// Returns the verifier for this signing object.
    // We unfortuantely need the return value to be a trait object because CheckpointSigner needs to
    // be dyn-compatible, because we must be able to pass in a list of CheckpointSigners into
    // log configs
    fn verifier(&self) -> Box<dyn NoteVerifier>;
}

/// Implementation of [`CheckpointSigner`] that produces a (non-timestamped) Ed25519 signature (alg 0x01 from <c2sp.org/signed-note>).
pub struct Ed25519CheckpointSigner {
    v: Ed25519NoteVerifier,
    k: Ed25519SigningKey,
}

impl Ed25519CheckpointSigner {
    /// Returns a new `Ed25519CheckpointSigner` from a key name and
    /// signing key. Infallible.
    #[must_use]
    pub fn new(name: KeyName, k: Ed25519SigningKey) -> Self {
        Self {
            v: Ed25519NoteVerifier::new(name, k.verifying_key()),
            k,
        }
    }
}

impl CheckpointSigner for Ed25519CheckpointSigner {
    fn name(&self) -> &KeyName {
        self.v.name()
    }

    fn key_id(&self) -> u32 {
        self.v.key_id()
    }

    fn sign(
        &self,
        _: UnixTimestampMillis,
        checkpoint_text: &CheckpointText,
    ) -> Result<NoteSignature, NoteError> {
        let msg = checkpoint_text.to_bytes();
        // Ed25519 signing cannot fail
        let sig = self.k.try_sign(&msg).unwrap();

        // Return the note signature.
        Ok(NoteSignature::new(
            self.name().clone(),
            self.key_id(),
            sig.to_vec(),
        ))
    }

    fn verifier(&self) -> Box<dyn NoteVerifier> {
        Box::new(self.v.clone())
    }
}

/// Open and verify a serialized checkpoint encoded as a [note](c2sp.org/signed-note), returning a
/// [`CheckpointText`] and the latest timestamp of any of its cosignatures (if defined).
///
/// Every verifier in `verifiers` must have produced a valid signature on
/// the note — the checkpoint is rejected if any configured key is missing,
/// or if any known-key signature fails to verify (the latter is the
/// SHOULD-reject behavior from c2sp.org/signed-note, enforced by
/// [`Note::verify`]). Callers that accept a checkpoint as soon as *any
/// one* of a set of trusted keys has signed — for example, a
/// c2sp.org/tlog-witness witness accepting a rotated log key — should call
/// [`Note::verify`] directly and implement the origin and timestamp
/// checks themselves; see `mirror_worker` for an example.
///
/// # Errors
///
/// Returns an error if the checkpoint cannot be successfully opened and verified.
pub fn open_checkpoint(
    origin: &str,
    verifiers: &VerifierList,
    current_time: UnixTimestampMillis,
    checkpoint_bytes: &[u8],
) -> Result<(CheckpointText, Option<UnixTimestampMillis>), CheckpointError> {
    // A checkpoint is a signed note whose text is a CheckpointText
    let n = Note::from_bytes(checkpoint_bytes)?;

    // Parse and check the origin before verifying signatures. Signature
    // verification may process attacker-controlled origins, so reject a
    // mismatched or malformed checkpoint first.
    let checkpoint_text = CheckpointText::from_bytes(n.text())?;
    if checkpoint_text.origin() != origin {
        return Err(CheckpointError::OriginMismatch);
    }

    let (verified_sigs, _) = n.verify(verifiers)?;

    // Go through the signatures and make sure we find all the keys in our verifiers list
    let mut keys_to_observe = verifiers.keys();
    // The latest timestamp of the signatures in the note. We use this to check that nothing was signed in the future
    let mut latest_timestamp: Option<UnixTimestampMillis> = None;
    for sig in &verified_sigs {
        // Fetch the verifier for this signature, if it's here
        let verif = match verifiers.verifier(sig.name(), sig.id()) {
            Ok(v) => {
                // We've now observed this key. Remove it from the list
                keys_to_observe.remove(&(sig.name().clone(), sig.id()));
                v
            }
            Err(_) => continue,
        };

        // Extract the timestamp if it's in the sig, and update the latest running timestamp
        let sig_timestamp = verif.extract_timestamp_millis(sig.signature())?;
        if let Some(t) = sig_timestamp {
            latest_timestamp = Some(core::cmp::max(latest_timestamp.unwrap_or(0), t));
        }
    }

    // If we didn't see all the verifiers we wanted to see, error
    if !keys_to_observe.is_empty() {
        return Err(CheckpointError::MissingVerifierSignature);
    }

    if current_time < latest_timestamp.unwrap_or(0) {
        return Err(CheckpointError::InvalidTimestamp);
    }

    Ok((checkpoint_text, latest_timestamp))
}

/// A transparency log tree with a timestamp.
#[derive(Default, Debug, Clone)]
pub struct TreeWithTimestamp {
    size: u64,
    hash: Hash,
    time: UnixTimestampMillis,
}

impl TreeWithTimestamp {
    /// Returns a new tree with the given hash.
    #[must_use]
    pub fn new(size: u64, hash: Hash, time: UnixTimestampMillis) -> Self {
        Self { size, hash, time }
    }

    /// Calculates the tree hash by reading tiles from the reader.
    ///
    /// # Errors
    ///
    /// Returns an error if unable to compute the tree hash.
    ///
    pub fn from_hash_reader<R: HashReader>(
        size: u64,
        r: &R,
        time: UnixTimestampMillis,
    ) -> Result<TreeWithTimestamp, TlogError> {
        let hash = tlog_core::tree_hash(size, r)?;
        Ok(Self { size, hash, time })
    }

    /// Returns the size of the tree.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Returns the root hash of the tree.
    #[must_use]
    pub fn hash(&self) -> &Hash {
        &self.hash
    }

    /// Returns the timestamp of the tree.
    #[must_use]
    pub fn time(&self) -> UnixTimestampMillis {
        self.time
    }

    /// Signs the tree and returns an encoded [checkpoint](c2sp.org/tlog-checkpoint) containing the
    /// tree data and signatures.
    ///
    /// # Errors
    ///
    /// Returns an error if signing fails.
    pub fn sign(
        &self,
        origin: &str,
        extensions: &[&str],
        signers: &[&dyn CheckpointSigner],
        rng: &mut impl Rng,
    ) -> Result<Vec<u8>, CheckpointError> {
        // Shuffle the signer order
        let mut signers = signers.to_vec();
        signers.shuffle(rng);

        // Construct the checkpoint with no extension lines
        let checkpoint_text = CheckpointText::new(origin, self.size, self.hash, extensions)?;

        // Sign the checkpoint with the given signers
        let sigs = signers
            .iter()
            .map(|s| s.sign(self.time, &checkpoint_text))
            .collect::<Result<Vec<_>, NoteError>>()?;
        // Generate some fake signatures as grease
        let grease_sigs = gen_grease_signatures(origin, rng);

        // Make a new signed note from the checkpoint text and sigs and serialize it
        let signed_note = Note::new(&checkpoint_text.to_bytes(), &[grease_sigs, sigs].concat())?;
        Ok(signed_note.to_bytes())
    }
}

/// Produces unverifiable but otherwise correct signatures.
/// Clients MUST ignore unknown signatures, and including some "grease" ones
/// ensures they do.
fn gen_grease_signatures(origin: &str, rng: &mut impl Rng) -> Vec<NoteSignature> {
    let mut g1 = vec![0u8; 5 + rng.random_range(0..100)];
    rng.fill(&mut g1[..]);

    let mut g2 = vec![0u8; 5 + rng.random_range(0..100)];
    let mut hasher = Sha256::new();
    hasher.update(b"grease\n");
    hasher.update([rng.random::<u8>()]);
    let h = hasher.finalize();
    g2[..4].copy_from_slice(&h[..4]);
    rng.fill(&mut g2[4..]);

    let mut signatures = vec![
        NoteSignature::from_bytes(
            format!(
                "— {name} {signature}",
                name = "grease.invalid",
                signature = BASE64_STANDARD.encode(&g1)
            )
            .as_bytes(),
        )
        .unwrap(),
        NoteSignature::from_bytes(
            format!(
                "— {name} {signature}",
                name = origin,
                signature = BASE64_STANDARD.encode(&g2)
            )
            .as_bytes(),
        )
        .unwrap(),
    ];

    signatures.shuffle(rng);

    signatures
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlog_core::record_hash;

    #[test]
    fn test_parse_checkpoint() {
        let c = CheckpointText::new(
            "example.com/origin",
            123,
            record_hash(b"hello world"),
            &["abc", "def"],
        )
        .unwrap();
        let c2 = CheckpointText::from_bytes(&c.to_bytes()).unwrap();
        assert_eq!(c, c2);
        assert_eq!(c.to_bytes(), c2.to_bytes());
        assert_eq!(
            c.to_bytes(),
            b"example.com/origin\n123\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0=\nabc\ndef\n"
        );

        // Check valid checkpoints.
        let good_checkpoint_texts: Vec<&[u8]> = vec![
            // valid with extension
            b"example.com/origin\n123\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0=\nabc\ndef\n",
            // valid without extension
            b"example.com/origin\n123\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0=\n",
            // valid short origin
            b"e\n123\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0=\nabc\ndef\n",
        ];

        for text in &good_checkpoint_texts {
            let c = CheckpointText::from_bytes(text);
            assert!(c.is_ok());
            assert_eq!(c.unwrap().to_bytes(), *text);
        }

        // Check invalid checkpoints.
        let bad_checkpoint_texts: Vec<&[u8]> = vec![
            // empty origin
            b"\n123\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0=\nabc\ndef\n",
            // invalid tree size
            b"example.com/origin\n0xabcdef\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0=\nabc\ndef\n",
            // too big tree size
            b"example.com/origin\n18446744073709551616\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0=\nabc\ndef\n",
            // invalid base64 hash
            b"example.com/origin\n0xabcdef\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0\nabc\ndef\n",
            // too big base64 hash
            b"example.com/origin\n0xabcdef\nQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBCg==\nabc\ndef\n",
            // empty extension line
            b"example.com/origin\n123\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0=\nabc\n\n",
            // non-newline-terminated extension line
            b"example.com/origin\n123\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0=\nabc\ndef",
        ];
        for (i, text) in bad_checkpoint_texts.iter().enumerate() {
            assert!(
                CheckpointText::from_bytes(text).is_err(),
                "expected error at index {i}: {text:?}"
            );
        }

        // Now use from_reader
        for text in good_checkpoint_texts {
            let mut reader = std::io::Cursor::new(text);
            let c = CheckpointText::from_reader(&mut reader, true);
            assert!(c.is_ok());
            assert_eq!(c.unwrap().to_bytes(), text);
            let mut reader = std::io::Cursor::new(text);
            let c = CheckpointText::from_reader(&mut reader, false);
            assert!(c.is_ok());
            assert_eq!(c.unwrap().to_bytes(), text);
        }

        // Check buffer which fail strict validation. When strict, the buffer has to be an exact match
        let non_strict_checkpoint_texts: Vec<&[u8]> = vec![
            // empty extension line
            b"example.com/origin\n123\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0=\nabc\n\n",
            // valid with extension and something after
            b"example.com/origin\n123\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0=\nabc\ndef\n\nHello world",
            // valid without extension and something after
            b"example.com/origin\n123\nTszzRgjTG6xce+z2AG31kAXYKBgQVtCSCE40HmuwBb0=\n\nHello world",
        ];
        for (i, text) in non_strict_checkpoint_texts.iter().enumerate() {
            let mut reader = std::io::Cursor::new(text);
            let c = CheckpointText::from_reader(&mut reader, true);
            assert!(c.is_err(), "expected error at index {i}: {text:?}");
            let mut reader = std::io::Cursor::new(text);
            let c = CheckpointText::from_reader(&mut reader, false);
            assert!(c.is_ok());
            assert!(text.starts_with(&c.unwrap().to_bytes()));
        }
    }

    #[test]
    fn test_origin_validation() {
        let hash = record_hash(b"x");
        assert!(CheckpointText::new(&"a".repeat(255), 1, hash, &[]).is_ok());
        assert!(CheckpointText::new(&"a".repeat(256), 1, hash, &[]).is_err());
        for origin in ["a b", "a+b", "a\tb", "a\u{0}b"] {
            assert!(
                CheckpointText::new(origin, 1, hash, &[]).is_err(),
                "accepted invalid origin {origin:?}"
            );
        }
    }

    #[test]
    fn test_open_checkpoint_rejects_long_origin_before_verify() {
        let origin = "a".repeat(256);
        let text = format!("{origin}\n123\n{}\n", record_hash(b"x"));
        let sig = NoteSignature::new(KeyName::new("unused".into()).unwrap(), 0, vec![0; 64]);
        let note = Note::new(text.as_bytes(), &[sig]).unwrap();
        let err = open_checkpoint(
            "example.com/log",
            &VerifierList::new(vec![]),
            0,
            &note.to_bytes(),
        )
        .unwrap_err();
        assert!(matches!(err, CheckpointError::MalformedCheckpoint(_)));
    }

    #[test]
    fn test_open_checkpoint_requires_all_verifiers_with_colliding_key_id() {
        struct FixedKeyIdVerifier {
            name: KeyName,
            id: u32,
        }

        impl NoteVerifier for FixedKeyIdVerifier {
            fn name(&self) -> &KeyName {
                &self.name
            }

            fn key_id(&self) -> u32 {
                self.id
            }

            fn verify(&self, _msg: &[u8], _sig: &[u8]) -> bool {
                true
            }

            fn extract_timestamp_millis(&self, _sig: &[u8]) -> Result<Option<u64>, NoteError> {
                Ok(None)
            }
        }

        let origin = "example.com/origin";
        let cp = CheckpointText::new(origin, 4, record_hash(b"x"), &[]).unwrap();
        let name_a = KeyName::new("witness-a.example".into()).unwrap();
        let name_b = KeyName::new("witness-b.example".into()).unwrap();
        let shared_id = 0x1234_5678;

        let sig_a = NoteSignature::new(name_a.clone(), shared_id, vec![0; 64]);
        let note = Note::new(&cp.to_bytes(), &[sig_a]).unwrap();
        let verifiers = VerifierList::new(vec![
            Box::new(FixedKeyIdVerifier {
                name: name_a,
                id: shared_id,
            }),
            Box::new(FixedKeyIdVerifier {
                name: name_b,
                id: shared_id,
            }),
        ]);

        let err = open_checkpoint(origin, &verifiers, 0, &note.to_bytes()).unwrap_err();
        assert!(matches!(err, CheckpointError::MissingVerifierSignature));
    }

    #[test]
    fn test_sign_verify() {
        let origin = "example.com/origin";
        let timestamp = 100;
        let tree_size = 4;

        // Make a tree head and sign it
        let tree = TreeWithTimestamp::new(tree_size, record_hash(b"hello world"), timestamp);
        let signer = {
            let sk = Ed25519SigningKey::generate(&mut rand::rng());
            Ed25519CheckpointSigner::new(KeyName::new("my-signer".into()).unwrap(), sk)
        };
        let checkpoint = tree
            .sign(origin, &[], &[&signer], &mut rand::rng())
            .unwrap();

        // Now verify the checkpoint
        let verifier = signer.verifier();
        open_checkpoint(
            origin,
            &VerifierList::new(vec![verifier]),
            timestamp,
            &checkpoint,
        )
        .unwrap();
    }
}
