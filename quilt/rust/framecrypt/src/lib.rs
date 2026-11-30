// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

//! framecrypt: streaming AES-256-GCM encryption.
//!
//! See `FORMAT.md` for the wire format. [`Writer`] encrypts a stream and
//! [`Reader`] decrypts one; both hold at most one frame in memory. One
//! [`StreamKey`] can encrypt many streams. The stream carries only frames:
//! the caller stores the key's key reference and each writer's
//! [`StreamParams`] and hands them back to the reader.
//!
//! ```rust,ignore
//! let resolver = WrappedDekKeyResolver::new(dek_wrapper);
//! let key = StreamKey::try_new(&resolver)?;
//! let key_ref = key.key_ref().to_vec();
//!
//! let params = StreamParams::generate(FrameSize::DEFAULT)?;
//! let mut writer = Writer::try_new(Vec::new(), &key, params, b"context")?;
//! writer.write_all(b"plaintext")?;
//! let params = writer.params().to_bytes();
//! let ciphertext = writer.finish()?;
//!
//! let key = StreamKey::try_resolve(&resolver, &key_ref)?;
//! let params = StreamParams::try_from_bytes(&params)?;
//! let mut reader = Reader::try_new(&ciphertext[..], &key, &params, b"context")?;
//! let mut plaintext = Vec::new();
//! reader.read_to_end(&mut plaintext)?;
//! ```

mod frame;
mod key;
mod layout;
mod params;
mod reader;
mod writer;

#[cfg(test)]
mod tests;

use std::io;

pub use key::StreamKey;
pub use key::WrappedDekKeyResolver;
pub use layout::FrameLayout;
pub use params::StreamParams;
pub use reader::Reader;
pub use writer::Writer;
use zeroize::Zeroizing;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A fresh stream key and the key reference that recovers it.
pub struct NewKey {
    pub key: Zeroizing<Vec<u8>>,
    pub key_ref: Vec<u8>,
}

/// Creates stream keys and recovers them from their key references. The key
/// reference is opaque to the format; see the Keys section of `FORMAT.md`.
pub trait KeyResolver {
    fn new_key(&self) -> Result<NewKey, BoxError>;

    fn resolve_key(&self, key_ref: &[u8]) -> Result<Zeroizing<Vec<u8>>, BoxError>;
}

/// Wraps and unwraps a data encryption key (DEK) with a key-management
/// system, for [`WrappedDekKeyResolver`].
pub trait DekWrapper {
    fn wrap_dek(&self, dek: &[u8]) -> Result<Vec<u8>, BoxError>;

    fn unwrap_dek(&self, wrapped_dek: &[u8]) -> Result<Zeroizing<Vec<u8>>, BoxError>;
}

/// Bytes per frame on the wire, between [`FrameSize::MIN`] and
/// [`FrameSize::MAX`]. Each frame holds that many bytes minus the 16-byte tag
/// of plaintext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameSize(u32);

impl FrameSize {
    pub const MIN: Self = Self(1 << 12);
    pub const MAX: Self = Self(1 << 20);
    pub const DEFAULT: Self = Self::MAX;

    pub fn try_new(size: u32) -> Result<Self, Error> {
        if !(Self::MIN.0..=Self::MAX.0).contains(&size) {
            return Err(Error::InvalidFrameSize(size));
        }
        Ok(Self(size))
    }

    pub fn get(self) -> u32 {
        self.0
    }

    fn bytes(self) -> usize {
        self.0 as usize
    }

    fn plaintext_bytes(self) -> usize {
        self.bytes() - frame::TAG_LEN
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("frame size {0} is outside {min}..={max}", min = FrameSize::MIN.0, max = FrameSize::MAX.0)]
    InvalidFrameSize(u32),
    #[error("key resolver failed: {0}")]
    KeyResolver(#[source] BoxError),
    #[error("resolved key has length {0}, expected 32")]
    InvalidKeyLength(usize),
    #[error("random number generation failed: {0}")]
    Random(getrandom::Error),
    #[error("stream ended unexpectedly")]
    Truncated,
    #[error("authentication failed")]
    Authentication,
    #[error("malformed stream parameters")]
    MalformedStreamParams,
    #[error("nonce prefix must be {expected} bytes, got {actual}")]
    InvalidNoncePrefix { expected: usize, actual: usize },
    #[error("no stream has a ciphertext length of {0} bytes")]
    InvalidCiphertextLength(u64),
    #[error("stream options must be set before any data is read or written")]
    OptionAfterStart,
    #[error("stream prefix of {len} bytes exceeds the {max}-byte limit for this frame size")]
    PrefixTooLarge { len: usize, max: usize },
    #[error("stream exceeds the maximum number of frames")]
    TooManyFrames,
    #[error("stream is unusable after an earlier error")]
    Poisoned,
}

impl From<Error> for io::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::Io(err) => err,
            err => io::Error::new(io::ErrorKind::InvalidData, err),
        }
    }
}
