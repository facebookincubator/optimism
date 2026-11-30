// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

//! The low-level Authenticated Encryption with Associated Data (AEAD)
//! algorithm trait used by cryptz.

#![no_std]

use thiserror::Error;

/// The error returned by a concrete AEAD algorithm's constructor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AeadError {
    /// The key length is wrong for the algorithm.
    #[error("invalid key size")]
    InvalidKeySize,
    /// The backing primitive failed to initialize.
    #[error("initialization failed")]
    InitFailed,
}

/// Buffers are supplied by the caller and are never grown or reallocated.
pub trait Aead: Send + Sync {
    #[must_use]
    fn encrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
        tag: &mut [u8],
    ) -> bool;

    #[must_use]
    fn decrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
        plaintext: &mut [u8],
    ) -> bool;

    fn nonce_size(&self) -> usize;

    fn tag_size(&self) -> usize;
}
