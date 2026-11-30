// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use zeroize::Zeroizing;

use crate::BoxError;
use crate::DekWrapper;
use crate::Error;
use crate::KeyResolver;
use crate::NewKey;
use crate::frame::KEY_LEN;

/// A stream key and its key reference. One key can encrypt many streams.
pub struct StreamKey {
    key: Zeroizing<[u8; KEY_LEN]>,
    key_ref: Vec<u8>,
}

impl StreamKey {
    /// Creates a fresh key with `resolver`.
    pub fn try_new(resolver: &dyn KeyResolver) -> Result<Self, Error> {
        let NewKey { key, key_ref } = resolver.new_key().map_err(Error::KeyResolver)?;
        Self::from_resolved(&key, key_ref)
    }

    /// Recovers the key that [`StreamKey::try_new`] created for `key_ref`.
    pub fn try_resolve(resolver: &dyn KeyResolver, key_ref: &[u8]) -> Result<Self, Error> {
        let key = resolver.resolve_key(key_ref).map_err(Error::KeyResolver)?;
        Self::from_resolved(&key, key_ref.to_vec())
    }

    fn from_resolved(key: &[u8], key_ref: Vec<u8>) -> Result<Self, Error> {
        let key: [u8; KEY_LEN] = key
            .try_into()
            .map_err(|_| Error::InvalidKeyLength(key.len()))?;
        Ok(Self {
            key: Zeroizing::new(key),
            key_ref,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_key(key: [u8; KEY_LEN]) -> Self {
        Self {
            key: Zeroizing::new(key),
            key_ref: Vec::new(),
        }
    }

    /// The key reference. Pass it to [`StreamKey::try_resolve`] to get this
    /// key back.
    pub fn key_ref(&self) -> &[u8] {
        &self.key_ref
    }

    pub(crate) fn key(&self) -> &[u8; KEY_LEN] {
        &self.key
    }
}

/// The wrapped-DEK key method: each key is a fresh random DEK, and its key
/// reference is the DEK wrapped by a [`DekWrapper`].
pub struct WrappedDekKeyResolver<W> {
    dek_wrapper: W,
}

impl<W: DekWrapper> WrappedDekKeyResolver<W> {
    pub fn new(dek_wrapper: W) -> Self {
        Self { dek_wrapper }
    }
}

impl<W: DekWrapper> KeyResolver for WrappedDekKeyResolver<W> {
    fn new_key(&self) -> Result<NewKey, BoxError> {
        let mut dek = Zeroizing::new(vec![0u8; KEY_LEN]);
        getrandom::fill(dek.as_mut_slice()).map_err(Error::Random)?;
        let key_ref = self.dek_wrapper.wrap_dek(&dek)?;
        Ok(NewKey { key: dek, key_ref })
    }

    fn resolve_key(&self, key_ref: &[u8]) -> Result<Zeroizing<Vec<u8>>, BoxError> {
        self.dek_wrapper.unwrap_dek(key_ref)
    }
}
