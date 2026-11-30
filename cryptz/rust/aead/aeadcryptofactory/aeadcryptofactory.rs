// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use aead::Aead;
use aeadconstants::AES_256_GCM;
use aeadconstants::AES_256_GCM_SIV;
use aeadcrypto::KeySetAeadCrypto;
use aeadkeystates::Key;
use aeadkeystates::StaticAeadKeyStates;
use aes256gcm::Aes256Gcm;
use aes256gcmsiv::Aes256GcmSiv;
use common::CryptoError;
use structs::Keyset;

#[derive(Default)]
pub struct AeadCryptoFactory;

impl AeadCryptoFactory {
    pub fn new() -> Self {
        Self
    }

    pub fn make(
        &self,
        keyset: &Keyset,
    ) -> Result<KeySetAeadCrypto<StaticAeadKeyStates>, CryptoError> {
        Ok(KeySetAeadCrypto::new(build_key_states(keyset)?))
    }
}

fn make_aead(key: &structs::Key) -> Option<Arc<dyn Aead>> {
    match key.algorithm.as_str() {
        AES_256_GCM => Aes256Gcm::new(&key.key_bytes)
            .ok()
            .map(|aead| Arc::new(aead) as Arc<dyn Aead>),
        AES_256_GCM_SIV => Aes256GcmSiv::new(&key.key_bytes)
            .ok()
            .map(|aead| Arc::new(aead) as Arc<dyn Aead>),
        _ => None,
    }
}

fn build_key_states(keyset: &Keyset) -> Result<StaticAeadKeyStates, CryptoError> {
    let keys = keyset
        .keys
        .iter()
        .map(|key| {
            make_aead(key).map(|aead| Key {
                header: key.prefix.clone(),
                aead,
                algo: key.algorithm.clone(),
            })
        })
        .collect::<Option<Vec<Key>>>()
        .ok_or(CryptoError::Failed(
            "cannot build an AEAD from a key in the keyset",
        ))?;

    StaticAeadKeyStates::new(keys, keyset.primary_index as usize)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::string::ToString;
    use alloc::vec;

    use aeadcrypto::AeadCrypto;
    use aeadkeystates::AeadKeyStates;
    use zeroize::Zeroizing;

    use super::*;

    // Arbitrary three-byte key prefix for these tests.
    const TEST_PREFIX: [u8; 3] = [0xa7, 0x01, 0x01];

    fn key_bytes(seed: u8, size: usize) -> Zeroizing<Vec<u8>> {
        Zeroizing::new((0..size).map(|i| seed.wrapping_add(i as u8)).collect())
    }

    fn keyset_key(algorithm: &str, seed: u8, size: usize, prefix: &[u8]) -> structs::Key {
        structs::Key {
            algorithm: algorithm.to_string(),
            key_bytes: key_bytes(seed, size),
            prefix: prefix.to_vec(),
        }
    }

    fn keyset(algorithm: &str, seed: u8, size: usize) -> Keyset {
        Keyset {
            keys: vec![keyset_key(algorithm, seed, size, &TEST_PREFIX)],
            primary_index: 0,
        }
    }

    #[test]
    fn make_encrypt_decrypt_round_trip() {
        let crypto = AeadCryptoFactory::new()
            .make(&keyset(AES_256_GCM, 0x20, 32))
            .unwrap();

        let ciphertext = crypto.encrypt(b"hello world", b"associated data").unwrap();
        assert_eq!(
            crypto.decrypt(&ciphertext, b"associated data").unwrap(),
            b"hello world"
        );
    }

    #[test]
    fn distinct_keysets_do_not_cross_decrypt() {
        let factory = AeadCryptoFactory::new();
        let a = factory.make(&keyset(AES_256_GCM, 0x10, 32)).unwrap();
        let b = factory.make(&keyset(AES_256_GCM, 0x20, 32)).unwrap();

        // Both keysets share a prefix, so the header matches and only the tag
        // rejects the ciphertext.
        let ciphertext = a.encrypt(b"test data", b"").unwrap();
        assert_eq!(
            b.decrypt(&ciphertext, b""),
            Err(CryptoError::Failed("decryption failed"))
        );
    }

    #[test]
    fn make_supports_every_algorithm() {
        for algorithm in [AES_256_GCM, AES_256_GCM_SIV] {
            let crypto = AeadCryptoFactory::new()
                .make(&keyset(algorithm, 0x50, 32))
                .unwrap();

            let ciphertext = crypto.encrypt(b"payload", b"").unwrap();
            assert_eq!(
                crypto.decrypt(&ciphertext, b"").unwrap(),
                b"payload",
                "{algorithm} should round trip"
            );
        }
    }

    #[test]
    fn make_rejects_a_key_it_cannot_build() {
        let cannot_build = CryptoError::Failed("cannot build an AEAD from a key in the keyset");

        for (name, keyset) in [
            (
                "unsupported algorithm",
                keyset("unsupported-algo", 0x01, 32),
            ),
            (
                "key too short for the algorithm",
                keyset(AES_256_GCM, 0x60, 16),
            ),
            ("empty algorithm", keyset("", 0x01, 32)),
        ] {
            assert_eq!(
                AeadCryptoFactory::new().make(&keyset).err(),
                Some(cannot_build),
                "{name} should be rejected"
            );
        }
    }

    #[test]
    fn make_rejects_a_keyset_with_no_usable_primary() {
        let no_keys = Keyset {
            keys: vec![],
            primary_index: 0,
        };
        let past_the_end = Keyset {
            keys: vec![keyset_key(AES_256_GCM, 0x01, 32, &TEST_PREFIX)],
            primary_index: 1,
        };

        let out_of_range = CryptoError::Initialization("current key index out of range");
        for (name, keyset) in [("no keys", no_keys), ("primary past the end", past_the_end)] {
            assert_eq!(
                AeadCryptoFactory::new().make(&keyset).err(),
                Some(out_of_range),
                "{name} should be rejected"
            );
        }
    }

    // A rejected second key must fail the whole keyset, not be silently
    // skipped.
    #[test]
    fn make_rejects_a_keyset_with_one_bad_key() {
        let keyset = Keyset {
            keys: vec![
                keyset_key(AES_256_GCM, 0x01, 32, &[0xa7, 0x01, 0x02]),
                keyset_key("unsupported-algo", 0x02, 32, &TEST_PREFIX),
            ],
            primary_index: 0,
        };

        assert_eq!(
            AeadCryptoFactory::new().make(&keyset).err(),
            Some(CryptoError::Failed(
                "cannot build an AEAD from a key in the keyset"
            ))
        );
    }

    #[test]
    fn make_retains_non_primary_keys_for_decryption() {
        let old_key = || keyset_key(AES_256_GCM, 0x10, 32, &[0xa7, 0x01, 0x01]);
        let new_key = || keyset_key(AES_256_GCM, 0x20, 32, &[0xa7, 0x01, 0x02]);
        let factory = AeadCryptoFactory::new();

        let before = factory
            .make(&Keyset {
                keys: vec![old_key()],
                primary_index: 0,
            })
            .unwrap();
        let ciphertext = before.encrypt(b"written before the rotation", b"").unwrap();

        let after = factory
            .make(&Keyset {
                keys: vec![old_key(), new_key()],
                primary_index: 1,
            })
            .unwrap();
        assert_eq!(
            after.decrypt(&ciphertext, b"").unwrap(),
            b"written before the rotation"
        );
    }

    #[test]
    fn ciphertext_carries_the_keyset_prefix() {
        let crypto = AeadCryptoFactory::new()
            .make(&keyset(AES_256_GCM, 0x20, 32))
            .unwrap();

        let ciphertext = crypto.encrypt(b"payload", b"").unwrap();
        assert!(ciphertext.starts_with(&TEST_PREFIX));
    }

    #[test]
    fn the_algo_name_is_carried_onto_the_key() {
        let states = build_key_states(&keyset(AES_256_GCM_SIV, 0x20, 32)).unwrap();

        assert_eq!(
            states.keys()[0].algo,
            String::from(AES_256_GCM_SIV),
            "the wire name should survive onto the built key"
        );
    }
}
