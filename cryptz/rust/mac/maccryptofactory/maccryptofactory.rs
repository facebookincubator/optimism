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

use common::CryptoError;
use hmacsha256::HmacSha256;
use mac::Mac;
use macconstants::HMAC_SHA256;
use macconstants::SIV_MAC;
use maccrypto::KeySetMacCrypto;
use mackeystates::Key;
use mackeystates::StaticMacKeyStates;
use sivmac::SivMac;
use structs::Keyset;

#[derive(Default)]
pub struct MacCryptoFactory;

impl MacCryptoFactory {
    pub fn new() -> Self {
        Self
    }

    pub fn make(
        &self,
        keyset: &Keyset,
    ) -> Result<KeySetMacCrypto<StaticMacKeyStates>, CryptoError> {
        Ok(KeySetMacCrypto::new(build_key_states(keyset)?))
    }
}

fn make_mac(key: &structs::Key) -> Option<Arc<dyn Mac>> {
    match key.algorithm.as_str() {
        HMAC_SHA256 => HmacSha256::new(&key.key_bytes)
            .ok()
            .map(|mac| Arc::new(mac) as Arc<dyn Mac>),
        SIV_MAC => SivMac::new(&key.key_bytes)
            .ok()
            .map(|mac| Arc::new(mac) as Arc<dyn Mac>),
        _ => None,
    }
}

fn build_key_states(keyset: &Keyset) -> Result<StaticMacKeyStates, CryptoError> {
    let keys = keyset
        .keys
        .iter()
        .map(|key| {
            make_mac(key).map(|mac| Key {
                header: key.prefix.clone(),
                mac,
            })
        })
        .collect::<Option<Vec<Key>>>()
        .ok_or(CryptoError::Failed(
            "cannot build a MAC from a key in the keyset",
        ))?;

    StaticMacKeyStates::try_new(keys, keyset.primary_index as usize)
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use maccrypto::MacCrypto;
    use mackeystates::MacKeyStates;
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
    fn make_mac_verify_round_trip() {
        let crypto = MacCryptoFactory::new()
            .make(&keyset(HMAC_SHA256, 0x20, 32))
            .unwrap();

        let tagged = crypto.mac(b"hello world").unwrap();
        assert!(crypto.is_valid_mac(b"hello world", &tagged));
    }

    #[test]
    fn distinct_keysets_do_not_cross_verify() {
        let factory = MacCryptoFactory::new();
        let a = factory.make(&keyset(HMAC_SHA256, 0x10, 32)).unwrap();
        let b = factory.make(&keyset(HMAC_SHA256, 0x20, 32)).unwrap();

        // Both keysets share a prefix, so the header matches and only the tag
        // rejects the candidate.
        let tagged = a.mac(b"test data").unwrap();
        assert!(!b.is_valid_mac(b"test data", &tagged));
    }

    #[test]
    fn make_supports_every_algorithm() {
        for algorithm in [HMAC_SHA256, SIV_MAC] {
            let crypto = MacCryptoFactory::new()
                .make(&keyset(algorithm, 0x50, 32))
                .unwrap();

            let tagged = crypto.mac(b"payload").unwrap();
            assert!(
                crypto.is_valid_mac(b"payload", &tagged),
                "{algorithm} should round trip"
            );
        }
    }

    #[test]
    fn make_rejects_a_key_it_cannot_build() {
        let cannot_build = CryptoError::Failed("cannot build a MAC from a key in the keyset");

        for (name, keyset) in [
            (
                "unsupported algorithm",
                keyset("unsupported-algo", 0x01, 32),
            ),
            (
                "key too short for the algorithm",
                keyset(HMAC_SHA256, 0x60, 16),
            ),
            ("empty algorithm", keyset("", 0x01, 32)),
        ] {
            assert_eq!(
                MacCryptoFactory::new().make(&keyset).err(),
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
            keys: vec![keyset_key(HMAC_SHA256, 0x01, 32, &TEST_PREFIX)],
            primary_index: 1,
        };

        let out_of_range = CryptoError::Initialization("current key index out of range");
        for (name, keyset) in [("no keys", no_keys), ("primary past the end", past_the_end)] {
            assert_eq!(
                MacCryptoFactory::new().make(&keyset).err(),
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
                keyset_key(HMAC_SHA256, 0x01, 32, &[0xa7, 0x01, 0x02]),
                keyset_key("unsupported-algo", 0x02, 32, &TEST_PREFIX),
            ],
            primary_index: 0,
        };

        assert_eq!(
            MacCryptoFactory::new().make(&keyset).err(),
            Some(CryptoError::Failed(
                "cannot build a MAC from a key in the keyset"
            ))
        );
    }

    #[test]
    fn make_retains_non_primary_keys_for_verification() {
        let old_key = || keyset_key(HMAC_SHA256, 0x10, 32, &[0xa7, 0x01, 0x01]);
        let new_key = || keyset_key(HMAC_SHA256, 0x20, 32, &[0xa7, 0x01, 0x02]);
        let factory = MacCryptoFactory::new();

        let before = factory
            .make(&Keyset {
                keys: vec![old_key()],
                primary_index: 0,
            })
            .unwrap();
        let tagged = before.mac(b"written before the rotation").unwrap();

        let after = factory
            .make(&Keyset {
                keys: vec![old_key(), new_key()],
                primary_index: 1,
            })
            .unwrap();
        assert!(after.is_valid_mac(b"written before the rotation", &tagged));
    }

    // SIV-MAC tags are 16 bytes against HMAC-SHA256's 32.
    #[test]
    fn make_supports_a_mixed_algorithm_keyset() {
        let keyset = || Keyset {
            keys: vec![
                keyset_key(HMAC_SHA256, 0x10, 32, &[0xa7, 0x01, 0x01]),
                keyset_key(SIV_MAC, 0x20, 32, &[0xa7, 0x01, 0x02]),
            ],
            primary_index: 1,
        };

        let crypto = MacCryptoFactory::new().make(&keyset()).unwrap();
        let tagged = crypto.mac(b"mixed algorithms").unwrap();
        assert!(crypto.is_valid_mac(b"mixed algorithms", &tagged));
    }

    #[test]
    fn tag_carries_the_keyset_prefix() {
        let crypto = MacCryptoFactory::new()
            .make(&keyset(HMAC_SHA256, 0x20, 32))
            .unwrap();

        let tagged = crypto.mac(b"payload").unwrap();
        assert!(tagged.starts_with(&TEST_PREFIX));
    }

    #[test]
    fn the_prefix_becomes_the_key_header() {
        let states = build_key_states(&keyset(SIV_MAC, 0x20, 32)).unwrap();

        assert_eq!(states.keys()[0].header, TEST_PREFIX);
        assert_eq!(states.keys()[0].mac.tag_size(), 16);
    }
}
