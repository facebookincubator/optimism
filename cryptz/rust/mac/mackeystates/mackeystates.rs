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
use mac::Mac;

#[derive(Clone)]
pub struct Key {
    pub header: Vec<u8>,
    pub mac: Arc<dyn Mac>,
}

pub trait MacKeyStates: Send + Sync {
    fn current_key(&self) -> Option<&Key>;

    fn keys(&self) -> &[Key];
}

pub struct StaticMacKeyStates {
    keys: Vec<Key>,
    current_key_index: usize,
}

impl StaticMacKeyStates {
    pub fn try_new(keys: Vec<Key>, current_key_index: usize) -> Result<Self, CryptoError> {
        if current_key_index >= keys.len() {
            return Err(CryptoError::Initialization(
                "current key index out of range",
            ));
        }

        Ok(Self {
            keys,
            current_key_index,
        })
    }
}

impl MacKeyStates for StaticMacKeyStates {
    fn current_key(&self) -> Option<&Key> {
        self.keys.get(self.current_key_index)
    }

    fn keys(&self) -> &[Key] {
        &self.keys
    }
}

#[cfg(test)]
mod tests {
    use hmacsha256::HmacSha256;

    use super::*;

    fn key(fill: u8, header: &[u8]) -> Key {
        let mac = HmacSha256::new(&[fill; 32]).expect("32 bytes is a valid HMAC-SHA256 key");
        Key {
            header: header.to_vec(),
            mac: Arc::new(mac),
        }
    }

    fn three_keys() -> Vec<Key> {
        vec![key(0x11, &[0x01]), key(0x22, &[0x02]), key(0x33, &[0x03])]
    }

    #[test]
    fn current_key_picks_the_indexed_key() {
        for (index, expected_header) in [(0, 0x01), (1, 0x02), (2, 0x03)] {
            let states = StaticMacKeyStates::try_new(three_keys(), index).unwrap();
            let current = states
                .current_key()
                .expect("a validated index always resolves");
            assert_eq!(
                current.header,
                [expected_header],
                "index {index} should select the key with that header"
            );
        }
    }

    #[test]
    fn keys_returns_every_key_in_order() {
        let states = StaticMacKeyStates::try_new(three_keys(), 0).unwrap();

        let headers: Vec<&[u8]> = states.keys().iter().map(|k| k.header.as_slice()).collect();
        assert_eq!(headers, [[0x01].as_slice(), &[0x02], &[0x03]]);
    }

    #[test]
    fn single_key() {
        let states = StaticMacKeyStates::try_new(vec![key(0x11, &[0xAA, 0xBB])], 0).unwrap();

        let current = states
            .current_key()
            .expect("the only key is the current one");
        assert_eq!(current.header, [0xAA, 0xBB]);
        assert_eq!(states.keys().len(), 1);
    }

    #[test]
    fn new_rejects_an_index_past_the_end() {
        for index in [1, 3, usize::MAX] {
            assert_eq!(
                StaticMacKeyStates::try_new(vec![key(0x11, &[0x01])], index).err(),
                Some(CryptoError::Initialization(
                    "current key index out of range"
                )),
                "index {index} is out of range for a single key"
            );
        }
    }

    #[test]
    fn new_rejects_an_empty_key_set() {
        assert_eq!(
            StaticMacKeyStates::try_new(vec![], 0).err(),
            Some(CryptoError::Initialization(
                "current key index out of range"
            ))
        );
    }

    #[test]
    fn current_key_borrows_the_key_in_the_set() {
        let states = StaticMacKeyStates::try_new(three_keys(), 1).unwrap();

        let current = states.current_key().expect("index 1 is in range");
        assert!(
            Arc::ptr_eq(&current.mac, &states.keys()[1].mac),
            "current_key should hand back the key at the index, not a copy"
        );
    }

    #[test]
    fn key_states_are_shareable_across_threads() {
        fn assert_send_sync<T: Send + Sync>() {}

        assert_send_sync::<Key>();
        assert_send_sync::<StaticMacKeyStates>();
        assert_send_sync::<Arc<dyn MacKeyStates>>();
    }

    #[test]
    fn the_keyed_algorithm_is_usable_through_the_key_set() {
        let states: Arc<dyn MacKeyStates> =
            Arc::new(StaticMacKeyStates::try_new(three_keys(), 0).unwrap());
        let current = states.current_key().expect("index 0 is in range");

        let mut tag = vec![0u8; current.mac.tag_size()];
        assert!(current.mac.mac(b"attack at dawn", &mut tag));
        assert!(current.mac.is_valid_mac(b"attack at dawn", &tag));
    }
}
