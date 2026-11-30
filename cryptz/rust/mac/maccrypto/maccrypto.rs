// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use common::CryptoError;
use mackeystates::MacKeyStates;

pub trait MacCrypto: Send + Sync {
    fn mac(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError>;

    #[must_use]
    fn is_valid_mac(&self, message: &[u8], mac: &[u8]) -> bool;
}

pub struct KeySetMacCrypto<K> {
    keys: K,
}

impl<K: MacKeyStates> KeySetMacCrypto<K> {
    pub fn new(keys: K) -> Self {
        Self { keys }
    }
}

impl<K: MacKeyStates> MacCrypto for KeySetMacCrypto<K> {
    fn mac(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let Some(key) = self.keys.current_key() else {
            return Err(CryptoError::MissingKey(
                "no current key available for MAC'ing",
            ));
        };

        let header_len = key.header.len();
        let mut out = vec![0u8; header_len + key.mac.tag_size()];
        let (header, tag) = out.split_at_mut(header_len);

        header.copy_from_slice(&key.header);
        if !key.mac.mac(message, tag) {
            return Err(CryptoError::Failed("MAC computation failed"));
        }

        Ok(out)
    }

    fn is_valid_mac(&self, message: &[u8], mac: &[u8]) -> bool {
        self.keys.keys().iter().any(|key| {
            // A MAC is fixed-size per key, so unlike the AEAD framing this
            // length check is exact rather than a lower bound.
            mac.len() == key.header.len() + key.mac.tag_size()
                && mac.starts_with(&key.header)
                && key.mac.is_valid_mac(message, &mac[key.header.len()..])
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;

    use hmacsha256::HmacSha256;
    use mac::Mac;
    use mackeystates::Key;
    use mackeystates::StaticMacKeyStates;
    use sivmac::SivMac;

    use super::*;

    const HMAC_TAG_SIZE: usize = 32;

    fn hmac_key(header: &[u8], raw: [u8; 32]) -> Key {
        Key {
            header: header.to_vec(),
            mac: Arc::new(HmacSha256::new(&raw).expect("32 bytes is a valid key")),
        }
    }

    fn siv_key(header: &[u8], raw: [u8; 32]) -> Key {
        Key {
            header: header.to_vec(),
            mac: Arc::new(SivMac::new(&raw).expect("32 bytes is a valid key")),
        }
    }

    fn crypto_over(keys: Vec<Key>, current_key_index: usize) -> impl MacCrypto {
        KeySetMacCrypto::new(
            StaticMacKeyStates::try_new(keys, current_key_index).expect("index is in range"),
        )
    }

    fn crypto(header: &[u8], raw: [u8; 32]) -> impl MacCrypto {
        crypto_over(vec![hmac_key(header, raw)], 0)
    }

    #[test]
    fn mac_verify_round_trip() {
        let crypto = crypto(&[0x01, 0x02], [0x11; 32]);

        let tagged = crypto.mac(b"Hello").unwrap();
        assert!(crypto.is_valid_mac(b"Hello", &tagged));
    }

    #[test]
    fn empty_message_round_trip() {
        let crypto = crypto(&[0x01], [0x11; 32]);

        let tagged = crypto.mac(b"").unwrap();
        assert!(crypto.is_valid_mac(b"", &tagged));
    }

    #[test]
    fn output_layout_is_header_then_tag() {
        let header = [0xCA, 0xFE];
        let crypto = crypto(&header, [0x11; 32]);

        let tagged = crypto.mac(b"test").unwrap();
        assert!(tagged.starts_with(&header));
        assert_eq!(tagged.len(), header.len() + HMAC_TAG_SIZE);
    }

    // A MAC is deterministic, so unlike the AEAD tier the same message tags to
    // the same bytes every time.
    #[test]
    fn output_is_deterministic() {
        let crypto = crypto(&[0x01], [0x11; 32]);

        assert_eq!(
            crypto.mac(b"same message").unwrap(),
            crypto.mac(b"same message").unwrap()
        );
    }

    #[test]
    fn a_different_message_does_not_verify() {
        let crypto = crypto(&[0x01], [0x11; 32]);

        let tagged = crypto.mac(b"attack at dawn").unwrap();
        assert!(!crypto.is_valid_mac(b"attack at dusk", &tagged));
    }

    #[test]
    fn a_mac_with_no_matching_header_does_not_verify() {
        let crypto = crypto(&[0x01], [0x11; 32]);

        let mut tagged = crypto.mac(b"data").unwrap();
        tagged[0] = 0xFF;
        assert!(!crypto.is_valid_mac(b"data", &tagged));
    }

    #[test]
    fn a_wrong_length_mac_does_not_verify() {
        let crypto = crypto(&[0x01], [0x11; 32]);
        let tagged = crypto.mac(b"data").unwrap();

        assert!(!crypto.is_valid_mac(b"data", &[0x01, 0x02, 0x03]));
        assert!(!crypto.is_valid_mac(b"data", &tagged[..tagged.len() - 1]));

        // The length check is exact, so trailing bytes are rejected rather
        // than ignored.
        let mut extended = tagged.clone();
        extended.push(0x00);
        assert!(!crypto.is_valid_mac(b"data", &extended));
    }

    #[test]
    fn verify_selects_the_key_matching_the_header() {
        let tagged = crypto(&[0x01], [0x11; 32]).mac(b"test").unwrap();

        let rotated = crypto_over(
            vec![hmac_key(&[0x02], [0x22; 32]), hmac_key(&[0x01], [0x11; 32])],
            0,
        );
        assert!(rotated.is_valid_mac(b"test", &tagged));
    }

    // Headers are not guaranteed unique across keys, so verification must try
    // every header match until one succeeds, in either order.
    #[test]
    fn verify_succeeds_with_duplicate_headers() {
        let header = [0x01];
        let tagged = crypto(&header, [0x11; 32]).mac(b"test").unwrap();

        let correct = || hmac_key(&header, [0x11; 32]);
        let wrong = || hmac_key(&header, [0x22; 32]);

        for keys in [vec![wrong(), correct()], vec![correct(), wrong()]] {
            assert!(
                crypto_over(keys, 0).is_valid_mac(b"test", &tagged),
                "every header match must be tried until one verifies"
            );
        }
    }

    // SIV-MAC tags are 16 bytes against HMAC-SHA256's 32, so a mixed key set
    // only verifies if the size is read per key.
    #[test]
    fn mixed_algorithms_in_one_key_set() {
        let keys = || vec![hmac_key(&[0x01], [0x11; 32]), siv_key(&[0x02], [0x22; 32])];

        for current_key_index in [0, 1] {
            let tagged = crypto_over(keys(), current_key_index)
                .mac(b"mixed")
                .unwrap();
            assert!(crypto_over(keys(), 0).is_valid_mac(b"mixed", &tagged));
        }
    }

    #[test]
    fn every_single_bit_flip_fails_to_verify() {
        let crypto = crypto(&[0x01], [0x11; 32]);
        let message = b"authenticated payload";
        let tagged = crypto.mac(message).unwrap();

        for bit in 0..tagged.len() * 8 {
            let mut flipped = tagged.clone();
            flipped[bit / 8] ^= 1 << (bit % 8);
            assert!(
                !crypto.is_valid_mac(message, &flipped),
                "a flipped bit {bit} must not verify"
            );
        }
    }

    struct FailingMac;

    impl Mac for FailingMac {
        fn mac(&self, _: &[u8], _: &mut [u8]) -> bool {
            false
        }

        fn is_valid_mac(&self, _: &[u8], _: &[u8]) -> bool {
            false
        }

        fn tag_size(&self) -> usize {
            HMAC_TAG_SIZE
        }
    }

    #[test]
    fn mac_failure_is_reported() {
        let crypto = crypto_over(
            vec![Key {
                header: vec![0x01],
                mac: Arc::new(FailingMac),
            }],
            0,
        );

        assert_eq!(
            crypto.mac(b"Hello"),
            Err(CryptoError::Failed("MAC computation failed"))
        );
    }

    struct EmptyKeyStates;

    impl MacKeyStates for EmptyKeyStates {
        fn current_key(&self) -> Option<&Key> {
            None
        }

        fn keys(&self) -> &[Key] {
            &[]
        }
    }

    #[test]
    fn mac_with_no_current_key_reports_missing_key() {
        let crypto = KeySetMacCrypto::new(EmptyKeyStates);

        assert_eq!(
            crypto.mac(b"data"),
            Err(CryptoError::MissingKey(
                "no current key available for MAC'ing"
            ))
        );
        assert!(!crypto.is_valid_mac(b"data", &[0x01]));
    }

    #[test]
    fn crypto_is_shareable_across_threads() {
        fn assert_send_sync<T: Send + Sync>() {}

        assert_send_sync::<KeySetMacCrypto<StaticMacKeyStates>>();
        assert_send_sync::<Arc<dyn MacCrypto>>();
    }
}
