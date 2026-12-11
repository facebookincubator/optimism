// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#![cfg_attr(not(test), no_std)]

use hmac::KeyInit as _;
use hmac::Mac as _;
use mac::Mac;
use mac::MacError;
use sha2::Sha256;

const KEY_LEN: usize = 32;
const TAG_LEN: usize = 32;

type Backing = hmac::Hmac<Sha256>;

pub struct HmacSha256 {
    hmac: Backing,
}

impl HmacSha256 {
    pub fn new(key: &[u8]) -> Result<Self, MacError> {
        if key.len() != KEY_LEN {
            return Err(MacError::InvalidKeySize);
        }
        let hmac = Backing::new_from_slice(key).map_err(|_| MacError::InitFailed)?;
        Ok(Self { hmac })
    }

    fn keyed(&self, message: &[u8]) -> Backing {
        let mut hmac = self.hmac.clone();
        hmac.update(message);
        hmac
    }
}

impl Mac for HmacSha256 {
    fn mac(&self, message: &[u8], tag: &mut [u8]) -> bool {
        if tag.len() != TAG_LEN {
            return false;
        }

        tag.copy_from_slice(&self.keyed(message).finalize().into_bytes());
        true
    }

    fn is_valid_mac(&self, message: &[u8], tag: &[u8]) -> bool {
        // `verify_slice` is the crate's own constant-time comparison; a plain
        // `==` against the computed tag would be a timing oracle.
        self.keyed(message).verify_slice(tag).is_ok()
    }

    fn tag_size(&self) -> usize {
        TAG_LEN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestVector {
        key: &'static str,
        message: &'static str,
        tag: &'static str,
    }

    // RFC 4231 test cases 1 through 4. The RFC keys are zero-padded on the
    // right to 32 bytes to satisfy the fixed key size; HMAC already zero-pads
    // sub-block-size keys internally, so the tags are the canonical values.
    const VECTORS: &[TestVector] = &[
        TestVector {
            key: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b000000000000000000000000",
            message: "4869205468657265",
            tag: "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        },
        TestVector {
            key: "4a65666500000000000000000000000000000000000000000000000000000000",
            message: "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
            tag: "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        },
        TestVector {
            key: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa000000000000000000000000",
            message: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            tag: "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        },
        TestVector {
            key: "0102030405060708090a0b0c0d0e0f1011121314151617181900000000000000",
            message: "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
            tag: "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        },
    ];

    fn sign(mac: &HmacSha256, message: &[u8]) -> Vec<u8> {
        let mut tag = vec![0u8; TAG_LEN];
        assert!(mac.mac(message, &mut tag));
        tag
    }

    #[test]
    fn rfc4231_vectors() {
        for v in VECTORS {
            let key = hex::decode(v.key).unwrap();
            let message = hex::decode(v.message).unwrap();

            let mac = HmacSha256::new(&key).unwrap();
            let tag = sign(&mac, &message);
            assert_eq!(hex::encode(&tag), v.tag, "tag mismatch");
            assert!(mac.is_valid_mac(&message, &tag), "tag should verify");
        }
    }

    #[test]
    fn round_trip() {
        let mac = HmacSha256::new(&[0x42u8; KEY_LEN]).unwrap();
        let tag = sign(&mac, b"attack at dawn");
        assert!(mac.is_valid_mac(b"attack at dawn", &tag));
    }

    #[test]
    fn empty_message_round_trip() {
        let mac = HmacSha256::new(&[0x42u8; KEY_LEN]).unwrap();
        let tag = sign(&mac, b"");
        assert!(mac.is_valid_mac(b"", &tag));
    }

    #[test]
    fn one_mib_round_trip() {
        let mac = HmacSha256::new(&[0x42u8; KEY_LEN]).unwrap();
        let message = vec![0xABu8; 1 << 20];

        let tag = sign(&mac, &message);
        assert!(mac.is_valid_mac(&message, &tag));
    }

    #[test]
    fn reports_tag_size() {
        let mac = HmacSha256::new(&[0x42u8; KEY_LEN]).unwrap();
        assert_eq!(mac.tag_size(), 32);
    }

    #[test]
    fn output_is_deterministic() {
        let mac = HmacSha256::new(&[0x42u8; KEY_LEN]).unwrap();
        assert_eq!(sign(&mac, b"attack at dawn"), sign(&mac, b"attack at dawn"));
    }

    #[test]
    fn distinct_keys_give_distinct_tags() {
        let first = HmacSha256::new(&[0x42u8; KEY_LEN]).unwrap();
        let second = HmacSha256::new(&[0x43u8; KEY_LEN]).unwrap();

        assert_ne!(
            sign(&first, b"attack at dawn"),
            sign(&second, b"attack at dawn")
        );
    }

    #[test]
    fn every_single_bit_flip_fails_to_verify() {
        let key = [0x42u8; KEY_LEN];
        let mac = HmacSha256::new(&key).unwrap();
        let message = b"attack at dawn";
        let tag = sign(&mac, message);

        let flip = |bytes: &[u8], bit: usize| {
            let mut flipped = bytes.to_vec();
            flipped[bit / 8] ^= 1 << (bit % 8);
            flipped
        };

        for bit in 0..key.len() * 8 {
            let other = HmacSha256::new(&flip(&key, bit)).unwrap();
            assert!(
                !other.is_valid_mac(message, &tag),
                "key bit {bit} flip should not verify"
            );
        }
        for bit in 0..message.len() * 8 {
            assert!(
                !mac.is_valid_mac(&flip(message, bit), &tag),
                "message bit {bit} flip should not verify"
            );
        }
        for bit in 0..tag.len() * 8 {
            assert!(
                !mac.is_valid_mac(message, &flip(&tag, bit)),
                "tag bit {bit} flip should not verify"
            );
        }
    }

    #[test]
    fn new_rejects_wrong_key_sizes() {
        for len in [0, 16, 31, 33] {
            assert_eq!(
                HmacSha256::new(&vec![0u8; len]).err(),
                Some(MacError::InvalidKeySize),
                "a {len}-byte key is not an HMAC-SHA256 key"
            );
        }
        assert!(HmacSha256::new(&[0u8; KEY_LEN]).is_ok());
    }

    #[test]
    fn rejects_wrong_tag_sizes() {
        let mac = HmacSha256::new(&[0x42u8; KEY_LEN]).unwrap();
        let message = b"attack at dawn";
        let tag = sign(&mac, message);

        for bad_len in [0, TAG_LEN - 1, TAG_LEN + 1] {
            assert!(!mac.mac(message, &mut vec![0u8; bad_len]));
            assert!(!mac.is_valid_mac(message, &vec![0u8; bad_len]));
        }

        // A correct tag truncated to a prefix must not verify either.
        assert!(!mac.is_valid_mac(message, &tag[..TAG_LEN - 1]));
    }
}
