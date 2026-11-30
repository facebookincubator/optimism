// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#![cfg_attr(not(test), no_std)]

use aead::Aead;
use aead::AeadError;
use aes256gcmsiv::Aes256GcmSiv;
use mac::Mac;
use mac::MacError;

const TAG_LEN: usize = 16;
const NONCE: [u8; 12] = [0u8; 12];

pub struct SivMac {
    aead: Aes256GcmSiv,
}

impl SivMac {
    pub fn new(key: &[u8]) -> Result<Self, MacError> {
        let aead = Aes256GcmSiv::new(key).map_err(|err| match err {
            AeadError::InvalidKeySize => MacError::InvalidKeySize,
            AeadError::InitFailed => MacError::InitFailed,
        })?;
        Ok(Self { aead })
    }
}

impl Mac for SivMac {
    fn mac(&self, message: &[u8], tag: &mut [u8]) -> bool {
        self.aead.encrypt(&NONCE, message, &[], &mut [], tag)
    }

    fn is_valid_mac(&self, message: &[u8], tag: &[u8]) -> bool {
        // Delegating to the AEAD's own open path keeps the tag comparison
        // constant time and inside the backing crate.
        self.aead.decrypt(&NONCE, message, &[], tag, &mut [])
    }

    fn tag_size(&self) -> usize {
        TAG_LEN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_LEN: usize = 32;

    struct TestVector {
        key: &'static str,
        message: &'static str,
        tag: &'static str,
    }

    // Known answer vectors from cryptz/specs/siv_mac_spec.txt.
    const VECTORS: &[TestVector] = &[
        TestVector {
            key: "3c535de192eaed3822a2fbbe2ca9dfc88255e14a661b8aa82cc54236093bbc23",
            message: "734320ccc9d9bbbb19cb81b2af4ecbc3e72834321f7aa0f70b7282b4f33df23f167541",
            tag: "be30422236fe953a6aff5629570ae44d",
        },
        TestVector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            message: "",
            tag: "bc1298ad14efe708f1d69b2ff37cb0a5",
        },
        TestVector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            message: "01",
            tag: "b6706b2478a5bc5f2357edc7fbf36ad9",
        },
        TestVector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            message: "00000000000000000000000000000000",
            tag: "635bb5054f7e911b4a047a8727fee8f7",
        },
        TestVector {
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            message: "0100000000000000000000000000000000",
            tag: "42a7c17b1a91b6de226e671b8b26618e",
        },
        TestVector {
            key: "0000000000000000000000000000000000000000000000000000000000000001",
            message: "00000000000000000000000000000000",
            tag: "fe9467bcedd09fe79e91f7112960f209",
        },
        TestVector {
            key: "0000000000000000000000000000000000000000000000000000000000000001",
            message: "0000000000000000000000000000000001",
            tag: "d80bb61968fc09152e54e35b4d3123aa",
        },
    ];

    fn sign(mac: &SivMac, message: &[u8]) -> Vec<u8> {
        let mut tag = vec![0u8; TAG_LEN];
        assert!(mac.mac(message, &mut tag));
        tag
    }

    #[test]
    fn known_answer_vectors() {
        for v in VECTORS {
            let key = hex::decode(v.key).unwrap();
            let message = hex::decode(v.message).unwrap();

            let mac = SivMac::new(&key).unwrap();
            let tag = sign(&mac, &message);
            assert_eq!(hex::encode(&tag), v.tag, "tag mismatch");
            assert!(mac.is_valid_mac(&message, &tag), "tag should verify");
        }
    }

    #[test]
    fn round_trip() {
        let mac = SivMac::new(&[0x42u8; KEY_LEN]).unwrap();
        let tag = sign(&mac, b"attack at dawn");
        assert!(mac.is_valid_mac(b"attack at dawn", &tag));
    }

    #[test]
    fn empty_message_round_trip() {
        let mac = SivMac::new(&[0x42u8; KEY_LEN]).unwrap();
        let tag = sign(&mac, b"");
        assert!(mac.is_valid_mac(b"", &tag));
    }

    #[test]
    fn one_mib_round_trip() {
        let mac = SivMac::new(&[0x42u8; KEY_LEN]).unwrap();
        let message = vec![0xABu8; 1 << 20];

        let tag = sign(&mac, &message);
        assert!(mac.is_valid_mac(&message, &tag));
    }

    #[test]
    fn reports_tag_size() {
        let mac = SivMac::new(&[0x42u8; KEY_LEN]).unwrap();
        assert_eq!(mac.tag_size(), 16);
    }

    #[test]
    fn output_is_deterministic() {
        let mac = SivMac::new(&[0x42u8; KEY_LEN]).unwrap();
        assert_eq!(sign(&mac, b"attack at dawn"), sign(&mac, b"attack at dawn"));
    }

    #[test]
    fn distinct_keys_give_distinct_tags() {
        let first = SivMac::new(&[0x42u8; KEY_LEN]).unwrap();
        let second = SivMac::new(&[0x43u8; KEY_LEN]).unwrap();

        assert_ne!(
            sign(&first, b"attack at dawn"),
            sign(&second, b"attack at dawn")
        );
    }

    #[test]
    fn every_single_bit_flip_fails_to_verify() {
        let key = [0x42u8; KEY_LEN];
        let mac = SivMac::new(&key).unwrap();
        let message = b"attack at dawn";
        let tag = sign(&mac, message);

        let flip = |bytes: &[u8], bit: usize| {
            let mut flipped = bytes.to_vec();
            flipped[bit / 8] ^= 1 << (bit % 8);
            flipped
        };

        for bit in 0..key.len() * 8 {
            let other = SivMac::new(&flip(&key, bit)).unwrap();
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
                SivMac::new(&vec![0u8; len]).err(),
                Some(MacError::InvalidKeySize),
                "a {len}-byte key is not an AES-256 key"
            );
        }
        assert!(SivMac::new(&[0u8; KEY_LEN]).is_ok());
    }

    #[test]
    fn rejects_wrong_tag_sizes() {
        let mac = SivMac::new(&[0x42u8; KEY_LEN]).unwrap();
        let message = b"attack at dawn";
        let tag = sign(&mac, message);

        for bad_len in [0, TAG_LEN - 1, TAG_LEN + 1] {
            assert!(!mac.mac(message, &mut vec![0u8; bad_len]));
            assert!(!mac.is_valid_mac(message, &vec![0u8; bad_len]));
        }

        assert!(!mac.is_valid_mac(message, &tag[..TAG_LEN - 1]));
    }
}
