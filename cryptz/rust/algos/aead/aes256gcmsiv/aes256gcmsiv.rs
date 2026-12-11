// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

//! AES-256-GCM-SIV (RFC 8452).

#![cfg_attr(not(test), no_std)]

use aead::Aead;
use aead::AeadError;
use aes_gcm_siv::aead::AeadInOut;
use aes_gcm_siv::aead::KeyInit;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

pub struct Aes256GcmSiv {
    cipher: aes_gcm_siv::Aes256GcmSiv,
}

impl Aes256GcmSiv {
    pub fn new(key: &[u8]) -> Result<Self, AeadError> {
        if key.len() != KEY_LEN {
            return Err(AeadError::InvalidKeySize);
        }
        let cipher =
            aes_gcm_siv::Aes256GcmSiv::new_from_slice(key).map_err(|_| AeadError::InitFailed)?;
        Ok(Self { cipher })
    }
}

impl Aead for Aes256GcmSiv {
    fn encrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
        tag: &mut [u8],
    ) -> bool {
        // Converting a slice into the fixed-size nonce/tag types below panics
        // on a length mismatch, so these checks are what keep this infallible.
        if nonce.len() != NONCE_LEN || tag.len() != TAG_LEN || ciphertext.len() < plaintext.len() {
            return false;
        }

        let ciphertext = &mut ciphertext[..plaintext.len()];
        ciphertext.copy_from_slice(plaintext);
        let Ok(nonce) = aes_gcm_siv::Nonce::try_from(nonce) else {
            return false;
        };
        let Ok(computed) = self
            .cipher
            .encrypt_inout_detached(&nonce, aad, ciphertext.into())
        else {
            return false;
        };

        tag.copy_from_slice(&computed);
        true
    }

    fn decrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
        plaintext: &mut [u8],
    ) -> bool {
        if nonce.len() != NONCE_LEN || tag.len() != TAG_LEN || plaintext.len() < ciphertext.len() {
            plaintext.fill(0);
            return false;
        }

        let Ok(nonce) = aes_gcm_siv::Nonce::try_from(nonce) else {
            return false;
        };
        let Ok(tag) = aes_gcm_siv::Tag::try_from(tag) else {
            return false;
        };
        let opened = &mut plaintext[..ciphertext.len()];
        opened.copy_from_slice(ciphertext);
        if self
            .cipher
            .decrypt_inout_detached(&nonce, aad, opened.into(), &tag)
            .is_err()
        {
            plaintext.fill(0);
            return false;
        }

        true
    }

    fn nonce_size(&self) -> usize {
        NONCE_LEN
    }

    fn tag_size(&self) -> usize {
        TAG_LEN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestVector {
        plaintext: &'static str,
        aad: &'static str,
        key: &'static str,
        nonce: &'static str,
        tag: &'static str,
        ciphertext: &'static str,
    }

    // RFC 8452 Appendix C.2 test vectors (AES-256-GCM-SIV).
    const VECTORS: &[TestVector] = &[
        TestVector {
            plaintext: "",
            aad: "",
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            tag: "07f5f4169bbf55a8400cd47ea6fd400f",
            ciphertext: "",
        },
        TestVector {
            plaintext: "0100000000000000",
            aad: "",
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            tag: "843122130f7364b761e0b97427e3df28",
            ciphertext: "c2ef328e5c71c83b",
        },
        TestVector {
            plaintext: "0200000000000000",
            aad: "01",
            key: "0100000000000000000000000000000000000000000000000000000000000000",
            nonce: "030000000000000000000000",
            tag: "91213f267e3b452f02d01ae33e4ec854",
            ciphertext: "1de22967237a8132",
        },
        TestVector {
            plaintext: "ced532ce4159b035277d4dfbb7db62968b13cd4eec",
            aad: "734320ccc9d9bbbb19cb81b2af4ecbc3e72834321f7aa0f70b7282b4f33df23f167541",
            key: "3c535de192eaed3822a2fbbe2ca9dfc88255e14a661b8aa82cc54236093bbc23",
            nonce: "688089e55540db1872504e1c",
            tag: "9d6c7029675b89eaf4ba1ded1a286594",
            ciphertext: "626660c26ea6612fb17ad91e8e767639edd6c9faee",
        },
    ];

    fn seal(aead: &Aes256GcmSiv, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut tag = vec![0u8; TAG_LEN];
        assert!(aead.encrypt(nonce, aad, plaintext, &mut ciphertext, &mut tag));
        (ciphertext, tag)
    }

    fn open(
        aead: &Aes256GcmSiv,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
    ) -> Option<Vec<u8>> {
        let mut plaintext = vec![0u8; ciphertext.len()];
        aead.decrypt(nonce, aad, ciphertext, tag, &mut plaintext)
            .then_some(plaintext)
    }

    #[test]
    fn rfc8452_vectors() {
        for v in VECTORS {
            let key = hex::decode(v.key).unwrap();
            let nonce = hex::decode(v.nonce).unwrap();
            let aad = hex::decode(v.aad).unwrap();
            let plaintext = hex::decode(v.plaintext).unwrap();

            let aead = Aes256GcmSiv::new(&key).unwrap();
            let (ciphertext, tag) = seal(&aead, &nonce, &aad, &plaintext);
            assert_eq!(
                hex::encode(&ciphertext),
                v.ciphertext,
                "ciphertext mismatch"
            );
            assert_eq!(hex::encode(&tag), v.tag, "tag mismatch");

            let opened = open(&aead, &nonce, &aad, &ciphertext, &tag).expect("should authenticate");
            assert_eq!(hex::encode(&opened), v.plaintext, "plaintext mismatch");
        }
    }

    #[test]
    fn round_trip() {
        let aead = Aes256GcmSiv::new(&[0x42u8; KEY_LEN]).unwrap();
        let nonce = [0x01u8; NONCE_LEN];
        let plaintext = b"attack at dawn";

        let (ciphertext, tag) = seal(&aead, &nonce, b"aad", plaintext);
        assert_eq!(
            open(&aead, &nonce, b"aad", &ciphertext, &tag).as_deref(),
            Some(plaintext.as_slice())
        );
    }

    #[test]
    fn empty_plaintext_with_and_without_aad() {
        let aead = Aes256GcmSiv::new(&[0x42u8; KEY_LEN]).unwrap();
        let nonce = [0x01u8; NONCE_LEN];

        for aad in [b"".as_slice(), b"metadata".as_slice()] {
            let (ciphertext, tag) = seal(&aead, &nonce, aad, b"");
            assert!(
                ciphertext.is_empty(),
                "empty plaintext seals to empty ciphertext"
            );
            assert_eq!(tag.len(), TAG_LEN);
            assert_eq!(open(&aead, &nonce, aad, &ciphertext, &tag), Some(vec![]));
        }
    }

    #[test]
    fn one_mib_round_trip() {
        let aead = Aes256GcmSiv::new(&[0x42u8; KEY_LEN]).unwrap();
        let nonce = [0x01u8; NONCE_LEN];
        let plaintext = vec![0xABu8; 1 << 20];

        let (ciphertext, tag) = seal(&aead, &nonce, b"", &plaintext);
        assert_eq!(open(&aead, &nonce, b"", &ciphertext, &tag), Some(plaintext));
    }

    #[test]
    fn reports_sizes() {
        let aead = Aes256GcmSiv::new(&[0x42u8; KEY_LEN]).unwrap();
        assert_eq!(aead.nonce_size(), 12);
        assert_eq!(aead.tag_size(), 16);
    }

    #[test]
    fn every_single_bit_flip_fails_to_decrypt() {
        let key = [0x42u8; KEY_LEN];
        let aead = Aes256GcmSiv::new(&key).unwrap();
        let nonce = [0x01u8; NONCE_LEN];
        let aad = b"associated data";
        let plaintext = b"attack at dawn";
        let (ciphertext, tag) = seal(&aead, &nonce, aad, plaintext);

        let flip = |bytes: &[u8], bit: usize| {
            let mut flipped = bytes.to_vec();
            flipped[bit / 8] ^= 1 << (bit % 8);
            flipped
        };

        for bit in 0..key.len() * 8 {
            let other = Aes256GcmSiv::new(&flip(&key, bit)).unwrap();
            assert!(
                open(&other, &nonce, aad, &ciphertext, &tag).is_none(),
                "key bit {bit} flip should not authenticate"
            );
        }
        for bit in 0..nonce.len() * 8 {
            assert!(
                open(&aead, &flip(&nonce, bit), aad, &ciphertext, &tag).is_none(),
                "nonce bit {bit} flip should not authenticate"
            );
        }
        for bit in 0..ciphertext.len() * 8 {
            assert!(
                open(&aead, &nonce, aad, &flip(&ciphertext, bit), &tag).is_none(),
                "ciphertext bit {bit} flip should not authenticate"
            );
        }
        for bit in 0..tag.len() * 8 {
            assert!(
                open(&aead, &nonce, aad, &ciphertext, &flip(&tag, bit)).is_none(),
                "tag bit {bit} flip should not authenticate"
            );
        }
        for bit in 0..aad.len() * 8 {
            assert!(
                open(&aead, &nonce, &flip(aad, bit), &ciphertext, &tag).is_none(),
                "aad bit {bit} flip should not authenticate"
            );
        }
    }

    #[test]
    fn new_rejects_wrong_key_sizes() {
        for len in [0, 16, 31, 33] {
            assert_eq!(
                Aes256GcmSiv::new(&vec![0u8; len]).err(),
                Some(AeadError::InvalidKeySize),
                "a {len}-byte key is not an AES-256 key"
            );
        }
        assert!(Aes256GcmSiv::new(&[0u8; KEY_LEN]).is_ok());
    }

    #[test]
    fn rejects_wrong_buffer_sizes() {
        let aead = Aes256GcmSiv::new(&[0x42u8; KEY_LEN]).unwrap();
        let nonce = [0x01u8; NONCE_LEN];
        let plaintext = b"attack at dawn";
        let (ciphertext, tag) = seal(&aead, &nonce, b"", plaintext);

        let mut ct_out = vec![0u8; plaintext.len()];
        let mut tag_out = vec![0u8; TAG_LEN];
        for bad_nonce_len in [0, NONCE_LEN - 1, NONCE_LEN + 1] {
            let bad = vec![0u8; bad_nonce_len];
            assert!(!aead.encrypt(&bad, b"", plaintext, &mut ct_out, &mut tag_out));
            assert!(!aead.decrypt(
                &bad,
                b"",
                &ciphertext,
                &tag,
                &mut vec![0u8; ciphertext.len()]
            ));
        }
        for bad_tag_len in [0, TAG_LEN - 1, TAG_LEN + 1] {
            assert!(!aead.encrypt(
                &nonce,
                b"",
                plaintext,
                &mut ct_out,
                &mut vec![0u8; bad_tag_len]
            ));
            assert!(!aead.decrypt(
                &nonce,
                b"",
                &ciphertext,
                &vec![0u8; bad_tag_len],
                &mut vec![0u8; ciphertext.len()]
            ));
        }

        let mut short_ct = vec![0u8; plaintext.len() - 1];
        assert!(!aead.encrypt(&nonce, b"", plaintext, &mut short_ct, &mut tag_out));

        let mut short_pt = vec![0u8; ciphertext.len() - 1];
        assert!(!aead.decrypt(&nonce, b"", &ciphertext, &tag, &mut short_pt));
    }

    #[test]
    fn oversized_output_buffers_are_accepted() {
        let aead = Aes256GcmSiv::new(&[0x42u8; KEY_LEN]).unwrap();
        let nonce = [0x01u8; NONCE_LEN];
        let plaintext = b"attack at dawn";

        let mut ciphertext = vec![0u8; plaintext.len() + 64];
        let mut tag = vec![0u8; TAG_LEN];
        assert!(aead.encrypt(&nonce, b"", plaintext, &mut ciphertext, &mut tag));

        let mut opened = vec![0u8; plaintext.len() + 64];
        assert!(aead.decrypt(
            &nonce,
            b"",
            &ciphertext[..plaintext.len()],
            &tag,
            &mut opened
        ));
        assert_eq!(&opened[..plaintext.len()], plaintext);
    }

    #[test]
    fn plaintext_is_zeroed_when_the_tag_does_not_verify() {
        let aead = Aes256GcmSiv::new(&[0x42u8; KEY_LEN]).unwrap();
        let nonce = [0x01u8; NONCE_LEN];
        let plaintext = b"attack at dawn";
        let (ciphertext, mut tag) = seal(&aead, &nonce, b"", plaintext);
        tag[0] ^= 0x01;

        let mut out = vec![0xFFu8; ciphertext.len()];
        assert!(!aead.decrypt(&nonce, b"", &ciphertext, &tag, &mut out));
        assert!(
            out.iter().all(|&b| b == 0),
            "no unauthenticated plaintext is released"
        );
    }

    #[test]
    fn plaintext_is_zeroed_when_a_parameter_is_rejected() {
        let aead = Aes256GcmSiv::new(&[0x42u8; KEY_LEN]).unwrap();
        let ciphertext = [0u8; 8];
        let tag = [0u8; TAG_LEN];

        let mut out = vec![0xFFu8; ciphertext.len()];
        assert!(!aead.decrypt(&[0u8; NONCE_LEN - 1], b"", &ciphertext, &tag, &mut out));
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    fn output_is_deterministic() {
        let aead = Aes256GcmSiv::new(&[0x42u8; KEY_LEN]).unwrap();
        let nonce = [0x01u8; NONCE_LEN];
        let first = seal(&aead, &nonce, b"aad", b"attack at dawn");
        let second = seal(&aead, &nonce, b"aad", b"attack at dawn");
        assert_eq!(first, second);
    }

    #[test]
    fn distinct_nonces_and_keys_give_distinct_ciphertexts() {
        let aead = Aes256GcmSiv::new(&[0x42u8; KEY_LEN]).unwrap();
        let plaintext = b"attack at dawn";

        let first = seal(&aead, &[0x01u8; NONCE_LEN], b"", plaintext);
        let second = seal(&aead, &[0x02u8; NONCE_LEN], b"", plaintext);
        assert_ne!(
            first, second,
            "a different nonce must change the ciphertext"
        );

        let other_key = Aes256GcmSiv::new(&[0x43u8; KEY_LEN]).unwrap();
        let third = seal(&other_key, &[0x01u8; NONCE_LEN], b"", plaintext);
        assert_ne!(first, third, "a different key must change the ciphertext");
    }

    #[test]
    fn aad_mismatch_fails_to_decrypt() {
        let aead = Aes256GcmSiv::new(&[0x42u8; KEY_LEN]).unwrap();
        let nonce = [0x01u8; NONCE_LEN];
        let (ciphertext, tag) = seal(&aead, &nonce, b"aad", b"attack at dawn");
        assert!(open(&aead, &nonce, b"other aad", &ciphertext, &tag).is_none());
    }

    // The property that distinguishes SIV from plain GCM: the keystream is
    // derived from the message as well as the nonce, so reusing a (key, nonce)
    // pair across different plaintexts does not reuse a keystream.
    #[test]
    fn reused_nonce_on_different_plaintexts_still_diverges() {
        let aead = Aes256GcmSiv::new(&[0x42u8; KEY_LEN]).unwrap();
        let nonce = [0x01u8; NONCE_LEN];

        let (first_ct, first_tag) = seal(&aead, &nonce, b"", b"attack at dawn");
        let (second_ct, second_tag) = seal(&aead, &nonce, b"", b"attack at dusk");

        assert_ne!(first_ct, second_ct, "ciphertexts must differ");
        assert_ne!(first_tag, second_tag, "tags must differ");

        assert_eq!(
            open(&aead, &nonce, b"", &first_ct, &first_tag).as_deref(),
            Some(b"attack at dawn".as_slice())
        );
        assert_eq!(
            open(&aead, &nonce, b"", &second_ct, &second_tag).as_deref(),
            Some(b"attack at dusk".as_slice())
        );
    }
}
