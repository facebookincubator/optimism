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

use aeadkeystates::AeadKeyStates;
use common::CryptoError;

pub trait AeadCrypto: Send + Sync {
    fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError>;

    fn decrypt(&self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError>;
}

pub struct KeySetAeadCrypto<K> {
    keys: K,
}

impl<K: AeadKeyStates> KeySetAeadCrypto<K> {
    pub fn new(keys: K) -> Self {
        Self { keys }
    }
}

impl<K: AeadKeyStates> AeadCrypto for KeySetAeadCrypto<K> {
    fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let Some(key) = self.keys.current_key() else {
            return Err(CryptoError::MissingKey(
                "no current key available for encryption",
            ));
        };

        let header_len = key.header.len();
        let nonce_size = key.aead.nonce_size();
        let tag_size = key.aead.tag_size();

        let mut out = vec![0u8; header_len + nonce_size + plaintext.len() + tag_size];
        let (prefix, body) = out.split_at_mut(header_len + nonce_size);
        let (header, nonce) = prefix.split_at_mut(header_len);
        let (ciphertext, tag) = body.split_at_mut(plaintext.len());

        header.copy_from_slice(&key.header);
        if getrandom::fill(nonce).is_err() {
            return Err(CryptoError::Failed("generating nonce failed"));
        }
        if !key.aead.encrypt(nonce, aad, plaintext, ciphertext, tag) {
            return Err(CryptoError::Failed("encryption failed"));
        }

        Ok(out)
    }

    fn decrypt(&self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        // Headers are not guaranteed to be unique across keys, and a key that
        // matches by header may still fail to authenticate, so every matching
        // key is tried before giving up.
        let mut matched = false;

        for key in self.keys.keys() {
            let header_len = key.header.len();
            let nonce_size = key.aead.nonce_size();
            let tag_size = key.aead.tag_size();
            if ciphertext.len() < header_len + nonce_size + tag_size
                || !ciphertext.starts_with(&key.header)
            {
                continue;
            }
            matched = true;

            let nonce = &ciphertext[header_len..header_len + nonce_size];
            let sealed = &ciphertext[header_len + nonce_size..ciphertext.len() - tag_size];
            let tag = &ciphertext[ciphertext.len() - tag_size..];

            let mut plaintext = vec![0u8; sealed.len()];
            if key.aead.decrypt(nonce, aad, sealed, tag, &mut plaintext) {
                return Ok(plaintext);
            }
        }

        if !matched {
            return Err(CryptoError::MissingKey("no matching key found"));
        }
        Err(CryptoError::Failed("decryption failed"))
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::sync::Arc;

    use aead::Aead;
    use aeadkeystates::Key;
    use aeadkeystates::StaticAeadKeyStates;
    use aes256gcm::Aes256Gcm;

    use super::*;

    const GCM_NONCE_SIZE: usize = 12;
    const GCM_TAG_SIZE: usize = 16;

    fn gcm_key(header: &[u8], raw: [u8; 32]) -> Key {
        Key {
            header: header.to_vec(),
            aead: Arc::new(Aes256Gcm::new(&raw).expect("32 bytes is a valid AES-256 key")),
            algo: String::from("aes-256-gcm"),
        }
    }

    fn crypto_over(keys: Vec<Key>, current_key_index: usize) -> impl AeadCrypto {
        KeySetAeadCrypto::new(
            StaticAeadKeyStates::new(keys, current_key_index).expect("index is in range"),
        )
    }

    fn crypto(header: &[u8], raw: [u8; 32]) -> impl AeadCrypto {
        crypto_over(vec![gcm_key(header, raw)], 0)
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let crypto = crypto(&[0x01, 0x02], [0x11; 32]);

        let ciphertext = crypto.encrypt(b"Hello", &[0xAA, 0xBB]).unwrap();
        assert_eq!(
            crypto.decrypt(&ciphertext, &[0xAA, 0xBB]).unwrap(),
            b"Hello"
        );
    }

    #[test]
    fn encrypt_decrypt_empty_plaintext_and_aad() {
        let crypto = crypto(&[0x01], [0x11; 32]);

        let ciphertext = crypto.encrypt(b"", b"").unwrap();
        assert!(crypto.decrypt(&ciphertext, b"").unwrap().is_empty());
    }

    #[test]
    fn ciphertext_layout_is_header_nonce_ciphertext_tag() {
        let header = [0xCA, 0xFE];
        let crypto = crypto(&header, [0x11; 32]);

        let plaintext = b"test";
        let ciphertext = crypto.encrypt(plaintext, b"").unwrap();

        assert!(ciphertext.starts_with(&header));
        assert_eq!(
            ciphertext.len(),
            header.len() + GCM_NONCE_SIZE + plaintext.len() + GCM_TAG_SIZE
        );
    }

    #[test]
    fn nonce_is_fresh_per_call() {
        let crypto = crypto(&[0x01], [0x11; 32]);

        let first = crypto.encrypt(b"same plaintext", b"").unwrap();
        let second = crypto.encrypt(b"same plaintext", b"").unwrap();
        assert_ne!(first, second, "each call must draw a fresh nonce");
    }

    #[test]
    fn decrypt_with_wrong_aad_fails() {
        let crypto = crypto(&[0x01], [0x11; 32]);

        let ciphertext = crypto.encrypt(b"data", &[0x01]).unwrap();
        assert_eq!(
            crypto.decrypt(&ciphertext, &[0x02]),
            Err(CryptoError::Failed("decryption failed"))
        );
    }

    #[test]
    fn decrypt_with_no_matching_header_reports_missing_key() {
        let crypto = crypto(&[0x01], [0x11; 32]);

        let mut ciphertext = crypto.encrypt(b"data", b"").unwrap();
        ciphertext[0] = 0xFF;

        assert_eq!(
            crypto.decrypt(&ciphertext, b""),
            Err(CryptoError::MissingKey("no matching key found"))
        );
    }

    #[test]
    fn decrypt_too_short_reports_missing_key() {
        let crypto = crypto(&[0x01], [0x11; 32]);

        assert_eq!(
            crypto.decrypt(&[0x01, 0x02, 0x03], b""),
            Err(CryptoError::MissingKey("no matching key found"))
        );
    }

    #[test]
    fn decrypt_selects_the_key_matching_the_header() {
        let plaintext = b"test";
        let ciphertext = crypto(&[0x01], [0x11; 32]).encrypt(plaintext, b"").unwrap();

        let rotated = crypto_over(
            vec![gcm_key(&[0x02], [0x22; 32]), gcm_key(&[0x01], [0x11; 32])],
            0,
        );
        assert_eq!(rotated.decrypt(&ciphertext, b"").unwrap(), plaintext);
    }

    #[test]
    fn decrypt_succeeds_with_duplicate_headers() {
        let header = [0x01];
        let plaintext = b"test";
        let ciphertext = crypto(&header, [0x11; 32]).encrypt(plaintext, b"").unwrap();

        let correct = || gcm_key(&header, [0x11; 32]);
        let wrong = || gcm_key(&header, [0x22; 32]);

        for keys in [vec![wrong(), correct()], vec![correct(), wrong()]] {
            let crypto = crypto_over(keys, 0);
            assert_eq!(
                crypto.decrypt(&ciphertext, b"").unwrap(),
                plaintext,
                "every header match must be tried until one authenticates"
            );
        }
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let header = [0x01];
        let crypto = crypto(&header, [0x11; 32]);
        let ciphertext = crypto.encrypt(b"authenticated payload", b"aad").unwrap();

        // Skipping the header: mutating it makes the key unmatchable rather
        // than unauthenticated, which the missing-key test covers.
        for byte in header.len()..ciphertext.len() {
            let mut tampered = ciphertext.clone();
            tampered[byte] ^= 0x01;
            assert_eq!(
                crypto.decrypt(&tampered, b"aad"),
                Err(CryptoError::Failed("decryption failed")),
                "a flipped bit in byte {byte} must not authenticate"
            );
        }
    }

    struct FailingAead;

    impl Aead for FailingAead {
        fn encrypt(&self, _: &[u8], _: &[u8], _: &[u8], _: &mut [u8], _: &mut [u8]) -> bool {
            false
        }

        fn decrypt(&self, _: &[u8], _: &[u8], _: &[u8], _: &[u8], _: &mut [u8]) -> bool {
            false
        }

        fn nonce_size(&self) -> usize {
            GCM_NONCE_SIZE
        }

        fn tag_size(&self) -> usize {
            GCM_TAG_SIZE
        }
    }

    #[test]
    fn encrypt_failure_is_reported() {
        let crypto = crypto_over(
            vec![Key {
                header: vec![0x01],
                aead: Arc::new(FailingAead),
                algo: String::from("failing"),
            }],
            0,
        );

        assert_eq!(
            crypto.encrypt(b"Hello", b""),
            Err(CryptoError::Failed("encryption failed"))
        );
    }

    #[test]
    fn decrypt_failure_is_reported() {
        let crypto = crypto(&[0x01], [0x11; 32]);

        let mut sealed = vec![0u8; 1 + GCM_NONCE_SIZE + GCM_TAG_SIZE + 1];
        sealed[0] = 0x01;

        assert_eq!(
            crypto.decrypt(&sealed, b""),
            Err(CryptoError::Failed("decryption failed"))
        );
    }

    struct EmptyKeyStates;

    impl AeadKeyStates for EmptyKeyStates {
        fn current_key(&self) -> Option<&Key> {
            None
        }

        fn keys(&self) -> &[Key] {
            &[]
        }
    }

    #[test]
    fn encrypt_with_no_current_key_reports_missing_key() {
        let crypto = KeySetAeadCrypto::new(EmptyKeyStates);

        assert_eq!(
            crypto.encrypt(b"data", b""),
            Err(CryptoError::MissingKey(
                "no current key available for encryption"
            ))
        );
    }

    #[test]
    fn crypto_is_shareable_across_threads() {
        fn assert_send_sync<T: Send + Sync>() {}

        assert_send_sync::<KeySetAeadCrypto<StaticAeadKeyStates>>();
        assert_send_sync::<Arc<dyn AeadCrypto>>();
    }
}
