// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use ::xwing::XWing;
use anyhow::Result;
use anyhow::ensure;
use hpke::Hpke;
use hpke::TAG_SIZE;
use hpke::XWING_ENCAPSULATED_SIZE;
use hpke::XWING_PRIVATE_KEY_SIZE;
use hpke::XWING_PUBLIC_KEY_SIZE;
use hpke::XWingHpke;
use kem::Kem;
use zeroize::Zeroizing;

use super::DEK_SIZE;
use super::Dek;
use super::KeyPair;
use super::KeyWrapPlugin;

pub const ALGORITHM: &str = "hpke-xwing-hkdf-sha256-aes-256-gcm";

const WRAPPED_SIZE: usize = XWING_ENCAPSULATED_SIZE + DEK_SIZE + TAG_SIZE;

pub struct HpkeXWing;

impl KeyWrapPlugin for HpkeXWing {
    fn generate(&self) -> Result<KeyPair> {
        let mut private_key = Zeroizing::new(vec![0u8; XWING_PRIVATE_KEY_SIZE]);
        let mut public_key = vec![0u8; XWING_PUBLIC_KEY_SIZE];
        ensure!(
            XWing.generate_key_pair(&mut private_key, &mut public_key),
            "X-Wing key generation failed"
        );
        Ok(KeyPair {
            private_key,
            public_key,
        })
    }

    fn wrap(&self, public_key: &[u8], context: &[u8], dek: &Dek) -> Result<Vec<u8>> {
        check_len("public", XWING_PUBLIC_KEY_SIZE, public_key.len())?;
        let mut wrapped = vec![0u8; WRAPPED_SIZE];
        let (enc, sealed) = wrapped.split_at_mut(XWING_ENCAPSULATED_SIZE);
        ensure!(
            suite().single_shot_seal_base(public_key, context, &[], dek.as_slice(), enc, sealed),
            "HPKE seal failed"
        );
        Ok(wrapped)
    }

    fn unwrap(&self, private_key: &[u8], context: &[u8], wrapped: &[u8]) -> Result<Dek> {
        check_len("private", XWING_PRIVATE_KEY_SIZE, private_key.len())?;
        ensure!(
            wrapped.len() == WRAPPED_SIZE,
            "wrapped DEK must be {WRAPPED_SIZE} bytes, got {}",
            wrapped.len()
        );
        let (enc, sealed) = wrapped.split_at(XWING_ENCAPSULATED_SIZE);
        let mut dek = Zeroizing::new([0u8; DEK_SIZE]);
        ensure!(
            suite().single_shot_open_base(
                enc,
                private_key,
                context,
                &[],
                sealed,
                dek.as_mut_slice()
            ),
            "HPKE open failed"
        );
        Ok(dek)
    }
}

fn suite() -> XWingHpke {
    XWingHpke::sha256_aes256gcm()
}

fn check_len(kind: &str, expected: usize, actual: usize) -> Result<()> {
    ensure!(
        actual == expected,
        "{ALGORITHM} {kind} key must be {expected} bytes, got {actual}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::generate_dek;

    #[test]
    fn test_round_trip() {
        let keys = HpkeXWing.generate().unwrap();
        let dek = generate_dek().unwrap();
        let wrapped = HpkeXWing.wrap(&keys.public_key, b"ctx", &dek).unwrap();
        assert_eq!(wrapped.len(), WRAPPED_SIZE);
        let unwrapped = HpkeXWing
            .unwrap(&keys.private_key, b"ctx", &wrapped)
            .unwrap();
        assert_eq!(*unwrapped, *dek);
    }

    #[test]
    fn test_rejects_wrong_key_context_and_tampering() {
        let keys = HpkeXWing.generate().unwrap();
        let other = HpkeXWing.generate().unwrap();
        let dek = generate_dek().unwrap();
        let wrapped = HpkeXWing.wrap(&keys.public_key, b"ctx", &dek).unwrap();

        assert!(
            HpkeXWing
                .unwrap(&other.private_key, b"ctx", &wrapped)
                .is_err()
        );
        assert!(
            HpkeXWing
                .unwrap(&keys.private_key, b"bad", &wrapped)
                .is_err()
        );
        for index in [0, XWING_ENCAPSULATED_SIZE, WRAPPED_SIZE - 1] {
            let mut tampered = wrapped.clone();
            tampered[index] ^= 1;
            assert!(
                HpkeXWing
                    .unwrap(&keys.private_key, b"ctx", &tampered)
                    .is_err(),
                "byte {index}"
            );
        }
        assert!(
            HpkeXWing
                .unwrap(&keys.private_key, b"ctx", &wrapped[1..])
                .is_err()
        );
    }

    #[test]
    fn test_rejects_swapped_keys() {
        let keys = HpkeXWing.generate().unwrap();
        let dek = generate_dek().unwrap();
        assert!(HpkeXWing.wrap(&keys.private_key, b"", &dek).is_err());
        assert!(
            HpkeXWing
                .unwrap(&keys.public_key, b"", &[0u8; WRAPPED_SIZE])
                .is_err()
        );
    }
}
