// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use anyhow::Result;
use anyhow::anyhow;
use anyhow::ensure;
use ed25519_dalek::Signature;
use ed25519_dalek::Signer;
use ed25519_dalek::SigningKey;
use ed25519_dalek::VerifyingKey;
use zeroize::Zeroizing;

use super::KeyPair;
use super::SigningPlugin;

pub const ALGORITHM: &str = "ed25519";

const PUBLIC_KEY_SIZE: usize = 32;
const PRIVATE_KEY_SIZE: usize = 32;
const SIGNATURE_SIZE: usize = 64;

pub struct Ed25519;

impl SigningPlugin for Ed25519 {
    fn generate(&self) -> Result<KeyPair> {
        let mut seed = Zeroizing::new([0u8; PRIVATE_KEY_SIZE]);
        getrandom::fill(seed.as_mut_slice())
            .map_err(|err| anyhow!("random number generation failed: {err}"))?;
        let key = SigningKey::from_bytes(&seed);
        Ok(KeyPair {
            private_key: Zeroizing::new(seed.to_vec()),
            public_key: key.verifying_key().to_bytes().to_vec(),
        })
    }

    fn sign(&self, private_key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        let seed: &[u8; PRIVATE_KEY_SIZE] = private_key
            .try_into()
            .map_err(|_| key_len_error("private", PRIVATE_KEY_SIZE, private_key.len()))?;
        Ok(SigningKey::from_bytes(seed).sign(msg).to_bytes().to_vec())
    }

    fn verify(&self, public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        let public_key: &[u8; PUBLIC_KEY_SIZE] = public_key
            .try_into()
            .map_err(|_| key_len_error("public", PUBLIC_KEY_SIZE, public_key.len()))?;
        let sig: &[u8; SIGNATURE_SIZE] = sig
            .try_into()
            .map_err(|_| anyhow!("{ALGORITHM} signature must be {SIGNATURE_SIZE} bytes"))?;
        let verified = VerifyingKey::from_bytes(public_key)
            .is_ok_and(|key| key.verify_strict(msg, &Signature::from_bytes(sig)).is_ok());
        ensure!(verified, "signature verification failed");
        Ok(())
    }
}

fn key_len_error(kind: &str, expected: usize, actual: usize) -> anyhow::Error {
    anyhow!("{ALGORITHM} {kind} key must be {expected} bytes, got {actual}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn test_rfc8032_vector() {
        let sk = hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pk = hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let sig = hex(concat!(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ));
        assert_eq!(Ed25519.sign(&sk, &[0x72]).unwrap(), sig);
        Ed25519.verify(&pk, &[0x72], &sig).unwrap();
    }

    #[test]
    fn test_sign_verify() {
        let keys = Ed25519.generate().unwrap();
        let other = Ed25519.generate().unwrap();
        let sig = Ed25519.sign(&keys.private_key, b"msg").unwrap();
        assert_eq!(sig.len(), SIGNATURE_SIZE);
        Ed25519.verify(&keys.public_key, b"msg", &sig).unwrap();
        assert!(Ed25519.verify(&other.public_key, b"msg", &sig).is_err());
        assert!(Ed25519.verify(&keys.public_key, b"msh", &sig).is_err());
        assert!(Ed25519.verify(&keys.public_key, b"msg", &sig[1..]).is_err());
    }

    #[test]
    fn test_rejects_bad_key_lengths() {
        let keys = Ed25519.generate().unwrap();
        assert!(Ed25519.sign(&keys.private_key[1..], b"msg").is_err());
        let sig = Ed25519.sign(&keys.private_key, b"msg").unwrap();
        assert!(Ed25519.verify(&keys.public_key[1..], b"msg", &sig).is_err());
    }
}
