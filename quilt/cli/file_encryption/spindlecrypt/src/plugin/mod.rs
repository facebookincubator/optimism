// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use anyhow::Result;
use anyhow::anyhow;
use anyhow::bail;
use zeroize::Zeroizing;

mod ed25519;
mod xwing;

pub const DEK_SIZE: usize = 32;
pub const DEFAULT_ALGORITHM: &str = xwing::ALGORITHM;
pub const ALGORITHMS: [&str; 2] = [xwing::ALGORITHM, ed25519::ALGORITHM];
#[cfg(test)]
pub const SIGNING_ALGORITHM: &str = ed25519::ALGORITHM;

pub type Dek = Zeroizing<[u8; DEK_SIZE]>;

pub struct KeyPair {
    pub private_key: Zeroizing<Vec<u8>>,
    pub public_key: Vec<u8>,
}

pub trait KeyWrapPlugin: Sync {
    fn generate(&self) -> Result<KeyPair>;

    fn wrap(&self, public_key: &[u8], context: &[u8], dek: &Dek) -> Result<Vec<u8>>;

    fn unwrap(&self, private_key: &[u8], context: &[u8], wrapped: &[u8]) -> Result<Dek>;
}

pub trait SigningPlugin: Sync {
    fn generate(&self) -> Result<KeyPair>;

    fn sign(&self, private_key: &[u8], msg: &[u8]) -> Result<Vec<u8>>;

    fn verify(&self, public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()>;
}

pub fn key_wrap(algorithm: &str) -> Result<&'static dyn KeyWrapPlugin> {
    match algorithm {
        xwing::ALGORITHM => Ok(&xwing::HpkeXWing),
        _ => bail!(unknown("key wrap", algorithm)),
    }
}

pub fn signer(algorithm: &str) -> Result<&'static dyn SigningPlugin> {
    match algorithm {
        ed25519::ALGORITHM => Ok(&ed25519::Ed25519),
        _ => bail!(unknown("signing", algorithm)),
    }
}

pub fn generate(algorithm: &str) -> Result<KeyPair> {
    match (key_wrap(algorithm), signer(algorithm)) {
        (Ok(plugin), _) => plugin.generate(),
        (_, Ok(plugin)) => plugin.generate(),
        _ => bail!(unknown("key", algorithm)),
    }
}

fn unknown(kind: &str, algorithm: &str) -> String {
    format!(
        "no {kind} algorithm {algorithm:?} (available: {})",
        ALGORITHMS.join(", ")
    )
}

pub fn generate_dek() -> Result<Dek> {
    let mut dek = Zeroizing::new([0u8; DEK_SIZE]);
    getrandom::fill(dek.as_mut_slice())
        .map_err(|err| anyhow!("random number generation failed: {err}"))?;
    Ok(dek)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lookup() {
        assert!(key_wrap(DEFAULT_ALGORITHM).is_ok());
        assert!(signer(SIGNING_ALGORITHM).is_ok());
        assert!(key_wrap(SIGNING_ALGORITHM).is_err());
        assert!(signer(DEFAULT_ALGORITHM).is_err());
        assert!(generate("nope").is_err());
        for algorithm in ALGORITHMS {
            assert!(generate(algorithm).is_ok(), "{algorithm}");
        }
    }

    #[test]
    fn test_generate_dek_is_random() {
        assert_ne!(*generate_dek().unwrap(), *generate_dek().unwrap());
    }
}
