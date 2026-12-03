use std::fmt;

use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::Signer;
use ed25519_dalek::SigningKey;
use ed25519_dalek::VerifyingKey;
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::Deserialize;
use serde::Serialize;
use serde_with::base64::Base64;
use serde_with::serde_as;

#[derive(Debug, thiserror::Error)]
pub enum Ed25519Error {
    #[error("JSON input exceeds 65536 bytes")]
    InputTooLarge,
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("invalid private key length")]
    InvalidPrivateKeyLength,
    #[error("invalid public key length")]
    InvalidPublicKeyLength,
    #[error("invalid public key: {0}")]
    InvalidPublicKey(ed25519_dalek::SignatureError),
    #[error("expected algorithm '{expected}', got '{actual}'")]
    UnexpectedAlgorithm {
        expected: &'static str,
        actual: String,
    },
    #[error("signature too short to contain the expected prefix")]
    SignatureTooShortForPrefix,
    #[error("signature prefix does not match key prefix")]
    SignaturePrefixMismatch,
    #[error("invalid signature length: expected 64 bytes, got {actual}")]
    InvalidSignatureLength { actual: usize },
}

pub type Result<T> = std::result::Result<T, Ed25519Error>;

// ---------------------------------------------------------------------------
// Key
// ---------------------------------------------------------------------------

#[serde_as]
#[derive(Clone, Serialize, Deserialize)]
pub struct Key {
    #[serde_as(as = "Base64")]
    pub key: Vec<u8>,
    #[serde_as(as = "Base64")]
    pub prefix: Vec<u8>,
    pub algorithm: String,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("key", &"[REDACTED]")
            .field("prefix", &self.prefix)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl Key {
    pub fn serialize_to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn deserialize_from_json(json: &str) -> Result<Self> {
        if json.len() > 65_536 {
            return Err(Ed25519Error::InputTooLarge);
        }
        Ok(serde_json::from_str(json)?)
    }
}

// ---------------------------------------------------------------------------
// Ed25519Private
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Ed25519Private(Key);

impl Ed25519Private {
    pub fn new() -> Result<Self> {
        // ed25519-dalek 2 pins rand_core 0.6, so its `SigningKey::generate`
        // cannot take a rand 0.9 RNG. Fill the 32-byte seed from `OsRng`
        // (rand 0.9 `TryRngCore`) and build the key from bytes instead;
        // this is exactly what `generate` does internally.
        let mut secret_bytes = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut secret_bytes)
            .expect("OS random number generator failed");
        let signing_key = SigningKey::from_bytes(&secret_bytes);
        let secret_bytes = signing_key.to_bytes();
        Ok(Ed25519Private(Key {
            key: secret_bytes.to_vec(),
            prefix: Vec::new(),
            algorithm: "ed25519-private".to_string(),
        }))
    }

    pub fn to_public_key(&self) -> Result<Ed25519Public> {
        let secret_bytes: [u8; 32] = self
            .0
            .key
            .as_slice()
            .try_into()
            .map_err(|_| Ed25519Error::InvalidPrivateKeyLength)?;
        let signing_key = SigningKey::from_bytes(&secret_bytes);
        let verifying_key = signing_key.verifying_key();
        Ok(Ed25519Public(Key {
            key: verifying_key.to_bytes().to_vec(),
            prefix: self.0.prefix.clone(),
            algorithm: "ed25519-public".to_string(),
        }))
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let secret_bytes: [u8; 32] = self
            .0
            .key
            .as_slice()
            .try_into()
            .map_err(|_| Ed25519Error::InvalidPrivateKeyLength)?;
        let signing_key = SigningKey::from_bytes(&secret_bytes);
        let signature = signing_key.sign(message);
        let sig_bytes = signature.to_bytes().to_vec();
        let mut result = self.0.prefix.clone();
        result.extend_from_slice(&sig_bytes);
        Ok(result)
    }

    pub fn serialize_to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn deserialize_from_json(json: &str) -> Result<Self> {
        if json.len() > 65_536 {
            return Err(Ed25519Error::InputTooLarge);
        }
        let wrapper: Ed25519Private = serde_json::from_str(json)?;
        if wrapper.0.algorithm != "ed25519-private" {
            return Err(Ed25519Error::UnexpectedAlgorithm {
                expected: "ed25519-private",
                actual: wrapper.0.algorithm,
            });
        }
        Ok(wrapper)
    }
}

impl From<Ed25519Private> for Key {
    fn from(val: Ed25519Private) -> Self {
        val.0
    }
}

impl TryFrom<Key> for Ed25519Private {
    type Error = Ed25519Error;

    fn try_from(key: Key) -> Result<Self> {
        if key.algorithm != "ed25519-private" {
            return Err(Ed25519Error::UnexpectedAlgorithm {
                expected: "ed25519-private",
                actual: key.algorithm,
            });
        }
        Ok(Ed25519Private(key))
    }
}

// ---------------------------------------------------------------------------
// Ed25519Public
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Ed25519Public(Key);

impl Ed25519Public {
    /// The raw public-key bytes (32 for Ed25519), for callers that bind this
    /// key to another identity encoding of the same point.
    pub fn raw_key_bytes(&self) -> &[u8] {
        &self.0.key
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool> {
        if self.0.algorithm != "ed25519-public" {
            return Err(Ed25519Error::UnexpectedAlgorithm {
                expected: "ed25519-public",
                actual: self.0.algorithm.clone(),
            });
        }
        let prefix_len = self.0.prefix.len();
        if signature.len() < prefix_len {
            return Err(Ed25519Error::SignatureTooShortForPrefix);
        }
        let (sig_prefix, raw_sig) = signature.split_at(prefix_len);
        if sig_prefix != self.0.prefix.as_slice() {
            return Err(Ed25519Error::SignaturePrefixMismatch);
        }
        if raw_sig.len() != 64 {
            return Err(Ed25519Error::InvalidSignatureLength {
                actual: raw_sig.len(),
            });
        }
        let sig_bytes: [u8; 64] =
            raw_sig
                .try_into()
                .map_err(|_| Ed25519Error::InvalidSignatureLength {
                    actual: raw_sig.len(),
                })?;
        let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);

        let pub_bytes: [u8; 32] = self
            .0
            .key
            .as_slice()
            .try_into()
            .map_err(|_| Ed25519Error::InvalidPublicKeyLength)?;
        let verifying_key =
            VerifyingKey::from_bytes(&pub_bytes).map_err(Ed25519Error::InvalidPublicKey)?;
        let point = CompressedEdwardsY(pub_bytes).decompress();
        if verifying_key.is_weak()
            || point.is_none_or(|point| point.compress().to_bytes() != pub_bytes)
        {
            return Ok(false);
        }
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&sig_bytes[32..]);
        if Option::<Scalar>::from(Scalar::from_canonical_bytes(scalar)).is_none() {
            return Ok(false);
        }

        match verifying_key.verify_strict(message, &signature) {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    pub fn serialize_to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn deserialize_from_json(json: &str) -> Result<Self> {
        if json.len() > 65_536 {
            return Err(Ed25519Error::InputTooLarge);
        }
        let wrapper: Ed25519Public = serde_json::from_str(json)?;
        if wrapper.0.algorithm != "ed25519-public" {
            return Err(Ed25519Error::UnexpectedAlgorithm {
                expected: "ed25519-public",
                actual: wrapper.0.algorithm,
            });
        }
        Ok(wrapper)
    }
}

impl From<Ed25519Public> for Key {
    fn from(val: Ed25519Public) -> Self {
        val.0
    }
}

impl TryFrom<Key> for Ed25519Public {
    type Error = Ed25519Error;

    fn try_from(key: Key) -> Result<Self> {
        if key.algorithm != "ed25519-public" {
            return Err(Ed25519Error::UnexpectedAlgorithm {
                expected: "ed25519-public",
                actual: key.algorithm,
            });
        }
        Ok(Ed25519Public(key))
    }
}
