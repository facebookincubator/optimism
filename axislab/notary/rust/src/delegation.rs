use crate::ed25519::Ed25519Error;
use crate::ed25519::Ed25519Private;
use crate::ed25519::Ed25519Public;
use serde::Deserialize;
use serde::Serialize;
use serde_with::base64::Base64;
use serde_with::serde_as;

#[derive(Debug, thiserror::Error)]
pub enum DelegationError {
    #[error("JSON input exceeds 65536 bytes")]
    InputTooLarge,
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Ed25519(#[from] Ed25519Error),
    #[error("delegation signature verification failed")]
    DelegationSignatureVerificationFailed,
    #[error("invalid ledger JSON: {0}")]
    InvalidLedgerJson(serde_json::Error),
    #[error("endorsement payload signature verification failed")]
    EndorsementPayloadSignatureVerificationFailed,
}

pub type Result<T> = std::result::Result<T, DelegationError>;

// ---------------------------------------------------------------------------
// Ledger
// ---------------------------------------------------------------------------

#[serde_as]
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Ledger {
    pub restrictions: Vec<String>,
    pub identity: String,
    pub public_key: Ed25519Public,
}

impl Ledger {
    /// Create a new ledger with the given restrictions, identity, and signing key.
    pub fn new(restrictions: &[&str], identity: &str, signing_key: &Ed25519Public) -> Result<Self> {
        Ok(Ledger {
            restrictions: restrictions.iter().map(ToString::to_string).collect(),
            identity: identity.to_string(),
            public_key: signing_key.clone(),
        })
    }

    /// Delegate this ledger: append new restrictions, replace identity and public key.
    pub fn delegate(
        &self,
        restrictions: &[&str],
        identity: &str,
        signing_key: &Ed25519Public,
    ) -> Result<Self> {
        let mut new_restrictions = self.restrictions.clone();
        new_restrictions.extend(restrictions.iter().map(ToString::to_string));
        Ok(Ledger {
            restrictions: new_restrictions,
            identity: identity.to_string(),
            public_key: signing_key.clone(),
        })
    }

    pub fn serialize_to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn deserialize_from_json(json: &str) -> Result<Self> {
        if json.len() > 65_536 {
            return Err(DelegationError::InputTooLarge);
        }
        Ok(serde_json::from_str(json)?)
    }
}

// ---------------------------------------------------------------------------
// Delegation
// ---------------------------------------------------------------------------

#[serde_as]
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Delegation {
    pub ledger: String,
    #[serde_as(as = "Base64")]
    pub signature: Vec<u8>,
}

impl Delegation {
    /// Sign a ledger with the root private key.
    pub fn sign(ledger: &Ledger, root_private_key: &Ed25519Private) -> Result<Self> {
        let ledger_json = serde_json::to_string(ledger)?;
        let signature = root_private_key.sign(ledger_json.as_bytes())?;
        Ok(Delegation {
            ledger: ledger_json,
            signature,
        })
    }

    /// Verify the delegation against the root public key. Returns the ledger on success.
    pub fn verify(&self, root_public_key: &Ed25519Public) -> Result<Ledger> {
        let valid = root_public_key.verify(self.ledger.as_bytes(), &self.signature)?;
        if !valid {
            return Err(DelegationError::DelegationSignatureVerificationFailed);
        }
        let ledger: Ledger =
            serde_json::from_str(&self.ledger).map_err(DelegationError::InvalidLedgerJson)?;
        Ok(ledger)
    }

    pub fn serialize_to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn deserialize_from_json(json: &str) -> Result<Self> {
        if json.len() > 65_536 {
            return Err(DelegationError::InputTooLarge);
        }
        Ok(serde_json::from_str(json)?)
    }
}

// ---------------------------------------------------------------------------
// RestrictedPayload
// ---------------------------------------------------------------------------

#[serde_as]
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct RestrictedPayload {
    pub restrictions: Vec<String>,
    pub identity: String,
    #[serde_as(as = "Base64")]
    pub payload: Vec<u8>,
}

impl RestrictedPayload {
    pub fn serialize_to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn deserialize_from_json(json: &str) -> Result<Self> {
        if json.len() > 65_536 {
            return Err(DelegationError::InputTooLarge);
        }
        Ok(serde_json::from_str(json)?)
    }
}

// ---------------------------------------------------------------------------
// Endorsement
// ---------------------------------------------------------------------------

#[serde_as]
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Endorsement {
    pub delegation: Delegation,
    #[serde_as(as = "Base64")]
    pub payload: Vec<u8>,
    #[serde_as(as = "Base64")]
    pub signature: Vec<u8>,
}

impl Endorsement {
    /// Sign a payload with the delegate's private key, attaching the delegation.
    pub fn sign(
        delegation: &Delegation,
        payload: &[u8],
        signing_key: &Ed25519Private,
    ) -> Result<Self> {
        let signature = signing_key.sign(payload)?;
        Ok(Endorsement {
            delegation: delegation.clone(),
            payload: payload.to_vec(),
            signature,
        })
    }

    /// Verify the endorsement against the root public key.
    /// Returns a RestrictedPayload on success.
    pub fn verify(&self, root_public_key: &Ed25519Public) -> Result<RestrictedPayload> {
        let ledger = self.delegation.verify(root_public_key)?;
        let valid = ledger.public_key.verify(&self.payload, &self.signature)?;
        if !valid {
            return Err(DelegationError::EndorsementPayloadSignatureVerificationFailed);
        }
        Ok(RestrictedPayload {
            restrictions: ledger.restrictions,
            identity: ledger.identity,
            payload: self.payload.clone(),
        })
    }

    pub fn serialize_to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn deserialize_from_json(json: &str) -> Result<Self> {
        if json.len() > 65_536 {
            return Err(DelegationError::InputTooLarge);
        }
        Ok(serde_json::from_str(json)?)
    }
}
