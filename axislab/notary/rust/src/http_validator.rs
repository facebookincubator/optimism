use std::collections::BTreeMap;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use crate::delegation::Delegation;
use crate::delegation::DelegationError;
use crate::delegation::Endorsement;
use crate::delegation::Ledger;
use crate::ed25519::Ed25519Error;
use crate::ed25519::Ed25519Private;
use crate::ed25519::Ed25519Public;
use crate::uri_friendly::UriFriendlyError;
use crate::uri_friendly::from_uri_friendly_delegation;
use crate::uri_friendly::from_uri_friendly_endorsement;
use crate::uri_friendly::to_uri_friendly_delegation;
use crate::uri_friendly::to_uri_friendly_endorsement;
use serde::Deserialize;
use serde::Serialize;
use serde_with::base64::Base64;
use serde_with::serde_as;

#[derive(Debug, thiserror::Error)]
pub enum HttpValidatorError {
    #[error(transparent)]
    Ed25519(#[from] Ed25519Error),
    #[error(transparent)]
    Delegation(#[from] DelegationError),
    #[error(transparent)]
    UriFriendly(#[from] UriFriendlyError),
    #[error("restriction key must not contain ':': {0}")]
    RestrictionKeyContainsColon(String),
    #[error("restriction value must not contain ':': {0}")]
    RestrictionValueContainsColon(String),
    #[error("restriction key '{0}' is reserved; use the dedicated parameter instead")]
    ReservedRestrictionKey(String),
    #[error("identity mismatch: expected '{expected}', got '{actual}'")]
    IdentityMismatch { expected: String, actual: String },
    #[error("system clock before UNIX epoch: {0}")]
    SystemClockBeforeUnixEpoch(std::time::SystemTimeError),
    #[error("malformed restriction (no ':'): {0}")]
    MalformedRestriction(String),
    #[error("invalid timeout epoch: {value}")]
    InvalidTimeoutEpoch {
        value: String,
        source: std::num::ParseIntError,
    },
    #[error("delegation has expired: now={now} >= timeout={timeout}")]
    DelegationExpired { now: u64, timeout: u64 },
    #[error("hostname mismatch: expected '{expected}', got '{actual}'")]
    HostnameMismatch { expected: String, actual: String },
    #[error("uri-handle '{actual}' does not start with required prefix '{prefix}'")]
    UriHandlePrefixMismatch { actual: String, prefix: String },
}

pub type Result<T> = std::result::Result<T, HttpValidatorError>;

// ---------------------------------------------------------------------------
// VerifyResult
// ---------------------------------------------------------------------------

#[serde_as]
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct VerifyResult {
    pub identity: String,
    #[serde_as(as = "Base64")]
    pub payload: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restrictions: Option<Vec<(String, String)>>,
}

// ---------------------------------------------------------------------------
// Reserved restriction key names
// ---------------------------------------------------------------------------

const RESERVED_KEYS: &[&str] = &["timeout", "hostname", "uri-handle-prefix"];

// ---------------------------------------------------------------------------
// generate_keypair
// ---------------------------------------------------------------------------

/// Returns a public/private keypair in compact JSONL format.
pub fn generate_keypair() -> Result<(String, String)> {
    let private_key = Ed25519Private::new()?;
    let public_key = private_key.to_public_key()?;
    let priv_json = private_key.serialize_to_json()?;
    let pub_json = public_key.serialize_to_json()?;
    Ok((priv_json, pub_json))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Build the list of restriction strings from the typed parameters and the
/// caller-supplied custom restrictions map.
fn build_restriction_strings(
    timeout: Option<&str>,
    hostname: Option<&str>,
    uri_handle_prefix: Option<&str>,
    restrictions: Option<&BTreeMap<String, String>>,
) -> Result<Vec<String>> {
    let mut result = Vec::new();

    if let Some(t) = timeout {
        result.push(format!("timeout:{}", t));
    }
    if let Some(h) = hostname {
        result.push(format!("hostname:{}", h));
    }
    if let Some(p) = uri_handle_prefix {
        result.push(format!("uri-handle-prefix:{}", p));
    }
    if let Some(map) = restrictions {
        for (k, v) in map {
            if k.contains(':') {
                return Err(HttpValidatorError::RestrictionKeyContainsColon(k.clone()));
            }
            if v.contains(':') {
                return Err(HttpValidatorError::RestrictionValueContainsColon(v.clone()));
            }
            if RESERVED_KEYS.contains(&k.as_str()) {
                return Err(HttpValidatorError::ReservedRestrictionKey(k.clone()));
            }
            result.push(format!("{}:{}", k, v));
        }
    }

    Ok(result)
}

// ---------------------------------------------------------------------------
// delegate
// ---------------------------------------------------------------------------

/// Returns a delegation token in URI-friendly format.
///
/// When `delegation_token` is `Some`, the existing delegation is verified against
/// the root key's corresponding public key, the ledger is extracted and extended
/// via `Ledger::delegate()` with the new restrictions / identity / key, then
/// re-signed with the root private key.
///
/// When `None`, a fresh root `Ledger` is created via `Ledger::new()`.
#[bon::builder]
pub fn delegate(
    root_private_key: &Ed25519Private,
    delegation_token: Option<&str>,
    identity: &str,
    public_key: &Ed25519Public,
    timeout: Option<&str>,
    hostname: Option<&str>,
    uri_handle_prefix: Option<&str>,
    restrictions: Option<&BTreeMap<String, String>>,
) -> Result<String> {
    let restriction_strings =
        build_restriction_strings(timeout, hostname, uri_handle_prefix, restrictions)?;
    let restriction_refs: Vec<&str> = restriction_strings.iter().map(String::as_str).collect();

    let ledger = match delegation_token {
        Some(token) => {
            // Verify the existing delegation against the root key's public key.
            let existing_delegation = from_uri_friendly_delegation(token)?;
            let root_public_key = root_private_key.to_public_key()?;
            let existing_ledger = existing_delegation.verify(&root_public_key)?;
            existing_ledger.delegate(&restriction_refs, identity, public_key)?
        }
        None => Ledger::new(&restriction_refs, identity, public_key)?,
    };

    let delegation = Delegation::sign(&ledger, root_private_key)?;
    let token = to_uri_friendly_delegation(&delegation)?;
    Ok(token)
}

// ---------------------------------------------------------------------------
// endorse
// ---------------------------------------------------------------------------

/// Returns an endorsement token in URI-friendly format.
pub fn endorse(
    private_key: &Ed25519Private,
    delegation_token: &str,
    payload: &[u8],
) -> Result<String> {
    let delegation = from_uri_friendly_delegation(delegation_token)?;
    let endorsement = Endorsement::sign(&delegation, payload, private_key)?;
    let token = to_uri_friendly_endorsement(&endorsement)?;
    Ok(token)
}

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

/// Returns the payload of a verified endorsement.
/// Only restrictions present in the signed ledger are checked. The caller must
/// separately require its complete authorization schema and trusted context.
#[bon::builder]
pub fn verify(
    root_public_key: &Ed25519Public,
    endorsement_token: &str,
    identity: Option<&str>,
    uri_handle: Option<&str>,
    hostname: Option<&str>,
    now: Option<u64>,
) -> Result<VerifyResult> {
    let endorsement = from_uri_friendly_endorsement(endorsement_token)?;
    let restricted_payload = endorsement.verify(root_public_key)?;

    // Check identity if the caller requires it.
    if let Some(expected) = identity
        && restricted_payload.identity != expected
    {
        return Err(HttpValidatorError::IdentityMismatch {
            expected: expected.to_owned(),
            actual: restricted_payload.identity,
        });
    }

    // Determine the current time (defaults to system clock).
    let current_time = match now {
        Some(t) => t,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(HttpValidatorError::SystemClockBeforeUnixEpoch)?
            .as_secs(),
    };

    // Collect non-reserved restrictions for the output map.
    let mut extra_restrictions: Vec<(String, String)> = Vec::new();

    // Check all restrictions from the delegation ledger.
    // Chained delegations accumulate restrictions, so all must pass.
    for restriction in &restricted_payload.restrictions {
        let (key, value) = restriction
            .split_once(':')
            .ok_or_else(|| HttpValidatorError::MalformedRestriction(restriction.clone()))?;

        match key {
            "timeout" => {
                let epoch: u64 =
                    value
                        .parse()
                        .map_err(|source| HttpValidatorError::InvalidTimeoutEpoch {
                            value: value.to_owned(),
                            source,
                        })?;
                if current_time >= epoch {
                    return Err(HttpValidatorError::DelegationExpired {
                        now: current_time,
                        timeout: epoch,
                    });
                }
            }
            "hostname" => {
                if let Some(h) = hostname
                    && h != value
                {
                    return Err(HttpValidatorError::HostnameMismatch {
                        expected: value.to_owned(),
                        actual: h.to_owned(),
                    });
                }
            }
            "uri-handle-prefix" => {
                if let Some(u) = uri_handle
                    && !uri_handle_prefix_matches(value, u)
                {
                    return Err(HttpValidatorError::UriHandlePrefixMismatch {
                        actual: u.to_owned(),
                        prefix: value.to_owned(),
                    });
                }
            }
            _ => {
                extra_restrictions.push((key.to_string(), value.to_string()));
            }
        }
    }

    let restrictions_out = if extra_restrictions.is_empty() {
        None
    } else {
        Some(extra_restrictions)
    };

    Ok(VerifyResult {
        identity: restricted_payload.identity,
        payload: restricted_payload.payload,
        restrictions: restrictions_out,
    })
}

fn uri_handle_prefix_matches(prefix: &str, uri_handle: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    if uri_handle == prefix {
        return true;
    }
    if !uri_handle.starts_with(prefix) {
        return false;
    }
    if prefix.ends_with('/') {
        return true;
    }
    let rest = &uri_handle[prefix.len()..];
    rest.starts_with('/') || rest.starts_with('?')
}

// ---------------------------------------------------------------------------
// verify_delegation
// ---------------------------------------------------------------------------

/// Verifies a delegation token against the root public key.
/// Optionally checks that the delegation's identity matches the expected value.
/// This does not check expiry or authorize a resource.
#[bon::builder]
pub fn verify_delegation(
    root_public_key: &Ed25519Public,
    delegation_token: &str,
    identity: Option<&str>,
) -> Result<()> {
    let delegation = from_uri_friendly_delegation(delegation_token)?;
    let ledger = delegation.verify(root_public_key)?;

    if let Some(expected) = identity
        && ledger.identity != expected
    {
        return Err(HttpValidatorError::IdentityMismatch {
            expected: expected.to_owned(),
            actual: ledger.identity,
        });
    }

    Ok(())
}

#[cfg(test)]
#[path = "http_validator_tests.rs"]
mod http_validator_tests;
