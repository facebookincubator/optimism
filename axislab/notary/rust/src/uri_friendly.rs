use crate::delegation::Delegation;
use crate::delegation::Endorsement;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[derive(Debug, thiserror::Error)]
pub enum UriFriendlyError {
    #[error("token exceeds 16384 bytes")]
    InputTooLarge,
    #[error("invalid {token_kind} token: expected {expected} dot-separated parts, got {actual}")]
    InvalidPartCount {
        token_kind: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("invalid {token_kind} token: expected prefix '{expected}', got '{actual}'")]
    InvalidPrefix {
        token_kind: &'static str,
        expected: &'static str,
        actual: String,
    },
    #[error("unsupported {token_kind} token version '{actual}'; only 'v1' is supported")]
    UnsupportedVersion {
        token_kind: &'static str,
        actual: String,
    },
    #[error("invalid base64url in {segment}")]
    InvalidBase64 {
        segment: &'static str,
        source: base64::DecodeError,
    },
    #[error("{segment} is not valid UTF-8")]
    InvalidUtf8 {
        segment: &'static str,
        source: std::string::FromUtf8Error,
    },
}

pub type Result<T> = std::result::Result<T, UriFriendlyError>;

/// Encode a `Delegation` as a URI-friendly token string.
///
/// Format: `delegation.v1.<ledger_base64url>.<signature_base64url>`
pub fn to_uri_friendly_delegation(delegation: &Delegation) -> Result<String> {
    let ledger_b64 = URL_SAFE_NO_PAD.encode(delegation.ledger.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(&delegation.signature);
    Ok(format!("delegation.v1.{}.{}", ledger_b64, sig_b64))
}

/// Parse a URI-friendly delegation token back into a `Delegation`.
pub fn from_uri_friendly_delegation(delegation_token: &str) -> Result<Delegation> {
    if delegation_token.len() > 16_384 {
        return Err(UriFriendlyError::InputTooLarge);
    }
    // Retain at most one excess part; malformed dot-heavy input must not
    // allocate a slice vector proportional to the request's byte length.
    let parts: Vec<&str> = delegation_token.split('.').take(5).collect();
    if parts.len() != 4 {
        return Err(UriFriendlyError::InvalidPartCount {
            token_kind: "delegation",
            expected: 4,
            actual: delegation_token.split('.').count(),
        });
    }
    if parts[0] != "delegation" {
        return Err(UriFriendlyError::InvalidPrefix {
            token_kind: "delegation",
            expected: "delegation",
            actual: parts[0].to_owned(),
        });
    }
    if parts[1] != "v1" {
        return Err(UriFriendlyError::UnsupportedVersion {
            token_kind: "delegation",
            actual: parts[1].to_owned(),
        });
    }
    let ledger_bytes =
        URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|source| UriFriendlyError::InvalidBase64 {
                segment: "delegation ledger segment",
                source,
            })?;
    let ledger =
        String::from_utf8(ledger_bytes).map_err(|source| UriFriendlyError::InvalidUtf8 {
            segment: "delegation ledger segment",
            source,
        })?;
    let signature =
        URL_SAFE_NO_PAD
            .decode(parts[3])
            .map_err(|source| UriFriendlyError::InvalidBase64 {
                segment: "delegation signature segment",
                source,
            })?;
    Ok(Delegation { ledger, signature })
}

/// Encode an `Endorsement` as a URI-friendly token string.
///
/// Format: `endorsement.v1.<delegation_ledger_base64url>.<delegation_signature_base64url>.<payload_base64url>.<signature_base64url>`
pub fn to_uri_friendly_endorsement(endorsement: &Endorsement) -> Result<String> {
    let deleg_ledger_b64 = URL_SAFE_NO_PAD.encode(endorsement.delegation.ledger.as_bytes());
    let deleg_sig_b64 = URL_SAFE_NO_PAD.encode(&endorsement.delegation.signature);
    let payload_b64 = URL_SAFE_NO_PAD.encode(&endorsement.payload);
    let sig_b64 = URL_SAFE_NO_PAD.encode(&endorsement.signature);
    Ok(format!(
        "endorsement.v1.{}.{}.{}.{}",
        deleg_ledger_b64, deleg_sig_b64, payload_b64, sig_b64
    ))
}

/// Parse a URI-friendly endorsement token back into an `Endorsement`.
pub fn from_uri_friendly_endorsement(endorsement_token: &str) -> Result<Endorsement> {
    if endorsement_token.len() > 16_384 {
        return Err(UriFriendlyError::InputTooLarge);
    }
    let parts: Vec<&str> = endorsement_token.split('.').take(7).collect();
    if parts.len() != 6 {
        return Err(UriFriendlyError::InvalidPartCount {
            token_kind: "endorsement",
            expected: 6,
            actual: endorsement_token.split('.').count(),
        });
    }
    if parts[0] != "endorsement" {
        return Err(UriFriendlyError::InvalidPrefix {
            token_kind: "endorsement",
            expected: "endorsement",
            actual: parts[0].to_owned(),
        });
    }
    if parts[1] != "v1" {
        return Err(UriFriendlyError::UnsupportedVersion {
            token_kind: "endorsement",
            actual: parts[1].to_owned(),
        });
    }
    let deleg_ledger_bytes =
        URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|source| UriFriendlyError::InvalidBase64 {
                segment: "endorsement delegation-ledger segment",
                source,
            })?;
    let deleg_ledger =
        String::from_utf8(deleg_ledger_bytes).map_err(|source| UriFriendlyError::InvalidUtf8 {
            segment: "endorsement delegation-ledger segment",
            source,
        })?;
    let deleg_signature =
        URL_SAFE_NO_PAD
            .decode(parts[3])
            .map_err(|source| UriFriendlyError::InvalidBase64 {
                segment: "endorsement delegation-signature segment",
                source,
            })?;
    let payload =
        URL_SAFE_NO_PAD
            .decode(parts[4])
            .map_err(|source| UriFriendlyError::InvalidBase64 {
                segment: "endorsement payload segment",
                source,
            })?;
    let signature =
        URL_SAFE_NO_PAD
            .decode(parts[5])
            .map_err(|source| UriFriendlyError::InvalidBase64 {
                segment: "endorsement signature segment",
                source,
            })?;
    Ok(Endorsement {
        delegation: Delegation {
            ledger: deleg_ledger,
            signature: deleg_signature,
        },
        payload,
        signature,
    })
}
