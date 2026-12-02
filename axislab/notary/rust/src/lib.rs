//! Experimental Notary v1 primitives. **Not for production.**
//!
//! The root signs the original ledger JSON; the delegate signs only the payload.
//! Use a fresh delegate key for every grant and purpose. These signatures do not
//! bind a payload to a particular delegation, provide replay prevention, or
//! authorize a request. See the experiment README before using the low-level API.

pub mod delegation;
pub mod ed25519;
pub mod http_validator;
pub mod uri_friendly;

#[cfg(test)]
mod tests;
