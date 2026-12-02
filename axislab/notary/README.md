# Notary v1

> **Experimental — not for production.** This Axis Lab experiment is unaudited.
> It is not a complete authentication or authorization system, and no stable
> package or compatibility commitment is offered.

This experiment packages four closely related Rust modules: Ed25519 key
serialization, delegation ledgers, endorsements, and a URI token codec with an
optional HTTP-restriction helper. It preserves the existing v1 signing transcript
and module interfaces rather than introducing a new protocol or policy layer.

## Build and run

Only a standard Rust toolchain and public crates.io dependencies are needed.
Use Rust 1.88 or newer. Exact direct versions and a complete dependency lockfile
are committed; no private build tooling is required.

```sh
cd axislab/notary
make test
make fmt
make clippy
make test-backend-features
make example
```

Or run Cargo directly:

```sh
cargo test --locked --manifest-path rust/Cargo.toml
cargo run --locked --manifest-path rust/Cargo.toml --example roundtrip
```

The example creates a fresh delegate key for one grant and endorses one synthetic
statement. Do not replace its key-generation calls with fixed test seeds. The
committed fixtures use public test-only keys solely for deterministic tests.

## Construction

The signatures use [Ed25519 / RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)
through RustCrypto's `ed25519-dalek`. The following envelope composition is an
experimental v1 construction, not an IETF protocol or a formally proved scheme:

```text
root signature     = root_prefix || Ed25519(root_secret, original_ledger_JSON)
statement signature = delegate_prefix || Ed25519(delegate_secret, payload)
```

A ledger contains `restrictions` (an ordered string list), `identity` (a string),
and `public_key`. Keys contain base64-encoded `key` and `prefix` byte fields plus
an explicit algorithm label. Verification uses the original signed ledger JSON
bytes, not a reserialization. The root signature authenticates the delegate key
and claims; the delegate signature authenticates only the payload.

The URI encodings use unpadded base64url components:

```text
delegation.v1.<ledger>.<root_signature>
endorsement.v1.<ledger>.<root_signature>.<payload>.<statement_signature>
```

JSON serialization is also available. Signature prefixes are framing bytes,
**not cryptographic domain separation, independent authorities, or tenant IDs**.
Extending a ledger accumulates restrictions and replaces its identity/key; the
helper then re-signs that flattened ledger with the root. It does not implement
a chain that delegates can extend without root participation.

## Required security assumptions

1. **Use a fresh delegate key for every grant, isolated to this purpose.** The
   payload signature is not bound to its delegation. Reusing a delegate key
   across grants allows an existing payload signature to be attached to another
   root-authorized grant for that key, including a different identity or expiry.
   That usage is unsupported. A test explicitly demonstrates the limitation;
   hardening the parser does not fix it.
2. **Keep root keys dedicated to this protocol and authority.** Do not reuse a
   root or delegate key with an unrestricted raw-message signing interface.
   Different framing prefixes do not create separate signing domains.
3. **Configure trust and authorization outside the codec.** The expected root
   must come from trusted application configuration, not from the token. Verify
   the intended identity, required claims and payload semantics for the operation.
4. **Do not infer freshness or revocation from a valid signature.** There is no
   replay store, revocation mechanism, root discovery or rotation service here.
   Identical valid tokens can be verified repeatedly. One-time use needs signed
   application context and external replay state.
5. **Treat key custody and request context as application responsibilities.**
   This library does not manage secrets, secure transport, clocks, tenants,
   request methods/bodies, logging, or resource authorization.

These are necessary conditions, not a production security certification.
Side-channel resistance, key-custody behavior and system-level security have not
been independently audited. Serializable private-key helpers exist for the
low-level API; do not log their output or use untrusted inputs to select secrets.

## Restriction semantics are deliberately unchanged

`Endorsement::verify` authenticates claims and payload, not permission to execute
an operation. `http_validator::verify` checks the standard constraints that are
**present**. Passing an expected hostname or URI does not require that the signed
ledger contain either restriction. Conversely, a signed hostname or URI-prefix
restriction is not checked when its corresponding caller context is `None`.
Applications must supply the required context as well as validate the complete
claim schema. A token without `timeout` has no expiry in this helper.
`verify_delegation` performs signature/optional identity checks, not freshness.

Standard timeout, hostname and URI-prefix restrictions are conjunctive; duplicate
timeouts enforce the earliest expiry. Identity checking is explicit. URI-prefix
matching respects path/query boundaries (`/api` does not match `/apievil`). This
is not general URL canonicalization: the caller must check the same resource it
will dispatch. Custom restrictions are returned with order and duplicates intact;
the library does not assign them authorization semantics or collapse them to a map.

## Scope of validation hardening

The signing transcript and encodings are unchanged. Public-key verification also
validates the algorithm on the operation path, rejects weak/small-order and
noncanonical compressed public keys, enforces canonical scalar `S`, and uses
`verify_strict`. These checks intentionally reject malformed signatures/keys that
permissive implementations might accept; they do not claim full prime-subgroup
validation for every mixed-order key.

The URI decoders reject input over 16 KiB before decoding; named JSON parsers
reject input over 64 KiB before parsing. Low-level direct-object construction and
serialization remain available; callers must impose appropriate output, object,
transport and concurrency limits. Errors may contain untrusted validation values;
do not log raw credentials or detailed parser errors on a production request path.

## Tests, ownership and license

Tests cover v1 token/JSON roundtrips, original signed bytes, independently
generated synthetic vectors, signature mutations, wrong roots, fresh-key grant
isolation, explicit same-key rebinding/replay limitations, weak keys, nested
algorithm validation, scalar canonicality, parser caps, and restriction/expiry
boundaries. There are no performance or production claims.

A maintainer and the Axis Lab directory owner must be confirmed during review
before merge. Adoption, supported interfaces and production use require a
separate security/integration review and maintenance decision.

The experiment uses the repository's MIT OR Apache-2.0 licenses. Dependencies are
public crates with their own notices; see `DEPENDENCIES.md` and `rust/Cargo.lock`.
