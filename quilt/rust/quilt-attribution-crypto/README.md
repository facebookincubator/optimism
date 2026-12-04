# quilt-attribution-crypto

A vocabulary of purposes for cryptographic operations, for use with `quilt-attribution`. It performs no cryptography, has no secret-material types, and depends only on `quilt-attribution`.

## Contents

- Atom purposes, one per operation, such as `Aes256GcmPurpose::Encrypt` or `Ed25519PublicPurpose::Verify`. Each atom has a `kind` (`aead`, `mac`, `kdf`, `sign`), an `algorithm`, an `operation`, and a unique `label`.
- Union purposes, such as `AeadPurpose`, `MacPurpose`, `KdfPurpose`, `SignPurpose`, and `AnyCryptoPurpose`. Each union has `From` impls from its atoms, so a value tracked with a union accepts any of its atom purposes.
- `PublicKey`, a plain byte wrapper with `Eq` and a `Debug` that shows the bytes. It is not secret.

## Usage

Pair a purpose vocabulary with a value type from the other crates, for example:

```rust
let key: quilt_attribution::Enforced<quilt_attribution_secrets::SecretBytes, quilt_attribution_crypto::Aes256GcmPurpose> = ...;
let pk: quilt_attribution::Tracked<quilt_attribution_crypto::PublicKey, quilt_attribution_crypto::Ed25519PublicPurpose> = ...;
```

The union types are for values that can be used for several operations within one family.
