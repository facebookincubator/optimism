# quilt-attribution-crypto

A vocabulary of purposes for cryptographic operations, for use with `quilt-attribution`. It performs no cryptography, has no secret-material types, and depends only on `quilt-attribution`.

## Contents

- Atom purposes, such as `Aes256GcmPurpose::Encrypt` or `Ed25519PublicPurpose::Verify`. Each atom has a `kind`, an `algorithm`, an `operation`, and a unique `label`.
- Union purposes, such as `AeadPurpose`, `MacPurpose`, `KdfPurpose`, `SignPurpose`, and `AnyCryptoPurpose`. Each union has `From` impls from its atoms, so a value tracked with a union accepts any of its atom purposes.
- `PublicKey`, a plain byte wrapper with `Eq` and a `Debug` that shows the bytes. It is not secret.

## Additional purpose families

| Kind | Operations and distinctions |
|---|---|
| `mac` | AES-128 CMAC, AES-256 CMAC, and HMAC-SHA512/256 each distinguish MAC creation and verification. |
| `cipher` | AES-128-CTR encryption and decryption are not AEAD purposes. |
| `kem` | Raw RSA-KEM encapsulation and decapsulation are distinct from RSA encryption and signing. |
| `key-agreement` | P-256 and unknown-curve ECDH are distinct from ECDSA. X25519-BLAKE2b client and server session-key derivation are distinct from raw X25519. |
| `sign` | Ed25519ph signing and verification are distinct from pure Ed25519. |
| `scalar-multiplication` | Edwards25519 and Ristretto255 distinguish base-point and arbitrary-point multiplication; Edwards25519 also distinguishes clamping. |
| `box` | Curve25519-XSalsa20-Poly1305 and Curve25519-XChaCha20-Poly1305 distinguish encryption, decryption, sealing, opening a sealed box, and key precomputation. Combined, detached, and precomputed-key forms of encryption/decryption share the same operation labels. |
| `secretbox` | XSalsa20-Poly1305 and XChaCha20-Poly1305 secretbox operations are distinct from the public-key box and AEAD APIs. |
| `aead` | Original ChaCha20-Poly1305, IETF ChaCha20-Poly1305, and IETF XChaCha20-Poly1305 have separate encryption/decryption labels. |
| `secretstream` | XChaCha20-Poly1305 push and pull are distinct from one-shot AEAD. Bind the origin at setup and carry it to push/pull rather than recording setup as another use. |

## Usage

Pair a purpose vocabulary with a value type from the other crates, for example:

```rust
let key: quilt_attribution::Enforced<quilt_attribution_secrets::SecretBytes, quilt_attribution_crypto::Aes256GcmPurpose> = ...;
let pk: quilt_attribution::Tracked<quilt_attribution_crypto::PublicKey, quilt_attribution_crypto::Ed25519PublicPurpose> = ...;
```

The union types are for values that can be used for several operations within one family.
