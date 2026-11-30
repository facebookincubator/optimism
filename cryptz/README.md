# Cryptz

Cryptz offers keyset-based encryption and authentication APIs in C++, Go, and
Rust. Choose an algorithm for your use case, keep your keys in a trusted key
store, and use the high-level API when one is available: it generates AEAD
nonces and packages the information needed for decryption.

**Platform scope:** Cryptz is primarily intended for Linux x86-64 (amd64) and
AArch64 (arm64). Support on those targets varies by language, algorithm, and
CPU; see [Platform support](#platform-support). We make no support or
compatibility guarantees for other operating systems.

## Try it from source

The Rust example generates a disposable random AES-256-GCM key, encrypts a
message with AAD, and authenticates it on decryption:

```sh
git clone https://github.com/facebookincubator/optimism.git
cd optimism
cargo run --manifest-path cryptz/examples/rust-aead/Cargo.toml
```

[Read the example](examples/rust-aead/src/main.rs). Its key exists only for
that run: **it cannot decrypt data after the program exits**. For persistent
ciphertexts, store the keyset securely and load the *same* keyset for
decryption; never use the example's ephemeral key as a storage pattern.
This example uses crates from the checkout rather than published packages.

For Go and C++ usage patterns, see the
[Go AEAD round-trip test](go/aead/aeadcryptofactory_test.go) and
[C++ AEAD round-trip test](cpp/aead/AeadCryptoFactoryTest.cpp).

## Algorithms by language

**High-level** means a keyset-based factory exposes the algorithm;
**low-level** means the implementation exists but the caller uses its
primitive API directly; **—** means no ready Cryptz API in that language.
These are source/API descriptions, subject to the platform notes below.

| Primitive | Algorithm | C++ | Go | Rust |
| --- | --- | --- | --- | --- |
| AEAD | AES-128-GCM | Low-level (Linux x86-64) | Low-level | Low-level |
| AEAD | AES-256-GCM | High-level | High-level | High-level |
| AEAD | AES-256-GCM-SIV | High-level | — | High-level |
| AEAD | [aes256gcmdndk](https://datatracker.ietf.org/doc/draft-gueron-cfrg-dndkgcm/) | High-level | — | — |
| MAC | HMAC-SHA256 | — | High-level | High-level |
| MAC | SIV-MAC | High-level | — | High-level |
| ECDH | P-256 | High-level | — | — |
| HPKE | X-Wing/HKDF-SHA256/AES-128-GCM | — | — | Low-level |
| HPKE | X-Wing/HKDF-SHA256/AES-256-GCM | — | — | Low-level |
| KEM | X-Wing | — | — | Low-level |

The linked IETF Internet-Draft describes `aes256gcmdndk`; DNDK is not a
Meta-specific construction. Cryptz's C++ implementation uses Haberdashery.

C++ HMAC-SHA256, HKDF-based derivation, X25519, and HPKE suites that depend on
those backends are not available in the public build while the required
Haberdashery backends are pending. The optional C++ X-Wing paths also need
X25519 and are not ready for use.

## Platform support

Cryptz targets Linux x86-64 and AArch64. Availability depends on the
algorithm, language, and CPU features:

| Platform | Current scope |
| --- | --- |
| Linux x86-64 (amd64) | Primary target. C++ accelerated algorithms require supported CPU features. |
| Linux AArch64 (arm64) | Targeted. Selected C++ accelerated backends require Neoverse V2; C++ AES-128-GCM has no working fallback. |
| macOS, Windows, other OSes | No support guarantee. |

## Keys and ciphertexts

High-level outputs are meant to be stored or transmitted as opaque bytes;
see [Formats](#formats) for their current layout.

- Generate keys with an operating-system cryptographic RNG. Use the size
  required by the selected algorithm; do not copy keys from examples or tests
  into a real deployment. Cryptz does not include a KMS: protect and provision
  long-lived keys through your application's key-management system.
- A keyset has a **primary** key for new ciphertexts. Keep older keys in the
  keyset for as long as their ciphertexts must remain decryptable. Do not
  assume that changing the primary key re-encrypts existing data.
- Ciphertext prefixes select candidate keys; they are not, by themselves,
  proof of which key authenticated the message. Do not make authorization
  decisions from a prefix. Pass the same application context as AAD on both
  encryption and decryption, and use plaintext only after authentication
  succeeds.
- The high-level AEAD API generates nonces. If you use a lower-level AEAD,
  you are responsible for supplying an appropriate nonce and avoiding reuse
  under the same key. Do not assume different languages have identical
  ciphertext formats without an interoperability test.

## Formats

The keyset-based APIs use the layouts below, where `||` means byte
concatenation. `prefix` (also called `header`) is supplied by the keyset; its
length is not encoded in the output. Treat returned blobs as opaque and let
Cryptz select the key and parse them. AAD and HPKE `info` are supplied
separately.

- **AEAD:** `prefix || nonce || ciphertext || tag`.
- **MAC:** `prefix || tag`.
- **HPKE (C++ API, not available in the public build):**
  `prefix || encapsulated_key || ciphertext || tag`. This source layout is
  not yet a supported wire format.

For AEAD, AES-GCM and AES-GCM-SIV use a 12-byte nonce; `aes256gcmdndk` uses
24 bytes. Their authentication tags are 16 bytes. SIV-MAC tags are 16 bytes
and HMAC-SHA256 tags are 32 bytes. These sizes exclude the variable-length
key prefix.
