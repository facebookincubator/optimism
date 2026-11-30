# spindlecrypt

File encryption CLI. Files are encrypted with
[framecrypt](../../../rust/framecrypt/FORMAT.md) streaming AES-256-GCM under a
random 256-bit data encryption key (DEK). The DEK is wrapped for every
recipient by a key wrap plugin, and the wrapped DEKs are stored in the
encrypted file's header. Keys are serialized cryptz keysets, each key's
algorithm selects its plugin, and a recipients file is a cryptz multi-keyset.

Built-in plugins:

| Algorithm                            | Kind     | Implementation                                                 |
|--------------------------------------|----------|----------------------------------------------------------------|
| `hpke-xwing-hkdf-sha256-aes-256-gcm` | key wrap | HPKE base mode, X-Wing KEM, HKDF-SHA256, AES-256-GCM (cryptz) |
| `ed25519`                            | signing  | Ed25519, RFC 8032 (`ed25519-dalek`)                            |

`spindlecrypt plugins` lists the algorithms compiled in.

## Building

Requires [Rust](https://rustup.rs/) 1.88 or newer. Works on Linux, macOS, and
Windows.

```
cargo build --release
```

The binary is `target/release/spindlecrypt` (`spindlecrypt.exe` on Windows). `cargo install
--path .` puts it in `~/.cargo/bin/`.

## Usage

### Generate keys

```
spindlecrypt keygen \
  --private-key alice.keyset \
  --public-key alice.pub.keyset \
  [--algorithm hpke-xwing-hkdf-sha256-aes-256-gcm]
```

Writes a private and a public keyset, each holding one key with the same
random 4-byte prefix. On Unix the private keyset is created with mode `0600`.
Share the public keyset; keep the private one. Use `--algorithm ed25519` for a
signing keyset.

### Manage recipients

```
spindlecrypt recipients add --file team.recipients --name alice --keyset alice.pub.keyset
spindlecrypt recipients add --file team.recipients --name bob --keyset bob.pub.keyset
spindlecrypt recipients list --file team.recipients
spindlecrypt recipients remove --file team.recipients --name bob
```

`add` creates the file if it does not exist, rejects duplicate names, and
checks that the keyset is a usable public keyset. `list` prints each
recipient's name, primary key algorithm, and primary key prefix. To rotate a
recipient's key, remove them and add their new public keyset.

### Encrypt

```
spindlecrypt encrypt --recipients team.recipients [--input <file>] [--output <encrypted-file>] \
  [--context <text>]
```

Wraps the DEK under the primary key of every recipient's keyset and writes a
single encrypted file. Without `--input` (or with `-`) the plaintext is read
from stdin, and without `--output` (or with `-`) the ciphertext goes to
stdout, so plaintext never has to touch the disk:

```
tar c ./data | spindlecrypt encrypt --recipients team.recipients > data.tar.enc
```

`--context` stores the given text's bytes as a context in the file's header.
The header is authenticated, so the context cannot be changed without breaking
decryption.

Encryption streams one 1 MiB frame at a time. A ciphertext cut short by a
failure has no final frame and fails to decrypt. spindlecrypt refuses to write
ciphertext to a terminal.

### Decrypt

```
spindlecrypt decrypt --key <private.keyset> [--input <encrypted-file>] [--output <decrypted-file>] \
  [--expect-context <text>]
```

spindlecrypt reads the header, finds a wrapped DEK that matches a key in the private
keyset (so a keyset can keep rotated-out keys for older files), and decrypts in
one pass. Without `--input` (or with `-`) the ciphertext is read from stdin:

```
aws s3 cp s3://bucket/data.tar.enc - | spindlecrypt decrypt --key alice.keyset | tar x
```

With `--expect-context`, decryption fails before any output is created unless
the file's context is exactly the given text's bytes (`--expect-context ''`
requires a file without one).

Without `--output` (or with `-`) the plaintext goes to stdout. Each 1 MiB frame
is written as soon as its own tag verifies; nothing from a frame that fails is
ever written. If decryption fails partway, spindlecrypt exits non-zero and what it
already wrote is authentic but incomplete, so treat any error as a failed
decryption (for example with `set -o pipefail`).

### Sign and verify

```
spindlecrypt sign   --key alice.sign.keyset [--input <file>] [--output <file.sig>]
spindlecrypt verify --key alice.verify.keyset --signature <file.sig> [--input <file>]
```

`sign` writes a detached signature of any file; `verify` exits non-zero
unless the file was signed by a key in the given public signing keyset. Both
read stdin when `--input` is omitted or `-`, and `sign` writes stdout when
`--output` is omitted or `-`. The input is hashed as it streams.

Signing the encrypted file lets every recipient check who created it. The
signature covers the header, including each recipient's wrapped DEK, so a
recipient who knows the DEK cannot pass off a different file under the
sender's signature.

```
tar c ./data | spindlecrypt encrypt --recipients team.recipients | tee data.enc \
  | spindlecrypt sign --key alice.sign.keyset > data.enc.sig

spindlecrypt verify --key alice.verify.keyset --signature data.enc.sig --input data.enc \
  && spindlecrypt decrypt --key bob.keyset --input data.enc | tar x
```

### Example

```
tar c ./data | spindlecrypt encrypt --recipients team.recipients > data.tar.enc
spindlecrypt decrypt --key alice.keyset --input data.tar.enc | tar x
```

## Formats

### Key files

A key file is a serialized cryptz keyset (`cryptz/rust/structs`, the same wire
format as the C++ `KeysetSerializer`). Integers are little-endian:

```
keyset = u8(1) || le32(primary_index) || le32(n) || key_0 || ... || key_{n-1}
key    = le32(len) || key_bytes || le32(len) || prefix || le32(len) || algorithm
```

A public keyset holds public keys and a private keyset holds private keys. For
`hpke-xwing-hkdf-sha256-aes-256-gcm`, `key_bytes` is the 1216-byte X-Wing
public key or the 2432-byte X-Wing private key, as taken by cryptz HPKE. For
`ed25519`, it is the 32-byte public key or the 32-byte seed.

### Recipients files

A recipients file is a serialized cryptz multi-keyset of public keysets, one
per recipient. Integers are little-endian:

```
multi_keyset = u8(1) || le32(n) || entry_0 || ... || entry_{n-1}
entry        = le32(len) || name || le32(len) || keyset
```

Names are arbitrary non-empty bytes, unique within the file. The CLI takes
names as text and prints them as text if printable, hex otherwise.

### Encrypted files

Integers are big-endian:

```
file    = header || frames
header  = u8(1) || be32(frame_size) || nonce_prefix(7)
       || be16(len) || context
       || be16(n) || wrapped_0 || ... || wrapped_{n-1}
wrapped = be16(len) || prefix || payload
```

Each wrapped DEK is the recipient key's prefix followed by the plugin's output.
For `hpke-xwing-hkdf-sha256-aes-256-gcm`, `payload = enc || ciphertext || tag`
(1120 + 32 + 16 bytes) from HPKE `SealBase` with suite (KEM `0x647a`, KDF
`0x0001`, AEAD `0x0002`), `info = "spindlecrypt dek"`, and empty `aad`, the layout
cryptz HPKE seal produces.

`context` is arbitrary bytes, empty if none was given. `frames` is a
framecrypt stream under the DEK with `header` as its stream prefix, so frame 0
authenticates the header, context and wrapped DEKs included. The header
must fit in frame 0, which with the 1 MiB `frame_size` allows about 890
X-Wing recipients. Associated data is empty and `nonce_prefix` is random.

### Signature files

```
signature_file = u8(1) || u8(prefix_len) || key_prefix || signature
signed_message = "spindlecrypt signature v1" || SHA-256(file)
```

`key_prefix` is the signing key's keyset prefix; `verify` tries every key in
the public keyset with that prefix. An Ed25519 signature file is 70 bytes.

## Adding a plugin

Implement one of the traits in `plugin` and add the algorithm name to the
`match` in `plugin::key_wrap` or `plugin::signer` and to `plugin::ALGORITHMS`:

```rust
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
```

`public_key` and `private_key` are a keyset key's `key_bytes`, and `wrap` must
bind `context`.

## License

This project is dual-licensed under either the MIT License or the Apache
License, Version 2.0, as found in the LICENSE-MIT and LICENSE-APACHE files in
the root of this repository. You may select, at your option, one of the
above-listed licenses.
