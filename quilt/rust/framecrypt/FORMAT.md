# framecrypt stream format

The format encrypts a byte stream of any length with AES-256-GCM under a
32-byte stream key, with a 7-byte nonce prefix per stream. The nonce has the
layout of Tink's streaming AEAD, `nonce_prefix || be32(i) || flags`, where the
flags byte adds a stream-prefix bit to Tink's last-segment flag.

The plaintext is split into fixed-size frames, and each frame is sealed
separately, so a reader can stream the output and only ever holds one frame in
memory.

All integers are big-endian.

## Layout

```
stream = frame_0 || frame_1 || ... || frame_{n-1}
```

The stream has no header. The reader needs these back from the caller:

| Parameter      | Scope      | Value                                                               |
|----------------|------------|---------------------------------------------------------------------|
| `key_ref`      | per key    | what the key resolver needs to recover the key (see [Keys](#keys)) |
| `nonce_prefix` | per stream | 7 bytes                                                             |
| `frame_size`   | per stream | bytes per frame on the wire, tag included, 4096 ..= 1048576        |

The per-stream parameters are stored as `be32(frame_size) || nonce_prefix`,
11 bytes.

### Frames

```
frame_i = ciphertext_i || tag_i
```

- `tag_i` is the 16-byte GCM tag.
- Every frame except the last is exactly `frame_size` bytes, so it carries
  `frame_size - 16` bytes of plaintext. The last frame carries
  0 ..= `frame_size - 16` bytes. As in Tink, the frame size counts ciphertext,
  so frame `i` starts at byte `i * frame_size` of the stream.
- A stream always has at least one frame. An empty plaintext is encoded as a
  single final frame holding only a tag.
- A stream has at most 2^32 frames.

### Stream prefix

A writer may put a stream prefix of `P` bytes in front of frame 0. It is not
to be confused with the nonce prefix.

```
stream = prefix || frame_0 || frame_1 || ... || frame_{n-1}
```

The prefix is opaque to the format: it is written as-is, unencrypted, and the
writer and reader agree out of band on how it is encoded and how a reader
finds where it ends, for example a fixed size or a length field inside it. It
takes its `P` bytes from frame 0, which holds `frame_size - 16 - P` bytes of
data instead of `frame_size - 16`, so `P <= frame_size - 16` and frame
boundaries are where they would be without a prefix. Anyone can read the prefix without the key and
without reading frame 0. Frame 0 sets flag bit 1 and authenticates the prefix
in its AAD (see below), so decrypting the stream detects a prefix that was
changed, added, removed, or split at the wrong place. An empty prefix is the
same as no prefix.

A reader that knows the stream length `L`, prefix included, can place every
frame without reading ahead. The stream has `n = ceil(L / frame_size)` frames,
and the last one is `L - (n - 1) * frame_size` bytes. A length that leaves the last frame shorter
than 16 bytes cannot come from a writer. A length that is possible but wrong
makes authentication fail or the input end early, because the final flag is
authenticated.

## Cryptography

### Keys

A stream key is 32 bytes. The stream does not carry it. A key resolver creates
a new key together with a `key_ref`, and later turns that `key_ref` back into
the same key. The `key_ref` is opaque to the format: the caller stores it and
knows which key method produced it.

| Key method  | Key                    | `key_ref`                                   |
|-------------|------------------------|---------------------------------------------|
| Wrapped DEK | 32 bytes from a CSPRNG | the key, wrapped by a key-management system |

One key can encrypt many streams. Each stream under a key MUST have a distinct
`nonce_prefix`. The writer may draw it from a CSPRNG or choose it some other
way, such as a per-key counter.

Frame `i` is authenticated with:

```
aad_0 = associated_data || prefix    (frame 0 of a stream with a non-empty prefix)
aad_i = associated_data             (every other frame)
```

`associated_data` is optional data that the caller supplies to both the writer
and the reader. It is not stored in the stream.

`flags_i` below is one byte. Bit 0 is set on the last frame. Bit 1 is set on
frame 0 when a non-empty stream prefix precedes it. The other bits are reserved
and MUST be zero.

### Sealing

```
nonce_i = nonce_prefix || be32(i) || flags_i      (12 bytes)
frame_i = AES-256-GCM(key, nonce_i, aad_i, plaintext_i)
```

### Test vector

```
key             = 0x42 repeated 32 times
nonce_prefix    = 00010203040506
frame_size      = 4096
associated_data = "test context"
plaintext       = "abc"                  (one final frame, no stream prefix)

params          = 00001000 00010203040506
nonce_0         = 00010203040506 00000000 01
stream          = 2e3cc7 0ff0679ee2c843ffae45f5fc55989922   (ciphertext || tag)
```

## Security properties

- **Confidentiality and integrity of each frame**, from AES-256-GCM.
- **Parameter binding.** A different key or `nonce_prefix` changes the key or
  nonce of every frame, and a different `frame_size` moves the frame
  boundaries, so each makes authentication fail. The one exception is a stream
  with a single frame no longer than either frame size, which decrypts to the
  same plaintext.
- **Order and truncation.** The nonce carries the frame index and a final-frame
  flag. Reordered or dropped frames, a missing last frame, or bytes appended
  after it all cause authentication to fail.
- **Unique nonces.** Within a stream every frame index is distinct. Across
  streams under one key, two streams reuse nonces only if their prefixes are
  equal, which exposes both streams' plaintext and the GHASH key that
  authenticates every stream under the key. Prefixes chosen to be unique, such
  as a counter, never collide. For random 56-bit prefixes, with N streams the
  chance is about N²/2^57, so a key should encrypt at most 2^12 streams to keep
  it below 2^-32.

- **Data limit.** A stream holds at most 2^32 frames of at most 2^20 bytes
  each, so under 2^52 bytes (2^48 AES blocks) of plaintext. Keeping the total across all streams
  under a key within that budget keeps the confidentiality advantage at or
  below 2^-32 (σ²/2^128).

## Non-goals

- **Key commitment.** AES-GCM does not commit to its key. Someone who knows
  two keys can build frames that decrypt under both. The format assumes each
  stream has one writer and the readers it intends, and does not defend
  against a malicious writer.
- **Releasing plaintext only after the whole stream is verified.** A streaming
  reader returns each frame as soon as that frame verifies. If the reader
  later reports an error, the plaintext it already returned is authentic but
  may be incomplete. Callers MUST treat any error as a failed decryption.
