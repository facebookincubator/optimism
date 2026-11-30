# framecrypt benchmarks

Throughput of [framecrypt](../framecrypt)'s streaming `Writer` and `Reader`.

## Setup

| | |
|---|---|
| Construction | AES-256-GCM under the stream key, 7-byte nonce prefix per stream |
| API used | `Writer` / `Reader` with a `StreamKey` |
| Frame size | `FrameSize` 4096 and 1048576 |
| AES-GCM implementation | RustCrypto `aes-gcm` 0.11.1 (Rust) |

Each timed iteration creates a writer or reader, encrypts or decrypts the whole
stream, and finishes it. Keys are created once, outside the timing. Encryption
writes to `io::sink()`; decryption reads from memory and copies to
`io::sink()`. Before timing, the bench checks that a 3 MiB stream round-trips.

## Results

Median throughput in MiB/s of plaintext. Higher is better.

| Frame | Stream | Encrypt | Decrypt |
|---|---|---:|---:|
| 4 KiB | 1 KiB | 838 | 922 |
| 4 KiB | 64 KiB | 986 | 994 |
| 4 KiB | 1 MiB | 1,013 | 987 |
| 4 KiB | 16 MiB | 965 | 983 |
| 1 MiB | 1 KiB | 833 | 954 |
| 1 MiB | 64 KiB | 2,129 | 2,175 |
| 1 MiB | 1 MiB | 2,127 | 2,031 |
| 1 MiB | 16 MiB | 1,930 | 1,917 |

## Reading the results

- **Large streams** are mostly about the AES-GCM implementation. framecrypt
  used `aws-lc-rs` until 2026-10-13, which measured 9,000–13,500 MiB/s on
  large streams on this machine. It was replaced with RustCrypto `aes-gcm` to
  avoid a C dependency. Earlier, with `aes-gcm` 0.10, framecrypt ran at about
  900 MiB/s regardless of frame size.
- **Copies.** A write that spans more than one frame is sealed straight from
  the caller's slice into the frame buffer, so encrypting a large stream does
  not copy the plaintext. A read whose buffer holds a whole frame is decrypted
  straight into that buffer. `io::copy` reads 8 KiB at a time, so in this bench
  4 KiB frames decrypt that way but 1 MiB frames are still decrypted into the
  frame buffer and copied out. Decryption also copies the ciphertext from its
  in-memory source into the frame buffer, which with a file or socket is the
  read itself.
- **Small streams** show per-stream setup: creating the writer or reader and
  generating a random nonce prefix.
- **4 KiB frames** are slower than 1 MiB frames because each frame is a
  separate AES-GCM call with its own setup and tag. The size of the gap was
  not profiled.

## Caveats

- The machine was shared, with a load average around 15 on 96 cores.
  Differences under about 5% are within noise.

## Environment

| | |
|---|---|
| Date | 2026-10-13 |
| CPU | AMD EPYC Genoa, 96 cores, with AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ, AVX2, AVX-512 |
| Memory | 235 GiB |
| OS | Linux 6.16 |
| Rust | 1.92.0, default release profile, no `target-cpu` |
| Crates | aes-gcm 0.11.1, criterion 0.8.2 |
| Criterion settings | 20 samples, 1 s warm-up, 3 s measurement |

## Running

From `quilt/rust`:

```
cargo bench -p framecrypt-bench
```

The full run takes about 1.5 minutes. Criterion writes HTML reports with plots
to `quilt/rust/target/criterion/report/index.html`. To run a subset, pass a
filter, for example `cargo bench -p framecrypt-bench -- 'encrypt/1MB'`.
