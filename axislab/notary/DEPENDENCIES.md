# Public dependencies

The experiment is MIT OR Apache-2.0. Each dependency retains its own notices.
These SPDX declarations come from the resolved public package metadata:

| Direct crate | Exact version | Declared license |
| --- | --- | --- |
| base64 | 0.23.1 | MIT OR Apache-2.0 |
| bon | 3.10.3 | MIT OR Apache-2.0 |
| curve25519-dalek | 5.1.0 | BSD-3-Clause |
| ed25519-dalek | 3.0.0 | BSD-3-Clause |
| rand | 0.9.4 | MIT OR Apache-2.0 |
| serde | 1.0.229 | MIT OR Apache-2.0 |
| serde_json | 1.0.154 | MIT OR Apache-2.0 |
| serde_with | 3.25.0 | MIT OR Apache-2.0 |
| thiserror | 2.0.21 | MIT OR Apache-2.0 |

The complete public registry resolution and source checksums are in
`rust/Cargo.lock`. Use `--locked`. The curve backend is pinned to the fixed
release for [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html);
valid v1 signing/encoding behavior is checked against deterministic fixtures.

The Ed25519 `zeroize` feature is enabled for backend signing-key instances; the
serializable API key buffers do not provide a complete zeroization guarantee.
The verifier independently checks canonical signature scalars so a permissive
backend feature cannot weaken that check. The optional backend feature test
exercises that property; it is not enabled by default.

Build requirements: Rust/Cargo 1.88 or newer, with crates.io access for a cold
build. No service clients, private registries, custom launchers, or platform-only
libraries are required. Some optional cross-platform packages appear in the
Cargo lockfile even when they are not active on the selected build target.
