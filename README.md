# Optimism

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE-MIT)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE-APACHE)

## Introduction
Optimism is a collection of encryption and authentication libraries for multiple algorithms and languages. See each component's README for its supported APIs and platform requirements.

## Project Layout
We use a monorepo style, where each top-level directory contains a standalone library. A TL;DR breakdown of what's included:
- `haberdashery`: a git submodule pointing to our [high-performance cryptographic algorithm implementations](https://github.com/facebookincubator/haberdashery/)
- `osslpp`: managed C++ wrappers around OpenSSL
- [cryptz](cryptz/README.md): a multi-language collection of primitives for encryption, authentication, and key derivation
- `quilt`: a Rust API for streaming encryption (`framecrypt`)
- [Axis Lab](axislab/README.md): experimental cryptography, not for production

## License
This repo is dual-licensed under either the MIT License or the Apache
License, Version 2.0, as found in the LICENSE-MIT and LICENSE-APACHE files.
You may select, at your option, one of the above-listed licenses.
