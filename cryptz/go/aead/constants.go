// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

package cryptz

// Algorithm names recognized by AeadCryptoFactory when building an AeadCrypto from a
// keyset. These are the wire identifiers stored alongside key material, so the
// strings are fixed.
const (
	AlgoAes256Gcm = "aes-256-gcm"
)
