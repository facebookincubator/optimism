// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

// Package aead defines the low-level Authenticated Encryption with Associated
// Data (AEAD) algorithm interface used by cryptz.
package aead

// AEAD is implemented by every cryptz AEAD algorithm.
//
// Unlike crypto/cipher.AEAD, buffers are supplied by the caller and are never
// grown or reallocated, and the authentication tag is detached rather than
// appended to the ciphertext. Implementations must be safe for concurrent use.
type AEAD interface {
	// Encrypt seals plaintext into ciphertext and writes the authentication
	// tag into tag.
	//
	// nonce, aad and plaintext are read-only. ciphertext and tag are written
	// to. Returns false on failure, true on success.
	Encrypt(nonce, aad, plaintext, ciphertext, tag []byte) bool

	// Decrypt verifies tag and opens ciphertext into plaintext.
	//
	// nonce, aad, ciphertext and tag are read-only. plaintext is written to.
	// On failure, plaintext is zeroed.
	// Returns false on failure, true on success.
	Decrypt(nonce, aad, ciphertext, tag, plaintext []byte) bool

	// NonceSize returns the required nonce length in bytes.
	NonceSize() int

	// TagSize returns the authentication tag length in bytes.
	TagSize() int
}
