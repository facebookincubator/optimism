// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

// Package aes256gcm implements the cryptz AEAD interface for AES-256-GCM
// (NIST SP 800-38D) on top of the Go standard library.
package aes256gcm

import (
	"crypto/aes"
	"crypto/cipher"

	"github.com/facebookincubator/optimism/cryptz/go/algos/aead"
)

const (
	keySize   = 32
	nonceSize = 12
	tagSize   = 16
)

type aes256Gcm struct {
	gcm cipher.AEAD
}

// New returns an AES-256-GCM AEAD keyed with key, or nil if key is not exactly
// 32 bytes or the cipher cannot be initialized.
//
// The returned AEAD is safe for concurrent use.
func New(key []byte) aead.AEAD {
	if len(key) != keySize {
		return nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil
	}
	return &aes256Gcm{gcm: gcm}
}

func (a *aes256Gcm) Encrypt(nonce, aad, plaintext, ciphertext, tag []byte) bool {
	if len(nonce) != nonceSize || len(tag) != tagSize || len(ciphertext) < len(plaintext) {
		return false
	}
	// crypto/cipher appends the tag to the ciphertext; the cryptz contract
	// keeps them in separate caller-owned buffers, so split the result.
	sealed := a.gcm.Seal(nil, nonce, plaintext, aad)
	copy(ciphertext, sealed[:len(plaintext)])
	copy(tag, sealed[len(plaintext):])
	return true
}

func (a *aes256Gcm) Decrypt(nonce, aad, ciphertext, tag, plaintext []byte) bool {
	if len(nonce) != nonceSize || len(tag) != tagSize || len(plaintext) < len(ciphertext) {
		clear(plaintext)
		return false
	}
	// Reassemble the ciphertext||tag layout crypto/cipher expects, then open
	// in place: Open tolerates a dst that starts at the same address as src.
	// Opening in place leaves a second copy of the plaintext in sealed, so
	// sealed is cleared before returning either way.
	sealed := make([]byte, 0, len(ciphertext)+tagSize)
	sealed = append(sealed, ciphertext...)
	sealed = append(sealed, tag...)
	opened, err := a.gcm.Open(sealed[:0], nonce, sealed, aad)
	if err != nil {
		clear(sealed)
		clear(plaintext)
		return false
	}
	copy(plaintext, opened)
	clear(sealed)
	return true
}

func (a *aes256Gcm) NonceSize() int {
	return nonceSize
}

func (a *aes256Gcm) TagSize() int {
	return tagSize
}
