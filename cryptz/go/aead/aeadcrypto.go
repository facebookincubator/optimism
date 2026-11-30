// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

package cryptz

import (
	"bytes"
	"crypto/rand"
	"fmt"

	"github.com/facebookincubator/optimism/cryptz/go/common"
)

// AeadCrypto is the high-level AEAD API.
//
// Unlike the algorithm primitives in github.com/facebookincubator/optimism/cryptz/go/algos/aead, AeadCrypto
// generates the nonce itself and returns a self-contained ciphertext:
//
//	[header][nonce][ciphertext][tag]
type AeadCrypto interface {
	// Encrypt seals plaintext under the current key, authenticating aad.
	Encrypt(plaintext, aad []byte) ([]byte, error)

	// Decrypt opens a ciphertext produced by Encrypt, authenticating aad.
	Decrypt(ciphertext, aad []byte) ([]byte, error)
}

type aeadCrypto struct {
	keys AeadKeyStates
}

// NewAeadCrypto returns an AeadCrypto backed by keys.
//
// It returns an error wrapping common.ErrInitialization if keys is nil.
func NewAeadCrypto(keys AeadKeyStates) (AeadCrypto, error) {
	if keys == nil {
		return nil, fmt.Errorf("%w: AeadKeyStates must not be nil", common.ErrInitialization)
	}
	return &aeadCrypto{keys: keys}, nil
}

func (c *aeadCrypto) Encrypt(plaintext, aad []byte) ([]byte, error) {
	key := c.keys.CurrentKey()
	if key == nil {
		return nil, fmt.Errorf("%w: no current key available for encryption", common.ErrMissingKey)
	}

	nonceSize := key.AEAD.NonceSize()
	tagSize := key.AEAD.TagSize()

	out := make([]byte, len(key.Header)+nonceSize+len(plaintext)+tagSize)
	copy(out, key.Header)

	nonce := out[len(key.Header) : len(key.Header)+nonceSize]
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("%w: generating nonce: %w", common.ErrCrypto, err)
	}

	ciphertext := out[len(key.Header)+nonceSize : len(out)-tagSize]
	tag := out[len(out)-tagSize:]
	if !key.AEAD.Encrypt(nonce, aad, plaintext, ciphertext, tag) {
		return nil, fmt.Errorf("%w: encryption failed", common.ErrCrypto)
	}
	return out, nil
}

func (c *aeadCrypto) Decrypt(ciphertext, aad []byte) ([]byte, error) {
	// Headers are not guaranteed to be unique across keys, and a key that
	// matches by header may still fail to authenticate, so every matching key
	// is tried before giving up.
	matched := false

	for _, key := range c.keys.Keys() {
		nonceSize := key.AEAD.NonceSize()
		tagSize := key.AEAD.TagSize()
		if len(ciphertext) < len(key.Header)+nonceSize+tagSize {
			continue
		}
		if !bytes.HasPrefix(ciphertext, key.Header) {
			continue
		}
		matched = true

		nonce := ciphertext[len(key.Header) : len(key.Header)+nonceSize]
		raw := ciphertext[len(key.Header)+nonceSize : len(ciphertext)-tagSize]
		tag := ciphertext[len(ciphertext)-tagSize:]

		plaintext := make([]byte, len(raw))
		if key.AEAD.Decrypt(nonce, aad, raw, tag, plaintext) {
			return plaintext, nil
		}
	}

	if !matched {
		return nil, fmt.Errorf("%w: no matching key found", common.ErrMissingKey)
	}
	return nil, fmt.Errorf("%w: decryption failed", common.ErrCrypto)
}
