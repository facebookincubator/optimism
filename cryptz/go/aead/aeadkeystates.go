// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

// Package cryptz (github.com/facebookincubator/optimism/cryptz/go/aead) provides the high-level cryptz
// AEAD API.
//
// Where the algorithms in github.com/facebookincubator/optimism/cryptz/go/algos/aead expose raw AEAD
// primitives with caller-managed nonces, this package generates nonces itself
// and produces self-contained ciphertexts of the form
//
//	[header][nonce][ciphertext][tag]
//
// It also manages a set of keys, so ciphertexts written under a key that has
// since been rotated out of the primary position can still be decrypted.
package cryptz

import (
	"fmt"
	"slices"

	algos "github.com/facebookincubator/optimism/cryptz/go/algos/aead"
	"github.com/facebookincubator/optimism/cryptz/go/common"
)

// Key pairs an AEAD algorithm instance with the ciphertext header that
// identifies it and the name of the algorithm.
type Key struct {
	// Header is the byte prefix written at the front of every ciphertext
	// produced with this key, and matched against on decryption. Headers are
	// not required to be unique across keys.
	Header []byte

	// AEAD is the keyed algorithm instance.
	AEAD algos.AEAD

	// Algo names the algorithm, for example "aes-256-gcm".
	Algo string
}

// AeadKeyStates is a set of AEAD keys and their associated ciphertext headers.
//
// The current key is used for encryption. All keys are retained so that
// ciphertexts encrypted under other keys in the set can still be decrypted.
type AeadKeyStates interface {
	// CurrentKey returns the key to encrypt with, or nil if none is
	// available.
	CurrentKey() *Key

	// Keys returns every key in the set. The returned slice and the keys in
	// it must not be modified.
	Keys() []Key
}

type aeadKeyStates struct {
	keys            []Key
	currentKeyIndex int
}

// NewAeadKeyStates returns an AeadKeyStates over keys, encrypting with the key at
// currentKeyIndex.
//
// It returns an error wrapping common.ErrInitialization if currentKeyIndex is
// out of range, which also rejects an empty key set, or if any key is missing
// its algorithm instance.
func NewAeadKeyStates(keys []Key, currentKeyIndex int) (AeadKeyStates, error) {
	if currentKeyIndex < 0 || currentKeyIndex >= len(keys) {
		return nil, fmt.Errorf(
			"%w: currentKeyIndex out of range: %d not in [0, %d)",
			common.ErrInitialization, currentKeyIndex, len(keys),
		)
	}
	for i, key := range keys {
		if key.AEAD == nil {
			return nil, fmt.Errorf("%w: keys[%d] has no AEAD", common.ErrInitialization, i)
		}
	}
	return &aeadKeyStates{keys: slices.Clone(keys), currentKeyIndex: currentKeyIndex}, nil
}

func (k *aeadKeyStates) CurrentKey() *Key {
	if k.currentKeyIndex >= len(k.keys) {
		return nil
	}
	return &k.keys[k.currentKeyIndex]
}

func (k *aeadKeyStates) Keys() []Key {
	return k.keys
}
