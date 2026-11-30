// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

package structs

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestZeroizeClearsEveryKey(t *testing.T) {
	keyset := Keyset{
		Keys: []Key{
			{Algorithm: "aes-256-gcm", KeyBytes: []byte{1, 2, 3, 4}, Prefix: []byte{0xAA}},
			{Algorithm: "aes-128-gcm", KeyBytes: []byte{5, 6, 7, 8}, Prefix: []byte{0xBB}},
		},
		PrimaryIndex: 1,
	}

	keyset.Zeroize()

	for i, key := range keyset.Keys {
		assert.Equal(t, make([]byte, 4), key.KeyBytes, "keys[%d]", i)
	}
}

// Zeroize clears through the slice header, so a caller holding the original
// key material sees it cleared too.
func TestZeroizeClearsAliasedKeyMaterial(t *testing.T) {
	keyBytes := []byte{1, 2, 3, 4}
	keyset := Keyset{Keys: []Key{{Algorithm: "aes-256-gcm", KeyBytes: keyBytes}}}

	keyset.Zeroize()

	assert.Equal(t, make([]byte, 4), keyBytes)
}

func TestZeroizeLeavesKeysetShapeIntact(t *testing.T) {
	keyset := Keyset{
		Keys: []Key{
			{Algorithm: "aes-256-gcm", KeyBytes: []byte{1, 2, 3, 4}, Prefix: []byte{0xAA, 0xBB}},
		},
		PrimaryIndex: 0,
	}

	keyset.Zeroize()

	require.Len(t, keyset.Keys, 1)
	assert.Equal(t, "aes-256-gcm", keyset.Keys[0].Algorithm)
	assert.Equal(t, []byte{0xAA, 0xBB}, keyset.Keys[0].Prefix)
	assert.Len(t, keyset.Keys[0].KeyBytes, 4)
}

func TestZeroizeIsIdempotent(t *testing.T) {
	keyset := Keyset{Keys: []Key{{Algorithm: "aes-256-gcm", KeyBytes: []byte{1, 2, 3, 4}}}}

	keyset.Zeroize()
	keyset.Zeroize()

	assert.Equal(t, make([]byte, 4), keyset.Keys[0].KeyBytes)
}

func TestZeroizeOnEmptyKeyset(t *testing.T) {
	keyset := Keyset{}

	assert.NotPanics(t, keyset.Zeroize)
}

func TestZeroizeToleratesNilKeyBytes(t *testing.T) {
	keyset := Keyset{Keys: []Key{{Algorithm: "aes-256-gcm"}}}

	assert.NotPanics(t, keyset.Zeroize)
}
