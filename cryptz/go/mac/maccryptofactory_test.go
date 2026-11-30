// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

package cryptz

import (
	"errors"
	"testing"

	"github.com/facebookincubator/optimism/cryptz/go/common"
	"github.com/facebookincubator/optimism/cryptz/go/structs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testKeyset(algorithm string, keyByte byte) *structs.Keyset {
	return &structs.Keyset{
		Keys: []structs.Key{{
			Algorithm: algorithm,
			KeyBytes:  bytesOf(keyByte, 32),
			Prefix:    []byte{0xa7, 1, keyByte},
		}},
		PrimaryIndex: 0,
	}
}

func bytesOf(value byte, size int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = value
	}
	return out
}

func TestMacCryptoFactorySupportsManagedAlgorithms(t *testing.T) {
	for _, algorithm := range []string{AlgoHmacSha256} {
		t.Run(algorithm, func(t *testing.T) {
			crypto, err := NewMacCryptoFactory().Make(testKeyset(algorithm, 1))
			require.NoError(t, err)
			message := []byte("message")
			tag, err := crypto.Mac(message)
			require.NoError(t, err)
			assert.True(t, crypto.IsValidMac(message, tag))
		})
	}
}

func TestMacCryptoFactoryKeysDoNotCrossVerify(t *testing.T) {
	a, err := NewMacCryptoFactory().Make(testKeyset(AlgoHmacSha256, 1))
	require.NoError(t, err)
	b, err := NewMacCryptoFactory().Make(testKeyset(AlgoHmacSha256, 2))
	require.NoError(t, err)
	message := []byte("message")
	tag, err := a.Mac(message)
	require.NoError(t, err)
	// Keep the same header so this exercises the primitive rather than routing.
	tag[2] = 2
	assert.False(t, b.IsValidMac(message, tag))
}

func TestMacCryptoFactoryRejectsInvalidKeyset(t *testing.T) {
	tests := []struct {
		name   string
		keyset *structs.Keyset
	}{
		{"nil", nil},
		{"empty", &structs.Keyset{}},
		{"unsupported", testKeyset("unsupported-algo", 1)},
		{"wrong key size", &structs.Keyset{Keys: []structs.Key{{Algorithm: AlgoHmacSha256, KeyBytes: make([]byte, 16)}}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewMacCryptoFactory().Make(test.keyset)
			require.Error(t, err)
			assert.True(t, errors.Is(err, common.ErrCrypto))
		})
	}
}
