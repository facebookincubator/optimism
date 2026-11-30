// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

package cryptz

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/facebookincubator/optimism/cryptz/go/common"
	"github.com/facebookincubator/optimism/cryptz/go/structs"
)

// testPrefix is an arbitrary three-byte key prefix used by these tests.
var testPrefix = []byte{0xa7, 0x01, 0x01}

// testKeyBytes builds deterministic key material of the given size.
func testKeyBytes(seed byte, size int) []byte {
	key := make([]byte, size)
	for i := range key {
		key[i] = seed + byte(i)
	}
	return key
}

func testKeyset(keyBytes []byte, algorithm string) *structs.Keyset {
	return &structs.Keyset{
		Keys: []structs.Key{{
			Algorithm: algorithm,
			KeyBytes:  keyBytes,
			Prefix:    testPrefix,
		}},
		PrimaryIndex: 0,
	}
}

func TestMakeEncryptDecryptRoundTrip(t *testing.T) {
	crypto, err := NewAeadCryptoFactory().Make(testKeyset(testKeyBytes(0x20, 32), AlgoAes256Gcm))
	require.NoError(t, err)

	plaintext := []byte("hello world")
	aad := []byte("associated data")

	ciphertext, err := crypto.Encrypt(plaintext, aad)
	require.NoError(t, err)

	got, err := crypto.Decrypt(ciphertext, aad)
	require.NoError(t, err)
	assert.Equal(t, plaintext, got)
}

// Two keysets with distinct key material share a prefix, so the header matches
// but authentication must fail across them.
func TestMakeDistinctKeysetsDoNotCrossDecrypt(t *testing.T) {
	factory := NewAeadCryptoFactory()

	cryptoA, err := factory.Make(testKeyset(testKeyBytes(0x10, 32), AlgoAes256Gcm))
	require.NoError(t, err)
	cryptoB, err := factory.Make(testKeyset(testKeyBytes(0x20, 32), AlgoAes256Gcm))
	require.NoError(t, err)

	ciphertext, err := cryptoA.Encrypt([]byte("test data"), nil)
	require.NoError(t, err)

	got, err := cryptoB.Decrypt(ciphertext, nil)
	assert.Nil(t, got)
	assert.ErrorIs(t, err, common.ErrCrypto)
}

func TestMakeSupportsEveryAlgorithm(t *testing.T) {
	tests := []struct {
		algorithm string
		keySize   int
	}{
		{algorithm: AlgoAes256Gcm, keySize: 32},
	}

	for _, tc := range tests {
		t.Run(tc.algorithm, func(t *testing.T) {
			crypto, err := NewAeadCryptoFactory().Make(testKeyset(testKeyBytes(0x50, tc.keySize), tc.algorithm))
			require.NoError(t, err)
			require.NotNil(t, crypto)

			// Round trip so the key material is actually exercised, not just
			// the construction path.
			plaintext := []byte("payload")
			ciphertext, err := crypto.Encrypt(plaintext, nil)
			require.NoError(t, err)
			got, err := crypto.Decrypt(ciphertext, nil)
			require.NoError(t, err)
			assert.Equal(t, plaintext, got)
		})
	}
}

func TestMakeRejectsBadKeyset(t *testing.T) {
	tests := []struct {
		name   string
		keyset *structs.Keyset
		target error
	}{
		{
			name:   "unsupported algorithm",
			keyset: testKeyset(testKeyBytes(0x01, 32), "unsupported-algo"),
			target: common.ErrCrypto,
		},
		{
			name:   "key too short for the algorithm",
			keyset: testKeyset(testKeyBytes(0x60, 16), AlgoAes256Gcm),
			target: common.ErrCrypto,
		},
		{
			name:   "empty algorithm",
			keyset: testKeyset(testKeyBytes(0x01, 32), ""),
			target: common.ErrCrypto,
		},
		{
			name:   "nil keyset",
			keyset: nil,
			target: common.ErrCrypto,
		},
		{
			name:   "no keys",
			keyset: &structs.Keyset{},
			target: common.ErrInitialization,
		},
		{
			name: "primary index past the end",
			keyset: &structs.Keyset{
				Keys:         []structs.Key{{Algorithm: AlgoAes256Gcm, KeyBytes: testKeyBytes(0x01, 32), Prefix: testPrefix}},
				PrimaryIndex: 1,
			},
			target: common.ErrInitialization,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			crypto, err := NewAeadCryptoFactory().Make(tc.keyset)
			assert.Nil(t, crypto)
			assert.ErrorIs(t, err, tc.target)
			assert.ErrorIs(t, err, common.ErrCrypto)
		})
	}
}

// A rejected second key must fail the whole keyset, not be silently skipped.
func TestMakeRejectsKeysetWithOneBadKey(t *testing.T) {
	keyset := &structs.Keyset{
		Keys: []structs.Key{
			{Algorithm: AlgoAes256Gcm, KeyBytes: testKeyBytes(0x01, 32), Prefix: []byte{0xa7, 0x01, 0x02}},
			{Algorithm: "unsupported-algo", KeyBytes: testKeyBytes(0x02, 32), Prefix: testPrefix},
		},
		PrimaryIndex: 0,
	}

	crypto, err := NewAeadCryptoFactory().Make(keyset)
	assert.Nil(t, crypto)
	assert.ErrorIs(t, err, common.ErrCrypto)
	assert.Contains(t, err.Error(), "keys[1]")
}

// A keyset whose primary key has rotated must still decrypt ciphertexts
// written under the older key.
func TestMakeRetainsNonPrimaryKeysForDecryption(t *testing.T) {
	oldKey := structs.Key{Algorithm: AlgoAes256Gcm, KeyBytes: testKeyBytes(0x10, 32), Prefix: []byte{0xa7, 0x01, 0x01}}
	newKey := structs.Key{Algorithm: AlgoAes256Gcm, KeyBytes: testKeyBytes(0x20, 32), Prefix: []byte{0xa7, 0x01, 0x02}}

	factory := NewAeadCryptoFactory()

	beforeRotation, err := factory.Make(&structs.Keyset{Keys: []structs.Key{oldKey}, PrimaryIndex: 0})
	require.NoError(t, err)

	plaintext := []byte("written before the rotation")
	ciphertext, err := beforeRotation.Encrypt(plaintext, nil)
	require.NoError(t, err)

	afterRotation, err := factory.Make(&structs.Keyset{Keys: []structs.Key{oldKey, newKey}, PrimaryIndex: 1})
	require.NoError(t, err)

	got, err := afterRotation.Decrypt(ciphertext, nil)
	require.NoError(t, err)
	assert.Equal(t, plaintext, got)
}

// Ciphertexts carry the keyset's prefix as their header.
func TestCiphertextCarriesKeysetPrefix(t *testing.T) {
	crypto, err := NewAeadCryptoFactory().Make(testKeyset(testKeyBytes(0x20, 32), AlgoAes256Gcm))
	require.NoError(t, err)

	ciphertext, err := crypto.Encrypt([]byte("payload"), nil)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(ciphertext), len(testPrefix))
	assert.Equal(t, testPrefix, ciphertext[:len(testPrefix)])
}
