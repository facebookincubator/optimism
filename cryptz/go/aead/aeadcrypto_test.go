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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	algos "github.com/facebookincubator/optimism/cryptz/go/algos/aead"
	"github.com/facebookincubator/optimism/cryptz/go/algos/aead/aes256gcm"
	"github.com/facebookincubator/optimism/cryptz/go/common"
)

const (
	gcmNonceSize = 12
	gcmTagSize   = 16
)

func randomRawKey(t *testing.T) []byte {
	t.Helper()
	raw := make([]byte, 32)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	return raw
}

// newCrypto builds a Crypto over a single AES-256-GCM key with the given
// header.
func newCrypto(t *testing.T, header []byte, rawKey []byte) AeadCrypto {
	t.Helper()
	a := aes256gcm.New(rawKey)
	require.NotNil(t, a)

	states, err := NewAeadKeyStates([]Key{{Header: header, AEAD: a, Algo: "aes-256-gcm"}}, 0)
	require.NoError(t, err)

	c, err := NewAeadCrypto(states)
	require.NoError(t, err)
	return c
}

// newCryptoOver builds a Crypto over the given keys, encrypting with the key
// at currentKeyIndex.
func newCryptoOver(t *testing.T, keys []Key, currentKeyIndex int) AeadCrypto {
	t.Helper()
	states, err := NewAeadKeyStates(keys, currentKeyIndex)
	require.NoError(t, err)

	c, err := NewAeadCrypto(states)
	require.NoError(t, err)
	return c
}

func gcmKey(t *testing.T, header []byte, rawKey []byte) Key {
	t.Helper()
	a := aes256gcm.New(rawKey)
	require.NotNil(t, a)
	return Key{Header: header, AEAD: a, Algo: "aes-256-gcm"}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	c := newCrypto(t, []byte{0x01, 0x02}, randomRawKey(t))

	plaintext := []byte("Hello")
	aad := []byte{0xAA, 0xBB}

	ciphertext, err := c.Encrypt(plaintext, aad)
	require.NoError(t, err)

	got, err := c.Decrypt(ciphertext, aad)
	require.NoError(t, err)
	assert.Equal(t, plaintext, got)
}

func TestEncryptDecryptEmptyPlaintextAndAAD(t *testing.T) {
	c := newCrypto(t, []byte{0x01}, randomRawKey(t))

	ciphertext, err := c.Encrypt(nil, nil)
	require.NoError(t, err)

	got, err := c.Decrypt(ciphertext, nil)
	require.NoError(t, err)
	assert.Empty(t, got)
}

// The wire format is [header][nonce][ciphertext][tag].
func TestCiphertextLayout(t *testing.T) {
	header := []byte{0xCA, 0xFE}
	c := newCrypto(t, header, randomRawKey(t))

	plaintext := []byte("test")
	ciphertext, err := c.Encrypt(plaintext, nil)
	require.NoError(t, err)

	assert.True(t, bytes.HasPrefix(ciphertext, header))
	assert.Len(t, ciphertext, len(header)+gcmNonceSize+len(plaintext)+gcmTagSize)
}

// The nonce is generated per call, so encrypting the same plaintext twice must
// not produce the same ciphertext.
func TestNonceIsFreshPerCall(t *testing.T) {
	c := newCrypto(t, []byte{0x01}, randomRawKey(t))

	first, err := c.Encrypt([]byte("same plaintext"), nil)
	require.NoError(t, err)
	second, err := c.Encrypt([]byte("same plaintext"), nil)
	require.NoError(t, err)

	assert.NotEqual(t, first, second)
}

func TestDecryptWithWrongAADFails(t *testing.T) {
	c := newCrypto(t, []byte{0x01}, randomRawKey(t))

	ciphertext, err := c.Encrypt([]byte("data"), []byte{0x01})
	require.NoError(t, err)

	got, err := c.Decrypt(ciphertext, []byte{0x02})
	assert.Nil(t, got)
	assert.ErrorIs(t, err, common.ErrCrypto)
	assert.NotErrorIs(t, err, common.ErrMissingKey)
}

func TestDecryptWithNoMatchingHeaderReportsMissingKey(t *testing.T) {
	c := newCrypto(t, []byte{0x01}, randomRawKey(t))

	ciphertext, err := c.Encrypt([]byte("data"), nil)
	require.NoError(t, err)

	// Mutate the header so it no longer matches any key.
	ciphertext[0] = 0xFF

	got, err := c.Decrypt(ciphertext, nil)
	assert.Nil(t, got)
	assert.ErrorIs(t, err, common.ErrMissingKey)
}

// A ciphertext too short to hold a header, nonce and tag matches no key.
func TestDecryptTooShortReportsMissingKey(t *testing.T) {
	c := newCrypto(t, []byte{0x01}, randomRawKey(t))

	got, err := c.Decrypt([]byte{0x01, 0x02, 0x03}, nil)
	assert.Nil(t, got)
	assert.ErrorIs(t, err, common.ErrMissingKey)
}

// A key rotated out of the current position must still decrypt what it wrote.
func TestDecryptSelectsCorrectKeyByHeader(t *testing.T) {
	rawKey1, rawKey2 := randomRawKey(t), randomRawKey(t)
	header1, header2 := []byte{0x01}, []byte{0x02}

	plaintext := []byte("test")
	ciphertext, err := newCrypto(t, header1, rawKey1).Encrypt(plaintext, nil)
	require.NoError(t, err)

	// Build an AeadCrypto holding both keys, with key2 current.
	c := newCryptoOver(t, []Key{gcmKey(t, header2, rawKey2), gcmKey(t, header1, rawKey1)}, 0)

	got, err := c.Decrypt(ciphertext, nil)
	require.NoError(t, err)
	assert.Equal(t, plaintext, got)
}

// Headers are not guaranteed unique across keys, so decryption must try every
// header match until one authenticates, in either order.
func TestDecryptSucceedsWithDuplicateHeaders(t *testing.T) {
	correctKey, wrongKey := randomRawKey(t), randomRawKey(t)
	header := []byte{0x01}

	plaintext := []byte("test")
	ciphertext, err := newCrypto(t, header, correctKey).Encrypt(plaintext, nil)
	require.NoError(t, err)

	tests := []struct {
		name string
		keys []Key
	}{
		{name: "wrong key first", keys: []Key{gcmKey(t, header, wrongKey), gcmKey(t, header, correctKey)}},
		{name: "correct key first", keys: []Key{gcmKey(t, header, correctKey), gcmKey(t, header, wrongKey)}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := newCryptoOver(t, tc.keys, 0).Decrypt(ciphertext, nil)
			require.NoError(t, err)
			assert.Equal(t, plaintext, got)
		})
	}
}

func TestNewCryptoRejectsNilKeyStates(t *testing.T) {
	c, err := NewAeadCrypto(nil)
	assert.Nil(t, c)
	assert.ErrorIs(t, err, common.ErrInitialization)
	assert.ErrorIs(t, err, common.ErrCrypto)
}

// failingAEAD always fails, to drive the algorithm-level error paths.
type failingAEAD struct{}

func (failingAEAD) Encrypt(_, _, _, _, _ []byte) bool { return false }
func (failingAEAD) Decrypt(_, _, _, _, _ []byte) bool { return false }
func (failingAEAD) NonceSize() int                    { return gcmNonceSize }
func (failingAEAD) TagSize() int                      { return gcmTagSize }

func TestEncryptFailureIsReported(t *testing.T) {
	c := newCryptoOver(t, []Key{{Header: []byte{0x01}, AEAD: failingAEAD{}, Algo: "failing"}}, 0)

	got, err := c.Encrypt([]byte("Hello"), nil)
	assert.Nil(t, got)
	assert.ErrorIs(t, err, common.ErrCrypto)
	assert.NotErrorIs(t, err, common.ErrMissingKey)
}

func TestDecryptFailureIsReported(t *testing.T) {
	c := newCrypto(t, []byte{0x01}, randomRawKey(t))

	// Long enough to clear the size check, with a matching header.
	bad := make([]byte, 1+gcmNonceSize+gcmTagSize+1)
	bad[0] = 0x01

	got, err := c.Decrypt(bad, nil)
	assert.Nil(t, got)
	assert.ErrorIs(t, err, common.ErrCrypto)
	assert.NotErrorIs(t, err, common.ErrMissingKey)
}

// emptyAeadKeyStates reports no current key, which NewAeadKeyStates cannot produce but
// the AeadKeyStates interface permits.
type emptyAeadKeyStates struct{}

func (emptyAeadKeyStates) CurrentKey() *Key { return nil }
func (emptyAeadKeyStates) Keys() []Key      { return nil }

func TestEncryptWithNoCurrentKeyReportsMissingKey(t *testing.T) {
	c, err := NewAeadCrypto(emptyAeadKeyStates{})
	require.NoError(t, err)

	got, err := c.Encrypt([]byte("data"), nil)
	assert.Nil(t, got)
	assert.ErrorIs(t, err, common.ErrMissingKey)
	assert.ErrorIs(t, err, common.ErrCrypto)
}

// A single-bit change anywhere in the ciphertext body must be rejected.
func TestTamperedCiphertextIsRejected(t *testing.T) {
	header := []byte{0x01}
	c := newCrypto(t, header, randomRawKey(t))

	ciphertext, err := c.Encrypt([]byte("authenticated payload"), []byte("aad"))
	require.NoError(t, err)

	// Skip the header: mutating it makes the key unmatchable rather than
	// unauthenticated, which TestDecryptWithNoMatchingHeader covers.
	for i := len(header); i < len(ciphertext); i++ {
		tampered := bytes.Clone(ciphertext)
		tampered[i] ^= 0x01
		_, err := c.Decrypt(tampered, []byte("aad"))
		assert.ErrorIs(t, err, common.ErrCrypto, "byte %d", i)
	}
}

var _ algos.AEAD = failingAEAD{}
