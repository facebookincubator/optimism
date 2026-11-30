// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

package aes128gcm

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/facebookincubator/optimism/cryptz/go/algos/aead"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func randomKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, keySize)
	_, err := rand.Read(key)
	require.NoError(t, err)
	return key
}

// seal encrypts pt with a and returns the ciphertext and detached tag.
func seal(t *testing.T, a aead.AEAD, nonce, aad, pt []byte) (ct, tag []byte) {
	t.Helper()
	ct = make([]byte, len(pt))
	tag = make([]byte, a.TagSize())
	require.True(t, a.Encrypt(nonce, aad, pt, ct, tag))
	return ct, tag
}

// open decrypts ct with a and reports whether authentication succeeded.
func open(a aead.AEAD, nonce, aad, ct, tag []byte) (pt []byte, ok bool) {
	pt = make([]byte, len(ct))
	return pt, a.Decrypt(nonce, aad, ct, tag, pt)
}

func TestNewRejectsWrongKeySize(t *testing.T) {
	for _, size := range []int{0, 15, 17, 24, 32} {
		assert.Nil(t, New(make([]byte, size)), "key size %d", size)
	}
}

func TestNewAcceptsCorrectKeySize(t *testing.T) {
	require.NotNil(t, New(randomKey(t)))
}

func TestNonceAndTagSize(t *testing.T) {
	a := New(randomKey(t))
	require.NotNil(t, a)
	assert.Equal(t, 12, a.NonceSize())
	assert.Equal(t, 16, a.TagSize())
}

func TestRoundTrip(t *testing.T) {
	a := New(randomKey(t))
	require.NotNil(t, a)

	nonce := make([]byte, a.NonceSize())
	pt := []byte("the quick brown fox jumps over the lazy dog")

	ct, tag := seal(t, a, nonce, nil, pt)
	got, ok := open(a, nonce, nil, ct, tag)
	require.True(t, ok)
	assert.Equal(t, pt, got)
}

// NIST SP 800-38D test cases 1 through 4 for 128-bit keys.
func TestNISTVectors(t *testing.T) {
	tests := []struct {
		name       string
		key        string
		nonce      string
		aad        string
		plaintext  string
		ciphertext string
		tag        string
	}{
		{
			name:  "case 1, empty plaintext and aad",
			key:   "00000000000000000000000000000000",
			nonce: "000000000000000000000000",
			tag:   "58e2fccefa7e3061367f1d57a4e7455a",
		},
		{
			name:       "case 2, single zero block",
			key:        "00000000000000000000000000000000",
			nonce:      "000000000000000000000000",
			plaintext:  "00000000000000000000000000000000",
			ciphertext: "0388dace60b6a392f328c2b971b2fe78",
			tag:        "ab6e47d42cec13bdf53a67b21257bddf",
		},
		{
			name:  "case 3, no aad",
			key:   "feffe9928665731c6d6a8f9467308308",
			nonce: "cafebabefacedbaddecaf888",
			plaintext: "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" +
				"1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
			ciphertext: "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e" +
				"21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
			tag: "4d5c2af327cd64a62cf35abd2ba6fab4",
		},
		{
			name:  "case 4, with aad",
			key:   "feffe9928665731c6d6a8f9467308308",
			nonce: "cafebabefacedbaddecaf888",
			aad:   "feedfacedeadbeeffeedfacedeadbeefabaddad2",
			plaintext: "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" +
				"1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
			ciphertext: "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e" +
				"21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
			tag: "5bc94fbc3221a5db94fae95ae7121a47",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := New(mustHex(t, tc.key))
			require.NotNil(t, a)

			nonce := mustHex(t, tc.nonce)
			aadBytes := mustHex(t, tc.aad)
			pt := mustHex(t, tc.plaintext)

			ct, tag := seal(t, a, nonce, aadBytes, pt)
			assert.Equal(t, tc.ciphertext, hex.EncodeToString(ct))
			assert.Equal(t, tc.tag, hex.EncodeToString(tag))

			got, ok := open(a, nonce, aadBytes, ct, tag)
			require.True(t, ok)
			assert.Equal(t, pt, got)
		})
	}
}

// flipEach calls fn once per bit position in a copy of b with that bit flipped.
func flipEach(b []byte, fn func(flipped []byte)) {
	for i := range b {
		for bit := range 8 {
			flipped := bytes.Clone(b)
			flipped[i] ^= 1 << bit
			fn(flipped)
		}
	}
}

func TestSingleBitFlipFailsToDecrypt(t *testing.T) {
	key := randomKey(t)
	a := New(key)
	require.NotNil(t, a)

	nonce := mustHex(t, "cafebabefacedbaddecaf888")
	aadBytes := []byte("associated data")
	pt := []byte("authenticated payload")
	ct, tag := seal(t, a, nonce, aadBytes, pt)

	t.Run("key", func(t *testing.T) {
		flipEach(key, func(flipped []byte) {
			other := New(flipped)
			require.NotNil(t, other)
			_, ok := open(other, nonce, aadBytes, ct, tag)
			assert.False(t, ok)
		})
	})

	t.Run("nonce", func(t *testing.T) {
		flipEach(nonce, func(flipped []byte) {
			_, ok := open(a, flipped, aadBytes, ct, tag)
			assert.False(t, ok)
		})
	})

	t.Run("ciphertext", func(t *testing.T) {
		flipEach(ct, func(flipped []byte) {
			_, ok := open(a, nonce, aadBytes, flipped, tag)
			assert.False(t, ok)
		})
	})

	t.Run("tag", func(t *testing.T) {
		flipEach(tag, func(flipped []byte) {
			_, ok := open(a, nonce, aadBytes, ct, flipped)
			assert.False(t, ok)
		})
	})

	t.Run("aad", func(t *testing.T) {
		flipEach(aadBytes, func(flipped []byte) {
			_, ok := open(a, nonce, flipped, ct, tag)
			assert.False(t, ok)
		})
	})
}

func TestEmptyPlaintextWithAAD(t *testing.T) {
	a := New(randomKey(t))
	require.NotNil(t, a)

	nonce := make([]byte, a.NonceSize())
	aadBytes := []byte("authenticated but not encrypted")

	ct, tag := seal(t, a, nonce, aadBytes, nil)
	assert.Empty(t, ct)
	assert.Len(t, tag, 16)

	_, ok := open(a, nonce, aadBytes, ct, tag)
	assert.True(t, ok)

	tampered := bytes.Clone(aadBytes)
	tampered[0] ^= 0x01
	_, ok = open(a, nonce, tampered, ct, tag)
	assert.False(t, ok)
}

func TestEmptyPlaintextAndAAD(t *testing.T) {
	a := New(randomKey(t))
	require.NotNil(t, a)

	nonce := make([]byte, a.NonceSize())

	ct, tag := seal(t, a, nonce, nil, nil)
	assert.Empty(t, ct)
	assert.Len(t, tag, 16)

	_, ok := open(a, nonce, nil, ct, tag)
	assert.True(t, ok)
}

func TestLargePlaintext(t *testing.T) {
	a := New(randomKey(t))
	require.NotNil(t, a)

	nonce := make([]byte, a.NonceSize())
	pt := make([]byte, 1<<20)
	_, err := rand.Read(pt)
	require.NoError(t, err)

	ct, tag := seal(t, a, nonce, nil, pt)
	got, ok := open(a, nonce, nil, ct, tag)
	require.True(t, ok)
	assert.Equal(t, pt, got)
}

func TestWrongBufferSizesRejected(t *testing.T) {
	a := New(randomKey(t))
	require.NotNil(t, a)

	nonce := make([]byte, a.NonceSize())
	pt := []byte("payload")
	ct, tag := seal(t, a, nonce, nil, pt)

	t.Run("encrypt with short nonce", func(t *testing.T) {
		assert.False(t, a.Encrypt(nonce[:11], nil, pt, make([]byte, len(pt)), make([]byte, tagSize)))
	})
	t.Run("encrypt with long nonce", func(t *testing.T) {
		assert.False(t, a.Encrypt(make([]byte, 13), nil, pt, make([]byte, len(pt)), make([]byte, tagSize)))
	})
	t.Run("encrypt with wrong tag size", func(t *testing.T) {
		assert.False(t, a.Encrypt(nonce, nil, pt, make([]byte, len(pt)), make([]byte, 15)))
	})
	t.Run("encrypt with short ciphertext buffer", func(t *testing.T) {
		assert.False(t, a.Encrypt(nonce, nil, pt, make([]byte, len(pt)-1), make([]byte, tagSize)))
	})
	t.Run("decrypt with wrong nonce size", func(t *testing.T) {
		assert.False(t, a.Decrypt(nonce[:11], nil, ct, tag, make([]byte, len(ct))))
	})
	t.Run("decrypt with wrong tag size", func(t *testing.T) {
		assert.False(t, a.Decrypt(nonce, nil, ct, tag[:15], make([]byte, len(ct))))
	})
	t.Run("decrypt with short plaintext buffer", func(t *testing.T) {
		assert.False(t, a.Decrypt(nonce, nil, ct, tag, make([]byte, len(ct)-1)))
	})
}

func TestPlaintextZeroedOnAuthFailure(t *testing.T) {
	a := New(randomKey(t))
	require.NotNil(t, a)

	nonce := make([]byte, a.NonceSize())
	pt := []byte("secret payload")
	ct, tag := seal(t, a, nonce, nil, pt)

	tag[0] ^= 0x01
	out := bytes.Repeat([]byte{0xAA}, len(ct))
	require.False(t, a.Decrypt(nonce, nil, ct, tag, out))
	assert.Equal(t, make([]byte, len(ct)), out)
}

// The AEAD contract zeroes plaintext on failure, which covers input validation
// and not just authentication failures.
func TestPlaintextZeroedOnInvalidInput(t *testing.T) {
	a := New(randomKey(t))
	require.NotNil(t, a)

	nonce := make([]byte, a.NonceSize())
	ct, tag := seal(t, a, nonce, nil, []byte("secret payload"))

	tests := []struct {
		name       string
		nonce, tag []byte
		outLen     int
	}{
		{name: "wrong nonce size", nonce: nonce[:len(nonce)-1], tag: tag, outLen: len(ct)},
		{name: "wrong tag size", nonce: nonce, tag: tag[:len(tag)-1], outLen: len(ct)},
		{name: "short plaintext buffer", nonce: nonce, tag: tag, outLen: len(ct) - 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := bytes.Repeat([]byte{0xAA}, tc.outLen)
			require.False(t, a.Decrypt(tc.nonce, nil, ct, tc.tag, out))
			assert.Equal(t, make([]byte, tc.outLen), out)
		})
	}
}

func TestDeterministicOutput(t *testing.T) {
	a := New(randomKey(t))
	require.NotNil(t, a)

	nonce := make([]byte, a.NonceSize())
	aadBytes := []byte("aad")
	pt := []byte("payload")

	ct1, tag1 := seal(t, a, nonce, aadBytes, pt)
	ct2, tag2 := seal(t, a, nonce, aadBytes, pt)
	assert.Equal(t, ct1, ct2)
	assert.Equal(t, tag1, tag2)
}

func TestDifferentNoncesProduceDifferentCiphertexts(t *testing.T) {
	a := New(randomKey(t))
	require.NotNil(t, a)

	pt := []byte("payload")
	nonce2 := make([]byte, 12)
	nonce2[0] = 1

	ct1, _ := seal(t, a, make([]byte, 12), nil, pt)
	ct2, _ := seal(t, a, nonce2, nil, pt)
	assert.NotEqual(t, ct1, ct2)
}

func TestDifferentKeysProduceDifferentCiphertexts(t *testing.T) {
	a1 := New(randomKey(t))
	a2 := New(randomKey(t))
	require.NotNil(t, a1)
	require.NotNil(t, a2)

	nonce := make([]byte, 12)
	pt := []byte("payload")

	ct1, _ := seal(t, a1, nonce, nil, pt)
	ct2, _ := seal(t, a2, nonce, nil, pt)
	assert.NotEqual(t, ct1, ct2)
}

func TestAADMismatchFailsToDecrypt(t *testing.T) {
	a := New(randomKey(t))
	require.NotNil(t, a)

	nonce := make([]byte, a.NonceSize())
	ct, tag := seal(t, a, nonce, []byte("aad1"), []byte("payload"))

	_, ok := open(a, nonce, []byte("aad2"), ct, tag)
	assert.False(t, ok)
}

func TestOversizedOutputBuffersAreAllowed(t *testing.T) {
	a := New(randomKey(t))
	require.NotNil(t, a)

	nonce := make([]byte, a.NonceSize())
	pt := []byte("payload")

	ct := make([]byte, len(pt)+8)
	tag := make([]byte, tagSize)
	require.True(t, a.Encrypt(nonce, nil, pt, ct, tag))

	out := make([]byte, len(pt)+8)
	require.True(t, a.Decrypt(nonce, nil, ct[:len(pt)], tag, out))
	assert.Equal(t, pt, out[:len(pt)])
}
