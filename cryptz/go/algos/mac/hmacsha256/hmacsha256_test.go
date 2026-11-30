// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

package hmacsha256

import (
	"encoding/hex"
	"sync"
	"testing"

	macalgo "github.com/facebookincubator/optimism/cryptz/go/algos/mac"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeMAC(t *testing.T, key []byte) macalgo.MAC {
	t.Helper()
	m := New(key)
	require.NotNil(t, m)
	return m
}

func computeTag(t *testing.T, m macalgo.MAC, message []byte) []byte {
	t.Helper()
	tag := make([]byte, m.TagSize())
	require.True(t, m.Mac(message, tag))
	return tag
}

func TestNewRejectsWrongKeySize(t *testing.T) {
	for _, size := range []int{0, 16, 31, 33, 64} {
		assert.Nil(t, New(make([]byte, size)))
	}
	assert.NotNil(t, New(make([]byte, keySize)))
}

func TestRFC4231Vectors(t *testing.T) {
	vectors := []struct {
		name    string
		key     string
		message string
		tag     string
	}{
		{
			"case 1",
			"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b000000000000000000000000",
			"4869205468657265",
			"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
		},
		{
			"case 2",
			"4a65666500000000000000000000000000000000000000000000000000000000",
			"7768617420646f2079612077616e7420666f72206e6f7468696e673f",
			"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
		},
	}
	for _, vector := range vectors {
		t.Run(vector.name, func(t *testing.T) {
			key, err := hex.DecodeString(vector.key)
			require.NoError(t, err)
			message, err := hex.DecodeString(vector.message)
			require.NoError(t, err)
			want, err := hex.DecodeString(vector.tag)
			require.NoError(t, err)
			m := makeMAC(t, key)
			assert.Equal(t, want, computeTag(t, m, message))
			assert.True(t, m.IsValidMac(message, want))
		})
	}
}

func TestRejectsInvalidInputs(t *testing.T) {
	m := makeMAC(t, make([]byte, keySize))
	message := []byte("message")
	tag := computeTag(t, m, message)
	assert.False(t, m.Mac(message, make([]byte, tagSize-1)))
	assert.False(t, m.IsValidMac(message, make([]byte, tagSize-1)))
	tag[0] ^= 1
	assert.False(t, m.IsValidMac(message, tag))
	assert.False(t, m.IsValidMac([]byte("different"), computeTag(t, m, message)))
}

func TestConcurrentUse(t *testing.T) {
	m := makeMAC(t, make([]byte, keySize))
	message := []byte("message")
	want := computeTag(t, m, message)

	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			assert.Equal(t, want, computeTag(t, m, message))
			assert.True(t, m.IsValidMac(message, want))
		})
	}
	wg.Wait()
}
