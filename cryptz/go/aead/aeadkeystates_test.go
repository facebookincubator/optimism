// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

package cryptz

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/facebookincubator/optimism/cryptz/go/algos/aead/aes256gcm"
	"github.com/facebookincubator/optimism/cryptz/go/common"
)

func makeKey(t *testing.T, header ...byte) Key {
	t.Helper()
	raw := make([]byte, 32)
	_, err := rand.Read(raw)
	require.NoError(t, err)

	a := aes256gcm.New(raw)
	require.NotNil(t, a)
	return Key{Header: header, AEAD: a, Algo: "aes-256-gcm"}
}

func TestCurrentKeyPicksTheIndexedKey(t *testing.T) {
	tests := []struct {
		name           string
		index          int
		expectedHeader []byte
	}{
		{name: "first", index: 0, expectedHeader: []byte{0x01}},
		{name: "middle", index: 1, expectedHeader: []byte{0x02}},
		{name: "last", index: 2, expectedHeader: []byte{0x03}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keys := []Key{makeKey(t, 0x01), makeKey(t, 0x02), makeKey(t, 0x03)}

			states, err := NewAeadKeyStates(keys, tc.index)
			require.NoError(t, err)

			current := states.CurrentKey()
			require.NotNil(t, current)
			assert.Equal(t, tc.expectedHeader, current.Header)
		})
	}
}

func TestKeysReturnsEveryKeyInOrder(t *testing.T) {
	keys := []Key{makeKey(t, 0x01), makeKey(t, 0x02), makeKey(t, 0x03)}

	states, err := NewAeadKeyStates(keys, 0)
	require.NoError(t, err)

	got := states.Keys()
	require.Len(t, got, 3)
	assert.Equal(t, [][]byte{{0x01}, {0x02}, {0x03}}, [][]byte{got[0].Header, got[1].Header, got[2].Header})
}

func TestSingleKey(t *testing.T) {
	states, err := NewAeadKeyStates([]Key{makeKey(t, 0xAA, 0xBB)}, 0)
	require.NoError(t, err)

	current := states.CurrentKey()
	require.NotNil(t, current)
	assert.Equal(t, []byte{0xAA, 0xBB}, current.Header)
	assert.Len(t, states.Keys(), 1)
}

func TestNewAeadKeyStatesRejectsBadInput(t *testing.T) {
	tests := []struct {
		name  string
		keys  func(t *testing.T) []Key
		index int
	}{
		{
			name:  "index past the end",
			keys:  func(t *testing.T) []Key { return []Key{makeKey(t, 0x01)} },
			index: 1,
		},
		{
			name:  "negative index",
			keys:  func(t *testing.T) []Key { return []Key{makeKey(t, 0x01)} },
			index: -1,
		},
		{
			name:  "empty key set",
			keys:  func(*testing.T) []Key { return nil },
			index: 0,
		},
		{
			name:  "key with no AEAD",
			keys:  func(*testing.T) []Key { return []Key{{Header: []byte{0x01}, Algo: "aes-256-gcm"}} },
			index: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			states, err := NewAeadKeyStates(tc.keys(t), tc.index)
			assert.Nil(t, states)
			assert.ErrorIs(t, err, common.ErrInitialization)
			assert.ErrorIs(t, err, common.ErrCrypto)
		})
	}
}

// The key set is snapshotted at construction, so a caller reusing its slice
// cannot swap a key out from under an existing AeadKeyStates.
func TestNewAeadKeyStatesSnapshotsTheCallersSlice(t *testing.T) {
	keys := []Key{makeKey(t, 0x01), makeKey(t, 0x02)}

	states, err := NewAeadKeyStates(keys, 0)
	require.NoError(t, err)

	keys[0] = makeKey(t, 0xFF)

	current := states.CurrentKey()
	require.NotNil(t, current)
	assert.Equal(t, []byte{0x01}, current.Header)
}
