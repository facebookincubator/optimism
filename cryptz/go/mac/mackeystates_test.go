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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubMAC struct{}

func (*stubMAC) Mac([]byte, []byte) bool        { return true }
func (*stubMAC) IsValidMac([]byte, []byte) bool { return true }
func (*stubMAC) TagSize() int                   { return 16 }

func TestMacKeyStatesSelectsCurrentAndRetainsAllKeys(t *testing.T) {
	keys := []Key{
		{Header: []byte{1}, MAC: &stubMAC{}, Algo: "first"},
		{Header: []byte{2}, MAC: &stubMAC{}, Algo: "second"},
	}
	states, err := NewMacKeyStates(keys, 1)
	require.NoError(t, err)
	assert.Equal(t, "second", states.CurrentKey().Algo)
	assert.Equal(t, keys, states.Keys())
}

func TestMacKeyStatesRejectsInvalidConstruction(t *testing.T) {
	_, err := NewMacKeyStates(nil, 0)
	require.Error(t, err)
	assert.True(t, errors.Is(err, common.ErrInitialization))

	_, err = NewMacKeyStates([]Key{{MAC: &stubMAC{}}}, 1)
	require.Error(t, err)
	assert.True(t, errors.Is(err, common.ErrInitialization))

	_, err = NewMacKeyStates([]Key{{}}, 0)
	require.Error(t, err)
	assert.True(t, errors.Is(err, common.ErrInitialization))
}
