// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

// Package cryptz (github.com/facebookincubator/optimism/cryptz/go/mac) provides the high-level Cryptz
// message authentication API.
package cryptz

import (
	"fmt"
	"slices"

	macalgo "github.com/facebookincubator/optimism/cryptz/go/algos/mac"
	"github.com/facebookincubator/optimism/cryptz/go/common"
)

// Key pairs a MAC algorithm instance with the tag header that identifies it
// and the algorithm name.
type Key struct {
	Header []byte
	MAC    macalgo.MAC
	Algo   string
}

// MacKeyStates is a set of MAC keys and their associated tag headers.
type MacKeyStates interface {
	// CurrentKey returns the key used to compute new tags.
	CurrentKey() *Key

	// Keys returns every key retained for verification. The returned slice
	// and its keys must not be modified.
	Keys() []Key
}

type macKeyStates struct {
	keys            []Key
	currentKeyIndex int
}

// NewMacKeyStates returns a MacKeyStates over keys, using the key at
// currentKeyIndex to compute new tags.
func NewMacKeyStates(keys []Key, currentKeyIndex int) (MacKeyStates, error) {
	if currentKeyIndex < 0 || currentKeyIndex >= len(keys) {
		return nil, fmt.Errorf(
			"%w: currentKeyIndex out of range: %d not in [0, %d)",
			common.ErrInitialization, currentKeyIndex, len(keys),
		)
	}
	for i, key := range keys {
		if key.MAC == nil {
			return nil, fmt.Errorf("%w: keys[%d] has no MAC", common.ErrInitialization, i)
		}
	}
	return &macKeyStates{keys: slices.Clone(keys), currentKeyIndex: currentKeyIndex}, nil
}

func (k *macKeyStates) CurrentKey() *Key {
	if k.currentKeyIndex >= len(k.keys) {
		return nil
	}
	return &k.keys[k.currentKeyIndex]
}

func (k *macKeyStates) Keys() []Key {
	return k.keys
}
