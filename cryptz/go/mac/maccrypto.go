// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

package cryptz

import (
	"bytes"
	"fmt"

	"github.com/facebookincubator/optimism/cryptz/go/common"
)

// MacCrypto is the high-level keyset-aware MAC API. Tags are self-contained:
//
//	[header][tag]
type MacCrypto interface {
	// Mac computes a self-contained tag under the current key.
	Mac(message []byte) ([]byte, error)

	// IsValidMac reports whether tag authenticates message under any retained
	// key. Invalid and malformed tags return false rather than an error.
	IsValidMac(message, tag []byte) bool
}

type macCrypto struct {
	keys MacKeyStates
}

// NewMacCrypto returns a MacCrypto backed by keys.
func NewMacCrypto(keys MacKeyStates) (MacCrypto, error) {
	if keys == nil {
		return nil, fmt.Errorf("%w: MacKeyStates must not be nil", common.ErrInitialization)
	}
	return &macCrypto{keys: keys}, nil
}

func (m *macCrypto) Mac(message []byte) ([]byte, error) {
	key := m.keys.CurrentKey()
	if key == nil {
		return nil, fmt.Errorf("%w: no current key available for MAC", common.ErrMissingKey)
	}

	out := make([]byte, len(key.Header)+key.MAC.TagSize())
	copy(out, key.Header)
	if !key.MAC.Mac(message, out[len(key.Header):]) {
		return nil, fmt.Errorf("%w: MAC computation failed", common.ErrCrypto)
	}
	return out, nil
}

func (m *macCrypto) IsValidMac(message, tag []byte) bool {
	for _, key := range m.keys.Keys() {
		if len(tag) != len(key.Header)+key.MAC.TagSize() {
			continue
		}
		if !bytes.HasPrefix(tag, key.Header) {
			continue
		}
		if key.MAC.IsValidMac(message, tag[len(key.Header):]) {
			return true
		}
	}
	return false
}
