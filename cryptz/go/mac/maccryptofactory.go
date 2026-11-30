// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

package cryptz

import (
	"fmt"

	macalgo "github.com/facebookincubator/optimism/cryptz/go/algos/mac"
	"github.com/facebookincubator/optimism/cryptz/go/algos/mac/hmacsha256"
	"github.com/facebookincubator/optimism/cryptz/go/common"
	"github.com/facebookincubator/optimism/cryptz/go/structs"
)

// MacCryptoFactory maps a loaded keyset onto concrete MAC primitives and
// assembles a high-level MacCrypto. It never fetches key material itself.
type MacCryptoFactory struct{}

// NewMacCryptoFactory returns a MacCryptoFactory.
func NewMacCryptoFactory() *MacCryptoFactory {
	return &MacCryptoFactory{}
}

// Make builds a MacCrypto from keyset.
func (f *MacCryptoFactory) Make(keyset *structs.Keyset) (MacCrypto, error) {
	keys, err := buildKeyStates(keyset)
	if err != nil {
		return nil, err
	}
	return NewMacCrypto(keys)
}

func makeMAC(key structs.Key) macalgo.MAC {
	switch key.Algorithm {
	case AlgoHmacSha256:
		return hmacsha256.New(key.KeyBytes)
	default:
		return nil
	}
}

func buildKeyStates(keyset *structs.Keyset) (MacKeyStates, error) {
	if keyset == nil {
		return nil, fmt.Errorf("%w: keyset must not be nil", common.ErrCrypto)
	}

	keys := make([]Key, 0, len(keyset.Keys))
	for i, key := range keyset.Keys {
		m := makeMAC(key)
		if m == nil {
			return nil, fmt.Errorf(
				"%w: keys[%d]: cannot build %q from %d bytes of key material",
				common.ErrCrypto, i, key.Algorithm, len(key.KeyBytes),
			)
		}
		keys = append(keys, Key{Header: key.Prefix, MAC: m, Algo: key.Algorithm})
	}
	return NewMacKeyStates(keys, int(keyset.PrimaryIndex))
}
