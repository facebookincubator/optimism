// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

package cryptz

import (
	"fmt"

	algos "github.com/facebookincubator/optimism/cryptz/go/algos/aead"
	"github.com/facebookincubator/optimism/cryptz/go/algos/aead/aes256gcm"
	"github.com/facebookincubator/optimism/cryptz/go/common"
	"github.com/facebookincubator/optimism/cryptz/go/structs"
)

// AeadCryptoFactory turns a loaded keyset into a working Crypto: it maps each key's
// algorithm name onto a concrete implementation and assembles the key states.
//
// Resolving a keyset identifier to a structs.Keyset is the caller's
// responsibility. The factory never fetches key material itself.
type AeadCryptoFactory struct{}

// NewAeadCryptoFactory returns an AeadCryptoFactory.
func NewAeadCryptoFactory() *AeadCryptoFactory {
	return &AeadCryptoFactory{}
}

// Make builds an AeadCrypto from keyset.
//
// It returns an error wrapping common.ErrCrypto if the keyset is nil or holds a
// key whose algorithm is unrecognized or whose key material is the wrong size
// for that algorithm, and one wrapping common.ErrInitialization if
// PrimaryIndex does not select a key.
func (f *AeadCryptoFactory) Make(keyset *structs.Keyset) (AeadCrypto, error) {
	keys, err := buildKeyStates(keyset)
	if err != nil {
		return nil, err
	}
	return NewAeadCrypto(keys)
}

// makeAead constructs the algorithm instance named by key.Algorithm. It
// returns nil for an unrecognized algorithm or key material of the wrong size
// for that algorithm.
func makeAead(key structs.Key) algos.AEAD {
	switch key.Algorithm {
	case AlgoAes256Gcm:
		return aes256gcm.New(key.KeyBytes)
	default:
		return nil
	}
}

func buildKeyStates(keyset *structs.Keyset) (AeadKeyStates, error) {
	if keyset == nil {
		return nil, fmt.Errorf("%w: keyset must not be nil", common.ErrCrypto)
	}

	keys := make([]Key, 0, len(keyset.Keys))
	for i, key := range keyset.Keys {
		a := makeAead(key)
		if a == nil {
			return nil, fmt.Errorf(
				"%w: keys[%d]: cannot build %q from %d bytes of key material",
				common.ErrCrypto, i, key.Algorithm, len(key.KeyBytes),
			)
		}
		keys = append(keys, Key{Header: key.Prefix, AEAD: a, Algo: key.Algorithm})
	}
	return NewAeadKeyStates(keys, int(keyset.PrimaryIndex))
}
