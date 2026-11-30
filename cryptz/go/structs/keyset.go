// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

// Package structs holds the plain data types exchanged across the cryptz APIs.
package structs

import "runtime"

// Key is one entry in a Keyset: raw key material, the algorithm it is keyed
// for, and the header prefix written at the front of ciphertexts produced
// with it.
type Key struct {
	// Algorithm names the AEAD algorithm, for example "aes-256-gcm".
	Algorithm string

	// KeyBytes is the raw key material, sized for Algorithm.
	//
	// This is an ordinary byte slice. Go offers no equivalent of the locked,
	// zeroed-on-free allocator the C++ keyset uses, so key material here is
	// subject to normal garbage collection and may be copied or paged out.
	// Keyset.Zeroize clears it on a best-effort basis once it is no longer
	// needed.
	KeyBytes []byte

	// Prefix is the ciphertext header identifying this key. Prefixes are not
	// required to be unique across the keys in a Keyset.
	Prefix []byte
}

// Keyset is a set of keys loaded for one crypto project.
//
// All keys are retained so that ciphertexts written under a key that has since
// been rotated out of the primary position can still be decrypted.
type Keyset struct {
	// Keys is every key in the set.
	Keys []Key

	// PrimaryIndex selects the key in Keys used for encryption.
	PrimaryIndex uint32
}

// Zeroize overwrites the raw key material of every key in the keyset. The
// keyset keeps its shape: only KeyBytes contents are cleared.
//
// Best-effort only. Go cannot guarantee zeroization the way the C++ keyset
// can: the runtime may already have copied these bytes while growing a stack
// or a slice, and any algorithm instance built from them holds an expanded
// key schedule that is unreachable from here.
func (k *Keyset) Zeroize() {
	for i := range k.Keys {
		clear(k.Keys[i].KeyBytes)
	}
	runtime.KeepAlive(k)
}
