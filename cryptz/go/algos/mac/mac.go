// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

// Package mac defines the low-level Message Authentication Code algorithm
// interface used by cryptz.
package mac

// MAC is implemented by every cryptz message authentication algorithm.
// Buffers are supplied by the caller and are never grown or reallocated.
// Implementations must be safe for concurrent use.
type MAC interface {
	// Mac computes the authentication tag over message into tag.
	// message is read-only. tag must be exactly TagSize bytes.
	Mac(message, tag []byte) bool

	// IsValidMac reports whether tag authenticates message. The comparison
	// must run in constant time for correctly sized tags.
	IsValidMac(message, tag []byte) bool

	// TagSize returns the authentication tag length in bytes.
	TagSize() int
}
