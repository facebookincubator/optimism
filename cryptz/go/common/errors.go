// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

// Package common holds the types shared across the cryptz crypto APIs.
package common

import (
	"errors"
	"fmt"
)

// The cryptz error hierarchy, the Go counterpart of the exception types in
// cryptz/cpp/common/CryptoException.h. C++ expresses the hierarchy through
// inheritance from CryptoException; here every error wraps ErrCrypto, so
// errors.Is(err, ErrCrypto) matches any cryptz failure the same way catching
// CryptoException does.
//
// These are sentinels, not messages. Callers should wrap them with context:
//
//	return fmt.Errorf("%w: currentKeyIndex %d out of range", common.ErrInitialization, i)
var (
	// ErrCrypto is the base of every cryptz failure. Callers that want to
	// handle any crypto error uniformly should match on this.
	ErrCrypto = errors.New("cryptz")

	// ErrInvalidInput reports a crypto failure caused by invalid input (or
	// invalid project data), for example a corrupted or truncated ciphertext
	// passed to Decrypt, an out-of-range key index, or a nil value passed
	// where a valid object was required.
	ErrInvalidInput = fmt.Errorf("%w: invalid input", ErrCrypto)

	// ErrMissingKey reports an attempt to decrypt a ciphertext that was
	// encrypted with a key that is not in the current keyset. This can happen
	// when an old key is no longer available after a key rotation.
	ErrMissingKey = fmt.Errorf("%w: missing key", ErrCrypto)

	// ErrInitialization reports invalid inputs passed to a crypto object's
	// constructor.
	ErrInitialization = fmt.Errorf("%w: initialization", ErrCrypto)
)
