// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <stdexcept>

namespace cryptz {

/**
 * Base exception for all cryptz crypto failures. Callers can catch this to
 * handle any crypto-related error uniformly.
 */
class CryptoException : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/**
 * Crypto failure caused by invalid input (or invalid project data), for
 * example:
 * - a corrupted or truncated ciphertext given to decrypt();
 * - an out-of-range key index;
 * - a null pointer passed where a valid object was required.
 */
class CryptoInvalidInputException : public CryptoException {
 public:
  using CryptoException::CryptoException;
};

/**
 * Crypto failure caused by attempting to decrypt a ciphertext that was
 * encrypted with a key which does not exist in the current keyset.
 * This could be due to an old key no longer being available after
 * a key rotation.
 */
class CryptoMissingKeyException : public CryptoException {
 public:
  using CryptoException::CryptoException;
};

/**
 * Crypto failure caused by invalid inputs passed to the crypto object
 * constructor during initialization.
 */
class CryptoInitializationException : public CryptoException {
 public:
  using CryptoException::CryptoException;
};

} // namespace cryptz
