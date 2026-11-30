// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>

namespace cryptz {

/**
 * Failure codes for the crypto APIs.
 *
 * These mirror the exception types in CryptoException.h so that the throwing
 * and non-throwing variants can share a single implementation: the throwing
 * wrappers translate a CryptoError into the corresponding exception, while the
 * non-throwing wrappers surface it via Expected's error channel. There is no
 * "Ok" value — success is represented by an Expected holding a value, not by an
 * error code.
 */
enum class CryptoError : std::uint8_t {
  // Encrypt: no current key was available to encrypt with.
  NoCurrentKey,

  // Encrypt: the underlying AEAD encrypt operation failed.
  EncryptionFailed,

  // Decrypt: no key with a header matching the ciphertext was found. This can
  // happen when the key used to encrypt has since been rotated out of the
  // keyset.
  MissingKey,

  // Decrypt: a key with a matching header was found, but decryption or
  // authentication failed (e.g. corrupted ciphertext or wrong AAD).
  DecryptionFailed,
};

} // namespace cryptz
