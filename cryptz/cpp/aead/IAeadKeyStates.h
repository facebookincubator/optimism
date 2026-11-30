// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "xsec_crypto/cryptz/cpp/algos/aead/Aead.h"

namespace cryptz {

/**
 * @brief Pure virtual interface representing a set of AEAD keys and their
 * associated ciphertext headers.
 *
 * Each key is paired with its header bytes and algorithm name. The current key
 * is used for encryption. All keys are retained so that ciphertexts encrypted
 * via other keys in the set can still be decrypted.
 */
class IAeadKeyStates {
 public:
  struct Key {
    std::vector<std::uint8_t> header;
    std::unique_ptr<algos::aead::Aead> aead;
    std::string algo;
  };

  virtual ~IAeadKeyStates() = default;

  /**
   * Returns the current key and its header for encryption, or nullptr if no
   * current key is available. Never throws, so callers on the non-throwing
   * path can rely on it.
   */
  virtual const Key* getCurrentKey() const noexcept = 0;

  /**
   * Returns all keys and their headers.
   */
  virtual const std::vector<Key>& getKeys() const = 0;
};

} // namespace cryptz
