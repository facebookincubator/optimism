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

#include "xsec_crypto/cryptz/cpp/algos/ecdh/Ecdh.h"

namespace cryptz {

/**
 * @brief Pure virtual interface representing a set of ECDH keys and their
 * associated key prefixes.
 *
 * Each key is paired with its prefix bytes and algorithm name. The current
 * key is the one whose public half should be published to peers starting a
 * new exchange. All keys are retained so that a peer who ran their side
 * against an older public half can still agree on the same secret.
 */
class IEcdhKeyStates {
 public:
  struct Key {
    std::vector<std::uint8_t> keyPrefix;
    std::unique_ptr<algos::ecdh::Ecdh> ecdh;
    std::string algo;
  };

  virtual ~IEcdhKeyStates() = default;

  /**
   * Returns the current key and its prefix.
   */
  virtual const Key* getCurrentKey() const noexcept = 0;

  /**
   * Returns all keys and their prefixes.
   */
  virtual const std::vector<Key>& getKeys() const noexcept = 0;
};

} // namespace cryptz
