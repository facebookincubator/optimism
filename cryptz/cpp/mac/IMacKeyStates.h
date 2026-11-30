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

#include "xsec_crypto/cryptz/cpp/algos/mac/Mac.h"

namespace cryptz {

/**
 * @brief Pure virtual interface representing a set of MAC keys and their
 * associated headers.
 *
 * Each key is paired with its header bytes and algorithm name. The current
 * key is used for MAC'ing. All keys are retained so that MACs produced via
 * other keys in the set can still be validated.
 */
class IMacKeyStates {
 public:
  struct Key {
    std::vector<std::uint8_t> header;
    std::unique_ptr<algos::mac::Mac> mac;
    std::string algo;
  };

  virtual ~IMacKeyStates() = default;

  /**
   * Returns the current key and its header for tagging.
   */
  virtual const Key* getCurrentKey() const noexcept = 0;

  /**
   * Returns all keys and their headers.
   */
  virtual const std::vector<Key>& getKeys() const noexcept = 0;
};

} // namespace cryptz
