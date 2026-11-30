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

#include "xsec_crypto/cryptz/cpp/algos/kdf/Kdf.h"

namespace cryptz {

class IDerivationKeyStates {
 public:
  struct Key {
    std::vector<std::uint8_t> header;
    std::unique_ptr<algos::kdf::Kdf> kdf;
    std::string algo;
  };

  virtual ~IDerivationKeyStates() = default;

  /**
   * Returns the current key index.
   */
  virtual uint32_t getCurrentKeyIndex() const = 0;

  /**
   * Returns all keys and their headers.
   */
  virtual const std::vector<Key>& getKeys() const = 0;
};

} // namespace cryptz
