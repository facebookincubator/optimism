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
#include <utility>
#include <vector>

#include "xsec_crypto/cryptz/cpp/algos/hpke/HpkeSeal.h"

namespace cryptz {

class IHpkeSealKeyStates {
 public:
  using Key = std::
      pair<std::vector<std::uint8_t>, std::unique_ptr<algos::hpke::HpkeSeal>>;

  virtual ~IHpkeSealKeyStates() = default;

  /**
   * Returns the current key for sealing.
   */
  virtual const Key* getCurrentKey() = 0;
};

} // namespace cryptz
