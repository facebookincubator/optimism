// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>

namespace cryptz::algos::mac {

enum class MacAlgo : std::uint8_t {
  HMAC_SHA256 = 1,
  SIV_MAC = 2,
};

inline std::size_t getKeyLength(MacAlgo algo) noexcept {
  switch (algo) {
    case MacAlgo::HMAC_SHA256:
      return 32;
    case MacAlgo::SIV_MAC:
      return 32;
    default:
      return 0;
  }
}

} // namespace cryptz::algos::mac
