// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>

namespace cryptz::algos::aead {

enum class AeadAlgo : std::uint8_t {
  AES_256_GCM = 1,
  AES_128_GCM = 2,
};

inline std::size_t getKeyLength(AeadAlgo algo) noexcept {
  switch (algo) {
    case AeadAlgo::AES_256_GCM:
      return 32;
    case AeadAlgo::AES_128_GCM:
      return 16;
    default:
      return 0;
  }
}

} // namespace cryptz::algos::aead
