// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstddef>
#include <cstdint>

namespace cryptz::algos::ecdh {

enum class EcdhAlgo : std::uint8_t {
  X25519 = 1,
  P256 = 2,
};

inline std::size_t getPublicKeyLength(EcdhAlgo algo) noexcept {
  switch (algo) {
    case EcdhAlgo::X25519:
      return 32;
    // ANSI X9.62 uncompressed point: 0x04 || X || Y.
    case EcdhAlgo::P256:
      return 65;
    default:
      return 0;
  }
}

inline std::size_t getPrivateKeyLength(EcdhAlgo algo) noexcept {
  switch (algo) {
    case EcdhAlgo::X25519:
      return 32;
    case EcdhAlgo::P256:
      return 32;
    default:
      return 0;
  }
}

inline std::size_t getSharedSecretLength(EcdhAlgo algo) noexcept {
  switch (algo) {
    case EcdhAlgo::X25519:
      return 32;
    case EcdhAlgo::P256:
      return 32;
    default:
      return 0;
  }
}

} // namespace cryptz::algos::ecdh
