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
#include <span>

#include "xsec_crypto/cryptz/cpp/algos/aead/Aead.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/Mac.h"

namespace cryptz::algos::kdf {

/**
 * @brief Pure virtual interface for Key Derivation Function (KDF) algorithms.
 *
 * All APIs are guaranteed to return different key material given the same
 * input.
 */
class Kdf {
 public:
  virtual ~Kdf() = default;

  /**
   * info is read-only memory
   * returns nullptr on failure
   */
  [[nodiscard]] virtual std::unique_ptr<Kdf> deriveKdf(
      std::span<const std::uint8_t> info) const noexcept = 0;

  /**
   * info is read-only memory
   * returns nullptr on failure
   */
  [[nodiscard]] virtual std::unique_ptr<aead::Aead> deriveAead(
      std::span<const std::uint8_t> info) const noexcept = 0;

  /**
   * info is read-only memory
   * returns nullptr on failure
   */
  [[nodiscard]] virtual std::unique_ptr<mac::Mac> deriveMac(
      std::span<const std::uint8_t> info) const noexcept = 0;
};

} // namespace cryptz::algos::kdf
