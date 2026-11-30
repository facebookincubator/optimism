// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>
#include <span>

namespace cryptz::primitives::kem {

/**
 * @brief Pure virtual interface for Key Encapsulation Mechanism (KEM)
 * algorithms.
 */
class Kem {
 public:
  virtual ~Kem() = default;

  /**
   * sk is written to with the generated private key
   * pk is written to with the generated public key
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool generateKeyPair(
      std::span<std::uint8_t> sk,
      std::span<std::uint8_t> pk) const noexcept = 0;

  /**
   * pk is read-only memory (recipient's public key)
   * ct is written to with the ciphertext
   * ss is written to with the shared secret
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool encapsulate(
      std::span<const std::uint8_t> pk,
      std::span<std::uint8_t> ct,
      std::span<std::uint8_t> ss) const noexcept = 0;

  /**
   * sk is read-only memory (private key)
   * ct is read-only memory (ciphertext)
   * ss is written to with the shared secret
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool decapsulate(
      std::span<const std::uint8_t> sk,
      std::span<const std::uint8_t> ct,
      std::span<std::uint8_t> ss) const noexcept = 0;
};

} // namespace cryptz::primitives::kem
