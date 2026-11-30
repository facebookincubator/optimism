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
#include <span>

namespace cryptz::algos::aead {

/**
 * @brief Pure virtual interface for Authenticated Encryption with Associated
 * Data (AEAD) algorithms.
 */
class Aead {
 public:
  virtual ~Aead() = default;

  /**
   * Nonce, aad, plaintext are read-only memory
   * Ciphertext, tag are written to
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool encrypt(
      std::span<const std::uint8_t> nonce,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> plaintext,
      std::span<std::uint8_t> ciphertext,
      std::span<std::uint8_t> tag) const noexcept = 0;

  /**
   * Nonce, aad, ciphertext, tag are read-only memory
   * Plaintext is written to
   * On failure, plaintext is zero-d
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool decrypt(
      std::span<const std::uint8_t> nonce,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> ciphertext,
      std::span<const std::uint8_t> tag,
      std::span<std::uint8_t> plaintext) const noexcept = 0;

  [[nodiscard]] virtual std::size_t nonceSize() const noexcept = 0;

  [[nodiscard]] virtual std::size_t tagSize() const noexcept = 0;
};

} // namespace cryptz::algos::aead
