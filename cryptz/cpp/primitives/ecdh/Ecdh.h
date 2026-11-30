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

namespace cryptz::primitives::ecdh {

/**
 * @brief Pure virtual interface for Elliptic Curve Diffie-Hellman (ECDH)
 * algorithms.
 */
class Ecdh {
 public:
  virtual ~Ecdh() = default;

  /**
   * sk is written to with the generated private key
   * pk is written to with the generated public key
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool generateKeyPair(
      std::span<std::uint8_t> sk,
      std::span<std::uint8_t> pk) const noexcept = 0;

  /**
   * sk is read-only memory (private key)
   * pk is read-only memory (peer's public key)
   * sharedSecret is written to
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool dh(
      std::span<const std::uint8_t> sk,
      std::span<const std::uint8_t> pk,
      std::span<std::uint8_t> sharedSecret) const noexcept = 0;

  /**
   * sk is read-only memory (private key)
   * pk is written to with the derived public key
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool publicFromPrivate(
      std::span<const std::uint8_t> sk,
      std::span<std::uint8_t> pk) const noexcept = 0;
};

} // namespace cryptz::primitives::ecdh
