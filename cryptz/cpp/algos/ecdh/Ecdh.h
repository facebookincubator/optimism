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

namespace cryptz::algos::ecdh {

/**
 * @brief Pure virtual interface for Elliptic Curve Diffie-Hellman (ECDH)
 * algorithms.
 * Stateful: the private key is stored at construction time.
 */
class Ecdh {
 public:
  virtual ~Ecdh() = default;

  /**
   * peerPublicKey is read-only memory
   * Uses the stored private key.
   * sharedSecret is written to
   * On failure, sharedSecret is zeroed
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool computeSharedSecret(
      std::span<const std::uint8_t> peerPublicKey,
      std::span<std::uint8_t> sharedSecret) const noexcept = 0;

  [[nodiscard]] virtual std::size_t publicKeySize() const noexcept = 0;

  [[nodiscard]] virtual std::size_t sharedSecretSize() const noexcept = 0;
};

} // namespace cryptz::algos::ecdh
