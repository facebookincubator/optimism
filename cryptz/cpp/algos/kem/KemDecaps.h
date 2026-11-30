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

namespace cryptz::algos::kem {

/**
 * Stateful: the recipient's private key is stored at construction time.
 */
class KemDecaps {
 public:
  virtual ~KemDecaps() = default;

  /**
   * Decapsulates a shared secret using the stored private key.
   *
   * ct is read-only memory (ciphertext)
   * ss is written to with the shared secret
   *
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool decapsulate(
      std::span<const std::uint8_t> ct,
      std::span<std::uint8_t> ss) const noexcept = 0;

  /** Returns the ciphertext size in bytes. */
  [[nodiscard]] virtual std::size_t ciphertextSize() const noexcept = 0;

  /** Returns the shared secret size in bytes. */
  [[nodiscard]] virtual std::size_t sharedSecretSize() const noexcept = 0;
};

} // namespace cryptz::algos::kem
