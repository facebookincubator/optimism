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

namespace cryptz::algos::hpke {

/**
 * Stateful: the receiver's private key is stored at construction time.
 */
class HpkeOpen {
 public:
  virtual ~HpkeOpen() = default;

  /**
   * Single-shot HPKE open in Base mode (RFC 9180, Section 6.1).
   *
   * encapsulated is the sender's ephemeral KEM public key
   * Uses the stored receiver private key.
   * info is application-supplied context binding (must match seal)
   * aad is additional authenticated data (must match seal)
   * ciphertext is the encrypted message (including the tag)
   *
   * plaintext is written to
   * On failure, plaintext is zeroed
   *
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool singleShotOpenBase(
      std::span<const std::uint8_t> encapsulated,
      std::span<const std::uint8_t> info,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> ciphertext,
      std::span<std::uint8_t> plaintext) const noexcept = 0;

  /** Returns the size of the encapsulated key in bytes. */
  [[nodiscard]] virtual std::size_t encapsulatedKeySize() const noexcept = 0;

  /** Returns the AEAD tag size in bytes. */
  [[nodiscard]] virtual std::size_t tagSize() const noexcept = 0;
};

} // namespace cryptz::algos::hpke
