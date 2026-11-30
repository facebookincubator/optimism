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
 * Stateful: the receiver's public key is stored at construction time.
 */
class HpkeSeal {
 public:
  virtual ~HpkeSeal() = default;

  /**
   * Single-shot HPKE seal in Base mode (RFC 9180, Section 6.1).
   *
   * Uses the stored receiver public key.
   * info is application-supplied context binding (may be empty)
   * aad is additional authenticated data (may be empty)
   * plaintext is the message to encrypt
   *
   * encapsulated is written to (the sender's ephemeral KEM public key)
   * ciphertext (including tag) is written to
   *
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool singleShotSealBase(
      std::span<const std::uint8_t> info,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> plaintext,
      std::span<std::uint8_t> encapsulated,
      std::span<std::uint8_t> ciphertext) const noexcept = 0;

  /** Returns the size of the encapsulated key in bytes. */
  [[nodiscard]] virtual std::size_t encapsulatedKeySize() const noexcept = 0;

  /** Returns the AEAD tag size in bytes. */
  [[nodiscard]] virtual std::size_t tagSize() const noexcept = 0;
};

} // namespace cryptz::algos::hpke
