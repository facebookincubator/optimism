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

namespace cryptz::primitives::hpke {

/**
 * @brief Pure virtual interface for Hybrid Public Key Encryption (HPKE)
 * algorithms.
 */
class Hpke {
 public:
  virtual ~Hpke() = default;

  /**
   * Single-shot HPKE seal in Base mode (RFC 9180, Section 6.1).
   *
   * receiverPublicKey is the recipient's KEM public key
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
      std::span<const std::uint8_t> receiverPublicKey,
      std::span<const std::uint8_t> info,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> plaintext,
      std::span<std::uint8_t> encapsulated,
      std::span<std::uint8_t> ciphertext) const noexcept = 0;

  /**
   * Single-shot HPKE open in Base mode (RFC 9180, Section 6.1).
   *
   * encapsulated is the sender's ephemeral KEM public key
   * receiverPrivateKey is the recipient's KEM private key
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
      std::span<const std::uint8_t> receiverPrivateKey,
      std::span<const std::uint8_t> info,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> ciphertext,
      std::span<std::uint8_t> plaintext) const noexcept = 0;
};

} // namespace cryptz::primitives::hpke
