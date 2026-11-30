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
#include <string>
#include <string_view>
#include <vector>

namespace cryptz {

/**
 * @brief Pure virtual interface for high-level Authenticated Encryption with
 * Associated Data (AEAD) operations.
 *
 * Unlike the lower-level Aead interface, IAeadCrypto handles nonce generation
 * internally and produces self-contained ciphertexts in the format:
 * [header][nonce][ciphertext][tag]
 */
class IAeadCrypto {
 public:
  virtual ~IAeadCrypto() = default;

  virtual std::vector<std::uint8_t> encrypt(
      std::span<const std::uint8_t> plaintext,
      std::span<const std::uint8_t> aad) const = 0;

  virtual std::string encrypt(std::string_view plaintext, std::string_view aad)
      const = 0;

  virtual std::vector<std::uint8_t> decrypt(
      std::span<const std::uint8_t> ciphertext,
      std::span<const std::uint8_t> aad) const = 0;

  virtual std::string decrypt(std::string_view ciphertext, std::string_view aad)
      const = 0;
};

} // namespace cryptz
