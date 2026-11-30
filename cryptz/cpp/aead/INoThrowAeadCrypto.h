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

#include "xsec_crypto/cryptz/cpp/common/Expected.h"

namespace cryptz {

/**
 * @brief Non-throwing counterpart to IAeadCrypto.
 *
 * Each operation reports failure via a CryptoError instead of throwing, and is
 * marked noexcept. The result is returned as an Expected, which holds either
 * the value (on success, when hasValue() is true) or a CryptoError (on
 * failure, available via error()).
 *
 * Unlike ILoggableAeadCrypto, these APIs do not take a logger.
 */
class INoThrowAeadCrypto {
 public:
  virtual ~INoThrowAeadCrypto() = default;

  virtual Expected<std::vector<std::uint8_t>> encryptNoThrow(
      std::span<const std::uint8_t> plaintext,
      std::span<const std::uint8_t> aad) const noexcept = 0;

  virtual Expected<std::string> encryptNoThrow(
      std::string_view plaintext,
      std::string_view aad) const noexcept = 0;

  virtual Expected<std::vector<std::uint8_t>> decryptNoThrow(
      std::span<const std::uint8_t> ciphertext,
      std::span<const std::uint8_t> aad) const noexcept = 0;

  virtual Expected<std::string> decryptNoThrow(
      std::string_view ciphertext,
      std::string_view aad) const noexcept = 0;
};

} // namespace cryptz
