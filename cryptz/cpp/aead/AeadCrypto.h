// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <memory>

#include "xsec_crypto/cryptz/cpp/aead/IAeadKeyStates.h"
#include "xsec_crypto/cryptz/cpp/aead/ILoggableAeadCrypto.h"
#include "xsec_crypto/cryptz/cpp/aead/INoThrowAeadCrypto.h"
#include "xsec_crypto/cryptz/cpp/logging/IAeadCryptoLogger.h"

namespace cryptz {

class AeadCrypto : public ILoggableAeadCrypto, public INoThrowAeadCrypto {
 public:
  explicit AeadCrypto(std::unique_ptr<IAeadKeyStates> keys);

  AeadCrypto(
      std::unique_ptr<IAeadKeyStates> keys,
      std::unique_ptr<IAeadCryptoLogger> logger);

  std::vector<std::uint8_t> encrypt(
      std::span<const std::uint8_t> plaintext,
      std::span<const std::uint8_t> aad) const override;

  std::string encrypt(std::string_view plaintext, std::string_view aad)
      const override;

  std::vector<std::uint8_t> decrypt(
      std::span<const std::uint8_t> ciphertext,
      std::span<const std::uint8_t> aad) const override;

  std::string decrypt(std::string_view ciphertext, std::string_view aad)
      const override;

  std::vector<std::uint8_t> encrypt(
      std::span<const std::uint8_t> plaintext,
      std::span<const std::uint8_t> aad,
      IAeadCryptoLogger* logger) const override;

  std::string encrypt(
      std::string_view plaintext,
      std::string_view aad,
      IAeadCryptoLogger* logger) const override;

  std::vector<std::uint8_t> decrypt(
      std::span<const std::uint8_t> ciphertext,
      std::span<const std::uint8_t> aad,
      IAeadCryptoLogger* logger) const override;

  std::string decrypt(
      std::string_view ciphertext,
      std::string_view aad,
      IAeadCryptoLogger* logger) const override;

  Expected<std::vector<std::uint8_t>> encryptNoThrow(
      std::span<const std::uint8_t> plaintext,
      std::span<const std::uint8_t> aad) const noexcept override;

  Expected<std::string> encryptNoThrow(
      std::string_view plaintext,
      std::string_view aad) const noexcept override;

  Expected<std::vector<std::uint8_t>> decryptNoThrow(
      std::span<const std::uint8_t> ciphertext,
      std::span<const std::uint8_t> aad) const noexcept override;

  Expected<std::string> decryptNoThrow(
      std::string_view ciphertext,
      std::string_view aad) const noexcept override;

 private:
  std::unique_ptr<IAeadKeyStates> keys_;
  mutable std::unique_ptr<IAeadCryptoLogger> logger_;
};

} // namespace cryptz
