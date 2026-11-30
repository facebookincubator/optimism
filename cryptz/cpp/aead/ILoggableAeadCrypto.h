// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include "xsec_crypto/cryptz/cpp/aead/IAeadCrypto.h"

namespace cryptz {

class IAeadCryptoLogger;

class ILoggableAeadCrypto : public IAeadCrypto {
 public:
  ~ILoggableAeadCrypto() override = default;

  using IAeadCrypto::decrypt;
  using IAeadCrypto::encrypt;

  virtual std::vector<std::uint8_t> encrypt(
      std::span<const std::uint8_t> plaintext,
      std::span<const std::uint8_t> aad,
      IAeadCryptoLogger* logger) const = 0;

  virtual std::string encrypt(
      std::string_view plaintext,
      std::string_view aad,
      IAeadCryptoLogger* logger) const = 0;

  virtual std::vector<std::uint8_t> decrypt(
      std::span<const std::uint8_t> ciphertext,
      std::span<const std::uint8_t> aad,
      IAeadCryptoLogger* logger) const = 0;

  virtual std::string decrypt(
      std::string_view ciphertext,
      std::string_view aad,
      IAeadCryptoLogger* logger) const = 0;
};

} // namespace cryptz
