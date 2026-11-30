// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <memory>

#include "xsec_crypto/cryptz/cpp/logging/IMacCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/mac/ILoggableMacCrypto.h"
#include "xsec_crypto/cryptz/cpp/mac/IMacKeyStates.h"

namespace cryptz {

class MacCrypto : public ILoggableMacCrypto {
 public:
  explicit MacCrypto(std::unique_ptr<IMacKeyStates> keys);

  MacCrypto(
      std::unique_ptr<IMacKeyStates> keys,
      std::unique_ptr<IMacCryptoLogger> logger);

  std::vector<std::uint8_t> mac(
      std::span<const std::uint8_t> message) const override;

  std::string mac(std::string_view message) const override;

  bool isValidMac(
      std::span<const std::uint8_t> message,
      std::span<const std::uint8_t> mac) const override;

  bool isValidMac(std::string_view message, std::string_view mac)
      const override;

  std::vector<std::uint8_t> mac(
      std::span<const std::uint8_t> message,
      IMacCryptoLogger* logger) const override;

  std::string mac(std::string_view message, IMacCryptoLogger* logger)
      const override;

  bool isValidMac(
      std::span<const std::uint8_t> message,
      std::span<const std::uint8_t> mac,
      IMacCryptoLogger* logger) const override;

  bool isValidMac(
      std::string_view message,
      std::string_view mac,
      IMacCryptoLogger* logger) const override;

 private:
  std::unique_ptr<IMacKeyStates> keys_;
  mutable std::unique_ptr<IMacCryptoLogger> logger_;
};

} // namespace cryptz
