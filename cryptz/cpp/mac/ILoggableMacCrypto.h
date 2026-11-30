// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include "xsec_crypto/cryptz/cpp/mac/IMacCrypto.h"

namespace cryptz {

class IMacCryptoLogger;

class ILoggableMacCrypto : public IMacCrypto {
 public:
  ~ILoggableMacCrypto() override = default;

  using IMacCrypto::isValidMac;
  using IMacCrypto::mac;

  virtual std::vector<std::uint8_t> mac(
      std::span<const std::uint8_t> message,
      IMacCryptoLogger* logger) const = 0;

  virtual std::string mac(std::string_view message, IMacCryptoLogger* logger)
      const = 0;

  virtual bool isValidMac(
      std::span<const std::uint8_t> message,
      std::span<const std::uint8_t> mac,
      IMacCryptoLogger* logger) const = 0;

  virtual bool isValidMac(
      std::string_view message,
      std::string_view mac,
      IMacCryptoLogger* logger) const = 0;
};

} // namespace cryptz
