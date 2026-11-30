// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include "xsec_crypto/cryptz/cpp/derivation/IDerivationCrypto.h"

namespace cryptz {

class IDerivationCryptoLogger;

class ILoggableDerivationCrypto : public IDerivationCrypto {
 public:
  ~ILoggableDerivationCrypto() override = default;

  using IDerivationCrypto::deriveAeadCrypto;
  using IDerivationCrypto::deriveDerivationCrypto;
  using IDerivationCrypto::deriveMacCrypto;

  virtual std::unique_ptr<IAeadCrypto> deriveAeadCrypto(
      std::span<const std::uint8_t> info,
      IDerivationCryptoLogger* logger) const = 0;

  virtual std::unique_ptr<IMacCrypto> deriveMacCrypto(
      std::span<const std::uint8_t> info,
      IDerivationCryptoLogger* logger) const = 0;

  virtual std::unique_ptr<IDerivationCrypto> deriveDerivationCrypto(
      std::span<const std::uint8_t> info,
      IDerivationCryptoLogger* logger) const = 0;
};

} // namespace cryptz
