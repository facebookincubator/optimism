// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <memory>

#include "xsec_crypto/cryptz/cpp/derivation/IDerivationKeyStates.h"
#include "xsec_crypto/cryptz/cpp/derivation/ILoggableDerivationCrypto.h"
#include "xsec_crypto/cryptz/cpp/logging/IDerivationCryptoLogger.h"

namespace cryptz {

class DerivationCrypto : public ILoggableDerivationCrypto {
 public:
  explicit DerivationCrypto(std::unique_ptr<IDerivationKeyStates> keys);
  DerivationCrypto(
      std::unique_ptr<IDerivationKeyStates> keys,
      std::unique_ptr<IDerivationCryptoLogger> logger);

  std::unique_ptr<IAeadCrypto> deriveAeadCrypto(
      std::span<const std::uint8_t> info) const override;

  std::unique_ptr<IMacCrypto> deriveMacCrypto(
      std::span<const std::uint8_t> info) const override;

  std::unique_ptr<IDerivationCrypto> deriveDerivationCrypto(
      std::span<const std::uint8_t> info) const override;

  std::unique_ptr<IAeadCrypto> deriveAeadCrypto(
      std::span<const std::uint8_t> info,
      IDerivationCryptoLogger* logger) const override;

  std::unique_ptr<IMacCrypto> deriveMacCrypto(
      std::span<const std::uint8_t> info,
      IDerivationCryptoLogger* logger) const override;

  std::unique_ptr<IDerivationCrypto> deriveDerivationCrypto(
      std::span<const std::uint8_t> info,
      IDerivationCryptoLogger* logger) const override;

 private:
  std::unique_ptr<IDerivationKeyStates> keys_;
  mutable std::unique_ptr<IDerivationCryptoLogger> logger_;
};

} // namespace cryptz
