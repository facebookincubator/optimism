// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include "xsec_crypto/cryptz/cpp/logging/IDerivationCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpAeadCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpMacCryptoLogger.h"

namespace cryptz {

class NoOpDerivationCryptoLogger : public IDerivationCryptoLogger {
 public:
  NoOpDerivationCryptoLogger() = default;
  ~NoOpDerivationCryptoLogger() override = default;

  void logDeriveDerivationSuccess(
      const LogDeriveSuccessArgs& /*args*/) noexcept override {}
  void logDeriveDerivationFailure(
      const LogDeriveFailureArgs& /*args*/) noexcept override {}

  void logDeriveMacSuccess(
      const LogDeriveSuccessArgs& /*args*/) noexcept override {}
  void logDeriveMacFailure(
      const LogDeriveFailureArgs& /*args*/) noexcept override {}

  void logDeriveAeadSuccess(
      const LogDeriveSuccessArgs& /*args*/) noexcept override {}
  void logDeriveAeadFailure(
      const LogDeriveFailureArgs& /*args*/) noexcept override {}

  std::unique_ptr<IAeadCryptoLogger> createAeadCryptoLogger() override {
    return std::make_unique<NoOpAeadCryptoLogger>();
  }

  std::unique_ptr<IMacCryptoLogger> createMacCryptoLogger() override {
    return std::make_unique<NoOpMacCryptoLogger>();
  }

  std::unique_ptr<IDerivationCryptoLogger> createDerivationCryptoLogger()
      override {
    return std::make_unique<NoOpDerivationCryptoLogger>();
  }
};

} // namespace cryptz
