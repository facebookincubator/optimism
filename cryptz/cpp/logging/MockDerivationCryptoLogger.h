// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <gmock/gmock.h>

#include "xsec_crypto/cryptz/cpp/logging/IDerivationCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpAeadCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpDerivationCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpMacCryptoLogger.h"

namespace cryptz {

class MockDerivationCryptoLogger : public IDerivationCryptoLogger {
 public:
  MockDerivationCryptoLogger() {
    ON_CALL(*this, createAeadCryptoLogger()).WillByDefault([]() {
      return std::make_unique<NoOpAeadCryptoLogger>();
    });
    ON_CALL(*this, createMacCryptoLogger()).WillByDefault([]() {
      return std::make_unique<NoOpMacCryptoLogger>();
    });
    ON_CALL(*this, createDerivationCryptoLogger()).WillByDefault([]() {
      return std::make_unique<NoOpDerivationCryptoLogger>();
    });
  }

  MOCK_METHOD(
      void,
      logDeriveDerivationSuccess,
      (const LogDeriveSuccessArgs&),
      (noexcept, override));
  MOCK_METHOD(
      void,
      logDeriveDerivationFailure,
      (const LogDeriveFailureArgs&),
      (noexcept, override));
  MOCK_METHOD(
      void,
      logDeriveMacSuccess,
      (const LogDeriveSuccessArgs&),
      (noexcept, override));
  MOCK_METHOD(
      void,
      logDeriveMacFailure,
      (const LogDeriveFailureArgs&),
      (noexcept, override));
  MOCK_METHOD(
      void,
      logDeriveAeadSuccess,
      (const LogDeriveSuccessArgs&),
      (noexcept, override));
  MOCK_METHOD(
      void,
      logDeriveAeadFailure,
      (const LogDeriveFailureArgs&),
      (noexcept, override));
  MOCK_METHOD(
      std::unique_ptr<IAeadCryptoLogger>,
      createAeadCryptoLogger,
      (),
      (override));
  MOCK_METHOD(
      std::unique_ptr<IMacCryptoLogger>,
      createMacCryptoLogger,
      (),
      (override));
  MOCK_METHOD(
      std::unique_ptr<IDerivationCryptoLogger>,
      createDerivationCryptoLogger,
      (),
      (override));
};

} // namespace cryptz
