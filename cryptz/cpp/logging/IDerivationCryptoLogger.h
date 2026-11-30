// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>
#include <memory>
#include <typeinfo>

#include "xsec_crypto/cryptz/cpp/logging/IAeadCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/logging/IMacCryptoLogger.h"

namespace cryptz {

class IDerivationCryptoLogger {
 public:
  virtual ~IDerivationCryptoLogger() = default;

  struct LogDeriveSuccessArgs {
    std::size_t infoSize; // bytes in
    std::size_t totalKeyOutputSize; // bytes out
    int64_t aggregatedTimeUsec;
  };

  struct LogDeriveFailureArgs {
    const std::type_info* exceptionTypePtr = nullptr;
    std::size_t infoSize; // bytes in
    int64_t aggregatedTimeUsec;
  };

  virtual void logDeriveDerivationSuccess(
      const LogDeriveSuccessArgs& args) noexcept = 0;
  virtual void logDeriveDerivationFailure(
      const LogDeriveFailureArgs& args) noexcept = 0;

  virtual void logDeriveMacSuccess(
      const LogDeriveSuccessArgs& args) noexcept = 0;
  virtual void logDeriveMacFailure(
      const LogDeriveFailureArgs& args) noexcept = 0;

  virtual void logDeriveAeadSuccess(
      const LogDeriveSuccessArgs& args) noexcept = 0;
  virtual void logDeriveAeadFailure(
      const LogDeriveFailureArgs& args) noexcept = 0;

  virtual std::unique_ptr<IAeadCryptoLogger> createAeadCryptoLogger() = 0;
  virtual std::unique_ptr<IMacCryptoLogger> createMacCryptoLogger() = 0;
  virtual std::unique_ptr<IDerivationCryptoLogger>
  createDerivationCryptoLogger() = 0;
};

} // namespace cryptz
