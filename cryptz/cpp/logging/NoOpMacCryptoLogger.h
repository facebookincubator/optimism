// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include "xsec_crypto/cryptz/cpp/logging/IMacCryptoLogger.h"

namespace cryptz {

class NoOpMacCryptoLogger : public IMacCryptoLogger {
 public:
  void logMacSuccess(const MacSuccessArgs& /*args*/) noexcept override {}

  void logMacFailure(const MacFailureArgs& /*args*/) noexcept override {}

  void logIsValidMacSuccess(
      const IsValidMacSuccessArgs& /*args*/) noexcept override {}

  void logIsValidMacFailure(
      const IsValidMacFailureArgs& /*args*/) noexcept override {}
};

} // namespace cryptz
