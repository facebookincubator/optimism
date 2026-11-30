// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <gmock/gmock.h>

#include "xsec_crypto/cryptz/cpp/logging/IHpkeSealCryptoLogger.h"

namespace cryptz {

class MockHpkeSealCryptoLogger : public IHpkeSealCryptoLogger {
 public:
  MOCK_METHOD(
      void,
      logSealSuccess,
      (const SealSuccessArgs& args),
      (noexcept, override));

  MOCK_METHOD(
      void,
      logSealFailure,
      (const SealFailureArgs& args),
      (noexcept, override));
};

} // namespace cryptz
