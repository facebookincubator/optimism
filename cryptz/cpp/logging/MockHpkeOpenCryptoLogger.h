// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <gmock/gmock.h>

#include "xsec_crypto/cryptz/cpp/logging/IHpkeOpenCryptoLogger.h"

namespace cryptz {

class MockHpkeOpenCryptoLogger : public IHpkeOpenCryptoLogger {
 public:
  MOCK_METHOD(
      void,
      logOpenSuccess,
      (const OpenSuccessArgs& args),
      (noexcept, override));

  MOCK_METHOD(
      void,
      logOpenFailure,
      (const OpenFailureArgs& args),
      (noexcept, override));
};

} // namespace cryptz
