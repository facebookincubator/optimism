// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include "xsec_crypto/cryptz/cpp/logging/IAeadCryptoLogger.h"

namespace cryptz {

class NoOpAeadCryptoLogger : public IAeadCryptoLogger {
 public:
  void logEncryptSuccess(const EncryptSuccessArgs& /*args*/) noexcept override {
  }

  void logEncryptFailure(const EncryptFailureArgs& /*args*/) noexcept override {
  }

  void logDecryptSuccess(const DecryptSuccessArgs& /*args*/) noexcept override {
  }

  void logDecryptFailure(const DecryptFailureArgs& /*args*/) noexcept override {
  }
};

} // namespace cryptz
