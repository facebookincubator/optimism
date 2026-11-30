// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <memory>
#include <string_view>

#include "xsec_crypto/cryptz/cpp/derivation/IDerivationCrypto.h"
#include "xsec_crypto/cryptz/cpp/derivation/IDerivationKeysetLoader.h"
#include "xsec_crypto/cryptz/cpp/logging/IDerivationCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/structs/Keyset.h"

namespace cryptz {

class DerivationCryptoFactory {
 public:
  DerivationCryptoFactory() = default;
  explicit DerivationCryptoFactory(
      std::unique_ptr<IDerivationKeysetLoader> loader);

  std::unique_ptr<IDerivationCrypto> make(std::string_view identifier);
  std::unique_ptr<IDerivationCrypto> make(
      std::string_view identifier,
      std::unique_ptr<IDerivationCryptoLogger> logger);

  std::unique_ptr<IDerivationCrypto> make(
      std::unique_ptr<Keyset> keyset,
      std::unique_ptr<IDerivationCryptoLogger> logger = nullptr);

 private:
  std::unique_ptr<IDerivationKeysetLoader> loader_;
};

} // namespace cryptz
