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

#include "xsec_crypto/cryptz/cpp/common/IKeysetLoader.h"
#include "xsec_crypto/cryptz/cpp/hpke/IHpkeSealCrypto.h"
#include "xsec_crypto/cryptz/cpp/logging/IHpkeSealCryptoLogger.h"

namespace cryptz {

class HpkeSealCryptoFactory {
 public:
  explicit HpkeSealCryptoFactory(std::unique_ptr<IKeysetLoader> loader);

  std::unique_ptr<IHpkeSealCrypto> make(std::string_view identifier);

  std::unique_ptr<IHpkeSealCrypto> make(
      std::string_view identifier,
      std::unique_ptr<IHpkeSealCryptoLogger> logger);

 private:
  std::unique_ptr<IKeysetLoader> loader_;
};

} // namespace cryptz
