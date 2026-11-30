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
#include "xsec_crypto/cryptz/cpp/hpke/IHpkeOpenCrypto.h"
#include "xsec_crypto/cryptz/cpp/logging/IHpkeOpenCryptoLogger.h"

namespace cryptz {

class HpkeOpenCryptoFactory {
 public:
  explicit HpkeOpenCryptoFactory(std::unique_ptr<IKeysetLoader> loader);

  std::unique_ptr<IHpkeOpenCrypto> make(std::string_view identifier);

  std::unique_ptr<IHpkeOpenCrypto> make(
      std::string_view identifier,
      std::unique_ptr<IHpkeOpenCryptoLogger> logger);

 private:
  std::unique_ptr<IKeysetLoader> loader_;
};

} // namespace cryptz
