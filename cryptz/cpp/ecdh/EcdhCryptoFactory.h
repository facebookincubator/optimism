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
#include "xsec_crypto/cryptz/cpp/ecdh/IEcdhCrypto.h"
#include "xsec_crypto/cryptz/cpp/logging/IEcdhCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/structs/Keyset.h"

namespace cryptz {

/**
 * The logger is bound to the returned object and cannot be changed afterwards.
 * A caller needing a second logging destination for the same keys makes a
 * second object.
 */
class EcdhCryptoFactory {
 public:
  explicit EcdhCryptoFactory(std::unique_ptr<IKeysetLoader> loader);

  std::unique_ptr<IEcdhCrypto> make(
      std::string_view identifier,
      std::unique_ptr<IEcdhCryptoLogger> logger = nullptr);

  std::unique_ptr<IEcdhCrypto> make(
      std::unique_ptr<Keyset> keyset,
      std::unique_ptr<IEcdhCryptoLogger> logger = nullptr);

 private:
  std::unique_ptr<IKeysetLoader> loader_;
};

} // namespace cryptz
