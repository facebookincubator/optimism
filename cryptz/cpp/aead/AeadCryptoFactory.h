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

#include "xsec_crypto/cryptz/cpp/aead/IAeadCrypto.h"
#include "xsec_crypto/cryptz/cpp/aead/INoThrowAeadCrypto.h"
#include "xsec_crypto/cryptz/cpp/common/IKeysetLoader.h"
#include "xsec_crypto/cryptz/cpp/logging/IAeadCryptoLogger.h"

namespace cryptz {

class AeadCryptoFactory {
 public:
  explicit AeadCryptoFactory(std::unique_ptr<IKeysetLoader> loader);

  std::unique_ptr<IAeadCrypto> make(std::string_view identifier);

  std::unique_ptr<IAeadCrypto> make(
      std::string_view identifier,
      std::unique_ptr<IAeadCryptoLogger> logger);

  std::unique_ptr<IAeadCrypto> make(
      std::unique_ptr<Keyset> keyset,
      std::unique_ptr<IAeadCryptoLogger> logger = nullptr);

  // Builds a non-throwing AEAD crypto object from a keyset. The non-throwing
  // API does not log, so unlike make() it takes no logger. Returns nullptr if
  // the keyset is null or cannot be turned into key states (e.g. unsupported
  // algorithm or invalid key material) rather than throwing.
  std::unique_ptr<INoThrowAeadCrypto> makeNoThrow(
      std::unique_ptr<Keyset> keyset) noexcept;

 private:
  std::unique_ptr<IKeysetLoader> loader_;
};

} // namespace cryptz
