// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <memory>

#include "xsec_crypto/cryptz/cpp/hpke/IHpkeSealCrypto.h"
#include "xsec_crypto/cryptz/cpp/hpke/IHpkeSealKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/IHpkeSealCryptoLogger.h"

namespace cryptz {

class HpkeSealCrypto : public IHpkeSealCrypto {
 public:
  explicit HpkeSealCrypto(std::unique_ptr<IHpkeSealKeyStates> keys);

  HpkeSealCrypto(
      std::unique_ptr<IHpkeSealKeyStates> keys,
      std::unique_ptr<IHpkeSealCryptoLogger> logger);

  std::vector<std::uint8_t> seal(
      std::span<const std::uint8_t> plaintext,
      std::span<const std::uint8_t> info,
      std::span<const std::uint8_t> aad) override;

  std::string seal(
      std::string_view plaintext,
      std::string_view info,
      std::string_view aad) override;

 private:
  std::unique_ptr<IHpkeSealKeyStates> keys_;
  std::unique_ptr<IHpkeSealCryptoLogger> logger_;
};

} // namespace cryptz
