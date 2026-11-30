// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <memory>

#include "xsec_crypto/cryptz/cpp/hpke/IHpkeOpenCrypto.h"
#include "xsec_crypto/cryptz/cpp/hpke/IHpkeOpenKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/IHpkeOpenCryptoLogger.h"

namespace cryptz {

class HpkeOpenCrypto : public IHpkeOpenCrypto {
 public:
  explicit HpkeOpenCrypto(std::unique_ptr<IHpkeOpenKeyStates> keys);

  HpkeOpenCrypto(
      std::unique_ptr<IHpkeOpenKeyStates> keys,
      std::unique_ptr<IHpkeOpenCryptoLogger> logger);

  std::vector<std::uint8_t> open(
      std::span<const std::uint8_t> ciphertext,
      std::span<const std::uint8_t> info,
      std::span<const std::uint8_t> aad) override;

  std::string open(
      std::string_view ciphertext,
      std::string_view info,
      std::string_view aad) override;

 private:
  std::unique_ptr<IHpkeOpenKeyStates> keys_;
  std::unique_ptr<IHpkeOpenCryptoLogger> logger_;
};

} // namespace cryptz
