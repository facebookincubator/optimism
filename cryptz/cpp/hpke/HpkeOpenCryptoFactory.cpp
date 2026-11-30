// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenCryptoFactory.h"

#include <memory>

#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-x25519-sha256-aes128gcm/HpkeOpenX25519Sha256Aes128Gcm.h"
#ifdef CRYPTZ_ENABLE_PQC
#include "xsec_crypto/cryptz/cpp/algos/hpke/hpke-xwing-sha256-aes128gcm/HpkeOpenXWingSha256Aes128Gcm.h"
#endif
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeConstants.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenCrypto.h"
#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpHpkeOpenCryptoLogger.h"

namespace cryptz {
namespace {

std::unique_ptr<algos::hpke::HpkeOpen> makeHpkeOpen(const Key& key) {
  if (key.algorithm == kX25519Sha256Aes128Gcm) {
    return algos::hpke::x25519sha256aes128gcm::makeOpen(key.keyBytes);
  }
#ifdef CRYPTZ_ENABLE_PQC
  if (key.algorithm == kXWingSha256Aes128Gcm) {
    return algos::hpke::xwingsha256aes128gcm::makeOpen(key.keyBytes);
  }
#endif
  throw CryptoException("unsupported algorithm: " + key.algorithm);
}

} // namespace

HpkeOpenCryptoFactory::HpkeOpenCryptoFactory(
    std::unique_ptr<IKeysetLoader> loader)
    : loader_(std::move(loader)) {}

std::unique_ptr<IHpkeOpenCrypto> HpkeOpenCryptoFactory::make(
    std::string_view identifier) {
  return make(identifier, std::make_unique<NoOpHpkeOpenCryptoLogger>());
}

std::unique_ptr<IHpkeOpenCrypto> HpkeOpenCryptoFactory::make(
    std::string_view identifier,
    std::unique_ptr<IHpkeOpenCryptoLogger> logger) {
  auto keyset = loader_->load(identifier);

  std::vector<IHpkeOpenKeyStates::Key> openKeys;
  for (auto& key : keyset->keys) {
    openKeys.emplace_back(std::move(key.prefix), makeHpkeOpen(key));
  }

  auto keyStates = std::make_unique<HpkeOpenKeyStates>(std::move(openKeys));
  return std::make_unique<HpkeOpenCrypto>(
      std::move(keyStates), std::move(logger));
}

} // namespace cryptz
