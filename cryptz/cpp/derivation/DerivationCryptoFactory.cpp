// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/derivation/DerivationCryptoFactory.h"

#include <stdexcept>
#include <string>
#include <utility>

#include "xsec_crypto/cryptz/cpp/algos/aead/AeadAlgo.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/KdfImpl.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/MacAlgo.h"
#include "xsec_crypto/cryptz/cpp/derivation/DerivationConstants.h"
#include "xsec_crypto/cryptz/cpp/derivation/DerivationCrypto.h"
#include "xsec_crypto/cryptz/cpp/derivation/DerivationKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpDerivationCryptoLogger.h"

namespace cryptz {

namespace {

std::unique_ptr<algos::kdf::Kdf> makeKdf(const Key& key) {
  if (key.algorithm == kHkdfSha256Aes256Gcm) {
    return algos::kdf::makeHkdfSha256(
        key.keyBytes, algos::aead::AeadAlgo::AES_256_GCM);
  } else if (key.algorithm == kHkdfSha256HmacSha256) {
    return algos::kdf::makeHkdfSha256(
        key.keyBytes, algos::mac::MacAlgo::HMAC_SHA256);
  }
  throw std::runtime_error("unsupported algorithm: " + key.algorithm);
}

} // namespace

DerivationCryptoFactory::DerivationCryptoFactory(
    std::unique_ptr<IDerivationKeysetLoader> loader)
    : loader_{std::move(loader)} {
  if (!loader_) {
    throw std::invalid_argument(
        "IDerivationKeysetLoader must not be null, use default constructor if no loader");
  }
}
std::unique_ptr<IDerivationCrypto> DerivationCryptoFactory::make(
    std::string_view identifier) {
  return make(identifier, std::make_unique<NoOpDerivationCryptoLogger>());
}

std::unique_ptr<IDerivationCrypto> DerivationCryptoFactory::make(
    std::string_view identifier,
    std::unique_ptr<IDerivationCryptoLogger> logger) {
  if (!loader_) {
    throw std::runtime_error(
        "loader is null; use make(keyset, logger) instead");
  }
  auto keyset = loader_->load(identifier);
  return make(std::move(keyset), std::move(logger));
}

std::unique_ptr<IDerivationCrypto> DerivationCryptoFactory::make(
    std::unique_ptr<Keyset> keyset,
    std::unique_ptr<IDerivationCryptoLogger> logger) {
  if (keyset == nullptr) {
    throw std::runtime_error("keyset is null");
  }
  if (logger == nullptr) {
    logger = std::make_unique<NoOpDerivationCryptoLogger>();
  }

  std::vector<IDerivationKeyStates::Key> keys;
  keys.reserve(keyset->keys.size());

  for (auto& key : keyset->keys) {
    auto kdf = makeKdf(key);
    if (kdf == nullptr) {
      throw std::runtime_error("failed to create kdf");
    }
    keys.push_back(
        IDerivationKeyStates::Key{
            .header = std::move(key.prefix),
            .kdf = std::move(kdf),
            .algo = std::move(key.algorithm),
        });
  }

  auto keyStates = std::make_unique<DerivationKeyStates>(
      std::move(keys), keyset->primaryIndex);
  return std::make_unique<DerivationCrypto>(
      std::move(keyStates), std::move(logger));
}

} // namespace cryptz
