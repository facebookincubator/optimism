// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/ecdh/EcdhCryptoFactory.h"

#include "xsec_crypto/cryptz/cpp/algos/ecdh/p256/EcdhP256.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/ecdh/EcdhConstants.h"
#include "xsec_crypto/cryptz/cpp/ecdh/EcdhCrypto.h"
#include "xsec_crypto/cryptz/cpp/ecdh/EcdhKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpEcdhCryptoLogger.h"

namespace cryptz {
namespace {

// Returns nullptr for an unsupported algorithm or invalid key material rather
// than throwing, so callers can decide whether to throw or report an error.
std::unique_ptr<algos::ecdh::Ecdh> makeEcdh(const Key& key) {
  if (key.algorithm == kEcdhP256) {
    return algos::ecdh::p256::make(key.keyBytes);
  }
  return nullptr;
}

} // namespace

EcdhCryptoFactory::EcdhCryptoFactory(std::unique_ptr<IKeysetLoader> loader)
    : loader_(std::move(loader)) {}

std::unique_ptr<IEcdhCrypto> EcdhCryptoFactory::make(
    std::string_view identifier,
    std::unique_ptr<IEcdhCryptoLogger> logger) {
  if (loader_ == nullptr) {
    throw CryptoException("loader is null");
  }
  auto keyset = loader_->load(identifier);
  return make(std::move(keyset), std::move(logger));
}

std::unique_ptr<IEcdhCrypto> EcdhCryptoFactory::make(
    std::unique_ptr<Keyset> keyset,
    std::unique_ptr<IEcdhCryptoLogger> logger) {
  if (keyset == nullptr) {
    throw CryptoException("keyset is null");
  }
  if (logger == nullptr) {
    logger = std::make_unique<NoOpEcdhCryptoLogger>();
  }

  std::vector<IEcdhKeyStates::Key> ecdhKeys;
  ecdhKeys.reserve(keyset->keys.size());
  for (auto& key : keyset->keys) {
    auto ecdh = makeEcdh(key);
    if (!ecdh) {
      throw CryptoInitializationException(
          "failed to build ECDH key states from keyset");
    }
    ecdhKeys.push_back(
        IEcdhKeyStates::Key{
            .keyPrefix = std::move(key.prefix),
            .ecdh = std::move(ecdh),
            .algo = std::move(key.algorithm),
        });
  }

  auto keyStates = std::make_unique<EcdhKeyStates>(
      std::move(ecdhKeys), keyset->primaryIndex);
  return std::make_unique<EcdhCrypto>(std::move(keyStates), std::move(logger));
}

} // namespace cryptz
