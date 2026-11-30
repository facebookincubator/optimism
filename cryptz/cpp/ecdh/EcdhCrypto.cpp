// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/ecdh/EcdhCrypto.h"

#include <algorithm>
#include <chrono>
#include <cstdint>

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpEcdhCryptoLogger.h"

namespace cryptz {
namespace {

std::int64_t usecSince(std::chrono::steady_clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now() - start)
      .count();
}

memory::SecureBytes computeSharedSecretImpl(
    const IEcdhKeyStates& keys,
    std::span<const std::uint8_t> peerPublicKey,
    std::span<const std::uint8_t> selfKeyPrefix,
    IEcdhCryptoLogger& logger) {
  auto start = std::chrono::steady_clock::now();
  const IEcdhKeyStates::Key* matchedKey = nullptr;
  try {
    // At most one key can match: EcdhKeyStates rejects duplicate prefixes.
    for (const auto& key : keys.getKeys()) {
      if (std::ranges::equal(key.keyPrefix, selfKeyPrefix)) {
        matchedKey = &key;
        break;
      }
    }
    if (!matchedKey) {
      throw CryptoMissingKeyException(
          "no ECDH key matches the requested key prefix");
    }

    memory::SecureBytes sharedSecret(matchedKey->ecdh->sharedSecretSize());
    if (!matchedKey->ecdh->computeSharedSecret(peerPublicKey, sharedSecret)) {
      throw CryptoInvalidInputException("ECDH shared secret derivation failed");
    }

    logger.logComputeSharedSecretSuccess(
        {.selfKeyPrefix = matchedKey->keyPrefix,
         .algo = matchedKey->algo,
         .peerPublicKeySize = peerPublicKey.size(),
         .sharedSecretSize = sharedSecret.size(),
         .durationUsec = usecSince(start)});
    return sharedSecret;
  } catch (const std::exception& e) {
    logger.logComputeSharedSecretFailure(
        {.selfKeyPrefix = selfKeyPrefix,
         .algo = matchedKey ? matchedKey->algo : "",
         .peerPublicKeySize = peerPublicKey.size(),
         .exceptionType = &typeid(e),
         .durationUsec = usecSince(start)});
    throw;
  }
}

} // namespace

EcdhCrypto::EcdhCrypto(std::unique_ptr<IEcdhKeyStates> keys)
    : EcdhCrypto(std::move(keys), std::make_unique<NoOpEcdhCryptoLogger>()) {}

EcdhCrypto::EcdhCrypto(
    std::unique_ptr<IEcdhKeyStates> keys,
    std::unique_ptr<IEcdhCryptoLogger> logger)
    : keys_{std::move(keys)}, logger_{std::move(logger)} {
  if (!keys_) {
    throw CryptoInitializationException("IEcdhKeyStates must not be null");
  }
  if (!logger_) {
    throw CryptoInitializationException("IEcdhCryptoLogger must not be null");
  }
}

memory::SecureBytes EcdhCrypto::computeSharedSecret(
    std::span<const std::uint8_t> peerPublicKey,
    std::span<const std::uint8_t> selfKeyPrefix) const {
  return computeSharedSecretImpl(
      *keys_, peerPublicKey, selfKeyPrefix, *logger_);
}

} // namespace cryptz
