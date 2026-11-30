// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/derivation/DerivationCrypto.h"

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"

#include "xsec_crypto/cryptz/cpp/aead/AeadConstants.h"
#include "xsec_crypto/cryptz/cpp/aead/AeadCrypto.h"
#include "xsec_crypto/cryptz/cpp/aead/AeadKeyStates.h"
#include "xsec_crypto/cryptz/cpp/algos/aead/AeadAlgo.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/KdfAlgo.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/MacAlgo.h"
#include "xsec_crypto/cryptz/cpp/derivation/DerivationConstants.h"
#include "xsec_crypto/cryptz/cpp/derivation/DerivationKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpDerivationCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/mac/MacConstants.h"
#include "xsec_crypto/cryptz/cpp/mac/MacCrypto.h"
#include "xsec_crypto/cryptz/cpp/mac/MacKeyStates.h"

namespace cryptz {

namespace {

int64_t usecSince(std::chrono::steady_clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now() - start)
      .count();
}

// Maps a derivation key's algorithm to the algorithm name a derived AeadCrypto
// will report for its operations (matching a directly-constructed AeadCrypto).
std::string derivedAeadAlgoName(std::string_view derivationAlgo) {
  if (derivationAlgo == kHkdfSha256Aes256Gcm) {
    return std::string(kAes256Gcm);
  }
  throw CryptoException(
      "no derived AEAD algorithm for derivation algorithm: " +
      std::string(derivationAlgo));
}

// Maps a derivation key's algorithm to the algorithm name a derived MacCrypto
// will report for its operations (matching a directly-constructed MacCrypto).
std::string derivedMacAlgoName(std::string_view derivationAlgo) {
  if (derivationAlgo == kHkdfSha256HmacSha256) {
    return std::string(kHmacSha256);
  }
  throw CryptoException(
      "no derived MAC algorithm for derivation algorithm: " +
      std::string(derivationAlgo));
}

// Sums the key material each derived AeadCrypto produces, deriving the per-key
// output size from each key's own algorithm rather than assuming a uniform one.
std::size_t totalAeadKeyOutputSize(
    const std::vector<IDerivationKeyStates::Key>& keys) {
  std::size_t total = 0;
  for (const auto& key : keys) {
    total +=
        algos::aead::getKeyLength(algos::kdf::aeadAlgoFromString(key.algo));
  }
  return total;
}

// Sums the key material each derived MacCrypto produces, deriving the per-key
// output size from each key's own algorithm rather than assuming a uniform one.
std::size_t totalMacKeyOutputSize(
    const std::vector<IDerivationKeyStates::Key>& keys) {
  std::size_t total = 0;
  for (const auto& key : keys) {
    total += algos::mac::getKeyLength(algos::kdf::macAlgoFromString(key.algo));
  }
  return total;
}

// Sums the key material each derived DerivationCrypto produces, deriving the
// per-key output size from each key's own algorithm rather than assuming a
// uniform one.
std::size_t totalDerivationKeyOutputSize(
    const std::vector<IDerivationKeyStates::Key>& keys) {
  std::size_t total = 0;
  for (const auto& key : keys) {
    total += algos::kdf::getKeyLength(algos::kdf::kdfAlgoFromString(key.algo));
  }
  return total;
}

std::unique_ptr<IAeadCrypto> deriveAeadImpl(
    const IDerivationKeyStates& keys,
    std::span<const std::uint8_t> info,
    IDerivationCryptoLogger& logger) {
  auto start = std::chrono::steady_clock::now();
  const auto& allKeys = keys.getKeys();
  auto currentKeyIndex = keys.getCurrentKeyIndex();
  try {
    if (info.empty()) {
      throw CryptoInvalidInputException("info must not be empty");
    }

    std::vector<IAeadKeyStates::Key> derivedKeys;
    for (const auto& key : allKeys) {
      auto aead = key.kdf->deriveAead(info);
      if (!aead) {
        throw CryptoException("Kdf::deriveAead returned nullptr");
      }
      derivedKeys.push_back(
          IAeadKeyStates::Key{
              .header = key.header,
              .aead = std::move(aead),
              .algo = derivedAeadAlgoName(key.algo),
          });
    }

    auto aeadKeyStates = std::make_unique<AeadKeyStates>(
        std::move(derivedKeys), currentKeyIndex);
    auto result = std::make_unique<AeadCrypto>(
        std::move(aeadKeyStates), logger.createAeadCryptoLogger());
    logger.logDeriveAeadSuccess(
        {info.size() /* bytesIn */,
         totalAeadKeyOutputSize(allKeys) /* bytesOut */,
         usecSince(start)});
    return result;
  } catch (const std::exception& e) {
    logger.logDeriveAeadFailure(
        {&typeid(e), info.size() /* bytesIn */, usecSince(start)});
    throw;
  } catch (...) {
    logger.logDeriveAeadFailure(
        {nullptr, info.size() /* bytesIn */, usecSince(start)});
    throw;
  }
}

std::unique_ptr<IMacCrypto> deriveMacImpl(
    const IDerivationKeyStates& keys,
    std::span<const std::uint8_t> info,
    IDerivationCryptoLogger& logger) {
  auto start = std::chrono::steady_clock::now();
  const auto& allKeys = keys.getKeys();
  auto currentKeyIndex = keys.getCurrentKeyIndex();
  try {
    if (info.empty()) {
      throw CryptoInvalidInputException("info must not be empty");
    }

    std::vector<IMacKeyStates::Key> derivedKeys;
    for (const auto& key : allKeys) {
      auto mac = key.kdf->deriveMac(info);
      if (!mac) {
        throw CryptoException("Kdf::deriveMac returned nullptr");
      }
      derivedKeys.push_back(
          IMacKeyStates::Key{
              .header = key.header,
              .mac = std::move(mac),
              .algo = derivedMacAlgoName(key.algo),
          });
    }

    auto macKeyStates =
        std::make_unique<MacKeyStates>(std::move(derivedKeys), currentKeyIndex);
    auto result = std::make_unique<MacCrypto>(
        std::move(macKeyStates), logger.createMacCryptoLogger());
    logger.logDeriveMacSuccess(
        {info.size() /* bytesIn */,
         totalMacKeyOutputSize(allKeys) /* bytesOut */,
         usecSince(start)});
    return result;
  } catch (const std::exception& e) {
    logger.logDeriveMacFailure(
        {&typeid(e), info.size() /* bytesIn */, usecSince(start)});
    throw;
  } catch (...) {
    logger.logDeriveMacFailure(
        {nullptr, info.size() /* bytesIn */, usecSince(start)});
    throw;
  }
}

std::unique_ptr<IDerivationCrypto> deriveDerivationImpl(
    const IDerivationKeyStates& keys,
    std::span<const std::uint8_t> info,
    IDerivationCryptoLogger& logger) {
  auto start = std::chrono::steady_clock::now();
  const auto& allKeys = keys.getKeys();
  auto currentKeyIndex = keys.getCurrentKeyIndex();
  try {
    if (info.empty()) {
      throw CryptoInvalidInputException("info must not be empty");
    }

    std::vector<IDerivationKeyStates::Key> derivedKeys;
    for (const auto& key : allKeys) {
      auto derivedKdf = key.kdf->deriveKdf(info);
      if (!derivedKdf) {
        throw CryptoException("Kdf::deriveKdf returned nullptr");
      }
      // A derived derivation crypto keeps the same derivation algorithm so that
      // further derivations from it resolve the correct downstream algorithm.
      derivedKeys.push_back(
          IDerivationKeyStates::Key{
              .header = key.header,
              .kdf = std::move(derivedKdf),
              .algo = key.algo,
          });
    }

    auto derivationKeyStates = std::make_unique<DerivationKeyStates>(
        std::move(derivedKeys), currentKeyIndex);
    auto result = std::make_unique<DerivationCrypto>(
        std::move(derivationKeyStates), logger.createDerivationCryptoLogger());
    logger.logDeriveDerivationSuccess(
        {info.size() /* bytesIn */,
         totalDerivationKeyOutputSize(allKeys) /* bytesOut */,
         usecSince(start)});
    return result;
  } catch (const std::exception& e) {
    logger.logDeriveDerivationFailure(
        {&typeid(e), info.size() /* bytesIn */, usecSince(start)});
    throw;
  } catch (...) {
    logger.logDeriveDerivationFailure(
        {nullptr, info.size() /* bytesIn */, usecSince(start)});
    throw;
  }
}

} // namespace

DerivationCrypto::DerivationCrypto(std::unique_ptr<IDerivationKeyStates> keys)
    : DerivationCrypto(
          std::move(keys),
          std::make_unique<NoOpDerivationCryptoLogger>()) {}

DerivationCrypto::DerivationCrypto(
    std::unique_ptr<IDerivationKeyStates> keys,
    std::unique_ptr<IDerivationCryptoLogger> logger)
    : keys_{std::move(keys)}, logger_{std::move(logger)} {
  if (!keys_) {
    throw CryptoInitializationException(
        "IDerivationKeyStates must not be null");
  }
  if (!logger_) {
    throw std::invalid_argument("IDerivationCryptoLogger must not be null");
  }
}

std::unique_ptr<IAeadCrypto> DerivationCrypto::deriveAeadCrypto(
    std::span<const std::uint8_t> info) const {
  return deriveAeadImpl(*keys_, info, *logger_);
}

std::unique_ptr<IMacCrypto> DerivationCrypto::deriveMacCrypto(
    std::span<const std::uint8_t> info) const {
  return deriveMacImpl(*keys_, info, *logger_);
}

std::unique_ptr<IDerivationCrypto> DerivationCrypto::deriveDerivationCrypto(
    std::span<const std::uint8_t> info) const {
  return deriveDerivationImpl(*keys_, info, *logger_);
}

std::unique_ptr<IAeadCrypto> DerivationCrypto::deriveAeadCrypto(
    std::span<const std::uint8_t> info,
    IDerivationCryptoLogger* logger) const {
  return deriveAeadImpl(*keys_, info, logger ? *logger : *logger_);
}

std::unique_ptr<IMacCrypto> DerivationCrypto::deriveMacCrypto(
    std::span<const std::uint8_t> info,
    IDerivationCryptoLogger* logger) const {
  return deriveMacImpl(*keys_, info, logger ? *logger : *logger_);
}

std::unique_ptr<IDerivationCrypto> DerivationCrypto::deriveDerivationCrypto(
    std::span<const std::uint8_t> info,
    IDerivationCryptoLogger* logger) const {
  return deriveDerivationImpl(*keys_, info, logger ? *logger : *logger_);
}

} // namespace cryptz
