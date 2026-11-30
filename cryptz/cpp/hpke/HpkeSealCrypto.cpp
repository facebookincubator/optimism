// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/hpke/HpkeSealCrypto.h"

#include <chrono>
#include <cstdint>
#include <string>

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpHpkeSealCryptoLogger.h"

#include "xsec_crypto/cryptz/cpp/utils/Cast.h"
#include "xsec_crypto/cryptz/cpp/utils/SpanMuncher.h"

namespace cryptz {
namespace {

template <typename OutputBuffer>
OutputBuffer sealImpl(
    const IHpkeSealKeyStates::Key& key,
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> info,
    std::span<const std::uint8_t> aad) {
  const auto& [header, hpkeSeal] = key;
  const auto encLen = hpkeSeal->encapsulatedKeySize();
  const auto tagLen = hpkeSeal->tagSize();

  OutputBuffer output;
  output.resize(header.size() + encLen + plaintext.size() + tagLen);

  util::SpanMuncher muncher(
      {reinterpret_cast<std::uint8_t*>(output.data()), output.size()});
  muncher.writeBytes(header);

  auto encapsulated = muncher.stripPrefix(encLen);
  auto ciphertext = std::span<std::uint8_t>(muncher);

  if (!hpkeSeal->singleShotSealBase(
          info, aad, plaintext, encapsulated, ciphertext)) {
    throw CryptoException("HPKE seal failed");
  }

  return output;
}

std::int64_t usecSince(std::chrono::steady_clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now() - start)
      .count();
}

} // namespace

HpkeSealCrypto::HpkeSealCrypto(std::unique_ptr<IHpkeSealKeyStates> keys)
    : HpkeSealCrypto(
          std::move(keys),
          std::make_unique<NoOpHpkeSealCryptoLogger>()) {}

HpkeSealCrypto::HpkeSealCrypto(
    std::unique_ptr<IHpkeSealKeyStates> keys,
    std::unique_ptr<IHpkeSealCryptoLogger> logger)
    : keys_{std::move(keys)}, logger_{std::move(logger)} {
  if (!keys_) {
    throw CryptoInitializationException("IHpkeSealKeyStates must not be null");
  }
  if (!logger_) {
    throw CryptoInitializationException(
        "IHpkeSealCryptoLogger must not be null");
  }
}

std::vector<std::uint8_t> HpkeSealCrypto::seal(
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> info,
    std::span<const std::uint8_t> aad) {
  auto start = std::chrono::steady_clock::now();
  const IHpkeSealKeyStates::Key* currentKey = nullptr;
  try {
    currentKey = keys_->getCurrentKey();
    if (!currentKey) {
      throw CryptoException("no current key available for seal");
    }
    auto result =
        sealImpl<std::vector<std::uint8_t>>(*currentKey, plaintext, info, aad);
    logger_->logSealSuccess(
        {.header = currentKey->first,
         // The key state does not expose an algorithm name.
         .algo = "",
         .plaintextSize = plaintext.size(),
         .ciphertextSize = result.size(),
         .durationUsec = usecSince(start)});
    return result;
  } catch (const std::exception& e) {
    logger_->logSealFailure(
        {.header =
             currentKey ? currentKey->first : std::span<const std::uint8_t>{},
         // The key state does not expose an algorithm name.
         .algo = "",
         .plaintextSize = plaintext.size(),
         .exceptionType = &typeid(e),
         .durationUsec = usecSince(start)});
    throw;
  }
}

std::string HpkeSealCrypto::seal(
    std::string_view plaintext,
    std::string_view info,
    std::string_view aad) {
  auto start = std::chrono::steady_clock::now();
  const IHpkeSealKeyStates::Key* currentKey = nullptr;
  try {
    currentKey = keys_->getCurrentKey();
    if (!currentKey) {
      throw CryptoException("no current key available for seal");
    }
    auto result = sealImpl<std::string>(
        *currentKey,
        util::toSpan(plaintext),
        util::toSpan(info),
        util::toSpan(aad));
    logger_->logSealSuccess(
        {.header = currentKey->first,
         // The key state does not expose an algorithm name.
         .algo = "",
         .plaintextSize = plaintext.size(),
         .ciphertextSize = result.size(),
         .durationUsec = usecSince(start)});
    return result;
  } catch (const std::exception& e) {
    logger_->logSealFailure(
        {.header =
             currentKey ? currentKey->first : std::span<const std::uint8_t>{},
         // The key state does not expose an algorithm name.
         .algo = "",
         .plaintextSize = plaintext.size(),
         .exceptionType = &typeid(e),
         .durationUsec = usecSince(start)});
    throw;
  }
}

} // namespace cryptz
