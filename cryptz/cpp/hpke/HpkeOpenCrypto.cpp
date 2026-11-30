// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenCrypto.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <string>

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpHpkeOpenCryptoLogger.h"

#include "xsec_crypto/cryptz/cpp/utils/Cast.h"
#include "xsec_crypto/cryptz/cpp/utils/SpanMuncher.h"

namespace cryptz {
namespace {

template <typename OutputBuffer>
struct OpenResult {
  OutputBuffer plaintext;
  std::span<const std::uint8_t> header;
};

template <typename OutputBuffer>
OpenResult<OutputBuffer> openImpl(
    const std::vector<IHpkeOpenKeyStates::Key>& keys,
    std::span<const std::uint8_t> ciphertext,
    std::span<const std::uint8_t> info,
    std::span<const std::uint8_t> aad) {
  for (const auto& [header, hpkeOpen] : keys) {
    const auto encLen = hpkeOpen->encapsulatedKeySize();
    const auto tagLen = hpkeOpen->tagSize();
    if (header.size() >= ciphertext.size()) {
      continue;
    }
    if (!std::equal(header.begin(), header.end(), ciphertext.begin())) {
      continue;
    }
    if (ciphertext.size() < header.size() + encLen + tagLen) {
      continue;
    }

    util::ConstSpanMuncher muncher(ciphertext);
    muncher.stripPrefix(header.size());
    auto encapsulated = muncher.stripPrefix(encLen);
    auto rawCiphertext = std::span<const std::uint8_t>(muncher);

    const auto ptLen = rawCiphertext.size() - tagLen;
    OutputBuffer plaintext;
    plaintext.resize(ptLen);
    if (hpkeOpen->singleShotOpenBase(
            encapsulated,
            info,
            aad,
            rawCiphertext,
            {reinterpret_cast<std::uint8_t*>(plaintext.data()),
             plaintext.size()})) {
      return {std::move(plaintext), header};
    }
  }
  throw CryptoException("HPKE open failed");
}

std::int64_t usecSince(std::chrono::steady_clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now() - start)
      .count();
}

} // namespace

HpkeOpenCrypto::HpkeOpenCrypto(std::unique_ptr<IHpkeOpenKeyStates> keys)
    : HpkeOpenCrypto(
          std::move(keys),
          std::make_unique<NoOpHpkeOpenCryptoLogger>()) {}

HpkeOpenCrypto::HpkeOpenCrypto(
    std::unique_ptr<IHpkeOpenKeyStates> keys,
    std::unique_ptr<IHpkeOpenCryptoLogger> logger)
    : keys_{std::move(keys)}, logger_{std::move(logger)} {
  if (!keys_) {
    throw CryptoInitializationException("IHpkeOpenKeyStates must not be null");
  }
  if (!logger_) {
    throw CryptoInitializationException(
        "IHpkeOpenCryptoLogger must not be null");
  }
}

std::vector<std::uint8_t> HpkeOpenCrypto::open(
    std::span<const std::uint8_t> ciphertext,
    std::span<const std::uint8_t> info,
    std::span<const std::uint8_t> aad) {
  auto start = std::chrono::steady_clock::now();
  try {
    auto [plaintext, header] = openImpl<std::vector<std::uint8_t>>(
        keys_->getKeys(), ciphertext, info, aad);
    logger_->logOpenSuccess(
        {.header = header,
         // The key state does not expose an algorithm name.
         .algo = "",
         .ciphertextSize = ciphertext.size(),
         .plaintextSize = plaintext.size(),
         .durationUsec = usecSince(start)});
    return plaintext;
  } catch (const std::exception& e) {
    logger_->logOpenFailure(
        {.header = {},
         // The key state does not expose an algorithm name.
         .algo = "",
         .ciphertextSize = ciphertext.size(),
         .exceptionType = &typeid(e),
         .durationUsec = usecSince(start)});
    throw;
  }
}

std::string HpkeOpenCrypto::open(
    std::string_view ciphertext,
    std::string_view info,
    std::string_view aad) {
  auto start = std::chrono::steady_clock::now();
  try {
    auto [plaintext, header] = openImpl<std::string>(
        keys_->getKeys(),
        util::toSpan(ciphertext),
        util::toSpan(info),
        util::toSpan(aad));
    logger_->logOpenSuccess(
        {.header = header,
         // The key state does not expose an algorithm name.
         .algo = "",
         .ciphertextSize = ciphertext.size(),
         .plaintextSize = plaintext.size(),
         .durationUsec = usecSince(start)});
    return plaintext;
  } catch (const std::exception& e) {
    logger_->logOpenFailure(
        {.header = {},
         // The key state does not expose an algorithm name.
         .algo = "",
         .ciphertextSize = ciphertext.size(),
         .exceptionType = &typeid(e),
         .durationUsec = usecSince(start)});
    throw;
  }
}

} // namespace cryptz
