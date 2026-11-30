// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/mac/MacCrypto.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <string>

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpMacCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/utils/Cast.h"
#include "xsec_crypto/cryptz/cpp/utils/SpanMuncher.h"

namespace cryptz {
namespace {

std::int64_t usecSince(std::chrono::steady_clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now() - start)
      .count();
}

template <typename OutputBuffer>
OutputBuffer macImpl(
    const IMacKeyStates& keys,
    std::span<const std::uint8_t> message,
    IMacCryptoLogger& logger) {
  auto start = std::chrono::steady_clock::now();
  const IMacKeyStates::Key* currentKey = nullptr;
  try {
    currentKey = keys.getCurrentKey();
    if (!currentKey) {
      throw CryptoException("no current key available for MAC'ing");
    }

    OutputBuffer output;
    output.resize(currentKey->header.size() + currentKey->mac->tagSize());

    util::SpanMuncher muncher(
        {reinterpret_cast<std::uint8_t*>(output.data()), output.size()});
    muncher.writeBytes(currentKey->header);
    std::span<std::uint8_t> tagSpan = muncher;

    if (!currentKey->mac->mac(message, tagSpan)) {
      throw CryptoException("MAC computation failed");
    }

    logger.logMacSuccess(
        {.header = currentKey->header,
         .algo = currentKey->algo,
         .messageSize = message.size(),
         .macSize = output.size(),
         .durationUsec = usecSince(start)});
    return output;
  } catch (const std::exception& e) {
    logger.logMacFailure(
        {.header = currentKey
             ? std::span<const std::uint8_t>(currentKey->header)
             : std::span<const std::uint8_t>{},
         .algo = currentKey ? currentKey->algo : "",
         .messageSize = message.size(),
         .exceptionType = &typeid(e),
         .durationUsec = usecSince(start)});
    throw;
  }
}

bool isValidMacImpl(
    const IMacKeyStates& keys,
    std::span<const std::uint8_t> message,
    std::span<const std::uint8_t> mac,
    IMacCryptoLogger& logger) {
  auto start = std::chrono::steady_clock::now();
  int matchCount = 0;
  IMacKeyStates::Key* lastMatchedKey = nullptr;

  for (const auto& key : keys.getKeys()) {
    if (key.header.size() + key.mac->tagSize() != mac.size()) {
      continue;
    }
    if (!std::equal(key.header.begin(), key.header.end(), mac.begin())) {
      continue;
    }

    matchCount++;
    lastMatchedKey = const_cast<IMacKeyStates::Key*>(&key);

    util::ConstSpanMuncher muncher(mac);
    muncher.stripPrefix(key.header.size());

    if (key.mac->isValidMac(message, muncher)) {
      logger.logIsValidMacSuccess(
          {.header = key.header,
           .algo = key.algo,
           .messageSize = message.size(),
           .isValid = true,
           .durationUsec = usecSince(start)});
      return true;
    }
  }

  auto failureHeader = (matchCount == 1) ? lastMatchedKey->header
                                         : std::span<const std::uint8_t>{};
  auto failureAlgo = (matchCount == 1) ? lastMatchedKey->algo : std::string{};
  logger.logIsValidMacSuccess(
      {.header = failureHeader,
       .algo = std::move(failureAlgo),
       .messageSize = message.size(),
       .isValid = false,
       .durationUsec = usecSince(start)});
  return false;
}

} // namespace

MacCrypto::MacCrypto(std::unique_ptr<IMacKeyStates> keys)
    : MacCrypto(std::move(keys), std::make_unique<NoOpMacCryptoLogger>()) {}

MacCrypto::MacCrypto(
    std::unique_ptr<IMacKeyStates> keys,
    std::unique_ptr<IMacCryptoLogger> logger)
    : keys_{std::move(keys)}, logger_{std::move(logger)} {
  if (!keys_) {
    throw CryptoInitializationException("IMacKeyStates must not be null");
  }
  if (!logger_) {
    throw CryptoInitializationException("IMacCryptoLogger must not be null");
  }
}

std::vector<std::uint8_t> MacCrypto::mac(
    std::span<const std::uint8_t> message) const {
  return macImpl<std::vector<std::uint8_t>>(*keys_, message, *logger_);
}

std::string MacCrypto::mac(std::string_view message) const {
  return macImpl<std::string>(*keys_, util::toSpan(message), *logger_);
}

bool MacCrypto::isValidMac(
    std::span<const std::uint8_t> message,
    std::span<const std::uint8_t> mac) const {
  return isValidMacImpl(*keys_, message, mac, *logger_);
}

bool MacCrypto::isValidMac(std::string_view message, std::string_view mac)
    const {
  return isValidMac(util::toSpan(message), util::toSpan(mac));
}

std::vector<std::uint8_t> MacCrypto::mac(
    std::span<const std::uint8_t> message,
    IMacCryptoLogger* logger) const {
  return macImpl<std::vector<std::uint8_t>>(
      *keys_, message, logger ? *logger : *logger_);
}

std::string MacCrypto::mac(std::string_view message, IMacCryptoLogger* logger)
    const {
  return macImpl<std::string>(
      *keys_, util::toSpan(message), logger ? *logger : *logger_);
}

bool MacCrypto::isValidMac(
    std::span<const std::uint8_t> message,
    std::span<const std::uint8_t> mac,
    IMacCryptoLogger* logger) const {
  return isValidMacImpl(*keys_, message, mac, logger ? *logger : *logger_);
}

bool MacCrypto::isValidMac(
    std::string_view message,
    std::string_view mac,
    IMacCryptoLogger* logger) const {
  return isValidMacImpl(
      *keys_,
      util::toSpan(message),
      util::toSpan(mac),
      logger ? *logger : *logger_);
}

} // namespace cryptz
