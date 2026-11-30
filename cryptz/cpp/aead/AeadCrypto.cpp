// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/aead/AeadCrypto.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <string>
#include <utility>

#include "xsec_crypto/cryptz/cpp/common/CryptoErrorException.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpAeadCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/utils/Cast.h"
#include "xsec_crypto/cryptz/cpp/utils/Random.h"
#include "xsec_crypto/cryptz/cpp/utils/SpanMuncher.h"

namespace cryptz {
namespace {

std::int64_t usecSince(std::chrono::steady_clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::microseconds>(
             std::chrono::steady_clock::now() - start)
      .count();
}

// Non-throwing core for encryption. Returns the ciphertext on success, or a
// CryptoError on failure. When `logger` is non-null, success/failure is logged
// exactly as the throwing API does.
template <typename OutputBuffer>
Expected<OutputBuffer> encryptImpl(
    const IAeadKeyStates& keys,
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> aad,
    IAeadCryptoLogger* logger) noexcept {
  auto start = std::chrono::steady_clock::now();

  const IAeadKeyStates::Key* currentKey = keys.getCurrentKey();
  if (!currentKey) {
    auto error = CryptoError::NoCurrentKey;
    if (logger) {
      logger->logEncryptFailure(
          {.header = std::span<const std::uint8_t>{},
           .algo = "",
           .plaintextSize = plaintext.size(),
           .exceptionType = &exceptionTypeForError(error),
           .durationUsec = usecSince(start),
           .hasAad = !aad.empty()});
    }
    return Unexpected(error);
  }

  const auto& header = currentKey->header;
  const auto& aead = currentKey->aead;

  OutputBuffer output;
  output.resize(
      header.size() + aead->nonceSize() + plaintext.size() + aead->tagSize());

  util::SpanMuncher muncher(
      {reinterpret_cast<std::uint8_t*>(output.data()), output.size()});
  muncher.writeBytes(header);

  auto nonce = muncher.stripPrefix(aead->nonceSize());
  util::rnd::fill(nonce);

  auto tag = muncher.stripSuffix(aead->tagSize());
  auto rawCiphertext = std::span<std::uint8_t>(muncher);

  if (!aead->encrypt(nonce, aad, plaintext, rawCiphertext, tag)) {
    auto error = CryptoError::EncryptionFailed;
    if (logger) {
      logger->logEncryptFailure(
          {.header = currentKey->header,
           .algo = currentKey->algo,
           .plaintextSize = plaintext.size(),
           .exceptionType = &exceptionTypeForError(error),
           .durationUsec = usecSince(start),
           .hasAad = !aad.empty()});
    }
    return Unexpected(error);
  }

  if (logger) {
    logger->logEncryptSuccess(
        {.header = currentKey->header,
         .algo = currentKey->algo,
         .plaintextSize = plaintext.size(),
         .ciphertextSize = output.size(),
         .durationUsec = usecSince(start),
         .hasAad = !aad.empty()});
  }
  return Expected<OutputBuffer>(std::move(output));
}

// Non-throwing core for decryption. Returns the plaintext on success, or a
// CryptoError on failure. When `logger` is non-null, success/failure is logged
// exactly as the throwing API does.
template <typename OutputBuffer>
Expected<OutputBuffer> decryptImpl(
    const IAeadKeyStates& keys,
    std::span<const std::uint8_t> ciphertext,
    std::span<const std::uint8_t> aad,
    IAeadCryptoLogger* logger) noexcept {
  auto start = std::chrono::steady_clock::now();

  int matchCount = 0;
  std::span<const std::uint8_t> lastMatchedHeader;
  std::string lastMatchedAlgo;

  for (const auto& key : keys.getKeys()) {
    const auto& hdr = key.header;
    const auto& aead = key.aead;
    if (ciphertext.size() < hdr.size() + aead->nonceSize() + aead->tagSize()) {
      continue;
    }
    if (!std::equal(hdr.begin(), hdr.end(), ciphertext.begin())) {
      continue;
    }

    matchCount++;
    lastMatchedHeader = hdr;
    lastMatchedAlgo = key.algo;

    util::ConstSpanMuncher muncher(ciphertext);
    muncher.stripPrefix(hdr.size());
    auto nonce = muncher.stripPrefix(aead->nonceSize());
    auto tag = muncher.stripSuffix(aead->tagSize());
    auto rawCiphertext = std::span<const std::uint8_t>(muncher);

    OutputBuffer output;
    output.resize(rawCiphertext.size());
    if (aead->decrypt(
            nonce,
            aad,
            rawCiphertext,
            tag,
            {reinterpret_cast<std::uint8_t*>(output.data()), output.size()})) {
      if (logger) {
        logger->logDecryptSuccess(
            {.header = hdr,
             .algo = key.algo,
             .ciphertextSize = ciphertext.size(),
             .plaintextSize = output.size(),
             .durationUsec = usecSince(start),
             .hasAad = !aad.empty()});
      }
      return Expected<OutputBuffer>(std::move(output));
    }
  }

  if (matchCount == 0) {
    auto error = CryptoError::MissingKey;
    if (logger) {
      logger->logDecryptFailure(
          {.header = std::span<const std::uint8_t>{},
           .algo = "",
           .ciphertextSize = ciphertext.size(),
           .exceptionType = &exceptionTypeForError(error),
           .durationUsec = usecSince(start),
           .hasAad = !aad.empty()});
    }
    return Unexpected(error);
  }

  auto error = CryptoError::DecryptionFailed;
  if (logger) {
    auto header =
        (matchCount == 1) ? lastMatchedHeader : std::span<const std::uint8_t>{};
    auto algo = (matchCount == 1) ? std::move(lastMatchedAlgo) : std::string{};
    logger->logDecryptFailure(
        {.header = header,
         .algo = std::move(algo),
         .ciphertextSize = ciphertext.size(),
         .exceptionType = &exceptionTypeForError(error),
         .durationUsec = usecSince(start),
         .hasAad = !aad.empty()});
  }
  return Unexpected(error);
}

// Unwraps a non-throwing result, translating a CryptoError back into the
// historical exception so the throwing public API keeps its behavior.
template <typename OutputBuffer>
OutputBuffer valueOrThrow(
    internal::Expected<OutputBuffer, CryptoError> result) {
  if (!result.hasValue()) {
    throwOnError(result.error());
  }
  return std::move(result).value();
}

} // namespace

AeadCrypto::AeadCrypto(std::unique_ptr<IAeadKeyStates> keys)
    : AeadCrypto(std::move(keys), std::make_unique<NoOpAeadCryptoLogger>()) {}

AeadCrypto::AeadCrypto(
    std::unique_ptr<IAeadKeyStates> keys,
    std::unique_ptr<IAeadCryptoLogger> logger)
    : keys_{std::move(keys)}, logger_{std::move(logger)} {
  if (!keys_) {
    throw CryptoInitializationException("IAeadKeyStates must not be null");
  }
  if (!logger_) {
    throw CryptoInitializationException("IAeadCryptoLogger must not be null");
  }
}

std::vector<std::uint8_t> AeadCrypto::encrypt(
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> aad) const {
  return valueOrThrow(
      encryptImpl<std::vector<std::uint8_t>>(
          *keys_, plaintext, aad, logger_.get()));
}

std::string AeadCrypto::encrypt(
    std::string_view plaintext,
    std::string_view aad) const {
  return valueOrThrow(
      encryptImpl<std::string>(
          *keys_, util::toSpan(plaintext), util::toSpan(aad), logger_.get()));
}

std::vector<std::uint8_t> AeadCrypto::decrypt(
    std::span<const std::uint8_t> ciphertext,
    std::span<const std::uint8_t> aad) const {
  return valueOrThrow(
      decryptImpl<std::vector<std::uint8_t>>(
          *keys_, ciphertext, aad, logger_.get()));
}

std::string AeadCrypto::decrypt(
    std::string_view ciphertext,
    std::string_view aad) const {
  return valueOrThrow(
      decryptImpl<std::string>(
          *keys_, util::toSpan(ciphertext), util::toSpan(aad), logger_.get()));
}

std::vector<std::uint8_t> AeadCrypto::encrypt(
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> aad,
    IAeadCryptoLogger* logger) const {
  return valueOrThrow(
      encryptImpl<std::vector<std::uint8_t>>(
          *keys_, plaintext, aad, logger ? logger : logger_.get()));
}

std::string AeadCrypto::encrypt(
    std::string_view plaintext,
    std::string_view aad,
    IAeadCryptoLogger* logger) const {
  return valueOrThrow(
      encryptImpl<std::string>(
          *keys_,
          util::toSpan(plaintext),
          util::toSpan(aad),
          logger ? logger : logger_.get()));
}

std::vector<std::uint8_t> AeadCrypto::decrypt(
    std::span<const std::uint8_t> ciphertext,
    std::span<const std::uint8_t> aad,
    IAeadCryptoLogger* logger) const {
  return valueOrThrow(
      decryptImpl<std::vector<std::uint8_t>>(
          *keys_, ciphertext, aad, logger ? logger : logger_.get()));
}

std::string AeadCrypto::decrypt(
    std::string_view ciphertext,
    std::string_view aad,
    IAeadCryptoLogger* logger) const {
  return valueOrThrow(
      decryptImpl<std::string>(
          *keys_,
          util::toSpan(ciphertext),
          util::toSpan(aad),
          logger ? logger : logger_.get()));
}

Expected<std::vector<std::uint8_t>> AeadCrypto::encryptNoThrow(
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> aad) const noexcept {
  return encryptImpl<std::vector<std::uint8_t>>(
      *keys_, plaintext, aad, nullptr);
}

Expected<std::string> AeadCrypto::encryptNoThrow(
    std::string_view plaintext,
    std::string_view aad) const noexcept {
  return encryptImpl<std::string>(
      *keys_, util::toSpan(plaintext), util::toSpan(aad), nullptr);
}

Expected<std::vector<std::uint8_t>> AeadCrypto::decryptNoThrow(
    std::span<const std::uint8_t> ciphertext,
    std::span<const std::uint8_t> aad) const noexcept {
  return decryptImpl<std::vector<std::uint8_t>>(
      *keys_, ciphertext, aad, nullptr);
}

Expected<std::string> AeadCrypto::decryptNoThrow(
    std::string_view ciphertext,
    std::string_view aad) const noexcept {
  return decryptImpl<std::string>(
      *keys_, util::toSpan(ciphertext), util::toSpan(aad), nullptr);
}

} // namespace cryptz
