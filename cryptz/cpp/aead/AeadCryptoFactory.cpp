// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/aead/AeadCryptoFactory.h"

#include "xsec_crypto/cryptz/cpp/aead/AeadConstants.h"
#include "xsec_crypto/cryptz/cpp/aead/AeadCrypto.h"
#include "xsec_crypto/cryptz/cpp/aead/AeadKeyStates.h"
#include "xsec_crypto/cryptz/cpp/algos/aead/aes256gcm/Aes256Gcm.h"
#include "xsec_crypto/cryptz/cpp/algos/aead/aes256gcmdndk/Aes256GcmDndk.h"
#include "xsec_crypto/cryptz/cpp/algos/aead/aes256gcmsiv/Aes256GcmSiv.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpAeadCryptoLogger.h"

namespace cryptz {
namespace {

// Returns nullptr for an unsupported algorithm or invalid key material rather
// than throwing, so callers can decide whether to throw or report an error.
std::unique_ptr<algos::aead::Aead> makeAead(const Key& key) {
  if (key.algorithm == kAes256Gcm) {
    return algos::aead::aes256gcm::make(key.keyBytes);
  }
  if (key.algorithm == kAes256GcmSiv) {
    return algos::aead::aes256gcmsiv::make(key.keyBytes);
  }
  if (key.algorithm == kAes256GcmDndk) {
    return algos::aead::aes256gcmdndk::make(key.keyBytes);
  }
  return nullptr;
}

// Non-throwing keyset builder. Returns nullptr if the keyset is null or any key
// has an unsupported algorithm / invalid material. The throwing vs non-throwing
// decision is left to the caller (make() throws, makeNoThrow() returns null).
std::unique_ptr<AeadKeyStates> buildKeyStates(std::unique_ptr<Keyset> keyset) {
  if (keyset == nullptr) {
    return nullptr;
  }
  std::vector<IAeadKeyStates::Key> aeadKeys;
  for (auto& key : keyset->keys) {
    auto aead = makeAead(key);
    if (!aead) {
      return nullptr;
    }
    aeadKeys.push_back(
        IAeadKeyStates::Key{
            .header = std::move(key.prefix),
            .aead = std::move(aead),
            .algo = std::move(key.algorithm),
        });
  }
  return std::make_unique<AeadKeyStates>(
      std::move(aeadKeys), keyset->primaryIndex);
}

} // namespace

AeadCryptoFactory::AeadCryptoFactory(std::unique_ptr<IKeysetLoader> loader)
    : loader_(std::move(loader)) {}

std::unique_ptr<IAeadCrypto> AeadCryptoFactory::make(
    std::string_view identifier) {
  return make(identifier, std::make_unique<NoOpAeadCryptoLogger>());
}

std::unique_ptr<IAeadCrypto> AeadCryptoFactory::make(
    std::string_view identifier,
    std::unique_ptr<IAeadCryptoLogger> logger) {
  auto keyset = loader_->load(identifier);
  return make(std::move(keyset), std::move(logger));
}

std::unique_ptr<IAeadCrypto> AeadCryptoFactory::make(
    std::unique_ptr<Keyset> keyset,
    std::unique_ptr<IAeadCryptoLogger> logger) {
  auto keyStates = buildKeyStates(std::move(keyset));
  if (keyStates == nullptr) {
    throw CryptoException("failed to build AEAD key states from keyset");
  }
  if (logger == nullptr) {
    logger = std::make_unique<NoOpAeadCryptoLogger>();
  }
  return std::make_unique<AeadCrypto>(std::move(keyStates), std::move(logger));
}

std::unique_ptr<INoThrowAeadCrypto> AeadCryptoFactory::makeNoThrow(
    std::unique_ptr<Keyset> keyset) noexcept {
  auto keyStates = buildKeyStates(std::move(keyset));
  if (keyStates == nullptr) {
    return nullptr;
  }
  return std::make_unique<AeadCrypto>(std::move(keyStates));
}

} // namespace cryptz
