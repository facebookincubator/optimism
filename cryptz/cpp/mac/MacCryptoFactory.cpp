// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/mac/MacCryptoFactory.h"

#include "xsec_crypto/cryptz/cpp/algos/mac/hmac-sha256/HmacSha256.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/siv-mac/SivMac.h"
#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/logging/NoOpMacCryptoLogger.h"
#include "xsec_crypto/cryptz/cpp/mac/MacConstants.h"
#include "xsec_crypto/cryptz/cpp/mac/MacCrypto.h"
#include "xsec_crypto/cryptz/cpp/mac/MacKeyStates.h"

namespace cryptz {
namespace {

std::unique_ptr<algos::mac::Mac> makeMac(const Key& key) {
  if (key.algorithm == kHmacSha256) {
    return algos::mac::hmac_sha256::make(key.keyBytes);
  } else if (key.algorithm == kSivMac) {
    return algos::mac::siv_mac::make(key.keyBytes);
  }
  throw CryptoException("unsupported algorithm: " + key.algorithm);
}

} // namespace

MacCryptoFactory::MacCryptoFactory(std::unique_ptr<IKeysetLoader> loader)
    : loader_(std::move(loader)) {}

std::unique_ptr<IMacCrypto> MacCryptoFactory::make(
    std::string_view identifier) {
  return make(identifier, std::make_unique<NoOpMacCryptoLogger>());
}

std::unique_ptr<IMacCrypto> MacCryptoFactory::make(
    std::string_view identifier,
    std::unique_ptr<IMacCryptoLogger> logger) {
  auto keyset = loader_->load(identifier);
  return make(std::move(keyset), std::move(logger));
}

std::unique_ptr<IMacCrypto> MacCryptoFactory::make(
    std::unique_ptr<Keyset> keyset,
    std::unique_ptr<IMacCryptoLogger> logger) {
  if (keyset == nullptr) {
    throw CryptoException("keyset is null");
  }
  if (logger == nullptr) {
    logger = std::make_unique<NoOpMacCryptoLogger>();
  }

  std::vector<IMacKeyStates::Key> macKeys;
  for (auto& key : keyset->keys) {
    macKeys.push_back(
        IMacKeyStates::Key{
            .header = std::move(key.prefix),
            .mac = makeMac(key),
            .algo = std::move(key.algorithm),
        });
  }

  auto keyStates =
      std::make_unique<MacKeyStates>(std::move(macKeys), keyset->primaryIndex);
  return std::make_unique<MacCrypto>(std::move(keyStates), std::move(logger));
}

} // namespace cryptz
