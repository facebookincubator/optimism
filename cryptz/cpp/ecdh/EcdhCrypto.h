// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <memory>

#include "xsec_crypto/cryptz/cpp/ecdh/IEcdhCrypto.h"
#include "xsec_crypto/cryptz/cpp/ecdh/IEcdhKeyStates.h"
#include "xsec_crypto/cryptz/cpp/logging/IEcdhCryptoLogger.h"

namespace cryptz {

/**
 * Both the keys and the logger are fixed at construction. A caller wanting a
 * different logger should build a separate EcdhCrypto.
 */
class EcdhCrypto : public IEcdhCrypto {
 public:
  explicit EcdhCrypto(std::unique_ptr<IEcdhKeyStates> keys);

  EcdhCrypto(
      std::unique_ptr<IEcdhKeyStates> keys,
      std::unique_ptr<IEcdhCryptoLogger> logger);

  memory::SecureBytes computeSharedSecret(
      std::span<const std::uint8_t> peerPublicKey,
      std::span<const std::uint8_t> selfKeyPrefix) const override;

 private:
  std::unique_ptr<IEcdhKeyStates> keys_;
  std::unique_ptr<IEcdhCryptoLogger> logger_;
};

} // namespace cryptz
