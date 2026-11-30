// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>
#include <span>

#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"

namespace cryptz {

/**
 * @brief Pure virtual interface for Elliptic Curve Diffie-Hellman over a set
 * of private keys.
 *
 * Unlike the aead and mac interfaces, the ECDH output is the raw shared secret
 * without a header. Therefore, it isn't possible for EcdhCrypto to figure out
 * which key to use by matching against key headers. Instead, the caller must
 * specify the `selfKeyPrefix` to identify which key to use in the ECDH
 * operation. The `selfKeyPrefix` must identify the key whose public half the
 * peer ran their side against.
 *
 * The returned secret is the raw ECDH output. It is a curve point coordinate
 * rather than a uniformly random key, so callers must run it through a KDF.
 */
class IEcdhCrypto {
 public:
  virtual ~IEcdhCrypto() = default;

  virtual memory::SecureBytes computeSharedSecret(
      std::span<const std::uint8_t> peerPublicKey,
      std::span<const std::uint8_t> selfKeyPrefix) const = 0;
};

} // namespace cryptz
