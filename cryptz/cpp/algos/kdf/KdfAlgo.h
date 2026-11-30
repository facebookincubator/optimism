// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

#include "xsec_crypto/cryptz/cpp/algos/aead/AeadAlgo.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/MacAlgo.h"
#include "xsec_crypto/cryptz/cpp/derivation/DerivationConstants.h"

namespace cryptz::algos::kdf {

enum class KdfAlgo : std::uint8_t {
  HKDF_SHA256 = 1,
};

inline std::size_t getKeyLength(KdfAlgo algo) noexcept {
  switch (algo) {
    case KdfAlgo::HKDF_SHA256:
      return 32;
    default:
      return 0;
  }
}

// Maps a derivation key's algorithm string to the AEAD algorithm it derives.
inline aead::AeadAlgo aeadAlgoFromString(std::string_view algo) {
  if (algo == kHkdfSha256Aes256Gcm) {
    return aead::AeadAlgo::AES_256_GCM;
  }
  throw std::invalid_argument(
      "no AEAD algorithm for derivation algorithm: " + std::string(algo));
}

// Maps a derivation key's algorithm string to the MAC algorithm it derives.
inline mac::MacAlgo macAlgoFromString(std::string_view algo) {
  if (algo == kHkdfSha256HmacSha256) {
    return mac::MacAlgo::HMAC_SHA256;
  }
  throw std::invalid_argument(
      "no MAC algorithm for derivation algorithm: " + std::string(algo));
}

// Maps a derivation key's algorithm string to its underlying KDF algorithm.
inline KdfAlgo kdfAlgoFromString(std::string_view algo) {
  if (algo == kHkdfSha256Aes256Gcm || algo == kHkdfSha256HmacSha256) {
    return KdfAlgo::HKDF_SHA256;
  }
  throw std::invalid_argument(
      "no KDF algorithm for derivation algorithm: " + std::string(algo));
}

} // namespace cryptz::algos::kdf
