// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/ecdh/EcdhKeyStates.h"

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"

namespace cryptz {
namespace {

// Hand-rolled rather than pulled from a util: cryptz is folly-free and also
// builds standalone under CMake.
std::string toHex(std::span<const std::uint8_t> bytes) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string hex;
  hex.reserve(bytes.size() * 2);
  for (auto byte : bytes) {
    hex.push_back(kDigits[byte >> 4]);
    hex.push_back(kDigits[byte & 0x0F]);
  }
  return hex;
}

} // namespace

EcdhKeyStates::EcdhKeyStates(
    std::vector<Key> keys,
    std::uint32_t currentKeyIndex)
    : keys_{std::move(keys)}, currentKeyIndex_{currentKeyIndex} {
  if (currentKeyIndex_ >= keys_.size()) {
    throw CryptoInitializationException(
        "currentKeyIndex out of range: " + std::to_string(currentKeyIndex_) +
        " >= " + std::to_string(keys_.size()));
  }
  // Holds views into keys_, which is not modified below. std::vector has no
  // std::hash specialization, so the prefixes are hashed as their bytes.
  std::unordered_set<std::string_view> seenPrefixes;
  for (const auto& key : keys_) {
    if (!key.ecdh) {
      throw CryptoInitializationException(
          "Ecdh must not be null, key prefix: " + toHex(key.keyPrefix));
    }
    // All key prefixes must be unique, since the prefix is how a caller
    // specifies the key it wants. If a wrong key (with the same prefix) was
    // used to compute the shared secret, it would successfully compute but
    // result in a shared secret different from what the peer used. Unlike aead
    // and mac, there is nothing within the ecdh operation that can detect the
    // wrong key was picked.
    std::string_view prefix(
        reinterpret_cast<const char*>(key.keyPrefix.data()),
        key.keyPrefix.size());
    if (!seenPrefixes.insert(prefix).second) {
      throw CryptoInitializationException(
          "duplicate key prefix: " + toHex(key.keyPrefix));
    }
  }
}

const IEcdhKeyStates::Key* EcdhKeyStates::getCurrentKey() const noexcept {
  return &keys_[currentKeyIndex_];
}

const std::vector<IEcdhKeyStates::Key>& EcdhKeyStates::getKeys()
    const noexcept {
  return keys_;
}

} // namespace cryptz
