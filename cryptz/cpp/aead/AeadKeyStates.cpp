// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/aead/AeadKeyStates.h"

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"

namespace cryptz {

AeadKeyStates::AeadKeyStates(
    std::vector<Key> keys,
    std::uint32_t currentKeyIndex)
    : keys_{std::move(keys)}, currentKeyIndex_{currentKeyIndex} {
  if (currentKeyIndex_ >= keys_.size()) {
    throw CryptoInitializationException(
        "currentKeyIndex out of range: " + std::to_string(currentKeyIndex_) +
        " >= " + std::to_string(keys_.size()));
  }
}

const IAeadKeyStates::Key* AeadKeyStates::getCurrentKey() const noexcept {
  if (currentKeyIndex_ >= keys_.size()) {
    return nullptr;
  }
  return &keys_[currentKeyIndex_];
}

const std::vector<IAeadKeyStates::Key>& AeadKeyStates::getKeys() const {
  return keys_;
}

} // namespace cryptz
