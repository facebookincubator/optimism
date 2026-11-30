// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/hpke/HpkeOpenKeyStates.h"

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"

namespace cryptz {

HpkeOpenKeyStates::HpkeOpenKeyStates(std::vector<Key> keys)
    : keys_{std::move(keys)} {
  if (keys_.empty()) {
    throw CryptoInitializationException("keys must not be empty");
  }
}

const std::vector<IHpkeOpenKeyStates::Key>& HpkeOpenKeyStates::getKeys() {
  return keys_;
}

} // namespace cryptz
