// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>
#include <vector>

#include "xsec_crypto/cryptz/cpp/derivation/IDerivationKeyStates.h"

namespace cryptz {

class DerivationKeyStates : public IDerivationKeyStates {
 public:
  DerivationKeyStates(std::vector<Key> keys, std::uint32_t currentKeyIndex);

  uint32_t getCurrentKeyIndex() const override;
  const std::vector<Key>& getKeys() const override;

 private:
  std::vector<Key> keys_;
  std::uint32_t currentKeyIndex_;
};

} // namespace cryptz
