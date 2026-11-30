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

#include "xsec_crypto/cryptz/cpp/hpke/IHpkeSealKeyStates.h"

namespace cryptz {

class HpkeSealKeyStates : public IHpkeSealKeyStates {
 public:
  HpkeSealKeyStates(std::vector<Key> keys, std::uint32_t currentKeyIndex);

  const Key* getCurrentKey() override;

 private:
  std::vector<Key> keys_;
  std::uint32_t currentKeyIndex_;
};

} // namespace cryptz
