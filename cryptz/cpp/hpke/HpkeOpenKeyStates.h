// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <vector>

#include "xsec_crypto/cryptz/cpp/hpke/IHpkeOpenKeyStates.h"

namespace cryptz {

class HpkeOpenKeyStates : public IHpkeOpenKeyStates {
 public:
  explicit HpkeOpenKeyStates(std::vector<Key> keys);

  const std::vector<Key>& getKeys() override;

 private:
  std::vector<Key> keys_;
};

} // namespace cryptz
