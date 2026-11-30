// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"

namespace cryptz {

struct Key {
  std::string algorithm;
  memory::SecureBytes keyBytes;
  std::vector<std::uint8_t> prefix;
};

struct Keyset {
  std::vector<Key> keys;
  std::uint32_t primaryIndex;
};

} // namespace cryptz
