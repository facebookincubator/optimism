// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/utils/Random.h"

#include <climits>

#include <openssl/rand.h>

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"

namespace cryptz::util::rnd {

void fill(std::uint8_t* ptr, std::size_t len) {
  if (len > static_cast<std::size_t>(INT_MAX) ||
      RAND_bytes(ptr, static_cast<int>(len)) != 1) {
    throw CryptoException("random generation failed");
  }
}

void fill(std::span<std::uint8_t> buf) {
  fill(buf.data(), buf.size());
}

} // namespace cryptz::util::rnd
