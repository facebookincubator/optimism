// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <array>
#include <cstdint>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/primitives/ecdh/x25519/X25519.h"

namespace cryptz::util {

constexpr std::size_t kX25519KeyLen = 32;

struct X25519Keypair {
  std::array<std::uint8_t, kX25519KeyLen> sk;
  std::array<std::uint8_t, kX25519KeyLen> pk;
};

inline X25519Keypair generateX25519Keypair() {
  auto ecdh = primitives::ecdh::x25519::make();
  EXPECT_NE(ecdh, nullptr);
  X25519Keypair kp{};
  EXPECT_TRUE(ecdh->generateKeyPair(kp.sk, kp.pk));
  return kp;
}

} // namespace cryptz::util
