// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"

namespace cryptz::memory {

namespace {

TEST(SecureBytesTest, DefaultConstructEmpty) {
  SecureBytes b;
  EXPECT_TRUE(b.empty());
}

TEST(SecureBytesTest, ConstructFromSizeAndValue) {
  SecureBytes b(16, 0xAB);
  EXPECT_EQ(b.size(), 16);
  for (auto byte : b) {
    EXPECT_EQ(byte, 0xAB);
  }
}

TEST(SecureBytesTest, ConstructFromInitializerList) {
  SecureBytes b{0x01, 0x02, 0x03};
  const SecureBytes expected{0x01, 0x02, 0x03};
  EXPECT_EQ(b, expected);
}

TEST(SecureBytesTest, ConstructFromIteratorRange) {
  const std::vector<std::uint8_t> src{0xDE, 0xAD, 0xBE, 0xEF};
  SecureBytes b(src.begin(), src.end());

  EXPECT_EQ(b.size(), 4);
  EXPECT_TRUE(std::equal(b.begin(), b.end(), src.begin()));
}

TEST(SecureBytesTest, SpanConversion) {
  SecureBytes b{0x10, 0x20, 0x30};
  std::span<const std::uint8_t> s(b);
  EXPECT_EQ(s.size(), 3);
  EXPECT_EQ(s[0], 0x10);
}

TEST(SecureBytesTest, ResizeAndAccess) {
  SecureBytes b(4, 0xFF);
  b.resize(8, 0x00);
  EXPECT_EQ(b.size(), 8);
  EXPECT_EQ(b[3], 0xFF);
  EXPECT_EQ(b[4], 0x00);
}

TEST(SecureBytesTest, MoveConstruct) {
  SecureBytes a(8, 0xCC);
  auto* origData = a.data();
  SecureBytes b(std::move(a));

  EXPECT_EQ(b.size(), 8);
  EXPECT_EQ(b.data(), origData);
  EXPECT_EQ(b[0], 0xCC);
}

TEST(SecureBytesTest, MoveAssign) {
  SecureBytes a(8, 0xDD);
  SecureBytes b(4, 0xEE);
  auto* origData = a.data();

  b = std::move(a);

  EXPECT_EQ(b.size(), 8);
  EXPECT_EQ(b.data(), origData);
  EXPECT_EQ(b[0], 0xDD);
}

TEST(SecureBytesTest, CopyConstruct) {
  SecureBytes a{0x01, 0x02, 0x03, 0x04};
  SecureBytes b(a);

  EXPECT_EQ(a, b);
  EXPECT_NE(a.data(), b.data());
}

TEST(SecureBytesTest, CopyAssign) {
  SecureBytes a{0x05, 0x06};
  SecureBytes b;
  b = a;

  EXPECT_EQ(a, b);
  EXPECT_NE(a.data(), b.data());
}

TEST(SecureBytesTest, UsesSecureStlAllocator) {
  SecureBytes b;
  using alloc_type = SecureBytes::allocator_type;
  static_assert(
      std::is_same_v<alloc_type, SecureStlAllocator<std::uint8_t>>,
      "SecureBytes must use SecureStlAllocator");
}

// --- secureEqual tests ---

TEST(SecureBytesTest, SecureEqualIdenticalBuffers) {
  SecureBytes a{0x01, 0x02, 0x03};
  SecureBytes b{0x01, 0x02, 0x03};
  EXPECT_TRUE(secureEqual(a, b));
}

TEST(SecureBytesTest, SecureEqualDifferentContents) {
  SecureBytes a{0x01, 0x02, 0x03};
  SecureBytes b{0x01, 0x02, 0x04};
  EXPECT_FALSE(secureEqual(a, b));
}

TEST(SecureBytesTest, SecureEqualDifferentSizes) {
  SecureBytes a{0x01, 0x02};
  SecureBytes b{0x01, 0x02, 0x03};
  EXPECT_FALSE(secureEqual(a, b));
}

TEST(SecureBytesTest, SecureEqualBothEmpty) {
  SecureBytes a;
  SecureBytes b;
  EXPECT_TRUE(secureEqual(a, b));
}

TEST(SecureBytesTest, SecureEqualSelf) {
  SecureBytes a{0xAA, 0xBB};
  EXPECT_TRUE(secureEqual(a, a));
}

// --- secureBytesFromInsecure tests ---

TEST(SecureBytesTest, FromInsecureVector) {
  std::vector<std::uint8_t> src{0xDE, 0xAD, 0xBE, 0xEF};

  // secureBytesFromInsecure copies, cleanses, and clears the source.
  // We verify the result contains the expected data.
  auto result = secureBytesFromInsecure(std::move(src));

  const SecureBytes expected{0xDE, 0xAD, 0xBE, 0xEF};
  EXPECT_EQ(result, expected);
}

TEST(SecureBytesTest, FromInsecureString) {
  std::string src = "secret key material";

  auto result = secureBytesFromInsecure(std::move(src));

  EXPECT_EQ(result.size(), 19);
  EXPECT_EQ(result[0], static_cast<std::uint8_t>('s'));
}

TEST(SecureBytesTest, FromInsecureEmptyVector) {
  std::vector<std::uint8_t> src;
  auto result = secureBytesFromInsecure(std::move(src));
  EXPECT_TRUE(result.empty());
}

TEST(SecureBytesTest, FromInsecureEmptyString) {
  std::string src;
  auto result = secureBytesFromInsecure(std::move(src));
  EXPECT_TRUE(result.empty());
}

} // namespace

} // namespace cryptz::memory
