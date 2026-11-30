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
#include <vector>

#include "xsec_crypto/cryptz/cpp/memory/SecureStlAllocator.h"

namespace cryptz::memory {

namespace {

using SecureVec = std::vector<std::uint8_t, SecureStlAllocator<std::uint8_t>>;

TEST(SecureStlAllocatorTest, DefaultConstructEmpty) {
  SecureVec v;
  EXPECT_TRUE(v.empty());
  EXPECT_EQ(v.size(), 0);
}

TEST(SecureStlAllocatorTest, ConstructWithSize) {
  SecureVec v(32, 0xAA);
  EXPECT_EQ(v.size(), 32);
  for (auto b : v) {
    EXPECT_EQ(b, 0xAA);
  }
}

TEST(SecureStlAllocatorTest, PushBackAndAccess) {
  SecureVec v;
  v.push_back(0x01);
  v.push_back(0x02);
  v.push_back(0x03);
  EXPECT_EQ(v.size(), 3);
  EXPECT_EQ(v[0], 0x01);
  EXPECT_EQ(v[1], 0x02);
  EXPECT_EQ(v[2], 0x03);
}

TEST(SecureStlAllocatorTest, ResizeGrow) {
  SecureVec v(4, 0xFF);
  v.resize(8, 0x00);
  EXPECT_EQ(v.size(), 8);
  EXPECT_EQ(v[3], 0xFF);
  EXPECT_EQ(v[4], 0x00);
}

TEST(SecureStlAllocatorTest, ResizeShrink) {
  SecureVec v(8, 0xBB);
  v.resize(2);
  EXPECT_EQ(v.size(), 2);
  EXPECT_EQ(v[0], 0xBB);
  EXPECT_EQ(v[1], 0xBB);
}

TEST(SecureStlAllocatorTest, MoveConstruct) {
  SecureVec a(16, 0xCC);
  auto* origData = a.data();
  SecureVec b(std::move(a));

  EXPECT_EQ(b.size(), 16);
  EXPECT_EQ(b.data(), origData);
  EXPECT_EQ(b[0], 0xCC);
}

TEST(SecureStlAllocatorTest, MoveAssign) {
  SecureVec a(16, 0xDD);
  SecureVec b(4, 0xEE);
  auto* origData = a.data();

  b = std::move(a);

  EXPECT_EQ(b.size(), 16);
  EXPECT_EQ(b.data(), origData);
  EXPECT_EQ(b[0], 0xDD);
}

TEST(SecureStlAllocatorTest, CopyConstruct) {
  SecureVec a(8, 0x42);
  SecureVec b(a);

  EXPECT_EQ(b.size(), 8);
  EXPECT_EQ(b[0], 0x42);
  EXPECT_NE(b.data(), a.data());
}

TEST(SecureStlAllocatorTest, CopyAssign) {
  SecureVec a(8, 0x42);
  SecureVec b;
  b = a;

  EXPECT_EQ(b.size(), 8);
  EXPECT_EQ(b[0], 0x42);
  EXPECT_NE(b.data(), a.data());
}

TEST(SecureStlAllocatorTest, Clear) {
  SecureVec v(32, 0xFF);
  v.clear();
  EXPECT_TRUE(v.empty());
}

TEST(SecureStlAllocatorTest, SpanCompatibility) {
  SecureVec v(4, 0xAB);
  std::span<const std::uint8_t> s(v);
  EXPECT_EQ(s.size(), 4);
  EXPECT_EQ(s[0], 0xAB);
}

TEST(SecureStlAllocatorTest, AllocatorsCompareEqual) {
  SecureStlAllocator<std::uint8_t> a;
  SecureStlAllocator<std::uint8_t> b;
  EXPECT_TRUE(a == b);
}

TEST(SecureStlAllocatorTest, RebindAllocatorsCompareEqual) {
  SecureStlAllocator<std::uint8_t> a;
  SecureStlAllocator<int> b(a);
  EXPECT_TRUE(a == b);
}

} // namespace

} // namespace cryptz::memory
