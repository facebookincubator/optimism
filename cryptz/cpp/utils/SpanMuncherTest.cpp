// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/utils/SpanMuncher.h"

#include <array>
#include <cstdint>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"

namespace cryptz::util {
namespace {

// --- Mutable SpanMuncher ---

TEST(SpanMuncherTest, StripPrefixOverflowThrows) {
  std::array<std::uint8_t, 4> buf = {1, 2, 3, 4};
  SpanMuncher muncher(buf);
  EXPECT_THROW(muncher.stripPrefix(5), CryptoInvalidInputException);
}

TEST(SpanMuncherTest, StripPrefixExactSizeSucceeds) {
  std::array<std::uint8_t, 4> buf = {1, 2, 3, 4};
  SpanMuncher muncher(buf);
  auto result = muncher.stripPrefix(4);
  EXPECT_EQ(result.size(), 4u);
  EXPECT_EQ(muncher.size(), 0u);
}

TEST(SpanMuncherTest, StripSuffixOverflowThrows) {
  std::array<std::uint8_t, 4> buf = {1, 2, 3, 4};
  SpanMuncher muncher(buf);
  EXPECT_THROW(muncher.stripSuffix(5), CryptoInvalidInputException);
}

TEST(SpanMuncherTest, StripSuffixExactSizeSucceeds) {
  std::array<std::uint8_t, 4> buf = {1, 2, 3, 4};
  SpanMuncher muncher(buf);
  auto result = muncher.stripSuffix(4);
  EXPECT_EQ(result.size(), 4u);
  EXPECT_EQ(muncher.size(), 0u);
}

TEST(SpanMuncherTest, StripPrefixEmptyMuncherThrows) {
  std::span<std::uint8_t> empty;
  SpanMuncher muncher(empty);
  EXPECT_THROW(muncher.stripPrefix(1), CryptoInvalidInputException);
}

TEST(SpanMuncherTest, StripSuffixEmptyMuncherThrows) {
  std::span<std::uint8_t> empty;
  SpanMuncher muncher(empty);
  EXPECT_THROW(muncher.stripSuffix(1), CryptoInvalidInputException);
}

// --- ConstSpanMuncher ---

TEST(ConstSpanMuncherTest, StripPrefixOverflowThrows) {
  const std::array<std::uint8_t, 4> buf = {1, 2, 3, 4};
  ConstSpanMuncher muncher{std::span<const std::uint8_t>(buf)};
  EXPECT_THROW(muncher.stripPrefix(5), CryptoInvalidInputException);
}

TEST(ConstSpanMuncherTest, StripSuffixOverflowThrows) {
  const std::array<std::uint8_t, 4> buf = {1, 2, 3, 4};
  ConstSpanMuncher muncher{std::span<const std::uint8_t>(buf)};
  EXPECT_THROW(muncher.stripSuffix(5), CryptoInvalidInputException);
}

TEST(ConstSpanMuncherTest, StripSuffixExactSizeSucceeds) {
  const std::array<std::uint8_t, 4> buf = {1, 2, 3, 4};
  ConstSpanMuncher muncher{std::span<const std::uint8_t>(buf)};
  auto result = muncher.stripSuffix(4);
  EXPECT_EQ(result.size(), 4u);
  EXPECT_EQ(muncher.size(), 0u);
}

TEST(ConstSpanMuncherTest, StripSuffixEmptyMuncherThrows) {
  std::span<const std::uint8_t> empty;
  ConstSpanMuncher muncher(empty);
  EXPECT_THROW(muncher.stripSuffix(1), CryptoInvalidInputException);
}

} // namespace
} // namespace cryptz::util
