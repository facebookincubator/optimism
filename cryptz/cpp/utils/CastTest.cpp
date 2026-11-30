// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/utils/Cast.h"

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <gtest/gtest.h>

namespace cryptz::util {

TEST(CastTest, ToStringViewFromSpan) {
  std::vector<std::uint8_t> data = {'h', 'e', 'l', 'l', 'o'};
  auto sv = toStringView(data);
  EXPECT_EQ(sv, "hello");
}

TEST(CastTest, ToStringViewEmpty) {
  std::span<const std::uint8_t> empty;
  auto sv = toStringView(empty);
  EXPECT_TRUE(sv.empty());
}

TEST(CastTest, ToSpanFromStringView) {
  std::string_view sv = "hello";
  auto span = toSpan(sv);
  std::vector<std::uint8_t> expected = {'h', 'e', 'l', 'l', 'o'};
  EXPECT_EQ(span.size(), expected.size());
  EXPECT_TRUE(std::equal(span.begin(), span.end(), expected.begin()));
}

TEST(CastTest, ToSpanEmpty) {
  std::string_view sv;
  auto span = toSpan(sv);
  EXPECT_TRUE(span.empty());
}

TEST(CastTest, ToMutableSpan) {
  std::string s = "hello";
  auto span = toMutableSpan(s);
  EXPECT_EQ(span.size(), 5);
  span[0] = 'H';
  EXPECT_EQ(s, "Hello");
}

TEST(CastTest, RoundTripSpanToStringView) {
  std::vector<std::uint8_t> data = {'a', 'b', 'c'};
  auto sv = toStringView(data);
  auto back = toSpan(sv);
  EXPECT_EQ(back.size(), data.size());
  EXPECT_TRUE(std::equal(back.begin(), back.end(), data.begin()));
}

} // namespace cryptz::util
