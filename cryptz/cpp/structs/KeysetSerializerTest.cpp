// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/structs/KeysetSerializer.h"

#include <cstdint>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"

namespace cryptz {
namespace {

std::vector<std::uint8_t> hexToBytes(const std::string& hex) {
  std::vector<std::uint8_t> bytes;
  bytes.reserve(hex.length() / 2);
  for (std::size_t i = 0; i < hex.length(); i += 2) {
    auto byte =
        static_cast<std::uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16));
    bytes.push_back(byte);
  }
  return bytes;
}

memory::SecureBytes hexToSecureBytes(const std::string& hex) {
  auto bytes = hexToBytes(hex);
  return memory::SecureBytes(bytes.begin(), bytes.end());
}

TEST(KeysetSerializerTest, DeserializeSingleKey) {
  auto serialized = hexToBytes(
      "01000000000100000020000000"
      "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
      "04000000deadbeef"
      "0b0000006165732d3235362d67636d");

  auto keyset = deserializeKeyset(serialized);

  EXPECT_EQ(keyset.primaryIndex, 0);
  ASSERT_EQ(keyset.keys.size(), 1);
  EXPECT_EQ(keyset.keys[0].algorithm, "aes-256-gcm");
  EXPECT_EQ(
      keyset.keys[0].keyBytes,
      hexToSecureBytes(
          "feffe9928665731c6d6a8f9467308308"
          "feffe9928665731c6d6a8f9467308308"));
  EXPECT_EQ(keyset.keys[0].prefix, hexToBytes("deadbeef"));
}

TEST(KeysetSerializerTest, DeserializeMultipleKeys) {
  auto serialized = hexToBytes(
      "01000000000200000020000000"
      "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
      "04000000deadbeef"
      "0b0000006165732d3235362d67636d"
      "20000000"
      "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
      "04000000deadbeef"
      "0b0000006165732d3235362d67636d");

  auto keyset = deserializeKeyset(serialized);

  EXPECT_EQ(keyset.primaryIndex, 0);
  ASSERT_EQ(keyset.keys.size(), 2);
  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(keyset.keys[i].algorithm, "aes-256-gcm");
    EXPECT_EQ(
        keyset.keys[i].keyBytes,
        hexToSecureBytes(
            "feffe9928665731c6d6a8f9467308308"
            "feffe9928665731c6d6a8f9467308308"));
    EXPECT_EQ(keyset.keys[i].prefix, hexToBytes("deadbeef"));
  }
}

TEST(KeysetSerializerTest, DeserializeNonZeroPrimaryIndex) {
  auto serialized = hexToBytes(
      "01010000000100000020000000"
      "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
      "04000000deadbeef"
      "0b0000006165732d3235362d67636d");

  auto keyset = deserializeKeyset(serialized);

  EXPECT_EQ(keyset.primaryIndex, 1);
  ASSERT_EQ(keyset.keys.size(), 1);
}

TEST(KeysetSerializerTest, DeserializeNonZeroPrefix) {
  auto serialized = hexToBytes(
      "01000000000100000020000000"
      "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
      "04000000cafebabe"
      "0b0000006165732d3235362d67636d");

  auto keyset = deserializeKeyset(serialized);

  EXPECT_EQ(keyset.primaryIndex, 0);
  ASSERT_EQ(keyset.keys.size(), 1);
  EXPECT_EQ(keyset.keys[0].prefix, hexToBytes("cafebabe"));
}

TEST(KeysetSerializerTest, DeserializeZeroKeys) {
  auto serialized = hexToBytes("010000000000000000");

  auto keyset = deserializeKeyset(serialized);

  EXPECT_EQ(keyset.primaryIndex, 0);
  EXPECT_EQ(keyset.keys.size(), 0);
}

TEST(KeysetSerializerTest, DeserializeEmptyInputThrows) {
  std::vector<uint8_t> empty;
  EXPECT_THROW(deserializeKeyset(empty), CryptoInvalidInputException);
}

TEST(KeysetSerializerTest, DeserializeInvalidProtocolVersionThrows) {
  auto serialized = hexToBytes("020000000000000000");
  EXPECT_THROW(deserializeKeyset(serialized), CryptoInvalidInputException);
}

TEST(KeysetSerializerTest, DeserializeTruncatedInputThrows) {
  auto serialized = hexToBytes("0100");
  EXPECT_THROW(deserializeKeyset(serialized), CryptoInvalidInputException);
}

TEST(KeysetSerializerTest, DeserializeHugeKeyCountThrows) {
  // version=0x01, primaryIndex=0, numKeys=0xFFFFFFFF
  auto serialized = hexToBytes("0100000000ffffffff");
  EXPECT_THROW(deserializeKeyset(serialized), CryptoInvalidInputException);
}

TEST(KeysetSerializerTest, DeserializeKeyCountExceedsBufferThrows) {
  // version=0x01, primaryIndex=0, numKeys=100 but only 9 bytes total
  auto serialized = hexToBytes("010000000064000000");
  EXPECT_THROW(deserializeKeyset(serialized), CryptoInvalidInputException);
}

} // namespace
} // namespace cryptz
