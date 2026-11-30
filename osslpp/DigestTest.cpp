// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <string>
#include <vector>

#include "meta_crypto/osslpp/Digest.h"
#include "meta_crypto/util/Hex.h"

namespace meta_crypto::osslpp {
namespace {

// "abc", the NIST sample message the published vectors below are taken from.
const std::vector<uint8_t> kAbc = hex::toBytes("616263");

} // namespace

TEST(DigestTest, OneShotMd5) {
  auto out = digestMd5(kAbc);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(hex::fromBytes(*out), "900150983cd24fb0d6963f7d28e17f72");
}

TEST(DigestTest, OneShotSha1) {
  auto out = digestSha1(kAbc);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(hex::fromBytes(*out), "a9993e364706816aba3e25717850c26c9cd0d89d");
}

TEST(DigestTest, OneShotSha256) {
  auto out = digestSha256(kAbc);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(
      hex::fromBytes(*out),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(DigestTest, OneShotSha224) {
  auto out = digestSha224(kAbc);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(
      hex::fromBytes(*out),
      "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
}

TEST(DigestTest, OneShotSha384) {
  auto out = digestSha384(kAbc);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(
      hex::fromBytes(*out),
      "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
      "8086072ba1e7cc2358baeca134c825a7");
}

TEST(DigestTest, OneShotSha512) {
  auto out = digestSha512(kAbc);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(
      hex::fromBytes(*out),
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
      "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
}

TEST(DigestTest, OneShotSha512_256) {
  auto out = digestSha512_256(kAbc);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(
      hex::fromBytes(*out),
      "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
}

TEST(DigestTest, OneShotSha3_256) {
  auto out = digestSha3_256(kAbc);
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(
      hex::fromBytes(*out),
      "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
}

TEST(DigestTest, OneShotEmptyInput) {
  auto out = digestSha256({});
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(
      hex::fromBytes(*out),
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST(DigestTest, GenericDigestMatchesNamedHelper) {
  std::vector<uint8_t> out(kSha256DigestSize, 0x00);
  uint32_t size = 0;
  ASSERT_TRUE(digest(EVP_sha256(), kAbc, out, &size));
  EXPECT_EQ(size, kSha256DigestSize);
  EXPECT_EQ(hex::fromBytes(out), hex::fromBytes(*digestSha256(kAbc)));
}

TEST(DigestTest, GenericDigestRejectsShortOutput) {
  std::vector<uint8_t> out(kSha256DigestSize - 1, 0x00);
  uint32_t size = 0;
  EXPECT_FALSE(digest(EVP_sha256(), kAbc, out, &size));
}

TEST(DigestTest, GenericDigestRejectsNullType) {
  std::vector<uint8_t> out(kSha256DigestSize, 0x00);
  uint32_t size = 0;
  EXPECT_FALSE(digest(nullptr, kAbc, out, &size));
}

TEST(DigestTest, StreamingMatchesOneShot) {
  auto streamed = Digest::initSha256().update(kAbc).finish<kSha256DigestSize>();
  ASSERT_TRUE(streamed.has_value());
  EXPECT_EQ(hex::fromBytes(*streamed), hex::fromBytes(*digestSha256(kAbc)));
}

TEST(DigestTest, StreamingChainedUpdatesMatchSingleUpdate) {
  const std::vector<uint8_t> a = hex::toBytes("61");
  const std::vector<uint8_t> b = hex::toBytes("62");
  const std::vector<uint8_t> c = hex::toBytes("63");

  auto chained = Digest::initSha256()
                     .update(a)
                     .update(b)
                     .update(c)
                     .finish<kSha256DigestSize>();
  ASSERT_TRUE(chained.has_value());
  EXPECT_EQ(hex::fromBytes(*chained), hex::fromBytes(*digestSha256(kAbc)));
}

TEST(DigestTest, StreamingPointerLengthUpdate) {
  const std::string abc = "abc";
  auto out = Digest::initSha256()
                 .update(abc.data(), abc.size())
                 .finish<kSha256DigestSize>();
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(hex::fromBytes(*out), hex::fromBytes(*digestSha256(kAbc)));
}

TEST(DigestTest, StreamingOkTracksState) {
  Digest d = Digest::initSha256();
  EXPECT_TRUE(d.ok());
  d.update(kAbc);
  EXPECT_TRUE(d.ok());
  auto out = d.finish<kSha256DigestSize>();
  EXPECT_TRUE(out.has_value());
  EXPECT_TRUE(d.ok());
}

TEST(DigestTest, StreamingWrongSizeFinishFails) {
  auto out = Digest::initSha256().update(kAbc).finish<kSha1DigestSize>();
  EXPECT_FALSE(out.has_value());
}

TEST(DigestTest, StreamingNullTypeIsNotOk) {
  Digest d(nullptr);
  EXPECT_FALSE(d.ok());
  d.update(kAbc);
  EXPECT_FALSE(d.ok());
  std::vector<uint8_t> out(kSha256DigestSize, 0x00);
  uint32_t size = 0;
  EXPECT_FALSE(d.finish(out, &size));
}

TEST(DigestTest, StreamingErrorLatchesAcrossUpdates) {
  Digest d(nullptr);
  d.update(kAbc).update(kAbc);
  EXPECT_FALSE(d.ok());
}

TEST(DigestTest, StreamingMd5) {
  auto out = Digest::initMd5().update(kAbc).finish<kMd5DigestSize>();
  ASSERT_TRUE(out.has_value());
  EXPECT_EQ(hex::fromBytes(*out), "900150983cd24fb0d6963f7d28e17f72");
}

} // namespace meta_crypto::osslpp
