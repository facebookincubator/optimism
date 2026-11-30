// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <stdint.h>
#include <vector>

#include "meta_crypto/osslpp/EvpMdCtxMd5.h"
#include "meta_crypto/util/Hex.h"

namespace meta_crypto::osslpp {

TEST(EvpMdCtxMd5Test, DigestInitMd5) {
  constexpr size_t kMd5DigestSize = 16;
  std::vector<uint8_t> digest(kMd5DigestSize, 0x00);
  uint32_t digest_len = 0;

  auto mdctx = EvpMdCtx();
  ASSERT_TRUE(digestInitMd5(&mdctx));
  ASSERT_TRUE(mdctx.digestUpdate(hex::toBytes("616263")));
  ASSERT_TRUE(mdctx.digestFinal(digest, &digest_len));
  ASSERT_EQ(digest_len, kMd5DigestSize);
  ASSERT_EQ(hex::fromBytes(digest), "900150983cd24fb0d6963f7d28e17f72");
}

} // namespace meta_crypto::osslpp
