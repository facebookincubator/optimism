// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/structs/KeysetSerializer.h"

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"
#include "xsec_crypto/cryptz/cpp/utils/Cast.h"
#include "xsec_crypto/cryptz/cpp/utils/SpanMuncher.h"

namespace cryptz {

namespace {

constexpr uint8_t kProtocolVersion = 0x01;

Key deserializeKey(util::ConstSpanMuncher& muncher) {
  Key key;

  auto keyBytesLen = muncher.readLeU32();
  auto keyBytes = muncher.stripPrefix(keyBytesLen);
  key.keyBytes = memory::SecureBytes(keyBytes.begin(), keyBytes.end());

  auto prefixLen = muncher.readLeU32();
  auto prefixBytes = muncher.stripPrefix(prefixLen);
  key.prefix.assign(prefixBytes.begin(), prefixBytes.end());

  auto algorithmLen = muncher.readLeU32();
  auto algorithmBytes = muncher.stripPrefix(algorithmLen);
  key.algorithm = std::string(util::toStringView(algorithmBytes));

  return key;
}

} // namespace

Keyset deserializeKeyset(std::span<const uint8_t> bytes) {
  auto muncher = util::ConstSpanMuncher(bytes);
  Keyset keyset;

  auto versionBytes = muncher.stripPrefix(1);
  if (versionBytes[0] != kProtocolVersion) {
    throw CryptoInvalidInputException("invalid protocol version");
  }

  keyset.primaryIndex = muncher.readLeU32();

  auto numKeys = muncher.readLeU32();

  // Each key needs at least 3 x uint32 length fields (12 bytes).
  // Reject counts that exceed the remaining buffer or a sane maximum.
  constexpr uint32_t kMaxKeys = 1024;
  if (numKeys > kMaxKeys) {
    throw CryptoInvalidInputException("keyset key count exceeds maximum");
  }
  if (numKeys > 0 && muncher.size() < numKeys * 3 * sizeof(uint32_t)) {
    throw CryptoInvalidInputException(
        "keyset key count exceeds remaining buffer");
  }
  keyset.keys.reserve(numKeys);
  for (uint32_t i = 0; i < numKeys; i++) {
    keyset.keys.push_back(deserializeKey(muncher));
  }

  return keyset;
}

} // namespace cryptz
