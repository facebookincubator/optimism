// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <openssl/crypto.h>
#include <cstdint>
#include <string>
#include <vector>

#include "xsec_crypto/cryptz/cpp/memory/SecureStlAllocator.h"

namespace cryptz::memory {

/**
 * A byte vector whose backing memory is securely zeroed on every deallocation,
 * including reallocations, resize-down, and destruction.
 *
 * Use SecureBytes anywhere sensitive key material would otherwise be stored in
 * a plain std::vector<std::uint8_t>.  It is a full std::vector, so all standard
 * operations (push_back, resize, iterators, std::span conversion, etc.) work
 * unchanged.
 *
 * Example:
 *   SecureBytes key(rawKeySpan.begin(), rawKeySpan.end());
 *   // ... use key ...
 *   // key's memory is automatically cleansed when it goes out of scope,
 *   // or whenever the vector reallocates internally.
 */
using SecureBytes = std::vector<std::uint8_t, SecureStlAllocator<std::uint8_t>>;

/**
 * Constant-time comparison of two SecureBytes buffers.
 * Avoids timing side-channels that std::vector::operator== would expose
 * (it short-circuits on first mismatch).
 *
 * Size inequality returns false immediately — sizes are not considered secret
 * since they are determined by algorithm choice, not key material.
 */
inline bool secureEqual(const SecureBytes& a, const SecureBytes& b) {
  if (a.size() != b.size()) {
    return false;
  }
  if (a.empty()) {
    return true;
  }
  return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

/**
 * Copy bytes from an insecure std::vector into a SecureBytes, then cleanse
 * and clear the source.  Use this at API boundaries where key material
 * arrives in a plain vector.
 */
inline SecureBytes secureBytesFromInsecure(std::vector<std::uint8_t>&& src) {
  SecureBytes result(src.begin(), src.end());
  OPENSSL_cleanse(src.data(), src.size());
  src.clear();
  return result;
}

/**
 * Copy bytes from an insecure std::string into a SecureBytes, then cleanse
 * and clear the source.
 */
inline SecureBytes secureBytesFromInsecure(std::string&& src) {
  SecureBytes result(
      reinterpret_cast<const std::uint8_t*>(src.data()),
      reinterpret_cast<const std::uint8_t*>(src.data()) + src.size());
  OPENSSL_cleanse(src.data(), src.size());
  src.clear();
  return result;
}

} // namespace cryptz::memory
