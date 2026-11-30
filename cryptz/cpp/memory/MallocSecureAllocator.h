// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <openssl/crypto.h>
#include <cstdlib>

#include "xsec_crypto/cryptz/cpp/memory/ISecureAllocator.h"

namespace cryptz::memory {

// IMPORTANT: This class does not provide the secure allocator guarantees
// besides zeroing memory on deallocation.
class MallocSecureAllocator : public ISecureAllocator {
 public:
  MallocSecureAllocator() = default;

  [[nodiscard]] void* allocate(size_t numBytes) override {
    if (numBytes == 0) {
      return nullptr;
    }
    return std::malloc(numBytes);
  }

  void deallocate(void* ptr, size_t numBytes) override {
    if (!ptr) {
      return;
    }
    OPENSSL_cleanse(ptr, numBytes);
    std::free(ptr);
  }
};

} // namespace cryptz::memory
