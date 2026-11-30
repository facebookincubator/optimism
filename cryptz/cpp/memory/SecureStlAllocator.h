// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstddef>
#include <new>

#include "xsec_crypto/cryptz/cpp/memory/SecureAllocatorFactory.h"

namespace cryptz::memory {

/**
 * STL-compatible allocator that delegates to the ISecureAllocator singleton.
 * Memory is securely zeroed on every deallocation (including vector
 * reallocations and destruction).
 *
 * All instances share the same underlying allocator returned by
 * getSecureAllocator(), so they always compare equal.
 */
template <typename T>
class SecureStlAllocator {
 public:
  using value_type = T;

  SecureStlAllocator() noexcept = default;

  template <typename U>
  explicit constexpr SecureStlAllocator(const SecureStlAllocator<U>&) noexcept {
  }

  [[nodiscard]] T* allocate(std::size_t n) {
    auto* ptr = static_cast<T*>(getSecureAllocator().allocate(n * sizeof(T)));
    if (!ptr) {
      throw std::bad_alloc();
    }
    return ptr;
  }

  void deallocate(T* ptr, std::size_t n) noexcept {
    getSecureAllocator().deallocate(ptr, n * sizeof(T));
  }

  template <typename U>
  bool operator==(const SecureStlAllocator<U>&) const noexcept {
    return true;
  }
};

} // namespace cryptz::memory
