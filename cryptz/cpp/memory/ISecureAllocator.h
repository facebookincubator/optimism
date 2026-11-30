// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstddef>

namespace cryptz::memory {

/**
 * Abstract interface for secure memory allocators. Implementations provide
 * memory that is zeroed on deallocation, excluded from core dumps,
 * protected from swaps, and optionally locked into physical RAM.
 */
class ISecureAllocator {
 public:
  virtual ~ISecureAllocator() = default;

  /**
   * Allocates at least numBytes bytes of secure memory.
   * Returns nullptr if numBytes is 0.
   */
  [[nodiscard]] virtual void* allocate(size_t numBytes) = 0;

  /**
   * Frees memory previously returned by allocate(). The memory is securely
   * zeroed before being returned to the pool or OS.
   * Passing nullptr is a no-op.
   */
  virtual void deallocate(void* ptr, size_t numBytes) = 0;

  // Non-copyable, non-movable
  ISecureAllocator(const ISecureAllocator&) = delete;
  ISecureAllocator& operator=(const ISecureAllocator&) = delete;
  ISecureAllocator(ISecureAllocator&&) = delete;
  ISecureAllocator& operator=(ISecureAllocator&&) = delete;

 protected:
  ISecureAllocator() = default;
};

} // namespace cryptz::memory
