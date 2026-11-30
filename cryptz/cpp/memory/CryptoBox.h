// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <new>
#include <utility>

#include "xsec_crypto/cryptz/cpp/memory/SecureAllocatorFactory.h"

namespace cryptz::memory {

// RAII wrapper like SecureBox, but uses the zeroing allocator (malloc +
// OPENSSL_cleanse) instead of the full secure allocator (mlock).
template <typename T>
class CryptoBox {
 public:
  template <typename... Args>
  explicit CryptoBox(Args&&... args)
      : allocator_{getZeroingAllocator()},
        ptr_{static_cast<T*>(allocator_.allocate(sizeof(T)))} {
    if (!ptr_) {
      throw std::bad_alloc();
    }
    try {
      ::new (ptr_) T(std::forward<Args>(args)...);
    } catch (...) {
      allocator_.deallocate(ptr_, sizeof(T));
      throw;
    }
  }

  ~CryptoBox() {
    if (ptr_) {
      ptr_->~T();
      allocator_.deallocate(ptr_, sizeof(T));
    }
  }

  CryptoBox(const CryptoBox&) = delete;
  CryptoBox& operator=(const CryptoBox&) = delete;

  CryptoBox(CryptoBox&& other) noexcept
      : allocator_{other.allocator_}, ptr_{other.ptr_} {
    other.ptr_ = nullptr;
  }

  CryptoBox& operator=(CryptoBox&& other) noexcept {
    if (this != &other) {
      if (ptr_) {
        ptr_->~T();
        allocator_.deallocate(ptr_, sizeof(T));
      }
      ptr_ = other.ptr_;
      other.ptr_ = nullptr;
    }
    return *this;
  }

  T& operator*() noexcept {
    return *ptr_;
  }
  const T& operator*() const noexcept {
    return *ptr_;
  }

  T* operator->() noexcept {
    return ptr_;
  }
  const T* operator->() const noexcept {
    return ptr_;
  }

  T* get() noexcept {
    return ptr_;
  }
  const T* get() const noexcept {
    return ptr_;
  }

 private:
  ISecureAllocator& allocator_;
  T* ptr_;
};

} // namespace cryptz::memory
