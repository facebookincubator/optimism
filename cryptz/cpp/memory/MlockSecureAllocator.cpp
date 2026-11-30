// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/memory/MlockSecureAllocator.h"

#include <openssl/crypto.h>

#ifdef __linux__

#include <sys/mman.h>
#include <unistd.h>
#include <algorithm>
#include <new>

namespace cryptz::memory {

namespace {

size_t getPageSize() {
  long ps = sysconf(_SC_PAGESIZE);
  return (ps > 0) ? static_cast<size_t>(ps) : 4096;
}

} // namespace

// ---------------------------------------------------------------------------
// Construction / Destruction
// ---------------------------------------------------------------------------

MlockSecureAllocator::MlockSecureAllocator() : MlockSecureAllocator(Config{}) {}

MlockSecureAllocator::MlockSecureAllocator(Config config)
    : config_(config), pageSize_(getPageSize()) {}

MlockSecureAllocator::~MlockSecureAllocator() {
  // Drain all thread caches before unmapping arenas. After this, any
  // ThreadCache whose owner was `this` has owner set to nullptr, so its
  // destructor (on thread exit) becomes a no-op.
  {
    std::lock_guard<std::mutex> lock(cacheRegistryMutex_);
    auto* cache = cacheRegistryHead_;
    while (cache) {
      flushThreadCache(*cache);
      cache->owner = nullptr;
      cache->registered = false;
      auto* next = cache->next;
      cache->prev = nullptr;
      cache->next = nullptr;
      cache = next;
    }
    cacheRegistryHead_ = nullptr;
  }

  for (size_t i = 0; i < kNumSizeClasses; ++i) {
    auto& state = sizeClassStates_[i];
    std::lock_guard<std::mutex> lock(state.mutex);
    for (auto& arena : state.arenas) {
      munmap(arena.baseAddr, arena.totalMmapSize);
    }
  }

  {
    std::lock_guard<std::mutex> lock(largeMutex_);
    for (auto& [ptr, info] : largeAllocs_) {
      munmap(info.baseAddr, info.totalMmapSize);
    }
  }
}

// ---------------------------------------------------------------------------
// ThreadCache destructor — flushes and unregisters on thread exit
// ---------------------------------------------------------------------------

MlockSecureAllocator::ThreadCache::~ThreadCache() {
  if (owner && registered) {
    owner->flushThreadCache(*this);
    owner->unregisterThreadCache(this);
  }
}

// ---------------------------------------------------------------------------
// Size class lookup
// ---------------------------------------------------------------------------

// static
size_t MlockSecureAllocator::sizeClassIndex(size_t numBytes) {
  for (size_t i = 0; i < kNumSizeClasses; ++i) {
    if (numBytes <= kSizeClasses[i]) {
      return i;
    }
  }
  return kNumSizeClasses;
}

// ---------------------------------------------------------------------------
// Thread cache management
// ---------------------------------------------------------------------------

MlockSecureAllocator::ThreadCache& MlockSecureAllocator::getThreadCache() {
  thread_local ThreadCache cache;

  if (cache.owner != this) {
    // Thread cache belongs to a different allocator instance (or is fresh).
    // Flush any old contents and reassign.
    if (cache.owner && cache.registered) {
      cache.owner->flushThreadCache(cache);
      cache.owner->unregisterThreadCache(&cache);
    }
    cache.owner = this;
    registerThreadCache(&cache);
  }
  return cache;
}

void MlockSecureAllocator::flushThreadCache(ThreadCache& cache) {
  for (size_t i = 0; i < kNumSizeClasses; ++i) {
    auto& cc = cache.classes[i];
    if (cc.count > 0) {
      auto& state = sizeClassStates_[i];
      std::lock_guard<std::mutex> lock(state.mutex);
      for (size_t j = 0; j < cc.count; ++j) {
        state.freeList.push_back(cc.slots[j]);
      }
      cc.count = 0;
    }
  }
}

void MlockSecureAllocator::registerThreadCache(ThreadCache* cache) {
  std::lock_guard<std::mutex> lock(cacheRegistryMutex_);
  cache->prev = nullptr;
  cache->next = cacheRegistryHead_;
  if (cacheRegistryHead_) {
    cacheRegistryHead_->prev = cache;
  }
  cacheRegistryHead_ = cache;
  cache->registered = true;
}

void MlockSecureAllocator::unregisterThreadCache(ThreadCache* cache) {
  std::lock_guard<std::mutex> lock(cacheRegistryMutex_);
  if (cache->prev) {
    cache->prev->next = cache->next;
  } else {
    cacheRegistryHead_ = cache->next;
  }
  if (cache->next) {
    cache->next->prev = cache->prev;
  }
  cache->prev = nullptr;
  cache->next = nullptr;
  cache->registered = false;
}

// ---------------------------------------------------------------------------
// Allocate
// ---------------------------------------------------------------------------

void* MlockSecureAllocator::allocate(size_t numBytes) {
  if (numBytes == 0) {
    return nullptr;
  }

  size_t classIdx = sizeClassIndex(numBytes);

  if (classIdx < kNumSizeClasses) {
    auto& cache = getThreadCache();
    auto& cc = cache.classes[classIdx];

    // Fast path: pop from thread-local cache (no mutex).
    if (cc.count > 0) {
      return cc.slots[--cc.count];
    }

    // Slow path: refill from shared pool under mutex.
    return allocateSlabSlow(classIdx, cache);
  }
  return allocateLarge(numBytes);
}

void* MlockSecureAllocator::allocateSlabSlow(
    size_t classIdx,
    ThreadCache& cache) {
  auto& state = sizeClassStates_[classIdx];
  std::lock_guard<std::mutex> lock(state.mutex);

  auto& cc = cache.classes[classIdx];

  // Batch-refill thread cache from shared free list.
  size_t available = state.freeList.size();
  size_t toTransfer = std::min(available, kBatchTransferSize);
  if (toTransfer > 0) {
    for (size_t i = 0; i < toTransfer; ++i) {
      cc.slots[cc.count++] = state.freeList.back();
      state.freeList.pop_back();
    }
    return cc.slots[--cc.count];
  }

  // Shared pool empty — carve from the last arena (O(1), not O(n) scan).
  size_t slabSize = kSizeClasses[classIdx];
  if (!state.arenas.empty()) {
    auto& arena = state.arenas.back();
    if (arena.nextOffset + slabSize <= arena.usableSize) {
      void* ptr = static_cast<char*>(arena.usableStart) + arena.nextOffset;
      arena.nextOffset += slabSize;
      return ptr;
    }
  }

  // Last arena full (or no arenas yet) — allocate a new one.
  allocateArena(classIdx);
  auto& arena = state.arenas.back();
  void* ptr = static_cast<char*>(arena.usableStart) + arena.nextOffset;
  arena.nextOffset += slabSize;
  return ptr;
}

// ---------------------------------------------------------------------------
// Deallocate
// ---------------------------------------------------------------------------

void MlockSecureAllocator::deallocate(void* ptr, size_t numBytes) {
  if (!ptr) {
    return;
  }

  size_t classIdx = sizeClassIndex(numBytes);

  if (classIdx < kNumSizeClasses) {
    // Cleanse the full slot, not just numBytes, to avoid leaking tail bytes.
    OPENSSL_cleanse(ptr, kSizeClasses[classIdx]);

    auto& cache = getThreadCache();
    auto& cc = cache.classes[classIdx];

    // Fast path: push to thread-local cache (no mutex).
    if (cc.count < kThreadCacheCapacity) {
      cc.slots[cc.count++] = ptr;
      return;
    }

    // Thread cache full — drain half to shared pool, then cache this slot.
    deallocateSlabSlow(classIdx, cc);
    cc.slots[cc.count++] = ptr;
  } else {
    LargeAllocInfo info;
    {
      std::lock_guard<std::mutex> lock(largeMutex_);
      auto it = largeAllocs_.find(ptr);
      if (it == largeAllocs_.end()) {
        return;
      }
      info = it->second;
      largeAllocs_.erase(it);
    }

    OPENSSL_cleanse(ptr, info.usableSize);
    munmap(info.baseAddr, info.totalMmapSize);

    if (info.mlocked && config_.mlockBudgetBytes > 0) {
      mlockUsed_.fetch_sub(info.usableSize, std::memory_order_relaxed);
    }
  }
}

void MlockSecureAllocator::deallocateSlabSlow(
    size_t classIdx,
    ThreadCache::ClassCache& cc) {
  auto& state = sizeClassStates_[classIdx];
  std::lock_guard<std::mutex> lock(state.mutex);

  // Drain half the thread cache to the shared pool.
  for (size_t i = 0; i < kBatchTransferSize; ++i) {
    state.freeList.push_back(cc.slots[--cc.count]);
  }
}

// ---------------------------------------------------------------------------
// Arena management
// ---------------------------------------------------------------------------

void MlockSecureAllocator::allocateArena(size_t classIdx) {
  // Layout: [guard page] [usable region] [guard page]
  size_t usableSize = roundToPageSize(config_.arenaSize);
  size_t totalSize = usableSize + 2 * pageSize_;

  void* base = mmap(
      nullptr,
      totalSize,
      PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS,
      -1,
      0);
  if (base == MAP_FAILED) {
    throw std::bad_alloc();
  }

  // Leading guard page.
  if (mprotect(base, pageSize_, PROT_NONE) != 0) {
    munmap(base, totalSize);
    throw std::bad_alloc();
  }

  // Trailing guard page.
  void* trailingGuard = static_cast<char*>(base) + pageSize_ + usableSize;
  if (mprotect(trailingGuard, pageSize_, PROT_NONE) != 0) {
    munmap(base, totalSize);
    throw std::bad_alloc();
  }

  void* usableStart = static_cast<char*>(base) + pageSize_;
  if (!applyProtections(usableStart, usableSize)) {
    munmap(base, totalSize);
    throw std::bad_alloc();
  }

  auto& state = sizeClassStates_[classIdx];
  state.arenas.push_back(
      ArenaInfo{
          .baseAddr = base,
          .usableStart = usableStart,
          .usableSize = usableSize,
          .totalMmapSize = totalSize,
          .nextOffset = 0,
      });
}

// ---------------------------------------------------------------------------
// Large allocations (> kMaxSlabSize)
// ---------------------------------------------------------------------------

void* MlockSecureAllocator::allocateLarge(size_t numBytes) {
  size_t usableSize = roundToPageSize(numBytes);
  size_t totalSize = usableSize + 2 * pageSize_;

  void* base = mmap(
      nullptr,
      totalSize,
      PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS,
      -1,
      0);
  if (base == MAP_FAILED) {
    throw std::bad_alloc();
  }

  if (mprotect(base, pageSize_, PROT_NONE) != 0) {
    munmap(base, totalSize);
    throw std::bad_alloc();
  }

  void* trailingGuard = static_cast<char*>(base) + pageSize_ + usableSize;
  if (mprotect(trailingGuard, pageSize_, PROT_NONE) != 0) {
    munmap(base, totalSize);
    throw std::bad_alloc();
  }

  void* usableStart = static_cast<char*>(base) + pageSize_;
  if (!applyProtections(usableStart, usableSize)) {
    munmap(base, totalSize);
    throw std::bad_alloc();
  }

  {
    std::lock_guard<std::mutex> lock(largeMutex_);
    largeAllocs_[usableStart] = LargeAllocInfo{
        .baseAddr = base,
        .totalMmapSize = totalSize,
        .usableSize = usableSize,
        .mlocked = config_.tryMlock,
    };
  }

  return usableStart;
}

// ---------------------------------------------------------------------------
// Memory protections
// ---------------------------------------------------------------------------

bool MlockSecureAllocator::applyProtections(void* addr, size_t size) {
  if (madvise(addr, size, MADV_DONTDUMP) != 0) {
    return false;
  }

  if (config_.tryMlock) {
    return tryMlockRegion(addr, size);
  }
  return true;
}

bool MlockSecureAllocator::tryMlockRegion(void* addr, size_t size) {
  if (config_.mlockBudgetBytes > 0) {
    size_t current = mlockUsed_.load(std::memory_order_relaxed);
    while (true) {
      if (current + size > config_.mlockBudgetBytes) {
        return false; // Would exceed budget
      }
      if (mlockUsed_.compare_exchange_weak(
              current,
              current + size,
              std::memory_order_acq_rel,
              std::memory_order_relaxed)) {
        break;
      }
    }
  }

  // MLOCK_ONFAULT pins pages on first fault rather than immediately faulting
  // in the entire region. This avoids RSS bloat for partially-used arenas.
  if (mlock2(addr, size, MLOCK_ONFAULT) != 0) {
    if (config_.mlockBudgetBytes > 0) {
      mlockUsed_.fetch_sub(size, std::memory_order_relaxed);
    }
    return false;
  }
  return true;
}

size_t MlockSecureAllocator::roundToPageSize(size_t size) const {
  return (size + pageSize_ - 1) & ~(pageSize_ - 1);
}

} // namespace cryptz::memory

#else // !__linux__

#include <cstdlib>

namespace cryptz::memory {

MlockSecureAllocator::MlockSecureAllocator() = default;

MlockSecureAllocator::MlockSecureAllocator(Config /*config*/) {}

MlockSecureAllocator::~MlockSecureAllocator() = default;

void* MlockSecureAllocator::allocate(size_t numBytes) {
  if (numBytes == 0) {
    return nullptr;
  }
  return std::malloc(numBytes);
}

void MlockSecureAllocator::deallocate(void* ptr, size_t numBytes) {
  if (!ptr) {
    return;
  }
  OPENSSL_cleanse(ptr, numBytes);
  std::free(ptr);
}

} // namespace cryptz::memory

#endif // __linux__
