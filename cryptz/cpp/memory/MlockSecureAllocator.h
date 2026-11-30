// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstddef>

#include "xsec_crypto/cryptz/cpp/memory/ISecureAllocator.h"

#ifdef __linux__

#include <atomic>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace cryptz::memory {

/**
 * Secure allocator backed by mmap'd slab arenas with guard pages.
 *
 * Small-to-medium allocations (<= 32768 bytes) are served from pooled slab
 * arenas organized by size class. Very large allocations get their own
 * dedicated mmap region. All regions have guard pages (PROT_NONE) on both
 * sides.
 *
 * All memory is:
 *  - Allocated via mmap(MAP_PRIVATE | MAP_ANONYMOUS)
 *  - Excluded from core dumps via madvise(MADV_DONTDUMP)
 *  - Cleansed with OPENSSL_cleanse on every deallocation
 *  - Locked into physical RAM via mlock (allocation fails if mlock fails)
 *  - Protected by guard pages on both sides of every arena/region
 *
 * Deallocated slab slots are returned to a per-thread cache for lock-free
 * reuse on the fast path. Overflow/underflow triggers batch transfers to/from
 * the shared per-size-class free list under a mutex.
 *
 * Arenas are never returned to the OS; memory usage reflects the high-water
 * mark. Deallocated slots are reused but the underlying mmap regions persist
 * for the lifetime of the allocator.
 *
 * This allocator is designed for singleton use (via getSecureAllocator()).
 * The allocator must outlive all threads that use it.
 */
class MlockSecureAllocator : public ISecureAllocator {
 public:
  struct Config {
    size_t arenaSize{64 * 1024}; // 64 KiB per slab arena
    size_t mlockBudgetBytes{0}; // 0 = unlimited
    bool tryMlock{true};
  };

  MlockSecureAllocator();
  explicit MlockSecureAllocator(Config config);
  ~MlockSecureAllocator() override;

  [[nodiscard]] void* allocate(size_t numBytes) override;
  void deallocate(void* ptr, size_t numBytes) override;

 private:
  // 12 size classes: 16 .. 32768
  static constexpr size_t kNumSizeClasses = 12;
  static constexpr size_t kSizeClasses[kNumSizeClasses] =
      {16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768};
  static constexpr size_t kMaxSlabSize = 32768;

  // Thread cache sizing. Each thread holds up to kThreadCacheCapacity
  // slots per size class. Batch transfers move kBatchTransferSize items
  // at a time between thread cache and shared pool.
  static constexpr size_t kThreadCacheCapacity = 32;
  static constexpr size_t kBatchTransferSize = 16;

  static size_t sizeClassIndex(size_t numBytes);

  struct ArenaInfo {
    void* baseAddr; // Start of mmap region (including leading guard page)
    void* usableStart; // Start of usable region (after leading guard page)
    size_t usableSize;
    size_t totalMmapSize;
    size_t nextOffset; // Next free offset within usable region
  };

  struct SizeClassState {
    std::mutex mutex;
    std::vector<void*> freeList;
    std::vector<ArenaInfo> arenas;
  };

  struct LargeAllocInfo {
    void* baseAddr;
    size_t totalMmapSize;
    size_t usableSize;
    bool mlocked;
  };

  // Per-thread cache. Slots are already cleansed before caching.
  struct ThreadCache {
    struct ClassCache {
      size_t count = 0;
      void* slots[kThreadCacheCapacity];
    };

    ~ThreadCache();

    MlockSecureAllocator* owner = nullptr;
    ClassCache classes[kNumSizeClasses] = {};
    bool registered = false;
    ThreadCache* prev = nullptr;
    ThreadCache* next = nullptr;
  };

  ThreadCache& getThreadCache();
  void flushThreadCache(ThreadCache& cache);
  void registerThreadCache(ThreadCache* cache);
  void unregisterThreadCache(ThreadCache* cache);

  void* allocateSlabSlow(size_t classIdx, ThreadCache& cache);
  void deallocateSlabSlow(size_t classIdx, ThreadCache::ClassCache& cc);
  void allocateArena(size_t classIdx);
  void* allocateLarge(size_t numBytes);
  bool applyProtections(void* addr, size_t size);
  bool tryMlockRegion(void* addr, size_t size);
  size_t roundToPageSize(size_t size) const;

  Config config_;
  size_t pageSize_;

  SizeClassState sizeClassStates_[kNumSizeClasses];

  std::mutex largeMutex_;
  std::unordered_map<void*, LargeAllocInfo> largeAllocs_;

  std::atomic<size_t> mlockUsed_{0};

  std::mutex cacheRegistryMutex_;
  ThreadCache* cacheRegistryHead_ = nullptr;
};

} // namespace cryptz::memory

#else // !__linux__

namespace cryptz::memory {

// Fallback: malloc/free with OPENSSL_cleanse on non-Linux platforms.
class MlockSecureAllocator : public ISecureAllocator {
 public:
  struct Config {
    size_t arenaSize{64 * 1024};
    size_t mlockBudgetBytes{0};
    bool tryMlock{true};
  };

  MlockSecureAllocator();
  explicit MlockSecureAllocator(Config config);
  ~MlockSecureAllocator() override;

  [[nodiscard]] void* allocate(size_t numBytes) override;
  void deallocate(void* ptr, size_t numBytes) override;
};

} // namespace cryptz::memory

#endif // __linux__
