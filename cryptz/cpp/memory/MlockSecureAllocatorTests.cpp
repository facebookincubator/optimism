// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

#include "xsec_crypto/cryptz/cpp/memory/MlockSecureAllocator.h"

namespace cryptz::memory {

namespace {

MlockSecureAllocator::Config testConfig() {
  return {
      .arenaSize = 64 * 1024,
      .mlockBudgetBytes = 0,
      .tryMlock = false, // Avoid RLIMIT_MEMLOCK issues in test environments
  };
}

TEST(MlockSecureAllocatorTest, AllocateReturnsWritableMemory) {
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kSize = 64;

  auto* ptr = static_cast<std::uint8_t*>(alloc.allocate(kSize));
  ASSERT_NE(ptr, nullptr);

  std::memset(ptr, 0xAB, kSize);
  EXPECT_EQ(ptr[0], 0xAB);
  EXPECT_EQ(ptr[kSize - 1], 0xAB);

  alloc.deallocate(ptr, kSize);
}

TEST(MlockSecureAllocatorTest, AllocateZeroReturnsNullptr) {
  MlockSecureAllocator alloc(testConfig());
  EXPECT_EQ(alloc.allocate(0), nullptr);
}

TEST(MlockSecureAllocatorTest, DeallocateNullptrIsNoop) {
  MlockSecureAllocator alloc(testConfig());
  alloc.deallocate(nullptr, 42); // must not crash
}

TEST(MlockSecureAllocatorTest, SmallAllocationsSameClassShareArena) {
  MlockSecureAllocator alloc(testConfig());

  auto* a = alloc.allocate(32);
  auto* b = alloc.allocate(32);
  ASSERT_NE(a, nullptr);
  ASSERT_NE(b, nullptr);
  EXPECT_NE(a, b);

  auto diff = std::abs(static_cast<char*>(b) - static_cast<char*>(a));
  EXPECT_LE(diff, 64 * 1024);

  alloc.deallocate(a, 32);
  alloc.deallocate(b, 32);
}

TEST(MlockSecureAllocatorTest, SlabReuseReturnsSameSlot) {
  MlockSecureAllocator alloc(testConfig());

  auto* first = alloc.allocate(32);
  ASSERT_NE(first, nullptr);
  std::memset(first, 0xAB, 32);

  alloc.deallocate(first, 32);

  // Thread cache is LIFO, so next allocation of same class reuses the slot.
  auto* second = alloc.allocate(32);
  EXPECT_EQ(second, first);

  alloc.deallocate(second, 32);
}

TEST(MlockSecureAllocatorTest, CacheSwitchKeepsSlotsWithTheirAllocator) {
  MlockSecureAllocator first(testConfig());
  MlockSecureAllocator second(testConfig());

  // The freed slot is cached on this thread and still belongs to first.
  void* firstSlot = first.allocate(32);
  ASSERT_NE(firstSlot, nullptr);
  first.deallocate(firstSlot, 32);

  // Switching allocators must not move first's cached slot to second's pool.
  void* secondSlot = second.allocate(32);
  ASSERT_NE(secondSlot, nullptr);
  EXPECT_NE(secondSlot, firstSlot);

  // Switching back should find the slot in first's own free list.
  void* firstReused = first.allocate(32);
  ASSERT_NE(firstReused, nullptr);
  EXPECT_EQ(firstReused, firstSlot);
  EXPECT_NE(firstReused, secondSlot);

  first.deallocate(firstReused, 32);
  second.deallocate(secondSlot, 32);
}

TEST(MlockSecureAllocatorTest, SlabReuseCleansesMemory) {
  MlockSecureAllocator alloc(testConfig());

  auto* ptr = static_cast<std::uint8_t*>(alloc.allocate(32));
  ASSERT_NE(ptr, nullptr);
  std::memset(ptr, 0xFF, 32);

  alloc.deallocate(ptr, 32);

  // Reallocate — should get the same slot back, now zeroed.
  auto* reused = static_cast<std::uint8_t*>(alloc.allocate(32));
  ASSERT_EQ(reused, ptr);

  for (size_t i = 0; i < 32; ++i) {
    EXPECT_EQ(reused[i], 0) << "byte " << i << " was not cleansed";
  }

  alloc.deallocate(reused, 32);
}

TEST(MlockSecureAllocatorTest, EachSizeClassIsIndependent) {
  MlockSecureAllocator alloc(testConfig());

  auto* a16 = alloc.allocate(16);
  auto* a32 = alloc.allocate(32);
  auto* a128 = alloc.allocate(128);
  ASSERT_NE(a16, nullptr);
  ASSERT_NE(a32, nullptr);
  ASSERT_NE(a128, nullptr);

  EXPECT_NE(a16, a32);
  EXPECT_NE(a16, a128);
  EXPECT_NE(a32, a128);

  alloc.deallocate(a16, 16);
  alloc.deallocate(a32, 32);
  alloc.deallocate(a128, 128);
}

TEST(MlockSecureAllocatorTest, AllSizeClassesWork) {
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kClasses[] = {
      16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768};

  for (size_t size : kClasses) {
    auto* ptr = static_cast<std::uint8_t*>(alloc.allocate(size));
    ASSERT_NE(ptr, nullptr) << "size=" << size;

    std::memset(ptr, 0xCD, size);
    EXPECT_EQ(ptr[0], 0xCD);
    EXPECT_EQ(ptr[size - 1], 0xCD);

    alloc.deallocate(ptr, size);
  }
}

TEST(MlockSecureAllocatorTest, NonClassAlignedSizeRoundsUp) {
  MlockSecureAllocator alloc(testConfig());

  // 33 bytes should be served from the 64-byte size class.
  auto* ptr = static_cast<std::uint8_t*>(alloc.allocate(33));
  ASSERT_NE(ptr, nullptr);

  std::memset(ptr, 0xEE, 33);
  EXPECT_EQ(ptr[32], 0xEE);

  alloc.deallocate(ptr, 33);
}

TEST(MlockSecureAllocatorTest, LargeAllocation) {
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kSize = 8192;

  auto* ptr = static_cast<std::uint8_t*>(alloc.allocate(kSize));
  ASSERT_NE(ptr, nullptr);

  std::memset(ptr, 0xFF, kSize);
  EXPECT_EQ(ptr[0], 0xFF);
  EXPECT_EQ(ptr[kSize - 1], 0xFF);

  alloc.deallocate(ptr, kSize);
}

TEST(MlockSecureAllocatorTest, LargeAllocationDeallocAndRealloc) {
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kSize = 4096;

  auto* ptr = alloc.allocate(kSize);
  ASSERT_NE(ptr, nullptr);
  alloc.deallocate(ptr, kSize);

  auto* ptr2 = alloc.allocate(kSize);
  ASSERT_NE(ptr2, nullptr);
  alloc.deallocate(ptr2, kSize);
}

TEST(MlockSecureAllocatorTest, VeryLargeAllocation) {
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kSize = 64 * 1024; // Exceeds kMaxSlabSize (32768)

  auto* ptr = static_cast<std::uint8_t*>(alloc.allocate(kSize));
  ASSERT_NE(ptr, nullptr);

  std::memset(ptr, 0xFF, kSize);
  EXPECT_EQ(ptr[0], 0xFF);
  EXPECT_EQ(ptr[kSize - 1], 0xFF);

  alloc.deallocate(ptr, kSize);
}

TEST(MlockSecureAllocatorTest, VeryLargeAllocationDeallocAndRealloc) {
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kSize = 64 * 1024;

  auto* ptr = alloc.allocate(kSize);
  ASSERT_NE(ptr, nullptr);
  alloc.deallocate(ptr, kSize);

  auto* ptr2 = alloc.allocate(kSize);
  ASSERT_NE(ptr2, nullptr);
  alloc.deallocate(ptr2, kSize);
}

TEST(MlockSecureAllocatorTest, ManySmallAllocationsFromSameArena) {
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kCount = 100;
  void* ptrs[kCount];

  for (size_t i = 0; i < kCount; ++i) {
    ptrs[i] = alloc.allocate(32);
    ASSERT_NE(ptrs[i], nullptr);
  }

  for (size_t i = 0; i < kCount; ++i) {
    for (size_t j = i + 1; j < kCount; ++j) {
      EXPECT_NE(ptrs[i], ptrs[j]);
    }
  }

  for (size_t i = 0; i < kCount; ++i) {
    alloc.deallocate(ptrs[i], 32);
  }
}

TEST(MlockSecureAllocatorTest, MlockBudgetExhaustedThrows) {
  MlockSecureAllocator::Config config{
      .arenaSize = 64 * 1024,
      .mlockBudgetBytes = 1,
      .tryMlock = true,
  };
  MlockSecureAllocator alloc(config);

  EXPECT_THROW((void)alloc.allocate(32), std::bad_alloc);
}

TEST(MlockSecureAllocatorTest, DefaultConfigWorks) {
  MlockSecureAllocator alloc;

  auto* ptr = alloc.allocate(64);
  ASSERT_NE(ptr, nullptr);
  alloc.deallocate(ptr, 64);
}

// --- Thread cache specific tests ---

TEST(MlockSecureAllocatorTest, ThreadCacheBatchDrain) {
  MlockSecureAllocator alloc(testConfig());

  // Allocate and deallocate more than kThreadCacheCapacity (32) items
  // to force a batch drain to the shared pool.
  constexpr size_t kCount = 40;
  void* ptrs[kCount];

  for (size_t i = 0; i < kCount; ++i) {
    ptrs[i] = alloc.allocate(64);
    ASSERT_NE(ptrs[i], nullptr);
  }

  // Deallocating 40 items: first 32 fill thread cache, 33rd triggers
  // drain of 16 to shared pool (leaving 16 in cache), then items 33-40
  // fill cache back to 24. All should succeed.
  for (size_t i = 0; i < kCount; ++i) {
    alloc.deallocate(ptrs[i], 64);
  }

  // Allocate again — should come from thread cache and shared pool.
  for (size_t i = 0; i < kCount; ++i) {
    ptrs[i] = alloc.allocate(64);
    ASSERT_NE(ptrs[i], nullptr);
  }

  for (size_t i = 0; i < kCount; ++i) {
    alloc.deallocate(ptrs[i], 64);
  }
}

TEST(MlockSecureAllocatorTest, CrossThreadAllocDealloc) {
  MlockSecureAllocator alloc(testConfig());

  // Allocate on one thread, deallocate on another.
  void* ptr = nullptr;

  std::thread producer([&] {
    ptr = alloc.allocate(32);
    ASSERT_NE(ptr, nullptr);
    std::memset(ptr, 0xBB, 32);
  });
  producer.join();

  std::thread consumer([&] {
    // Deallocating memory allocated on a different thread is safe.
    // The slot goes into this thread's cache (or shared pool).
    alloc.deallocate(ptr, 32);
  });
  consumer.join();

  // Allocate again on the main thread — should succeed.
  auto* ptr2 = alloc.allocate(32);
  ASSERT_NE(ptr2, nullptr);
  alloc.deallocate(ptr2, 32);
}

TEST(MlockSecureAllocatorTest, ConcurrentAllocDealloc) {
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kThreads = 8;
  constexpr size_t kOpsPerThread = 200;

  std::vector<std::thread> threads;
  threads.reserve(kThreads);

  for (size_t t = 0; t < kThreads; ++t) {
    threads.emplace_back([&alloc] {
      for (size_t i = 0; i < kOpsPerThread; ++i) {
        auto* ptr = static_cast<std::uint8_t*>(alloc.allocate(32));
        ASSERT_NE(ptr, nullptr);
        std::memset(ptr, 0xCC, 32);
        alloc.deallocate(ptr, 32);
      }
    });
  }

  for (auto& t : threads) {
    t.join();
  }
}

TEST(MlockSecureAllocatorTest, ThreadCacheFlushedOnAllocatorDestruction) {
  auto alloc = std::make_unique<MlockSecureAllocator>(testConfig());

  // Allocate and deallocate to populate thread cache.
  auto* ptr = alloc->allocate(32);
  alloc->deallocate(ptr, 32);
  // ptr is now in thread cache, not shared pool.

  // Destroying the allocator must drain thread caches before unmapping.
  // This should not crash or leak.
  alloc.reset();
}

// --- Scale tests ---

TEST(MlockSecureAllocatorTest, ThreadChurn) {
  // Short-lived threads that allocate, use, and deallocate — simulates
  // request handler threads in a service. Stresses ThreadCache
  // construction/destruction and registry management.
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kWaves = 10;
  constexpr size_t kThreadsPerWave = 8;
  constexpr size_t kOpsPerThread = 50;

  for (size_t wave = 0; wave < kWaves; ++wave) {
    std::vector<std::thread> threads;
    threads.reserve(kThreadsPerWave);

    for (size_t t = 0; t < kThreadsPerWave; ++t) {
      threads.emplace_back([&alloc] {
        for (size_t i = 0; i < kOpsPerThread; ++i) {
          auto* ptr = static_cast<std::uint8_t*>(alloc.allocate(32));
          ASSERT_NE(ptr, nullptr);
          std::memset(ptr, 0xDD, 32);
          alloc.deallocate(ptr, 32);
        }
      });
    }

    // All threads exit here — ThreadCache destructors fire,
    // flushing to shared pool and unregistering.
    for (auto& t : threads) {
      t.join();
    }

    // After all threads exit, allocating on the main thread must still work.
    // Slots flushed by exiting threads should be available.
    auto* ptr = alloc.allocate(32);
    ASSERT_NE(ptr, nullptr);
    alloc.deallocate(ptr, 32);
  }
}

TEST(MlockSecureAllocatorTest, ProducerConsumerAcrossThreads) {
  // Allocate on producer threads, deallocate on consumer threads.
  // Models async service patterns: handler allocates a key, passes it
  // through a future chain, executor thread frees it.
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kCount = 200;

  std::mutex mu;
  std::vector<void*> queue;
  std::atomic<bool> producersDone{false};

  // Producers: allocate and fill memory, push to shared queue.
  constexpr size_t kProducers = 4;
  constexpr size_t kPerProducer = kCount / kProducers;
  std::vector<std::thread> producers;
  for (size_t t = 0; t < kProducers; ++t) {
    producers.emplace_back([&] {
      for (size_t i = 0; i < kPerProducer; ++i) {
        auto* ptr = static_cast<std::uint8_t*>(alloc.allocate(64));
        ASSERT_NE(ptr, nullptr);
        std::memset(ptr, 0xAA, 64);
        std::lock_guard<std::mutex> lock(mu);
        queue.push_back(ptr);
      }
    });
  }

  // Consumers: pull from shared queue and deallocate.
  constexpr size_t kConsumers = 4;
  std::atomic<size_t> consumed{0};
  std::vector<std::thread> consumers;
  for (size_t t = 0; t < kConsumers; ++t) {
    consumers.emplace_back([&] {
      while (true) {
        void* ptr = nullptr;
        {
          std::lock_guard<std::mutex> lock(mu);
          if (!queue.empty()) {
            ptr = queue.back();
            queue.pop_back();
          }
        }
        if (ptr) {
          alloc.deallocate(ptr, 64);
          consumed.fetch_add(1, std::memory_order_relaxed);
        } else if (producersDone.load(std::memory_order_acquire)) {
          // Check one more time after seeing producers done.
          std::lock_guard<std::mutex> lock(mu);
          if (queue.empty()) {
            break;
          }
        }
      }
    });
  }

  for (auto& t : producers) {
    t.join();
  }
  producersDone.store(true, std::memory_order_release);

  for (auto& t : consumers) {
    t.join();
  }

  EXPECT_EQ(consumed.load(), kCount);
}

TEST(MlockSecureAllocatorTest, ArenaExhaustion) {
  // Force allocations beyond a single arena's capacity.
  // With 64 KiB arenas and 32-byte slots, one arena holds 2048 slots.
  // Allocating 3000 forces a second arena to be created.
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kSlotSize = 32;
  constexpr size_t kArenaSize = 64 * 1024;
  constexpr size_t kSlotsPerArena = kArenaSize / kSlotSize;
  constexpr size_t kCount = kSlotsPerArena + 1000; // Force second arena

  std::vector<void*> ptrs(kCount);
  std::set<void*> unique;

  for (size_t i = 0; i < kCount; ++i) {
    ptrs[i] = alloc.allocate(kSlotSize);
    ASSERT_NE(ptrs[i], nullptr) << "allocation " << i << " failed";
    unique.insert(ptrs[i]);
  }

  // Every pointer must be unique.
  EXPECT_EQ(unique.size(), kCount);

  // All pointers must be writable.
  for (size_t i = 0; i < kCount; ++i) {
    std::memset(ptrs[i], 0xEE, kSlotSize);
  }

  for (size_t i = 0; i < kCount; ++i) {
    alloc.deallocate(ptrs[i], kSlotSize);
  }
}

TEST(MlockSecureAllocatorTest, MixedSizeClassesUnderContention) {
  // Multiple threads each working with a different size class simultaneously.
  // Verifies per-size-class mutexes are independent and don't deadlock.
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kSizeClasses[] = {
      16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768};
  constexpr size_t kNumClasses = 12;
  constexpr size_t kOpsPerThread = 300;

  std::vector<std::thread> threads;
  threads.reserve(kNumClasses);

  for (size_t c = 0; c < kNumClasses; ++c) {
    threads.emplace_back([&alloc, size = kSizeClasses[c]] {
      for (size_t i = 0; i < kOpsPerThread; ++i) {
        auto* ptr = static_cast<std::uint8_t*>(alloc.allocate(size));
        ASSERT_NE(ptr, nullptr);
        // Write every byte to catch guard page violations.
        std::memset(ptr, 0xBB, size);
        alloc.deallocate(ptr, size);
      }
    });
  }

  for (auto& t : threads) {
    t.join();
  }
}

TEST(MlockSecureAllocatorTest, CleansingUnderContention) {
  // Verify that reused slots are always cleansed, even under heavy
  // concurrent allocation/deallocation pressure. The scary bug: a slot
  // handed out before OPENSSL_cleanse finishes, leaking previous data.
  MlockSecureAllocator alloc(testConfig());
  constexpr size_t kThreads = 8;
  constexpr size_t kOpsPerThread = 500;
  constexpr size_t kSlotSize = 32;

  std::atomic<bool> failure{false};

  std::vector<std::thread> threads;
  threads.reserve(kThreads);

  for (size_t t = 0; t < kThreads; ++t) {
    threads.emplace_back([&alloc, &failure] {
      for (size_t i = 0; i < kOpsPerThread && !failure.load(); ++i) {
        // Allocate, poison with known pattern.
        auto* ptr = static_cast<std::uint8_t*>(alloc.allocate(kSlotSize));
        if (!ptr) {
          failure.store(true);
          FAIL() << "allocation returned nullptr";
          return;
        }
        std::memset(ptr, 0xFF, kSlotSize);

        // Deallocate (OPENSSL_cleanse happens here).
        alloc.deallocate(ptr, kSlotSize);

        // Reallocate — may or may not get the same slot, but if we do,
        // it must be zeroed. Even if we get a fresh slot it should be zero
        // (fresh mmap pages are zero-filled).
        auto* reused = static_cast<std::uint8_t*>(alloc.allocate(kSlotSize));
        if (!reused) {
          failure.store(true);
          FAIL() << "reallocation returned nullptr";
          return;
        }
        for (size_t j = 0; j < kSlotSize; ++j) {
          if (reused[j] != 0) {
            failure.store(true);
            FAIL() << "byte " << j << " was 0x" << std::hex
                   << static_cast<int>(reused[j])
                   << " instead of 0 on iteration " << i;
            alloc.deallocate(reused, kSlotSize);
            return;
          }
        }
        alloc.deallocate(reused, kSlotSize);
      }
    });
  }

  for (auto& t : threads) {
    t.join();
  }

  EXPECT_FALSE(failure.load());
}

TEST(MlockSecureAllocatorTest, MlockBudgetContention) {
  // Multiple threads racing to consume a limited mlock budget via the
  // CAS loop. Verifies atomic budget tracking doesn't over-commit.
  // Use a small budget so threads actually contend on it.
  MlockSecureAllocator::Config config{
      .arenaSize = 64 * 1024,
      .mlockBudgetBytes = 128 * 1024, // Only enough for ~2 arenas
      .tryMlock = true,
  };
  MlockSecureAllocator alloc(config);
  constexpr size_t kThreads = 8;
  constexpr size_t kOpsPerThread = 100;

  std::vector<std::thread> threads;
  threads.reserve(kThreads);

  for (size_t t = 0; t < kThreads; ++t) {
    threads.emplace_back([&alloc] {
      for (size_t i = 0; i < kOpsPerThread; ++i) {
        // Mix of slab and large allocations to stress both paths.
        size_t size = (i % 3 == 0) ? 4096 : 32;
        auto* ptr = alloc.allocate(size);
        ASSERT_NE(ptr, nullptr);
        std::memset(static_cast<std::uint8_t*>(ptr), 0xCC, size);
        alloc.deallocate(ptr, size);
      }
    });
  }

  for (auto& t : threads) {
    t.join();
  }
}

} // namespace

} // namespace cryptz::memory
