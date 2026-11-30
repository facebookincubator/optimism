// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>

#include <string>
#include <utility>

#include "xsec_crypto/cryptz/cpp/memory/CryptoBox.h"

namespace cryptz::memory {

namespace {

TEST(CryptoBoxTest, DefaultConstruct) {
  CryptoBox<int> box;
  EXPECT_EQ(*box, 0);
}

TEST(CryptoBoxTest, ConstructWithValue) {
  CryptoBox<int> box(42);
  EXPECT_EQ(*box, 42);
}

TEST(CryptoBoxTest, ConstructString) {
  CryptoBox<std::string> box("hello");
  EXPECT_EQ(*box, "hello");
}

TEST(CryptoBoxTest, Dereference) {
  CryptoBox<int> box(7);
  *box = 13;
  EXPECT_EQ(*box, 13);
}

TEST(CryptoBoxTest, ArrowOperator) {
  CryptoBox<std::string> box("test");
  EXPECT_EQ(box->size(), 4);
}

TEST(CryptoBoxTest, Get) {
  CryptoBox<int> box(99);
  EXPECT_NE(box.get(), nullptr);
  EXPECT_EQ(*box.get(), 99);
}

TEST(CryptoBoxTest, ConstAccess) {
  const CryptoBox<int> box(55);
  EXPECT_EQ(*box, 55);
  EXPECT_NE(box.get(), nullptr);
}

TEST(CryptoBoxTest, MoveConstruct) {
  CryptoBox<int> a(10);
  int* original_ptr = a.get();
  CryptoBox<int> b(std::move(a));

  EXPECT_EQ(*b, 10);
  EXPECT_EQ(b.get(), original_ptr);
}

TEST(CryptoBoxTest, MoveAssign) {
  CryptoBox<int> a(20);
  CryptoBox<int> b(30);
  int* a_ptr = a.get();

  b = std::move(a);

  EXPECT_EQ(*b, 20);
  EXPECT_EQ(b.get(), a_ptr);
}

TEST(CryptoBoxTest, MoveAssignSelf) {
  CryptoBox<int> box(42);
  auto* ptr = box.get();

  auto* self = &box;
  *self = std::move(*self);

  EXPECT_EQ(self->get(), ptr);
  EXPECT_EQ(**self, 42);
}

struct ThrowOnConstruct {
  explicit ThrowOnConstruct(bool shouldThrow) {
    if (shouldThrow) {
      throw std::runtime_error("constructor failed");
    }
  }
};

TEST(CryptoBoxTest, ThrowingConstructorDoesNotLeak) {
  EXPECT_THROW(CryptoBox<ThrowOnConstruct> box(true), std::runtime_error);
}

struct DestructorCounter {
  int* count;
  explicit DestructorCounter(int* c) : count{c} {}
  ~DestructorCounter() {
    ++(*count);
  }
};

TEST(CryptoBoxTest, DestructorCalled) {
  int count = 0;
  {
    CryptoBox<DestructorCounter> box(&count);
  }
  EXPECT_EQ(count, 1);
}

} // namespace

} // namespace cryptz::memory
