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

#include "xsec_crypto/cryptz/cpp/memory/SecureBox.h"

namespace cryptz::memory {

namespace {

TEST(SecureBoxTest, DefaultConstruct) {
  SecureBox<int> box;
  EXPECT_EQ(*box, 0);
}

TEST(SecureBoxTest, ConstructWithValue) {
  SecureBox<int> box(42);
  EXPECT_EQ(*box, 42);
}

TEST(SecureBoxTest, ConstructString) {
  SecureBox<std::string> box("hello");
  EXPECT_EQ(*box, "hello");
}

TEST(SecureBoxTest, Dereference) {
  SecureBox<int> box(7);
  *box = 13;
  EXPECT_EQ(*box, 13);
}

TEST(SecureBoxTest, ArrowOperator) {
  SecureBox<std::string> box("test");
  EXPECT_EQ(box->size(), 4);
}

TEST(SecureBoxTest, Get) {
  SecureBox<int> box(99);
  EXPECT_NE(box.get(), nullptr);
  EXPECT_EQ(*box.get(), 99);
}

TEST(SecureBoxTest, ConstAccess) {
  const SecureBox<int> box(55);
  EXPECT_EQ(*box, 55);
  EXPECT_NE(box.get(), nullptr);
}

TEST(SecureBoxTest, MoveConstruct) {
  SecureBox<int> a(10);
  int* original_ptr = a.get();
  SecureBox<int> b(std::move(a));

  EXPECT_EQ(*b, 10);
  EXPECT_EQ(b.get(), original_ptr);
}

TEST(SecureBoxTest, MoveAssign) {
  SecureBox<int> a(20);
  SecureBox<int> b(30);
  int* a_ptr = a.get();

  b = std::move(a);

  EXPECT_EQ(*b, 20);
  EXPECT_EQ(b.get(), a_ptr);
}

TEST(SecureBoxTest, MoveAssignSelf) {
  SecureBox<int> box(42);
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

TEST(SecureBoxTest, ThrowingConstructorDoesNotLeak) {
  EXPECT_THROW(SecureBox<ThrowOnConstruct> box(true), std::runtime_error);
}

struct DestructorCounter {
  int* count;
  explicit DestructorCounter(int* c) : count{c} {}
  ~DestructorCounter() {
    ++(*count);
  }
};

TEST(SecureBoxTest, DestructorCalled) {
  int count = 0;
  {
    SecureBox<DestructorCounter> box(&count);
  }
  EXPECT_EQ(count, 1);
}

} // namespace

} // namespace cryptz::memory
