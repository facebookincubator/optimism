// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

#include "quilt_attribution/core.hpp"
#include "quilt_attribution/secrets.hpp"

namespace qa = quilt_attribution;

namespace {

using Bytes = std::vector<std::uint8_t>;
using quilt_attribution::SecretBytes;

int failures = 0;

#define CHECK(cond)                                                     \
  do {                                                                  \
    if (!(cond)) {                                                      \
      std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK(" #cond ")\n"; \
      ++failures;                                                       \
    }                                                                   \
  } while (0)

class CountingSink final : public qa::Sink<int> {
 public:
  std::uint64_t bind(const qa::Origin& origin) const override {
    (void)origin;
    return ++binds_;
  }

  void record(const qa::Event<int>& event) const override {
    (void)event;
    ++events_;
  }

  int events() const { return events_; }

 private:
  mutable std::uint64_t binds_ = 0;
  mutable int events_ = 0;
};

void secrets_empty_inputs() {
  SecretBytes a = SecretBytes::from_slice(nullptr, 0);
  CHECK(a.empty());
  CHECK(a.size() == 0);
  SecretBytes b = SecretBytes::from_slice_zeroizing(nullptr, 0);
  CHECK(b.empty());
}

void secrets_self_move_assign_keeps_contents() {
  const std::uint8_t raw[] = {1, 2, 3};
  SecretBytes a = SecretBytes::from_slice(raw, sizeof(raw));
  SecretBytes& alias = a;
  a = std::move(alias);
  CHECK(a.size() == 3);
  CHECK(a.data()[0] == 1 && a.data()[2] == 3);
}

void secrets_move_assign_replaces_live_buffer() {
  const std::uint8_t first[] = {1, 2, 3, 4};
  const std::uint8_t second[] = {9, 8};
  SecretBytes a = SecretBytes::from_slice(first, sizeof(first));
  SecretBytes b = SecretBytes::from_slice(second, sizeof(second));
  a = std::move(b);
  CHECK(a.size() == 2);
  CHECK(a.data()[0] == 9 && a.data()[1] == 8);
  CHECK(b.empty());
}

void secrets_move_chain() {
  const std::uint8_t raw[] = {5, 6, 7};
  SecretBytes a = SecretBytes::from_slice(raw, sizeof(raw));
  SecretBytes b(std::move(a));
  SecretBytes c(std::move(b));
  CHECK(c.size() == 3);
  CHECK(a.empty() && b.empty());
}

void secrets_allocation_loop() {
  const std::uint8_t raw[] = {1, 2, 3, 4, 5, 6, 7, 8};
  for (int i = 0; i < 2000; ++i) {
    SecretBytes s = SecretBytes::from_slice(raw, sizeof(raw));
    SecretBytes moved(std::move(s));
    CHECK(moved.size() == sizeof(raw));
  }
}

void tracked_copy_outlives_source_scope() {
  CountingSink sink;
  qa::Tracked<Bytes, int> original(Bytes{1, 2, 3}, qa::Origin("o"), &sink);
  {
    qa::Tracked<Bytes, int> copy(original);
    CHECK(copy.raw() == original.raw());
  }
  CHECK(original.raw().size() == 3);
  CHECK(sink.events() == 1);
}

void tracked_declassify_moves_value_out() {
  CountingSink sink;
  qa::Tracked<Bytes, int> t(Bytes{4, 5, 6}, qa::Origin("d"), &sink);
  Bytes out = std::move(t).declassify("export");
  CHECK(out == (Bytes{4, 5, 6}));
  CHECK(sink.events() == 1);
}

void declassify_accepts_temporary_reason() {
  CountingSink sink;
  qa::Enforced<Bytes, int> e(Bytes{1}, qa::Origin("t"), &sink);
  Bytes out = std::move(e).declassify(std::string("temporary").c_str());
  CHECK(out.size() == 1);
}

void enforced_derive_chain() {
  CountingSink sink;
  qa::Enforced<Bytes, int> root(Bytes{1, 2, 3, 4}, qa::Origin("r"), &sink);
  auto child = root.derive(1, [](const Bytes& v) { return v.size(); });
  auto grandchild = child.derive(2, [](std::size_t n) { return Bytes(n, 7); });
  const std::size_t total = grandchild.with(3, [](const Bytes& v) {
    std::size_t sum = 0;
    for (std::uint8_t b : v) {
      sum += b;
    }
    return sum;
  });
  CHECK(total == 28);
  CHECK(sink.events() == 3);
}

void enforced_copies_in_a_loop() {
  CountingSink sink;
  qa::Enforced<Bytes, int> source(Bytes(128, 0xab), qa::Origin("loop"), &sink);
  for (int i = 0; i < 500; ++i) {
    qa::Enforced<Bytes, int> copy(source);
    const std::size_t n = copy.with(i, [](const Bytes& v) { return v.size(); });
    CHECK(n == 128);
  }
  CHECK(sink.events() == 1000);
}

}  // namespace

int main() {
  secrets_empty_inputs();
  secrets_self_move_assign_keeps_contents();
  secrets_move_assign_replaces_live_buffer();
  secrets_move_chain();
  secrets_allocation_loop();
  tracked_copy_outlives_source_scope();
  tracked_declassify_moves_value_out();
  declassify_accepts_temporary_reason();
  enforced_derive_chain();
  enforced_copies_in_a_loop();
  if (failures == 0) {
    std::cout << "memory tests passed\n";
  }
  return failures == 0 ? 0 : 1;
}
