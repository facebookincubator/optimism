// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <type_traits>

#include "quilt_attribution/secrets.hpp"

using quilt_attribution::SecretBytes;

static_assert(!std::is_copy_constructible_v<SecretBytes>);
static_assert(!std::is_copy_assignable_v<SecretBytes>);
static_assert(std::is_move_constructible_v<SecretBytes>);

namespace {

int failures = 0;

#define CHECK(cond)                                                    \
  do {                                                                 \
    if (!(cond)) {                                                     \
      std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK(" #cond ")\n"; \
      ++failures;                                                      \
    }                                                                  \
  } while (0)

void debug_shows_only_length() {
  const std::uint8_t raw[] = {17, 23, 42};
  SecretBytes secret = SecretBytes::from_slice(raw, sizeof(raw));
  std::ostringstream os;
  os << secret;
  CHECK(os.str() == "SecretBytes { len: 3 }");
}

void from_slice_zeroizing_clears_source() {
  std::uint8_t src[] = {9, 8, 7, 6};
  SecretBytes secret = SecretBytes::from_slice_zeroizing(src, sizeof(src));
  CHECK(secret.size() == 4);
  CHECK(secret.data()[0] == 9 && secret.data()[3] == 6);
  CHECK(src[0] == 0 && src[1] == 0 && src[2] == 0 && src[3] == 0);
}

void move_leaves_source_empty() {
  const std::uint8_t raw[] = {1, 2};
  SecretBytes a = SecretBytes::from_slice(raw, sizeof(raw));
  SecretBytes b(std::move(a));
  CHECK(b.size() == 2);
  CHECK(a.empty());
}

}  // namespace

int main() {
  debug_shows_only_length();
  from_slice_zeroizing_clears_source();
  move_leaves_source_empty();
  if (failures == 0) {
    std::cout << "secrets tests passed\n";
  }
  return failures == 0 ? 0 : 1;
}
