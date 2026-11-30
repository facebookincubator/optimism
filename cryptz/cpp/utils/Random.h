// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace cryptz::util::rnd {

void fill(std::uint8_t* ptr, std::size_t len);
void fill(std::span<std::uint8_t> buf);

} // namespace cryptz::util::rnd
