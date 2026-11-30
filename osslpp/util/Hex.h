// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace meta_crypto::hex {
std::vector<uint8_t> toBytes(std::string_view s);
std::string fromBytes(std::span<const uint8_t> d);
} // namespace meta_crypto::hex
