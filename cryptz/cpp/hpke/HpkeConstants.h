// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <string_view>

namespace cryptz {

constexpr std::string_view kX25519Sha256Aes128Gcm = "x25519-sha256-aes128gcm";
constexpr std::string_view kXWingSha256Aes128Gcm = "xwing-sha256-aes128gcm";

} // namespace cryptz
