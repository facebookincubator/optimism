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

constexpr std::string_view kAes256Gcm = "aes-256-gcm";
constexpr std::string_view kAes256GcmSiv = "aes-256-gcm-siv";
constexpr std::string_view kAes256GcmDndk = "aes-256-gcm-dndk";

} // namespace cryptz
