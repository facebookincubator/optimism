// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>
#include <memory>
#include <span>

#include "xsec_crypto/cryptz/cpp/algos/mac/Mac.h"

namespace cryptz::algos::mac::hmac_sha256 {

/**
 * @brief Creates an HMAC-SHA256 MAC instance using Haberdashery.
 *
 * @param key A 32-byte key for HMAC-SHA256.
 * @return A unique_ptr to a Mac instance, or nullptr on failure.
 */
[[nodiscard]] auto make(std::span<const std::uint8_t> key) noexcept
    -> std::unique_ptr<Mac>;

} // namespace cryptz::algos::mac::hmac_sha256
