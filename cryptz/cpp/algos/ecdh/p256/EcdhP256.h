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

#include "xsec_crypto/cryptz/cpp/algos/ecdh/Ecdh.h"

namespace cryptz::algos::ecdh::p256 {

/**
 * @brief Creates a stateful Ecdh instance for NIST P-256.
 *
 * Public keys are 65-byte ANSI X9.62 uncompressed points (0x04 || X || Y), and
 * the shared secret is the 32-byte agreed X coordinate.
 *
 * The privateKey scalar range is checked here rather than deferred to the
 * first operation.
 *
 * @param privateKey A 32-byte big-endian scalar in [1, n-1].
 * @return A unique_ptr to an Ecdh instance, or nullptr on failure.
 */
[[nodiscard]] auto make(std::span<const std::uint8_t> privateKey) noexcept
    -> std::unique_ptr<Ecdh>;

} // namespace cryptz::algos::ecdh::p256
