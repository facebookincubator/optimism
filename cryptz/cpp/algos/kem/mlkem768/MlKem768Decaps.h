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

#include "xsec_crypto/cryptz/cpp/algos/kem/KemDecaps.h"

namespace cryptz::algos::kem::mlkem768 {

/**
 * @brief Creates a stateful KemDecaps instance for ML-KEM-768.
 *
 * @param privateKey A 2400-byte ML-KEM-768 private key.
 * @return A unique_ptr to a KemDecaps instance, or nullptr on failure.
 */
[[nodiscard]] auto makeDecaps(std::span<const std::uint8_t> privateKey) noexcept
    -> std::unique_ptr<KemDecaps>;

} // namespace cryptz::algos::kem::mlkem768
