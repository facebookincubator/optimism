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

#include "xsec_crypto/cryptz/cpp/algos/kem/KemEncaps.h"

namespace cryptz::algos::kem::mlkem768 {

/**
 * @brief Creates a stateful KemEncaps instance for ML-KEM-768.
 *
 * @param publicKey A 1184-byte ML-KEM-768 public key.
 * @return A unique_ptr to a KemEncaps instance, or nullptr on failure.
 */
[[nodiscard]] auto makeEncaps(std::span<const std::uint8_t> publicKey) noexcept
    -> std::unique_ptr<KemEncaps>;

} // namespace cryptz::algos::kem::mlkem768
