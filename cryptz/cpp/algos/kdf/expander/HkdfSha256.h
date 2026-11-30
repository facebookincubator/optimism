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

#include "xsec_crypto/cryptz/cpp/algos/kdf/expander/KdfExpander.h"

namespace cryptz::algos::kdf::hkdfsha256 {

/**
 * @brief Creates an HKDF-SHA256 KdfExpander from a pseudorandom key (PRK).
 *
 * The PRK must be exactly 32 bytes (the output size of SHA-256).
 * This is the "expand-only" mode — the caller is responsible for
 * providing a PRK that was produced by HKDF-Extract or is otherwise
 * a high-entropy 32-byte key.
 *
 * @param prk A 32-byte pseudorandom key.
 * @return A unique_ptr to a KdfExpander instance, or nullptr on failure.
 */
[[nodiscard]] auto makeExpander(std::span<const std::uint8_t> prk) noexcept
    -> std::unique_ptr<KdfExpander>;

} // namespace cryptz::algos::kdf::hkdfsha256
