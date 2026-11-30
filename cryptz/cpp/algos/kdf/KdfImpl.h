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
#include <variant>

#include "xsec_crypto/cryptz/cpp/algos/aead/AeadAlgo.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/Kdf.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/MacAlgo.h"

namespace cryptz::algos::kdf {

/**
 * @brief Creates an HKDF-SHA256 based KDF instance.
 *
 * @param key A 32-byte pseudorandom key.
 * @param dstAlgo The destination algorithm (AeadAlgo or MacAlgo) for
 *                deriveAead/deriveMac.
 * @return A unique_ptr to a Kdf instance, or nullptr on failure.
 */
[[nodiscard]] auto makeHkdfSha256(
    std::span<const std::uint8_t> key,
    std::variant<aead::AeadAlgo, mac::MacAlgo> dstAlgo) noexcept
    -> std::unique_ptr<Kdf>;

} // namespace cryptz::algos::kdf
