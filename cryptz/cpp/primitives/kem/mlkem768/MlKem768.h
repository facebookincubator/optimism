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
#include <memory>
#include <span>

#include "xsec_crypto/cryptz/cpp/primitives/kem/Kem.h"

namespace cryptz::primitives::kem::mlkem768 {

constexpr std::size_t kPublicKeySize = 1184;
constexpr std::size_t kPrivateKeySize = 2400;
constexpr std::size_t kCiphertextSize = 1088;
constexpr std::size_t kSharedSecretSize = 32;
constexpr std::size_t kKeyPairSeedSize = 64;
constexpr std::size_t kEncapsSeedSize = 32;

/**
 * @brief Creates an ML-KEM-768 KEM instance.
 *
 * @return A unique_ptr to a Kem instance, or nullptr on failure.
 */
[[nodiscard]] auto make() noexcept -> std::unique_ptr<Kem>;

/**
 * @brief Deterministic key pair generation from a 64-byte seed.
 *
 * @param seed A 64-byte seed for deterministic keygen.
 * @param sk Output buffer for the private key (2400 bytes).
 * @param pk Output buffer for the public key (1184 bytes).
 * @return true on success, false on failure or wrong buffer sizes.
 */
[[nodiscard]] auto generateKeyPairFromSeed(
    std::span<const std::uint8_t> seed,
    std::span<std::uint8_t> sk,
    std::span<std::uint8_t> pk) noexcept -> bool;

/**
 * @brief Deterministic encapsulation from a 32-byte seed.
 *
 * @param pk The recipient's public key (1184 bytes).
 * @param seed A 32-byte seed for deterministic encapsulation.
 * @param ct Output buffer for the ciphertext (1088 bytes).
 * @param ss Output buffer for the shared secret (32 bytes).
 * @return true on success, false on failure or wrong buffer sizes.
 */
[[nodiscard]] auto encapsulateFromSeed(
    std::span<const std::uint8_t> pk,
    std::span<const std::uint8_t> seed,
    std::span<std::uint8_t> ct,
    std::span<std::uint8_t> ss) noexcept -> bool;

} // namespace cryptz::primitives::kem::mlkem768
