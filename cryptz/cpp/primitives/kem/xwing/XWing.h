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

namespace cryptz::primitives::kem::xwing {

constexpr std::size_t kPublicKeySize = 1216; // ML-KEM-768 (1184) + X25519 (32)
constexpr std::size_t kPrivateKeySize = 2432; // ML-KEM-768 (2400) + X25519 (32)
constexpr std::size_t kCiphertextSize = 1120; // ML-KEM-768 (1088) + X25519 (32)
constexpr std::size_t kSharedSecretSize = 32;

/**
 * @brief Creates an X-Wing KEM instance.
 *
 * X-Wing is a hybrid KEM combining X25519 and ML-KEM-768 via a SHA3-256
 * combiner, per IETF draft-connolly-cfrg-xwing-kem.
 *
 * @return A unique_ptr to a Kem instance, or nullptr on failure.
 */
[[nodiscard]] auto make() noexcept -> std::unique_ptr<Kem>;

/**
 * @brief Deterministic key pair generation from a 96-byte seed.
 *
 * The seed is split as: ML-KEM-768 seed (64 bytes) || X25519 private key (32
 * bytes).
 *
 * @param seed A 96-byte seed for deterministic keygen.
 * @param sk Output buffer for the private key (2432 bytes).
 * @param pk Output buffer for the public key (1216 bytes).
 * @return true on success, false on failure or wrong buffer sizes.
 */
[[nodiscard]] auto generateKeyPairFromSeed(
    std::span<const std::uint8_t> seed,
    std::span<std::uint8_t> sk,
    std::span<std::uint8_t> pk) noexcept -> bool;

/**
 * @brief Deterministic encapsulation from a 64-byte seed.
 *
 * The seed is split as: ML-KEM-768 encaps seed (32 bytes) || X25519 ephemeral
 * private key (32 bytes).
 *
 * @param pk The recipient's public key (1216 bytes).
 * @param seed A 64-byte seed for deterministic encapsulation.
 * @param ct Output buffer for the ciphertext (1120 bytes).
 * @param ss Output buffer for the shared secret (32 bytes).
 * @return true on success, false on failure or wrong buffer sizes.
 */
[[nodiscard]] auto encapsulateFromSeed(
    std::span<const std::uint8_t> pk,
    std::span<const std::uint8_t> seed,
    std::span<std::uint8_t> ct,
    std::span<std::uint8_t> ss) noexcept -> bool;

} // namespace cryptz::primitives::kem::xwing
