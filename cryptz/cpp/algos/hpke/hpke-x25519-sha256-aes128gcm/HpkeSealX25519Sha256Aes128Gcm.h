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

#include "xsec_crypto/cryptz/cpp/algos/hpke/HpkeSeal.h"

namespace cryptz::algos::hpke::x25519sha256aes128gcm {

/**
 * @brief Creates a stateful HpkeSeal instance for X25519-SHA256-AES128GCM.
 *
 * @param receiverPublicKey A 32-byte X25519 public key.
 * @return A unique_ptr to an HpkeSeal instance, or nullptr on failure.
 */
[[nodiscard]] auto makeSeal(
    std::span<const std::uint8_t> receiverPublicKey) noexcept
    -> std::unique_ptr<HpkeSeal>;

} // namespace cryptz::algos::hpke::x25519sha256aes128gcm
