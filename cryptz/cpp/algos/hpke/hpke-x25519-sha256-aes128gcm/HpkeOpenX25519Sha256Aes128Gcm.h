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

#include "xsec_crypto/cryptz/cpp/algos/hpke/HpkeOpen.h"

namespace cryptz::algos::hpke::x25519sha256aes128gcm {

/**
 * @brief Creates a stateful HpkeOpen instance for X25519-SHA256-AES128GCM.
 *
 * @param receiverPrivateKey A 32-byte X25519 private key.
 * @return A unique_ptr to an HpkeOpen instance, or nullptr on failure.
 */
[[nodiscard]] auto makeOpen(
    std::span<const std::uint8_t> receiverPrivateKey) noexcept
    -> std::unique_ptr<HpkeOpen>;

} // namespace cryptz::algos::hpke::x25519sha256aes128gcm
