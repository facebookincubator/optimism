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

#include "xsec_crypto/cryptz/cpp/algos/aead/Aead.h"

namespace cryptz::algos::aead::aes256gcmdndk {

/**
 * @brief Creates an AES-256-GCM-DNDK AEAD instance using Haberdashery.
 *
 * The construction is described in the IETF Internet-Draft at
 * https://datatracker.ietf.org/doc/draft-gueron-cfrg-dndkgcm/;
 * Haberdashery is the implementation backend, not the origin of DNDK.
 *
 * @param key A 32-byte key for AES-256-GCM-DNDK.
 * @return A unique_ptr to an Aead instance, or nullptr on failure.
 */
[[nodiscard]] auto make(std::span<const std::uint8_t> key) noexcept
    -> std::unique_ptr<Aead>;

} // namespace cryptz::algos::aead::aes256gcmdndk
