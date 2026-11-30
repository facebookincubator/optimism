// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <memory>

#include "xsec_crypto/cryptz/cpp/primitives/ecdh/Ecdh.h"

namespace cryptz::primitives::ecdh::p256 {

/**
 * @brief Creates a NIST P-256 ECDH instance.
 *
 * Private keys are 32-byte big-endian scalars, public keys are 65-byte ANSI
 * X9.62 uncompressed points (0x04 || X || Y), and the shared secret is the
 * 32-byte agreed X coordinate.
 *
 * @return A unique_ptr to an Ecdh instance, or nullptr on failure.
 */
[[nodiscard]] auto make() noexcept -> std::unique_ptr<Ecdh>;

} // namespace cryptz::primitives::ecdh::p256
