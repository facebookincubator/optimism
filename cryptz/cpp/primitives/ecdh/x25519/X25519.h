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

namespace cryptz::primitives::ecdh::x25519 {

/**
 * @brief Creates an X25519 ECDH instance.
 *
 * @return A unique_ptr to an Ecdh instance, or nullptr on failure.
 */
[[nodiscard]] auto make() noexcept -> std::unique_ptr<Ecdh>;

} // namespace cryptz::primitives::ecdh::x25519
