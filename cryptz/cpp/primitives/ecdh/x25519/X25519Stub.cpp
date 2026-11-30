// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

// Built instead of X25519.cpp until haberdashery's x25519 asm is in the public
// haberdashery.

#include "xsec_crypto/cryptz/cpp/primitives/ecdh/x25519/X25519.h"

namespace cryptz::primitives::ecdh::x25519 {

auto make() noexcept -> std::unique_ptr<Ecdh> {
  return nullptr;
}

} // namespace cryptz::primitives::ecdh::x25519
