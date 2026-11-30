// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cryptz {

class IHpkeSealCrypto {
 public:
  virtual ~IHpkeSealCrypto() = default;

  virtual std::vector<std::uint8_t> seal(
      std::span<const std::uint8_t> plaintext,
      std::span<const std::uint8_t> info,
      std::span<const std::uint8_t> aad) = 0;

  virtual std::string seal(
      std::string_view plaintext,
      std::string_view info,
      std::string_view aad) = 0;
};

} // namespace cryptz
