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

/**
 * @brief Pure virtual interface for high-level Message Authentication Code
 * (MAC) operations.
 *
 * Unlike the lower-level Mac interface, IMacCrypto handles key selection
 * internally and produces self-contained MAC outputs in the format:
 * [header][tag]
 */
class IMacCrypto {
 public:
  virtual ~IMacCrypto() = default;

  virtual std::vector<std::uint8_t> mac(
      std::span<const std::uint8_t> message) const = 0;

  virtual std::string mac(std::string_view message) const = 0;

  virtual bool isValidMac(
      std::span<const std::uint8_t> message,
      std::span<const std::uint8_t> mac) const = 0;

  virtual bool isValidMac(std::string_view message, std::string_view mac)
      const = 0;
};

} // namespace cryptz
