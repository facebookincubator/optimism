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
#include <span>

namespace cryptz::algos::mac {

/**
 * @brief Pure virtual interface for Message Authentication Code (MAC)
 * algorithms.
 */
class Mac {
 public:
  virtual ~Mac() = default;

  /**
   * message is read-only memory
   * tag is written to
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool mac(
      std::span<const std::uint8_t> message,
      std::span<std::uint8_t> tag) const noexcept = 0;

  /**
   * message and tag are read-only memory
   * returns false on failure or verification failure, true on verification
   * success
   */
  [[nodiscard]] virtual bool isValidMac(
      std::span<const std::uint8_t> message,
      std::span<const std::uint8_t> tag) const noexcept = 0;

  [[nodiscard]] virtual std::size_t tagSize() const noexcept = 0;
};

} // namespace cryptz::algos::mac
