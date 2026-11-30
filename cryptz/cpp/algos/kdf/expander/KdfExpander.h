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

namespace cryptz::algos::kdf {

/**
 * @brief Pure virtual interface for KDF Expander algorithms.
 *
 * All APIs are guaranteed to return different results given the same input.
 */
class KdfExpander {
 public:
  virtual ~KdfExpander() = default;

  /**
   * info is read-only memory
   * out is written to
   * returns false on failure, true on success
   */
  [[nodiscard]] virtual bool expand(
      std::span<std::span<const std::uint8_t>> info,
      std::span<std::uint8_t> out) const noexcept = 0;

  /**
   * info is read-only memory
   * out is written to
   * returns false on failure, true on success
   */
  [[nodiscard]] bool expand(
      std::span<const std::uint8_t> info,
      std::span<std::uint8_t> out) const noexcept {
    return expand(std::span(&info, 1), out);
  }
};

} // namespace cryptz::algos::kdf
