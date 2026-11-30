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

#include "xsec_crypto/cryptz/cpp/aead/IAeadCrypto.h"
#include "xsec_crypto/cryptz/cpp/mac/IMacCrypto.h"

namespace cryptz {

class IDerivationCrypto {
 public:
  virtual ~IDerivationCrypto() = default;

  /**
   * @brief Derives an AEAD cryptographic instance using the provided info.
   *
   * @param info Context information for key derivation
   * @return A unique pointer to an IAeadCrypto instance
   */
  virtual std::unique_ptr<IAeadCrypto> deriveAeadCrypto(
      std::span<const std::uint8_t> info) const = 0;

  /**
   * @brief Derives a MAC cryptographic instance using the provided info.
   *
   * @param info Context information for key derivation
   * @return A unique pointer to an IMacCrypto instance
   */
  virtual std::unique_ptr<IMacCrypto> deriveMacCrypto(
      std::span<const std::uint8_t> info) const = 0;

  /**
   * @brief Derives a new IDerivationCrypto instance using the provided info.
   *
   * @param info Context information for key derivation
   * @return A unique pointer to an IDerivationCrypto instance
   */
  virtual std::unique_ptr<IDerivationCrypto> deriveDerivationCrypto(
      std::span<const std::uint8_t> info) const = 0;
};

} // namespace cryptz
