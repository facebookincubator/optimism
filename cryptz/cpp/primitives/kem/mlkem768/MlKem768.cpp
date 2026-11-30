// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/primitives/kem/mlkem768/MlKem768.h"

#include <oqs/kem.h>

namespace cryptz::primitives::kem::mlkem768 {

namespace {

class MlKem768Impl final : public Kem {
 public:
  [[nodiscard]] bool generateKeyPair(
      std::span<std::uint8_t> sk,
      std::span<std::uint8_t> pk) const noexcept override {
    if (sk.size() != kPrivateKeySize || pk.size() != kPublicKeySize) {
      return false;
    }

    return OQS_KEM_ml_kem_768_keypair(pk.data(), sk.data()) == OQS_SUCCESS;
  }

  [[nodiscard]] bool encapsulate(
      std::span<const std::uint8_t> pk,
      std::span<std::uint8_t> ct,
      std::span<std::uint8_t> ss) const noexcept override {
    if (pk.size() != kPublicKeySize || ct.size() != kCiphertextSize ||
        ss.size() != kSharedSecretSize) {
      return false;
    }

    return OQS_KEM_ml_kem_768_encaps(ct.data(), ss.data(), pk.data()) ==
        OQS_SUCCESS;
  }

  [[nodiscard]] bool decapsulate(
      std::span<const std::uint8_t> sk,
      std::span<const std::uint8_t> ct,
      std::span<std::uint8_t> ss) const noexcept override {
    if (sk.size() != kPrivateKeySize || ct.size() != kCiphertextSize ||
        ss.size() != kSharedSecretSize) {
      return false;
    }

    return OQS_KEM_ml_kem_768_decaps(ss.data(), ct.data(), sk.data()) ==
        OQS_SUCCESS;
  }
};

} // namespace

auto make() noexcept -> std::unique_ptr<Kem> {
  return std::make_unique<MlKem768Impl>();
}

auto generateKeyPairFromSeed(
    std::span<const std::uint8_t> seed,
    std::span<std::uint8_t> sk,
    std::span<std::uint8_t> pk) noexcept -> bool {
  if (seed.size() != kKeyPairSeedSize || sk.size() != kPrivateKeySize ||
      pk.size() != kPublicKeySize) {
    return false;
  }

  return OQS_KEM_ml_kem_768_keypair_derand(pk.data(), sk.data(), seed.data()) ==
      OQS_SUCCESS;
}

auto encapsulateFromSeed(
    std::span<const std::uint8_t> pk,
    std::span<const std::uint8_t> seed,
    std::span<std::uint8_t> ct,
    std::span<std::uint8_t> ss) noexcept -> bool {
  if (pk.size() != kPublicKeySize || seed.size() != kEncapsSeedSize ||
      ct.size() != kCiphertextSize || ss.size() != kSharedSecretSize) {
    return false;
  }

  return OQS_KEM_ml_kem_768_encaps_derand(
             ct.data(), ss.data(), pk.data(), seed.data()) == OQS_SUCCESS;
}

} // namespace cryptz::primitives::kem::mlkem768
