// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/primitives/ecdh/x25519/X25519.h"

#include <openssl/rand.h>

namespace cryptz::primitives::ecdh::x25519 {

extern "C" {
bool haberdashery_x25519_private_to_public(
    const uint8_t* private_key,
    size_t private_key_len,
    uint8_t* public_key,
    size_t public_key_len);
bool haberdashery_x25519_ecdh(
    const uint8_t* private_key,
    size_t private_key_len,
    const uint8_t* public_key,
    size_t public_key_len,
    uint8_t* result,
    size_t result_len);
}

namespace {

constexpr std::size_t kKeySize = 32;
constexpr std::size_t kSharedSecretSize = 32;

class X25519Impl final : public Ecdh {
 public:
  [[nodiscard]] bool generateKeyPair(
      std::span<std::uint8_t> sk,
      std::span<std::uint8_t> pk) const noexcept override {
    if (sk.size() != kKeySize || pk.size() != kKeySize) {
      return false;
    }

    if (RAND_bytes(sk.data(), kKeySize) != 1) {
      return false;
    }

    return haberdashery_x25519_private_to_public(
        sk.data(), sk.size(), pk.data(), pk.size());
  }

  [[nodiscard]] bool dh(
      std::span<const std::uint8_t> sk,
      std::span<const std::uint8_t> pk,
      std::span<std::uint8_t> sharedSecret) const noexcept override {
    if (sk.size() != kKeySize || pk.size() != kKeySize ||
        sharedSecret.size() != kSharedSecretSize) {
      return false;
    }

    if (!haberdashery_x25519_ecdh(
            sk.data(),
            sk.size(),
            pk.data(),
            pk.size(),
            sharedSecret.data(),
            sharedSecret.size())) {
      return false;
    }

    // CRYPTZ-001: reject all-zero shared secret (contributory-behavior check).
    // GATED: pending owner decision on whether this is a CryptZ requirement.
    std::uint8_t acc = 0;
    for (std::size_t i = 0; i < kSharedSecretSize; ++i) {
      acc |= sharedSecret[i];
    }
    if (acc == 0) {
      std::fill(sharedSecret.begin(), sharedSecret.end(), std::uint8_t{0});
      return false;
    }

    return true;
  }

  [[nodiscard]] bool publicFromPrivate(
      std::span<const std::uint8_t> sk,
      std::span<std::uint8_t> pk) const noexcept override {
    if (sk.size() != kKeySize || pk.size() != kKeySize) {
      return false;
    }

    return haberdashery_x25519_private_to_public(
        sk.data(), sk.size(), pk.data(), pk.size());
  }
};

} // namespace

auto make() noexcept -> std::unique_ptr<Ecdh> {
  return std::make_unique<X25519Impl>();
}

} // namespace cryptz::primitives::ecdh::x25519
