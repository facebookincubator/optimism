// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/primitives/kem/xwing/XWing.h"

#include <algorithm>
#include <array>

#include <oqs/sha3.h>

#include "xsec_crypto/cryptz/cpp/memory/CryptoBox.h"
#include "xsec_crypto/cryptz/cpp/primitives/ecdh/x25519/X25519.h"
#include "xsec_crypto/cryptz/cpp/primitives/kem/mlkem768/MlKem768.h"

namespace cryptz::primitives::kem::xwing {

namespace {

// CryptoBox<std::array<uint8_t, N>> provides heap-allocated, auto-zeroed
// storage for sensitive intermediates (shared secrets, ephemeral keys).
template <std::size_t N>
using SecretBuf = memory::CryptoBox<std::array<std::uint8_t, N>>;

constexpr std::size_t kKeyPairSeedSize = 96;
constexpr std::size_t kEncapsSeedSize = 64;

constexpr std::size_t kMlKemPkSize = 1184;
constexpr std::size_t kMlKemSkSize = 2400;
constexpr std::size_t kMlKemCtSize = 1088;
constexpr std::size_t kMlKemSsSize = 32;

constexpr std::size_t kX25519KeySize = 32;
constexpr std::size_t kX25519SsSize = 32;

constexpr std::size_t kMlKemKeyPairSeedSize = 64;
constexpr std::size_t kMlKemEncapsSeedSize = 32;

// X-Wing domain separator label per IETF draft: "\.//^\"
constexpr std::array<std::uint8_t, 6> kXWingLabel =
    {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

// Combiner input: mlSs(32) + x25519Ss(32) + x25519Ct(32) + x25519Pk(32) +
// label(6) = 134
constexpr std::size_t kCombinerInputSize = 134;
static_assert(
    kCombinerInputSize ==
    kMlKemSsSize + kX25519SsSize + 2 * kX25519KeySize + kXWingLabel.size());

bool xwingCombiner(
    std::span<const std::uint8_t> mlSs,
    std::span<const std::uint8_t> x25519Ss,
    std::span<const std::uint8_t> x25519Ct,
    std::span<const std::uint8_t> x25519Pk,
    std::span<std::uint8_t> output) {
  if (mlSs.size() != kMlKemSsSize || x25519Ss.size() != kX25519SsSize ||
      x25519Ct.size() != kX25519KeySize ||
      x25519Pk.size() != kX25519KeySize ||
      output.size() != kMlKemSsSize) {
    return false;
  }

  SecretBuf<kCombinerInputSize> buf;
  auto next = buf->begin();
  next = std::copy(mlSs.begin(), mlSs.end(), next);
  next = std::copy(x25519Ss.begin(), x25519Ss.end(), next);
  next = std::copy(x25519Ct.begin(), x25519Ct.end(), next);
  next = std::copy(x25519Pk.begin(), x25519Pk.end(), next);
  std::copy(kXWingLabel.begin(), kXWingLabel.end(), next);

  OQS_SHA3_sha3_256(output.data(), buf->data(), buf->size());
  // buf auto-zeroed by ~CryptoBox
  return true;
}

using Ecdh = cryptz::primitives::ecdh::Ecdh;

class XWingImpl final : public Kem {
 public:
  XWingImpl()
      : mlkem_(mlkem768::make()),
        ecdh_(cryptz::primitives::ecdh::x25519::make()) {}

  [[nodiscard]] bool ready() const noexcept {
    return mlkem_ != nullptr && ecdh_ != nullptr;
  }

  [[nodiscard]] bool generateKeyPair(
      std::span<std::uint8_t> sk,
      std::span<std::uint8_t> pk) const noexcept override {
    if (sk.size() != kPrivateKeySize || pk.size() != kPublicKeySize) {
      return false;
    }

    auto mlSk = sk.subspan(0, kMlKemSkSize);
    auto x25519Sk = sk.subspan(kMlKemSkSize, kX25519KeySize);
    auto mlPk = pk.subspan(0, kMlKemPkSize);
    auto x25519Pk = pk.subspan(kMlKemPkSize, kX25519KeySize);

    if (!mlkem_->generateKeyPair(mlSk, mlPk)) {
      return false;
    }

    return ecdh_->generateKeyPair(x25519Sk, x25519Pk);
  }

  [[nodiscard]] bool encapsulate(
      std::span<const std::uint8_t> pk,
      std::span<std::uint8_t> ct,
      std::span<std::uint8_t> ss) const noexcept override {
    if (pk.size() != kPublicKeySize || ct.size() != kCiphertextSize ||
        ss.size() != kSharedSecretSize) {
      return false;
    }

    auto mlPk = pk.subspan(0, kMlKemPkSize);
    auto x25519Pk = pk.subspan(kMlKemPkSize, kX25519KeySize);

    auto mlCt = ct.subspan(0, kMlKemCtSize);
    auto x25519Ct = ct.subspan(kMlKemCtSize, kX25519KeySize);

    SecretBuf<kMlKemSsSize> mlSs;
    if (!mlkem_->encapsulate(mlPk, mlCt, *mlSs)) {
      return false;
    }

    SecretBuf<kX25519KeySize> ephSk;
    std::array<std::uint8_t, kX25519KeySize> ephPk{};
    if (!ecdh_->generateKeyPair(*ephSk, ephPk)) {
      return false;
    }

    SecretBuf<kX25519SsSize> x25519Ss;
    if (!ecdh_->dh(*ephSk, x25519Pk, *x25519Ss)) {
      return false;
    }
    // ephSk, mlSs, x25519Ss auto-zeroed by ~CryptoBox

    std::copy(ephPk.begin(), ephPk.end(), x25519Ct.begin());

    return xwingCombiner(*mlSs, *x25519Ss, x25519Ct, x25519Pk, ss);
  }

  [[nodiscard]] bool decapsulate(
      std::span<const std::uint8_t> sk,
      std::span<const std::uint8_t> ct,
      std::span<std::uint8_t> ss) const noexcept override {
    if (sk.size() != kPrivateKeySize || ct.size() != kCiphertextSize ||
        ss.size() != kSharedSecretSize) {
      return false;
    }

    auto mlSk = sk.subspan(0, kMlKemSkSize);
    auto x25519Sk = sk.subspan(kMlKemSkSize, kX25519KeySize);

    auto mlCt = ct.subspan(0, kMlKemCtSize);
    auto x25519Ct = ct.subspan(kMlKemCtSize, kX25519KeySize);

    SecretBuf<kMlKemSsSize> mlSs;
    if (!mlkem_->decapsulate(mlSk, mlCt, *mlSs)) {
      return false;
    }

    SecretBuf<kX25519SsSize> x25519Ss;
    if (!ecdh_->dh(x25519Sk, x25519Ct, *x25519Ss)) {
      return false;
    }

    std::array<std::uint8_t, kX25519KeySize> x25519Pk{};
    if (!ecdh_->publicFromPrivate(x25519Sk, x25519Pk)) {
      return false;
    }
    // mlSs, x25519Ss auto-zeroed by ~CryptoBox

    return xwingCombiner(*mlSs, *x25519Ss, x25519Ct, x25519Pk, ss);
  }

 private:
  std::unique_ptr<Kem> mlkem_;
  std::unique_ptr<Ecdh> ecdh_;
};

} // namespace

auto make() noexcept -> std::unique_ptr<Kem> {
  auto kem = std::make_unique<XWingImpl>();
  if (!kem->ready()) {
    return nullptr;
  }
  return kem;
}

auto generateKeyPairFromSeed(
    std::span<const std::uint8_t> seed,
    std::span<std::uint8_t> sk,
    std::span<std::uint8_t> pk) noexcept -> bool {
  if (seed.size() != kKeyPairSeedSize || sk.size() != kPrivateKeySize ||
      pk.size() != kPublicKeySize) {
    return false;
  }

  auto ecdh = cryptz::primitives::ecdh::x25519::make();
  if (!ecdh) {
    return false;
  }

  auto mlSeed = seed.subspan(0, kMlKemKeyPairSeedSize);
  auto x25519Seed = seed.subspan(kMlKemKeyPairSeedSize, kX25519KeySize);

  auto mlSk = sk.subspan(0, kMlKemSkSize);
  auto mlPk = pk.subspan(0, kMlKemPkSize);
  if (!mlkem768::generateKeyPairFromSeed(mlSeed, mlSk, mlPk)) {
    return false;
  }

  auto x25519Sk = sk.subspan(kMlKemSkSize, kX25519KeySize);
  std::copy(x25519Seed.begin(), x25519Seed.end(), x25519Sk.begin());

  auto x25519Pk = pk.subspan(kMlKemPkSize, kX25519KeySize);
  return ecdh->publicFromPrivate(x25519Sk, x25519Pk);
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

  auto ecdh = cryptz::primitives::ecdh::x25519::make();
  if (!ecdh) {
    return false;
  }

  auto mlEncapsSeed = seed.subspan(0, kMlKemEncapsSeedSize);
  auto x25519EphSk = seed.subspan(kMlKemEncapsSeedSize, kX25519KeySize);

  auto mlPk = pk.subspan(0, kMlKemPkSize);
  auto x25519Pk = pk.subspan(kMlKemPkSize, kX25519KeySize);

  auto mlCt = ct.subspan(0, kMlKemCtSize);
  auto x25519Ct = ct.subspan(kMlKemCtSize, kX25519KeySize);

  SecretBuf<kMlKemSsSize> mlSs;
  if (!mlkem768::encapsulateFromSeed(mlPk, mlEncapsSeed, mlCt, *mlSs)) {
    return false;
  }

  std::array<std::uint8_t, kX25519KeySize> ephPk{};
  if (!ecdh->publicFromPrivate(x25519EphSk, ephPk)) {
    return false;
  }
  std::copy(ephPk.begin(), ephPk.end(), x25519Ct.begin());

  SecretBuf<kX25519SsSize> x25519Ss;
  if (!ecdh->dh(x25519EphSk, x25519Pk, *x25519Ss)) {
    return false;
  }
  // mlSs, x25519Ss auto-zeroed by ~CryptoBox

  return xwingCombiner(*mlSs, *x25519Ss, x25519Ct, x25519Pk, ss);
}

} // namespace cryptz::primitives::kem::xwing
