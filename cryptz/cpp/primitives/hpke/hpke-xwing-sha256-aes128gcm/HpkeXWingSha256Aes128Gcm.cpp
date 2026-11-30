// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/primitives/hpke/hpke-xwing-sha256-aes128gcm/HpkeXWingSha256Aes128Gcm.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <limits>

#include "xsec_crypto/cryptz/cpp/algos/aead/aes128gcm/Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/expander/HkdfSha256.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/hmac-sha256/HmacSha256.h"
#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"
#include "xsec_crypto/cryptz/cpp/primitives/kem/xwing/XWing.h"

namespace cryptz::primitives::hpke::xwingsha256aes128gcm {

namespace {

using memory::SecureBytes;

// X-Wing KEM sizes.
constexpr std::size_t kPublicKeyLen = kem::xwing::kPublicKeySize; // 1216
constexpr std::size_t kPrivateKeyLen = kem::xwing::kPrivateKeySize; // 2432
constexpr std::size_t kEncLen = kem::xwing::kCiphertextSize; // 1120
constexpr std::size_t kHashLen = 32;
constexpr std::size_t kAeadKeyLen = 16;
constexpr std::size_t kAeadNonceLen = 12;
constexpr std::size_t kAeadTagLen = 16;

// HPKE suite ID: KEM=0x647a (X-Wing), KDF=0x0001 (HKDF-SHA256), AEAD=0x0001
// (AES-128-GCM). No separate KEM suite ID — X-Wing handles KEM derivation
// internally via its SHA3-256 combiner.
constexpr std::array<std::uint8_t, 10> kHpkeSuiteId =
    {'H', 'P', 'K', 'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x01};

constexpr std::array<std::uint8_t, 7> kHpkeV1Label =
    {'H', 'P', 'K', 'E', '-', 'v', '1'};

// --- HKDF primitives ---

[[nodiscard]] bool labeledExtract(
    std::span<const std::uint8_t> suiteId,
    std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t> label,
    std::span<const std::uint8_t> ikm,
    std::span<std::uint8_t, kHashLen> prk) noexcept {
  std::array<std::uint8_t, kHashLen> zeroSalt{};
  const auto effectiveSalt =
      salt.empty() ? std::span<const std::uint8_t>(zeroSalt) : salt;

  auto hmac = algos::mac::hmac_sha256::make(effectiveSalt);
  if (!hmac) {
    return false;
  }

  SecureBytes labeledIkm;
  labeledIkm.reserve(
      kHpkeV1Label.size() + suiteId.size() + label.size() + ikm.size());
  labeledIkm.insert(labeledIkm.end(), kHpkeV1Label.begin(), kHpkeV1Label.end());
  labeledIkm.insert(labeledIkm.end(), suiteId.begin(), suiteId.end());
  labeledIkm.insert(labeledIkm.end(), label.begin(), label.end());
  labeledIkm.insert(labeledIkm.end(), ikm.begin(), ikm.end());

  return hmac->mac(labeledIkm, prk);
}

[[nodiscard]] bool labeledExpand(
    std::span<const std::uint8_t> suiteId,
    std::span<const std::uint8_t, kHashLen> prk,
    std::span<const std::uint8_t> label,
    std::span<const std::uint8_t> info,
    std::span<std::uint8_t> okm) noexcept {
  assert(okm.size() <= std::numeric_limits<std::uint16_t>::max());
  const auto length = static_cast<std::uint16_t>(okm.size());

  SecureBytes labeledInfo;
  labeledInfo.reserve(
      2 + kHpkeV1Label.size() + suiteId.size() + label.size() + info.size());
  labeledInfo.push_back(static_cast<std::uint8_t>(length >> 8));
  labeledInfo.push_back(static_cast<std::uint8_t>(length & 0xFF));
  labeledInfo.insert(
      labeledInfo.end(), kHpkeV1Label.begin(), kHpkeV1Label.end());
  labeledInfo.insert(labeledInfo.end(), suiteId.begin(), suiteId.end());
  labeledInfo.insert(labeledInfo.end(), label.begin(), label.end());
  labeledInfo.insert(labeledInfo.end(), info.begin(), info.end());

  auto expander = algos::kdf::hkdfsha256::makeExpander(prk);
  if (!expander) {
    return false;
  }

  return expander->expand(std::span<const std::uint8_t>(labeledInfo), okm);
}

// --- Key schedule ---

[[nodiscard]] bool keySchedule(
    std::span<const std::uint8_t, kHashLen> sharedSecret,
    std::span<const std::uint8_t> info,
    std::span<std::uint8_t, kAeadKeyLen> key,
    std::span<std::uint8_t, kAeadNonceLen> baseNonce) noexcept {
  const auto suiteId = std::span<const std::uint8_t>(kHpkeSuiteId);

  constexpr std::array<std::uint8_t, 11> pskIdHashLabel = {
      'p', 's', 'k', '_', 'i', 'd', '_', 'h', 'a', 's', 'h'};
  constexpr std::array<std::uint8_t, 9> infoHashLabel = {
      'i', 'n', 'f', 'o', '_', 'h', 'a', 's', 'h'};
  constexpr std::array<std::uint8_t, 6> secretLabel = {
      's', 'e', 'c', 'r', 'e', 't'};
  constexpr std::array<std::uint8_t, 3> keyLabel = {'k', 'e', 'y'};
  constexpr std::array<std::uint8_t, 10> baseNonceLabel = {
      'b', 'a', 's', 'e', '_', 'n', 'o', 'n', 'c', 'e'};

  constexpr std::span<const std::uint8_t> defaultPsk{};
  constexpr std::span<const std::uint8_t> defaultPskId{};

  std::array<std::uint8_t, kHashLen> pskIdHash{};
  if (!labeledExtract(
          suiteId,
          std::span<const std::uint8_t>{} /* salt */,
          pskIdHashLabel,
          defaultPskId /* ikm */,
          pskIdHash)) {
    return false;
  }

  std::array<std::uint8_t, kHashLen> infoHash{};
  if (!labeledExtract(
          suiteId,
          std::span<const std::uint8_t>{} /* salt */,
          infoHashLabel,
          info /* ikm */,
          infoHash)) {
    return false;
  }

  constexpr std::size_t kCtxLen = 1 + kHashLen + kHashLen;
  std::array<std::uint8_t, kCtxLen> keyScheduleContext{};
  keyScheduleContext[0] = 0x00;
  std::copy(pskIdHash.begin(), pskIdHash.end(), keyScheduleContext.begin() + 1);
  std::copy(
      infoHash.begin(),
      infoHash.end(),
      keyScheduleContext.begin() + 1 + kHashLen);

  SecureBytes secret(kHashLen, 0);
  if (!labeledExtract(
          suiteId,
          sharedSecret /* salt */,
          secretLabel,
          defaultPsk /* ikm */,
          std::span<std::uint8_t, kHashLen>(secret.data(), kHashLen))) {
    return false;
  }

  if (!labeledExpand(
          suiteId,
          std::span<const std::uint8_t, kHashLen>(secret.data(), kHashLen),
          keyLabel,
          keyScheduleContext,
          key)) {
    return false;
  }

  return labeledExpand(
      suiteId,
      std::span<const std::uint8_t, kHashLen>(secret.data(), kHashLen),
      baseNonceLabel,
      keyScheduleContext,
      baseNonce);
}

// --- HPKE implementation ---

class HpkeImpl final : public Hpke {
 public:
  explicit HpkeImpl(std::unique_ptr<kem::Kem> kemInst) noexcept
      : kemInst_(std::move(kemInst)) {}

  [[nodiscard]] bool singleShotSealBase(
      std::span<const std::uint8_t> receiverPublicKey,
      std::span<const std::uint8_t> info,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> plaintext,
      std::span<std::uint8_t> encapsulated,
      std::span<std::uint8_t> ciphertext) const noexcept override {
    if (receiverPublicKey.size() != kPublicKeyLen ||
        encapsulated.size() != kEncLen ||
        ciphertext.size() != plaintext.size() + kAeadTagLen) {
      return false;
    }

    SecureBytes sharedSecret(kHashLen, 0);
    if (!kemInst_->encapsulate(
            receiverPublicKey,
            encapsulated,
            std::span<std::uint8_t>(sharedSecret.data(), kHashLen))) {
      return false;
    }

    SecureBytes key(kAeadKeyLen, 0);
    SecureBytes baseNonce(kAeadNonceLen, 0);
    if (!keySchedule(
            std::span<const std::uint8_t, kHashLen>(
                sharedSecret.data(), kHashLen),
            info,
            std::span<std::uint8_t, kAeadKeyLen>(key.data(), kAeadKeyLen),
            std::span<std::uint8_t, kAeadNonceLen>(
                baseNonce.data(), kAeadNonceLen))) {
      return false;
    }

    auto aeadInst = algos::aead::aes128gcm::make(key);
    if (!aeadInst) {
      return false;
    }

    auto ctPart = ciphertext.first(plaintext.size());
    auto tag = ciphertext.subspan(plaintext.size(), kAeadTagLen);
    if (!aeadInst->encrypt(baseNonce, aad, plaintext, ctPart, tag)) {
      return false;
    }

    return true;
  }

  [[nodiscard]] bool singleShotOpenBase(
      std::span<const std::uint8_t> encapsulated,
      std::span<const std::uint8_t> receiverPrivateKey,
      std::span<const std::uint8_t> info,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> ciphertext,
      std::span<std::uint8_t> plaintext) const noexcept override {
    if (encapsulated.size() != kEncLen ||
        receiverPrivateKey.size() != kPrivateKeyLen ||
        ciphertext.size() < kAeadTagLen ||
        plaintext.size() != ciphertext.size() - kAeadTagLen) {
      return false;
    }

    SecureBytes sharedSecret(kHashLen, 0);
    if (!kemInst_->decapsulate(
            receiverPrivateKey,
            encapsulated,
            std::span<std::uint8_t>(sharedSecret.data(), kHashLen))) {
      return false;
    }

    SecureBytes key(kAeadKeyLen, 0);
    SecureBytes baseNonce(kAeadNonceLen, 0);
    if (!keySchedule(
            std::span<const std::uint8_t, kHashLen>(
                sharedSecret.data(), kHashLen),
            info,
            std::span<std::uint8_t, kAeadKeyLen>(key.data(), kAeadKeyLen),
            std::span<std::uint8_t, kAeadNonceLen>(
                baseNonce.data(), kAeadNonceLen))) {
      return false;
    }

    auto aeadInst = algos::aead::aes128gcm::make(key);
    if (!aeadInst) {
      return false;
    }

    const auto ctLen = ciphertext.size() - kAeadTagLen;
    const auto ctPart = ciphertext.first(ctLen);
    const auto tag = ciphertext.subspan(ctLen, kAeadTagLen);

    if (!aeadInst->decrypt(baseNonce, aad, ctPart, tag, plaintext)) {
      std::fill(plaintext.begin(), plaintext.end(), std::uint8_t{0});
      return false;
    }

    return true;
  }

 private:
  std::unique_ptr<kem::Kem> kemInst_;
};

} // namespace

auto make() noexcept -> std::unique_ptr<Hpke> {
  auto kemInst = kem::xwing::make();
  if (!kemInst) {
    return nullptr;
  }
  return std::make_unique<HpkeImpl>(std::move(kemInst));
}

} // namespace cryptz::primitives::hpke::xwingsha256aes128gcm
