// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/primitives/hpke/hpke-x25519-sha256-aes128gcm/HpkeX25519Sha256Aes128Gcm.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <limits>

#include "xsec_crypto/cryptz/cpp/algos/aead/aes128gcm/Aes128Gcm.h"
#include "xsec_crypto/cryptz/cpp/algos/kdf/expander/HkdfSha256.h"
#include "xsec_crypto/cryptz/cpp/algos/mac/hmac-sha256/HmacSha256.h"
#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"
#include "xsec_crypto/cryptz/cpp/primitives/ecdh/x25519/X25519.h"

namespace cryptz::primitives::hpke::x25519sha256aes128gcm {

namespace {

using memory::SecureBytes;

// All functions in this file are noexcept. SecureBytes allocations are small
// and fixed-size (at most 32 bytes for key material, plus short label
// concatenations); OOM at this scale indicates an unrecoverable system state
// where std::terminate is the appropriate response.

constexpr std::size_t kPublicKeyLen = 32;
constexpr std::size_t kPrivateKeyLen = 32;
constexpr std::size_t kEncLen = 32;
constexpr std::size_t kHashLen = 32;
constexpr std::size_t kAeadKeyLen = 16;
constexpr std::size_t kAeadNonceLen = 12;
constexpr std::size_t kAeadTagLen = 16;

constexpr std::array<std::uint8_t, 5> kKemSuiteId = {'K', 'E', 'M', 0x00, 0x20};

constexpr std::array<std::uint8_t, 10> kHpkeSuiteId =
    {'H', 'P', 'K', 'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x01};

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

// --- KEM operations ---

[[nodiscard]] bool extractAndExpand(
    std::span<const std::uint8_t, kHashLen> dh,
    std::span<const std::uint8_t> kemContext,
    std::span<std::uint8_t, kHashLen> sharedSecret) noexcept {
  constexpr std::array<std::uint8_t, 7> eaePrkLabel = {
      'e', 'a', 'e', '_', 'p', 'r', 'k'};
  constexpr std::array<std::uint8_t, 13> sharedSecretLabel = {
      's', 'h', 'a', 'r', 'e', 'd', '_', 's', 'e', 'c', 'r', 'e', 't'};

  const auto suiteId = std::span<const std::uint8_t>(kKemSuiteId);

  SecureBytes eaePrk(kHashLen, 0);
  if (!labeledExtract(
          suiteId,
          std::span<const std::uint8_t>{} /* salt */,
          eaePrkLabel,
          dh,
          std::span<std::uint8_t, kHashLen>(eaePrk.data(), kHashLen))) {
    return false;
  }

  return labeledExpand(
      suiteId,
      std::span<const std::uint8_t, kHashLen>(eaePrk.data(), kHashLen),
      sharedSecretLabel,
      kemContext,
      sharedSecret);
}

[[nodiscard]] bool encap(
    const ecdh::Ecdh& ecdhInst,
    std::span<const std::uint8_t, kPublicKeyLen> pkR,
    std::span<std::uint8_t, kHashLen> sharedSecret,
    std::span<std::uint8_t, kEncLen> enc) noexcept {
  SecureBytes skE(kPrivateKeyLen, 0);
  if (!ecdhInst.generateKeyPair(skE, enc)) {
    return false;
  }

  SecureBytes dh(kHashLen, 0);
  if (!ecdhInst.dh(skE, pkR, dh)) {
    return false;
  }

  std::array<std::uint8_t, kEncLen + kPublicKeyLen> kemContext{};
  std::copy(enc.begin(), enc.end(), kemContext.begin());
  std::copy(pkR.begin(), pkR.end(), kemContext.begin() + kEncLen);

  return extractAndExpand(
      std::span<const std::uint8_t, kHashLen>(dh.data(), kHashLen),
      kemContext,
      sharedSecret);
}

[[nodiscard]] bool decap(
    const ecdh::Ecdh& ecdhInst,
    std::span<const std::uint8_t, kEncLen> enc,
    std::span<const std::uint8_t, kPrivateKeyLen> skR,
    std::span<std::uint8_t, kHashLen> sharedSecret) noexcept {
  SecureBytes dh(kHashLen, 0);
  if (!ecdhInst.dh(skR, enc, dh)) {
    return false;
  }

  std::array<std::uint8_t, kPublicKeyLen> pkR{};
  if (!ecdhInst.publicFromPrivate(skR, pkR)) {
    return false;
  }

  std::array<std::uint8_t, kEncLen + kPublicKeyLen> kemContext{};
  std::copy(enc.begin(), enc.end(), kemContext.begin());
  std::copy(pkR.begin(), pkR.end(), kemContext.begin() + kEncLen);

  return extractAndExpand(
      std::span<const std::uint8_t, kHashLen>(dh.data(), kHashLen),
      kemContext,
      sharedSecret);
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

  // Base mode (mode_base = 0x00): default_psk and default_psk_id are both
  // empty per RFC 9180 Section 5.1.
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

  // key_schedule_context = mode(0x00) || psk_id_hash || info_hash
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
  explicit HpkeImpl(std::unique_ptr<ecdh::Ecdh> ecdhInst) noexcept
      : ecdhInst_(std::move(ecdhInst)) {}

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
    if (!encap(
            *ecdhInst_,
            std::span<const std::uint8_t, kPublicKeyLen>(
                receiverPublicKey.data(), kPublicKeyLen),
            std::span<std::uint8_t, kHashLen>(sharedSecret.data(), kHashLen),
            std::span<std::uint8_t, kEncLen>(encapsulated.data(), kEncLen))) {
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
    if (!decap(
            *ecdhInst_,
            std::span<const std::uint8_t, kEncLen>(
                encapsulated.data(), kEncLen),
            std::span<const std::uint8_t, kPrivateKeyLen>(
                receiverPrivateKey.data(), kPrivateKeyLen),
            std::span<std::uint8_t, kHashLen>(sharedSecret.data(), kHashLen))) {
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
  std::unique_ptr<ecdh::Ecdh> ecdhInst_;
};

} // namespace

auto make() noexcept -> std::unique_ptr<Hpke> {
  auto ecdhInst = ecdh::x25519::make();
  if (!ecdhInst) {
    return nullptr;
  }
  return std::make_unique<HpkeImpl>(std::move(ecdhInst));
}

} // namespace cryptz::primitives::hpke::x25519sha256aes128gcm
