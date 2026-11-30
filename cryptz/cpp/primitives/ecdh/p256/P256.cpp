// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/primitives/ecdh/p256/P256.h"

#include <cstddef>
#include <cstdint>
#include <span>

#include <openssl/opensslv.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/core_names.h>
#endif

namespace cryptz::primitives::ecdh::p256 {

namespace {

constexpr int kCurveNid = NID_X9_62_prime256v1;
constexpr std::size_t kPrivateKeySize = 32;
constexpr std::size_t kPublicKeySize = 65;
constexpr std::size_t kSharedSecretSize = 32;
constexpr std::uint8_t kUncompressedPointTag = 0x04;

struct EcGroupDeleter {
  void operator()(EC_GROUP* group) const noexcept {
    EC_GROUP_free(group);
  }
};

struct EcPointDeleter {
  void operator()(EC_POINT* point) const noexcept {
    // The agreed point's coordinates are the shared secret, so points are
    // zeroed on release rather than merely freed.
    EC_POINT_clear_free(point);
  }
};

struct BnDeleter {
  void operator()(BIGNUM* bn) const noexcept {
    BN_clear_free(bn);
  }
};

struct BnCtxDeleter {
  void operator()(BN_CTX* ctx) const noexcept {
    BN_CTX_free(ctx);
  }
};

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* pkey) const noexcept {
    EVP_PKEY_free(pkey);
  }
};

struct EvpPkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* ctx) const noexcept {
    EVP_PKEY_CTX_free(ctx);
  }
};

using EcGroupPtr = std::unique_ptr<EC_GROUP, EcGroupDeleter>;
using EcPointPtr = std::unique_ptr<EC_POINT, EcPointDeleter>;
using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;
using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxDeleter>;
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;

void clearBuffer(std::span<std::uint8_t> buffer) noexcept {
  OPENSSL_cleanse(buffer.data(), buffer.size());
  ERR_clear_error();
}

BnPtr loadScalar(
    std::span<const std::uint8_t> sk,
    const EC_GROUP* group) noexcept {
  // BN_secure_new and BN_CTX_secure_new reach OpenSSL's secure heap only if the
  // embedding application called CRYPTO_secure_malloc_init; BN_clear_free
  // zeroes regardless.
  BnPtr scalar(BN_secure_new());
  if (scalar == nullptr ||
      BN_bin2bn(sk.data(), static_cast<int>(sk.size()), scalar.get()) ==
          nullptr) {
    return nullptr;
  }
  // Explicitly set the constant-time flag since BN_bin2bn doesn't do so
  BN_set_flags(scalar.get(), BN_FLG_CONSTTIME);
  const BIGNUM* order = EC_GROUP_get0_order(group);

  // Returns nullptr unless the scalar is in [1, n-1]; BN_bin2bn itself accepts
  // both 0 and values >= n.
  if (order == nullptr || BN_is_zero(scalar.get()) ||
      BN_cmp(scalar.get(), order) >= 0) {
    return nullptr;
  }
  return scalar;
}

EcPointPtr loadPeerPoint(
    const EC_GROUP* group,
    std::span<const std::uint8_t> pk,
    BN_CTX* ctx) noexcept {
  if (pk.size() != kPublicKeySize || pk[0] != kUncompressedPointTag) {
    return nullptr;
  }
  EcPointPtr point(EC_POINT_new(group));
  if (point == nullptr) {
    return nullptr;
  }
  if (EC_POINT_oct2point(group, point.get(), pk.data(), pk.size(), ctx) != 1) {
    return nullptr;
  }
  // oct2point already rejects off-curve points, but accepting one exposes the
  // private scalar to an invalid-curve attack, so the check is repeated here
  // rather than inherited.
  if (EC_POINT_is_on_curve(group, point.get(), ctx) != 1 ||
      EC_POINT_is_at_infinity(group, point.get()) != 0) {
    return nullptr;
  }
  return point;
}

bool derivePublicKey(
    const EC_GROUP* group,
    const BIGNUM* scalar,
    std::span<std::uint8_t> pk,
    BN_CTX* ctx) noexcept {
  const EcPointPtr point(EC_POINT_new(group));
  if (point == nullptr ||
      EC_POINT_mul(group, point.get(), scalar, nullptr, nullptr, ctx) != 1) {
    return false;
  }
  return EC_POINT_point2oct(
             group,
             point.get(),
             POINT_CONVERSION_UNCOMPRESSED,
             pk.data(),
             pk.size(),
             ctx) == kPublicKeySize;
}

EvpPkeyPtr generatePkey() noexcept {
  EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
  if (ctx == nullptr || EVP_PKEY_keygen_init(ctx.get()) != 1) {
    return nullptr;
  }
  if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), kCurveNid) != 1) {
    return nullptr;
  }
  EVP_PKEY* generated = nullptr;
  if (EVP_PKEY_keygen(ctx.get(), &generated) != 1) {
    return nullptr;
  }
  return EvpPkeyPtr(generated);
}

// OpenSSL 1.1.1 and 3.x use different APIs to extract EC key parameters;
// both paths produce the same uncompressed public-key encoding.
#if OPENSSL_VERSION_NUMBER >= 0x30000000L

// Assembled from the coordinates rather than read back whole: the encoded
// public key parameter takes no conversion-form argument and SEC 1 2.3.4
// permits a compressed point, so constructing the encoding is the only way to
// guarantee the returned public key is in uncompressed form (0x04 || X || Y).
bool writeUncompressedPoint(
    EVP_PKEY* pkey,
    std::span<std::uint8_t> pk) noexcept {
  constexpr int kCoordinateSize = static_cast<int>((kPublicKeySize - 1) / 2);
  BIGNUM* rawX = nullptr;
  if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &rawX) != 1) {
    return false;
  }
  const BnPtr x(rawX);
  BIGNUM* rawY = nullptr;
  if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &rawY) != 1) {
    return false;
  }
  const BnPtr y(rawY);
  pk[0] = kUncompressedPointTag;
  return BN_bn2binpad(x.get(), pk.data() + 1, kCoordinateSize) ==
      kCoordinateSize &&
      BN_bn2binpad(y.get(), pk.data() + 1 + kCoordinateSize, kCoordinateSize) ==
      kCoordinateSize;
}

bool extractKeyPair(
    EVP_PKEY* pkey,
    std::span<std::uint8_t> sk,
    std::span<std::uint8_t> pk) noexcept {
  BIGNUM* privateKey = nullptr;
  if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &privateKey) != 1) {
    return false;
  }
  const BnPtr scalar(privateKey);
  if (BN_bn2binpad(scalar.get(), sk.data(), static_cast<int>(sk.size())) !=
      static_cast<int>(kPrivateKeySize)) {
    return false;
  }
  return writeUncompressedPoint(pkey, pk);
}

#else

bool extractKeyPair(
    EVP_PKEY* pkey,
    std::span<std::uint8_t> sk,
    std::span<std::uint8_t> pk) noexcept {
  const EC_KEY* ecKey = EVP_PKEY_get0_EC_KEY(pkey);
  if (ecKey == nullptr) {
    return false;
  }
  const BIGNUM* scalar = EC_KEY_get0_private_key(ecKey);
  const EC_GROUP* group = EC_KEY_get0_group(ecKey);
  const EC_POINT* point = EC_KEY_get0_public_key(ecKey);
  if (scalar == nullptr || group == nullptr || point == nullptr) {
    return false;
  }
  if (BN_bn2binpad(scalar, sk.data(), static_cast<int>(sk.size())) !=
      static_cast<int>(kPrivateKeySize)) {
    return false;
  }
  return EC_POINT_point2oct(
             group,
             point,
             POINT_CONVERSION_UNCOMPRESSED,
             pk.data(),
             pk.size(),
             nullptr) == kPublicKeySize;
}

#endif

bool dhImpl(
    std::span<const std::uint8_t> sk,
    std::span<const std::uint8_t> pk,
    std::span<std::uint8_t> sharedSecret) noexcept {
  EcGroupPtr group(EC_GROUP_new_by_curve_name(kCurveNid));
  BnCtxPtr ctx(BN_CTX_secure_new());
  if (group == nullptr || ctx == nullptr) {
    return false;
  }

  BnPtr scalar = loadScalar(sk, group.get());
  EcPointPtr peerPoint = loadPeerPoint(group.get(), pk, ctx.get());
  if (scalar == nullptr || peerPoint == nullptr) {
    return false;
  }

  EcPointPtr sharedPoint(EC_POINT_new(group.get()));
  if (sharedPoint == nullptr ||
      EC_POINT_mul(
          group.get(),
          sharedPoint.get(),
          nullptr,
          peerPoint.get(),
          scalar.get(),
          ctx.get()) != 1) {
    return false;
  }
  if (EC_POINT_is_at_infinity(group.get(), sharedPoint.get()) != 0) {
    return false;
  }

  BnPtr x(BN_secure_new());
  if (x == nullptr ||
      EC_POINT_get_affine_coordinates(
          group.get(), sharedPoint.get(), x.get(), nullptr, ctx.get()) != 1) {
    return false;
  }
  return BN_bn2binpad(
             x.get(),
             sharedSecret.data(),
             static_cast<int>(sharedSecret.size())) ==
      static_cast<int>(kSharedSecretSize);
}

bool publicFromPrivateImpl(
    std::span<const std::uint8_t> sk,
    std::span<std::uint8_t> pk) noexcept {
  const EcGroupPtr group(EC_GROUP_new_by_curve_name(kCurveNid));
  const BnCtxPtr ctx(BN_CTX_secure_new());
  if (group == nullptr || ctx == nullptr) {
    return false;
  }
  const BnPtr scalar = loadScalar(sk, group.get());
  if (scalar == nullptr) {
    return false;
  }
  return derivePublicKey(group.get(), scalar.get(), pk, ctx.get());
}

class P256Impl final : public Ecdh {
 public:
  [[nodiscard]] bool generateKeyPair(
      std::span<std::uint8_t> sk,
      std::span<std::uint8_t> pk) const noexcept override {
    if (sk.size() != kPrivateKeySize || pk.size() != kPublicKeySize) {
      clearBuffer(sk);
      clearBuffer(pk);
      return false;
    }
    const EvpPkeyPtr pkey = generatePkey();
    if (pkey == nullptr || !extractKeyPair(pkey.get(), sk, pk)) {
      clearBuffer(sk);
      clearBuffer(pk);
      return false;
    }
    return true;
  }

  [[nodiscard]] bool dh(
      std::span<const std::uint8_t> sk,
      std::span<const std::uint8_t> pk,
      std::span<std::uint8_t> sharedSecret) const noexcept override {
    if (sk.size() != kPrivateKeySize || pk.size() != kPublicKeySize ||
        sharedSecret.size() != kSharedSecretSize) {
      clearBuffer(sharedSecret);
      return false;
    }
    if (!dhImpl(sk, pk, sharedSecret)) {
      clearBuffer(sharedSecret);
      return false;
    }
    return true;
  }

  [[nodiscard]] bool publicFromPrivate(
      std::span<const std::uint8_t> sk,
      std::span<std::uint8_t> pk) const noexcept override {
    if (sk.size() != kPrivateKeySize || pk.size() != kPublicKeySize) {
      clearBuffer(pk);
      return false;
    }
    if (!publicFromPrivateImpl(sk, pk)) {
      clearBuffer(pk);
      return false;
    }
    return true;
  }
};

} // namespace

auto make() noexcept -> std::unique_ptr<Ecdh> {
  return std::make_unique<P256Impl>();
}

} // namespace cryptz::primitives::ecdh::p256
