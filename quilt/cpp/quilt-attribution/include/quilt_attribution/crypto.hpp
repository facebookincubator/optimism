// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#ifndef QUILT_ATTRIBUTION_CRYPTO_HPP_
#define QUILT_ATTRIBUTION_CRYPTO_HPP_

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>

namespace quilt_attribution::crypto {

struct Row {
  std::string_view operation;
  std::string_view label;
};

template <typename Atom>
struct AtomInfo;

enum class Aes256GcmPurpose : std::uint8_t { kEncrypt, kDecrypt };
template <>
struct AtomInfo<Aes256GcmPurpose> {
  static constexpr std::string_view kAlgorithm = "aes256gcm";
  static constexpr std::string_view kKind = "aead";
  static constexpr std::array<Row, 2> kRows{{{"encrypt", "aes256gcm-encrypt"},
                                             {"decrypt", "aes256gcm-decrypt"}}};
};

enum class Aes256GcmSivPurpose : std::uint8_t { kEncrypt, kDecrypt };
template <>
struct AtomInfo<Aes256GcmSivPurpose> {
  static constexpr std::string_view kAlgorithm = "aes256gcm-siv";
  static constexpr std::string_view kKind = "aead";
  static constexpr std::array<Row, 2> kRows{{{"encrypt", "aes256gcm-siv-encrypt"},
                                             {"decrypt", "aes256gcm-siv-decrypt"}}};
};

enum class Aes128GcmPurpose : std::uint8_t { kEncrypt, kDecrypt };
template <>
struct AtomInfo<Aes128GcmPurpose> {
  static constexpr std::string_view kAlgorithm = "aes128gcm";
  static constexpr std::string_view kKind = "aead";
  static constexpr std::array<Row, 2> kRows{{{"encrypt", "aes128gcm-encrypt"},
                                             {"decrypt", "aes128gcm-decrypt"}}};
};

enum class HmacSha256Purpose : std::uint8_t { kMac, kVerify };
template <>
struct AtomInfo<HmacSha256Purpose> {
  static constexpr std::string_view kAlgorithm = "hmac-sha256";
  static constexpr std::string_view kKind = "mac";
  static constexpr std::array<Row, 2> kRows{{{"mac", "hmac-sha256-mac"},
                                             {"isValidMac", "hmac-sha256-is-valid-mac"}}};
};

enum class SivMacPurpose : std::uint8_t { kMac, kVerify };
template <>
struct AtomInfo<SivMacPurpose> {
  static constexpr std::string_view kAlgorithm = "sivmac";
  static constexpr std::string_view kKind = "mac";
  static constexpr std::array<Row, 2> kRows{{{"mac", "sivmac-mac"},
                                             {"isValidMac", "sivmac-is-valid-mac"}}};
};

enum class HkdfSha256Purpose : std::uint8_t { kDerive };
template <>
struct AtomInfo<HkdfSha256Purpose> {
  static constexpr std::string_view kAlgorithm = "hkdf-sha256";
  static constexpr std::string_view kKind = "kdf";
  static constexpr std::array<Row, 1> kRows{{{"deriveKdf", "hkdf-sha256-derive"}}};
};

enum class Ed25519PrivatePurpose : std::uint8_t { kSign };
template <>
struct AtomInfo<Ed25519PrivatePurpose> {
  static constexpr std::string_view kAlgorithm = "ed25519-private";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 1> kRows{{{"sign", "ed25519-private-sign"}}};
};

enum class Ed25519PublicPurpose : std::uint8_t { kVerify };
template <>
struct AtomInfo<Ed25519PublicPurpose> {
  static constexpr std::string_view kAlgorithm = "ed25519-public";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 1> kRows{{{"verify", "ed25519-public-verify"}}};
};

enum class MlDsa65PrivatePurpose : std::uint8_t { kSign };
template <>
struct AtomInfo<MlDsa65PrivatePurpose> {
  static constexpr std::string_view kAlgorithm = "mldsa65-private";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 1> kRows{{{"sign", "mldsa65-private-sign"}}};
};

enum class MlDsa65PublicPurpose : std::uint8_t { kVerify };
template <>
struct AtomInfo<MlDsa65PublicPurpose> {
  static constexpr std::string_view kAlgorithm = "mldsa65-public";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 1> kRows{{{"verify", "mldsa65-public-verify"}}};
};

enum class EcdsaP256Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<EcdsaP256Purpose> {
  static constexpr std::string_view kAlgorithm = "ecdsa-p256";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{{"sign", "ecdsa-p256-sign"},
                                             {"verify", "ecdsa-p256-verify"}}};
};

enum class EcdsaP384Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<EcdsaP384Purpose> {
  static constexpr std::string_view kAlgorithm = "ecdsa-p384";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{{"sign", "ecdsa-p384-sign"},
                                             {"verify", "ecdsa-p384-verify"}}};
};

enum class EcdsaP192Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<EcdsaP192Purpose> {
  static constexpr std::string_view kAlgorithm = "ecdsa-p192";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{{"sign", "ecdsa-p192-sign"},
                                             {"verify", "ecdsa-p192-verify"}}};
};

enum class EcdsaP224Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<EcdsaP224Purpose> {
  static constexpr std::string_view kAlgorithm = "ecdsa-p224";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{{"sign", "ecdsa-p224-sign"},
                                             {"verify", "ecdsa-p224-verify"}}};
};

enum class EcdsaP521Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<EcdsaP521Purpose> {
  static constexpr std::string_view kAlgorithm = "ecdsa-p521";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{{"sign", "ecdsa-p521-sign"},
                                             {"verify", "ecdsa-p521-verify"}}};
};

enum class EcdsaSecp256k1Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<EcdsaSecp256k1Purpose> {
  static constexpr std::string_view kAlgorithm = "ecdsa-secp256k1";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{{"sign", "ecdsa-secp256k1-sign"},
                                             {"verify", "ecdsa-secp256k1-verify"}}};
};

enum class EcdsaUnknownPurpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<EcdsaUnknownPurpose> {
  static constexpr std::string_view kAlgorithm = "ecdsa-unknown";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{{"sign", "ecdsa-unknown-sign"},
                                             {"verify", "ecdsa-unknown-verify"}}};
};

enum class RsaPss1024Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaPss1024Purpose> {
  static constexpr std::string_view kAlgorithm = "rsa-pss-1024";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-pss-1024-sign"},
      {"verify", "rsa-pss-1024-verify"}}};
};

enum class RsaPss2048Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaPss2048Purpose> {
  static constexpr std::string_view kAlgorithm = "rsa-pss-2048";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-pss-2048-sign"},
      {"verify", "rsa-pss-2048-verify"}}};
};

enum class RsaPss3072Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaPss3072Purpose> {
  static constexpr std::string_view kAlgorithm = "rsa-pss-3072";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-pss-3072-sign"},
      {"verify", "rsa-pss-3072-verify"}}};
};

enum class RsaPss4096Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaPss4096Purpose> {
  static constexpr std::string_view kAlgorithm = "rsa-pss-4096";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-pss-4096-sign"},
      {"verify", "rsa-pss-4096-verify"}}};
};

enum class RsaPss8192Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaPss8192Purpose> {
  static constexpr std::string_view kAlgorithm = "rsa-pss-8192";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-pss-8192-sign"},
      {"verify", "rsa-pss-8192-verify"}}};
};

enum class RsaPssOtherPurpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaPssOtherPurpose> {
  static constexpr std::string_view kAlgorithm = "rsa-pss-other";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-pss-other-sign"},
      {"verify", "rsa-pss-other-verify"}}};
};

enum class RsaPkcs1v151024Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaPkcs1v151024Purpose> {
  static constexpr std::string_view kAlgorithm = "rsa-pkcs1v15-1024";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-pkcs1v15-1024-sign"},
      {"verify", "rsa-pkcs1v15-1024-verify"}}};
};

enum class RsaPkcs1v152048Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaPkcs1v152048Purpose> {
  static constexpr std::string_view kAlgorithm = "rsa-pkcs1v15-2048";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-pkcs1v15-2048-sign"},
      {"verify", "rsa-pkcs1v15-2048-verify"}}};
};

enum class RsaPkcs1v153072Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaPkcs1v153072Purpose> {
  static constexpr std::string_view kAlgorithm = "rsa-pkcs1v15-3072";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-pkcs1v15-3072-sign"},
      {"verify", "rsa-pkcs1v15-3072-verify"}}};
};

enum class RsaPkcs1v154096Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaPkcs1v154096Purpose> {
  static constexpr std::string_view kAlgorithm = "rsa-pkcs1v15-4096";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-pkcs1v15-4096-sign"},
      {"verify", "rsa-pkcs1v15-4096-verify"}}};
};

enum class RsaPkcs1v158192Purpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaPkcs1v158192Purpose> {
  static constexpr std::string_view kAlgorithm = "rsa-pkcs1v15-8192";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-pkcs1v15-8192-sign"},
      {"verify", "rsa-pkcs1v15-8192-verify"}}};
};

enum class RsaPkcs1v15OtherPurpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaPkcs1v15OtherPurpose> {
  static constexpr std::string_view kAlgorithm = "rsa-pkcs1v15-other";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-pkcs1v15-other-sign"},
      {"verify", "rsa-pkcs1v15-other-verify"}}};
};

enum class RsaUnknownPurpose : std::uint8_t { kSign, kVerify };
template <>
struct AtomInfo<RsaUnknownPurpose> {
  static constexpr std::string_view kAlgorithm = "rsa-unknown";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 2> kRows{{
      {"sign", "rsa-unknown-sign"},
      {"verify", "rsa-unknown-verify"}}};
};

enum class MlDsa44PrivatePurpose : std::uint8_t { kSign };
template <>
struct AtomInfo<MlDsa44PrivatePurpose> {
  static constexpr std::string_view kAlgorithm = "mldsa44-private";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 1> kRows{{
      {"sign", "mldsa44-private-sign"}}};
};

enum class MlDsa44PublicPurpose : std::uint8_t { kVerify };
template <>
struct AtomInfo<MlDsa44PublicPurpose> {
  static constexpr std::string_view kAlgorithm = "mldsa44-public";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 1> kRows{{
      {"verify", "mldsa44-public-verify"}}};
};

enum class MlDsa87PrivatePurpose : std::uint8_t { kSign };
template <>
struct AtomInfo<MlDsa87PrivatePurpose> {
  static constexpr std::string_view kAlgorithm = "mldsa87-private";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 1> kRows{{
      {"sign", "mldsa87-private-sign"}}};
};

enum class MlDsa87PublicPurpose : std::uint8_t { kVerify };
template <>
struct AtomInfo<MlDsa87PublicPurpose> {
  static constexpr std::string_view kAlgorithm = "mldsa87-public";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 1> kRows{{
      {"verify", "mldsa87-public-verify"}}};
};

enum class X25519Purpose : std::uint8_t { kDerive };
template <>
struct AtomInfo<X25519Purpose> {
  static constexpr std::string_view kAlgorithm = "x25519";
  static constexpr std::string_view kKind = "key-agreement";
  static constexpr std::array<Row, 1> kRows{{
      {"deriveKey", "x25519-derive"}}};
};

enum class X448Purpose : std::uint8_t { kDerive };
template <>
struct AtomInfo<X448Purpose> {
  static constexpr std::string_view kAlgorithm = "x448";
  static constexpr std::string_view kKind = "key-agreement";
  static constexpr std::array<Row, 1> kRows{{
      {"deriveKey", "x448-derive"}}};
};

enum class Aes128CmacPurpose : std::uint8_t { kMac, kVerify };
template <>
struct AtomInfo<Aes128CmacPurpose> {
  static constexpr std::string_view kAlgorithm = "aes128-cmac";
  static constexpr std::string_view kKind = "mac";
  static constexpr std::array<Row, 2> kRows{{
      {"mac", "aes128-cmac-mac"},
      {"isValidMac", "aes128-cmac-is-valid-mac"}}};
};

enum class Aes256CmacPurpose : std::uint8_t { kMac, kVerify };
template <>
struct AtomInfo<Aes256CmacPurpose> {
  static constexpr std::string_view kAlgorithm = "aes256-cmac";
  static constexpr std::string_view kKind = "mac";
  static constexpr std::array<Row, 2> kRows{{
      {"mac", "aes256-cmac-mac"},
      {"isValidMac", "aes256-cmac-is-valid-mac"}}};
};

enum class RsaKemRawPurpose : std::uint8_t { kEncapsulate, kDecapsulate };
template <>
struct AtomInfo<RsaKemRawPurpose> {
  static constexpr std::string_view kAlgorithm = "rsa-kem-raw";
  static constexpr std::string_view kKind = "kem";
  static constexpr std::array<Row, 2> kRows{{
      {"encapsulate", "rsa-kem-raw-encapsulate"},
      {"decapsulate", "rsa-kem-raw-decapsulate"}}};
};

enum class Aes128CtrPurpose : std::uint8_t { kEncrypt, kDecrypt };
template <>
struct AtomInfo<Aes128CtrPurpose> {
  static constexpr std::string_view kAlgorithm = "aes128ctr";
  static constexpr std::string_view kKind = "cipher";
  static constexpr std::array<Row, 2> kRows{{
      {"encrypt", "aes128ctr-encrypt"},
      {"decrypt", "aes128ctr-decrypt"}}};
};

enum class EcdhP256Purpose : std::uint8_t { kDerive };
template <>
struct AtomInfo<EcdhP256Purpose> {
  static constexpr std::string_view kAlgorithm = "ecdh-p256";
  static constexpr std::string_view kKind = "key-agreement";
  static constexpr std::array<Row, 1> kRows{{
      {"deriveKey", "ecdh-p256-derive"}}};
};

enum class EcdhUnknownPurpose : std::uint8_t { kDerive };
template <>
struct AtomInfo<EcdhUnknownPurpose> {
  static constexpr std::string_view kAlgorithm = "ecdh-unknown";
  static constexpr std::string_view kKind = "key-agreement";
  static constexpr std::array<Row, 1> kRows{{
      {"deriveKey", "ecdh-unknown-derive"}}};
};

enum class Ed25519phPrivatePurpose : std::uint8_t { kSign };
template <>
struct AtomInfo<Ed25519phPrivatePurpose> {
  static constexpr std::string_view kAlgorithm = "ed25519ph-private";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 1> kRows{{
      {"sign", "ed25519ph-private-sign"}}};
};

enum class Ed25519phPublicPurpose : std::uint8_t { kVerify };
template <>
struct AtomInfo<Ed25519phPublicPurpose> {
  static constexpr std::string_view kAlgorithm = "ed25519ph-public";
  static constexpr std::string_view kKind = "sign";
  static constexpr std::array<Row, 1> kRows{{
      {"verify", "ed25519ph-public-verify"}}};
};

enum class Edwards25519ScalarMultPurpose : std::uint8_t {
    kMultiply,
    kMultiplyNoClamp,
    kMultiplyBase,
    kMultiplyBaseNoClamp
};
template <>
struct AtomInfo<Edwards25519ScalarMultPurpose> {
  static constexpr std::string_view kAlgorithm = "edwards25519";
  static constexpr std::string_view kKind = "scalar-multiplication";
  static constexpr std::array<Row, 4> kRows{{
      {"multiply", "edwards25519-multiply"},
      {"multiplyNoClamp", "edwards25519-multiply-no-clamp"},
      {"multiplyBase", "edwards25519-multiply-base"},
      {"multiplyBaseNoClamp", "edwards25519-multiply-base-no-clamp"}}};
};

enum class Ristretto255ScalarMultPurpose : std::uint8_t { kMultiply, kMultiplyBase };
template <>
struct AtomInfo<Ristretto255ScalarMultPurpose> {
  static constexpr std::string_view kAlgorithm = "ristretto255";
  static constexpr std::string_view kKind = "scalar-multiplication";
  static constexpr std::array<Row, 2> kRows{{
      {"multiply", "ristretto255-multiply"},
      {"multiplyBase", "ristretto255-multiply-base"}}};
};

enum class X25519Blake2bPurpose : std::uint8_t {
    kDeriveClientSessionKeys,
    kDeriveServerSessionKeys
};
template <>
struct AtomInfo<X25519Blake2bPurpose> {
  static constexpr std::string_view kAlgorithm = "x25519-blake2b";
  static constexpr std::string_view kKind = "key-agreement";
  static constexpr std::array<Row, 2> kRows{{
      {"deriveClientSessionKeys", "x25519-blake2b-derive-client-session-keys"},
      {"deriveServerSessionKeys", "x25519-blake2b-derive-server-session-keys"}}};
};

enum class Curve25519XSalsa20Poly1305BoxPurpose : std::uint8_t {
    kEncrypt,
    kDecrypt,
    kSeal,
    kOpenSealed,
    kPrecompute
};
template <>
struct AtomInfo<Curve25519XSalsa20Poly1305BoxPurpose> {
  static constexpr std::string_view kAlgorithm = "curve25519-xsalsa20-poly1305-box";
  static constexpr std::string_view kKind = "box";
  static constexpr std::array<Row, 5> kRows{{
      {"encrypt", "curve25519-xsalsa20-poly1305-box-encrypt"},
      {"decrypt", "curve25519-xsalsa20-poly1305-box-decrypt"},
      {"seal", "curve25519-xsalsa20-poly1305-box-seal"},
      {"openSealed", "curve25519-xsalsa20-poly1305-box-open-sealed"},
      {"precompute", "curve25519-xsalsa20-poly1305-box-precompute"}}};
};

enum class Curve25519XChaCha20Poly1305BoxPurpose : std::uint8_t {
    kEncrypt,
    kDecrypt,
    kSeal,
    kOpenSealed,
    kPrecompute
};
template <>
struct AtomInfo<Curve25519XChaCha20Poly1305BoxPurpose> {
  static constexpr std::string_view kAlgorithm = "curve25519-xchacha20-poly1305-box";
  static constexpr std::string_view kKind = "box";
  static constexpr std::array<Row, 5> kRows{{
      {"encrypt", "curve25519-xchacha20-poly1305-box-encrypt"},
      {"decrypt", "curve25519-xchacha20-poly1305-box-decrypt"},
      {"seal", "curve25519-xchacha20-poly1305-box-seal"},
      {"openSealed", "curve25519-xchacha20-poly1305-box-open-sealed"},
      {"precompute", "curve25519-xchacha20-poly1305-box-precompute"}}};
};

enum class XSalsa20Poly1305SecretBoxPurpose : std::uint8_t { kEncrypt, kDecrypt };
template <>
struct AtomInfo<XSalsa20Poly1305SecretBoxPurpose> {
  static constexpr std::string_view kAlgorithm = "xsalsa20-poly1305-secretbox";
  static constexpr std::string_view kKind = "secretbox";
  static constexpr std::array<Row, 2> kRows{{
      {"encrypt", "xsalsa20-poly1305-secretbox-encrypt"},
      {"decrypt", "xsalsa20-poly1305-secretbox-decrypt"}}};
};

enum class XChaCha20Poly1305SecretBoxPurpose : std::uint8_t { kEncrypt, kDecrypt };
template <>
struct AtomInfo<XChaCha20Poly1305SecretBoxPurpose> {
  static constexpr std::string_view kAlgorithm = "xchacha20-poly1305-secretbox";
  static constexpr std::string_view kKind = "secretbox";
  static constexpr std::array<Row, 2> kRows{{
      {"encrypt", "xchacha20-poly1305-secretbox-encrypt"},
      {"decrypt", "xchacha20-poly1305-secretbox-decrypt"}}};
};

enum class ChaCha20Poly1305Purpose : std::uint8_t { kEncrypt, kDecrypt };
template <>
struct AtomInfo<ChaCha20Poly1305Purpose> {
  static constexpr std::string_view kAlgorithm = "chacha20-poly1305";
  static constexpr std::string_view kKind = "aead";
  static constexpr std::array<Row, 2> kRows{{
      {"encrypt", "chacha20-poly1305-encrypt"},
      {"decrypt", "chacha20-poly1305-decrypt"}}};
};

enum class ChaCha20Poly1305IetfPurpose : std::uint8_t { kEncrypt, kDecrypt };
template <>
struct AtomInfo<ChaCha20Poly1305IetfPurpose> {
  static constexpr std::string_view kAlgorithm = "chacha20-poly1305-ietf";
  static constexpr std::string_view kKind = "aead";
  static constexpr std::array<Row, 2> kRows{{
      {"encrypt", "chacha20-poly1305-ietf-encrypt"},
      {"decrypt", "chacha20-poly1305-ietf-decrypt"}}};
};

enum class XChaCha20Poly1305IetfPurpose : std::uint8_t { kEncrypt, kDecrypt };
template <>
struct AtomInfo<XChaCha20Poly1305IetfPurpose> {
  static constexpr std::string_view kAlgorithm = "xchacha20-poly1305-ietf";
  static constexpr std::string_view kKind = "aead";
  static constexpr std::array<Row, 2> kRows{{
      {"encrypt", "xchacha20-poly1305-ietf-encrypt"},
      {"decrypt", "xchacha20-poly1305-ietf-decrypt"}}};
};

enum class HmacSha512256Purpose : std::uint8_t { kMac, kVerify };
template <>
struct AtomInfo<HmacSha512256Purpose> {
  static constexpr std::string_view kAlgorithm = "hmac-sha512-256";
  static constexpr std::string_view kKind = "mac";
  static constexpr std::array<Row, 2> kRows{{
      {"mac", "hmac-sha512-256-mac"},
      {"isValidMac", "hmac-sha512-256-is-valid-mac"}}};
};

enum class XChaCha20Poly1305SecretStreamPurpose : std::uint8_t { kPush, kPull };
template <>
struct AtomInfo<XChaCha20Poly1305SecretStreamPurpose> {
  static constexpr std::string_view kAlgorithm = "xchacha20-poly1305-secretstream";
  static constexpr std::string_view kKind = "secretstream";
  static constexpr std::array<Row, 2> kRows{{
      {"push", "xchacha20-poly1305-secretstream-push"},
      {"pull", "xchacha20-poly1305-secretstream-pull"}}};
};

using AeadPurpose = std::variant<
    Aes256GcmPurpose,
    Aes256GcmSivPurpose,
    Aes128GcmPurpose,
    ChaCha20Poly1305Purpose,
    ChaCha20Poly1305IetfPurpose,
    XChaCha20Poly1305IetfPurpose>;
using MacPurpose = std::variant<
    HmacSha256Purpose,
    SivMacPurpose,
    Aes128CmacPurpose,
    Aes256CmacPurpose,
    HmacSha512256Purpose>;
using KdfPurpose = std::variant<HkdfSha256Purpose>;
using KeyAgreementPurpose = std::variant<
    X25519Purpose,
    X448Purpose,
    EcdhP256Purpose,
    EcdhUnknownPurpose,
    X25519Blake2bPurpose>;
using SignPurpose = std::variant<
    Ed25519PrivatePurpose,
    Ed25519PublicPurpose,
    MlDsa65PrivatePurpose,
    MlDsa65PublicPurpose,
    EcdsaP256Purpose,
    EcdsaP384Purpose,
    EcdsaP192Purpose,
    EcdsaP224Purpose,
    EcdsaP521Purpose,
    EcdsaSecp256k1Purpose,
    EcdsaUnknownPurpose,
    RsaPss1024Purpose,
    RsaPss2048Purpose,
    RsaPss3072Purpose,
    RsaPss4096Purpose,
    RsaPss8192Purpose,
    RsaPssOtherPurpose,
    RsaPkcs1v151024Purpose,
    RsaPkcs1v152048Purpose,
    RsaPkcs1v153072Purpose,
    RsaPkcs1v154096Purpose,
    RsaPkcs1v158192Purpose,
    RsaPkcs1v15OtherPurpose,
    RsaUnknownPurpose,
    MlDsa44PrivatePurpose,
    MlDsa44PublicPurpose,
    MlDsa87PrivatePurpose,
    MlDsa87PublicPurpose,
    Ed25519phPrivatePurpose,
    Ed25519phPublicPurpose>;
using CipherPurpose = std::variant<Aes128CtrPurpose>;
using KemPurpose = std::variant<RsaKemRawPurpose>;
using ScalarMultiplicationPurpose = std::variant<
    Edwards25519ScalarMultPurpose,
    Ristretto255ScalarMultPurpose>;
using BoxPurpose = std::variant<
    Curve25519XSalsa20Poly1305BoxPurpose,
    Curve25519XChaCha20Poly1305BoxPurpose>;
using SecretBoxPurpose = std::variant<
    XSalsa20Poly1305SecretBoxPurpose,
    XChaCha20Poly1305SecretBoxPurpose>;
using SecretStreamPurpose = std::variant<XChaCha20Poly1305SecretStreamPurpose>;
using AnyCryptoPurpose = std::variant<
    Aes256GcmPurpose,
    Aes256GcmSivPurpose,
    Aes128GcmPurpose,
    HmacSha256Purpose,
    SivMacPurpose,
    HkdfSha256Purpose,
    Ed25519PrivatePurpose,
    Ed25519PublicPurpose,
    MlDsa65PrivatePurpose,
    MlDsa65PublicPurpose,
    EcdsaP256Purpose,
    EcdsaP384Purpose,
    EcdsaP192Purpose,
    EcdsaP224Purpose,
    EcdsaP521Purpose,
    EcdsaSecp256k1Purpose,
    EcdsaUnknownPurpose,
    RsaPss1024Purpose,
    RsaPss2048Purpose,
    RsaPss3072Purpose,
    RsaPss4096Purpose,
    RsaPss8192Purpose,
    RsaPssOtherPurpose,
    RsaPkcs1v151024Purpose,
    RsaPkcs1v152048Purpose,
    RsaPkcs1v153072Purpose,
    RsaPkcs1v154096Purpose,
    RsaPkcs1v158192Purpose,
    RsaPkcs1v15OtherPurpose,
    RsaUnknownPurpose,
    MlDsa44PrivatePurpose,
    MlDsa44PublicPurpose,
    MlDsa87PrivatePurpose,
    MlDsa87PublicPurpose,
    X25519Purpose,
    X448Purpose,
    Aes128CmacPurpose,
    Aes256CmacPurpose,
    RsaKemRawPurpose,
    Aes128CtrPurpose,
    EcdhP256Purpose,
    EcdhUnknownPurpose,
    Ed25519phPrivatePurpose,
    Ed25519phPublicPurpose,
    Edwards25519ScalarMultPurpose,
    Ristretto255ScalarMultPurpose,
    X25519Blake2bPurpose,
    Curve25519XSalsa20Poly1305BoxPurpose,
    Curve25519XChaCha20Poly1305BoxPurpose,
    XSalsa20Poly1305SecretBoxPurpose,
    XChaCha20Poly1305SecretBoxPurpose,
    ChaCha20Poly1305Purpose,
    ChaCha20Poly1305IetfPurpose,
    XChaCha20Poly1305IetfPurpose,
    HmacSha512256Purpose,
    XChaCha20Poly1305SecretStreamPurpose>;

template <typename Atom, std::enable_if_t<std::is_enum_v<Atom>, int> = 0>
constexpr std::string_view kind(Atom) {
  return AtomInfo<Atom>::kKind;
}

template <typename Atom, std::enable_if_t<std::is_enum_v<Atom>, int> = 0>
constexpr std::string_view algorithm(Atom) {
  return AtomInfo<Atom>::kAlgorithm;
}

template <typename Atom, std::enable_if_t<std::is_enum_v<Atom>, int> = 0>
constexpr std::string_view operation(Atom p) {
  return AtomInfo<Atom>::kRows[static_cast<std::size_t>(p)].operation;
}

template <typename Atom, std::enable_if_t<std::is_enum_v<Atom>, int> = 0>
constexpr std::string_view label(Atom p) {
  return AtomInfo<Atom>::kRows[static_cast<std::size_t>(p)].label;
}

template <typename... Ts>
std::string_view kind(const std::variant<Ts...>& p) {
  return std::visit([](auto a) { return kind(a); }, p);
}

template <typename... Ts>
std::string_view algorithm(const std::variant<Ts...>& p) {
  return std::visit([](auto a) { return algorithm(a); }, p);
}

template <typename... Ts>
std::string_view operation(const std::variant<Ts...>& p) {
  return std::visit([](auto a) { return operation(a); }, p);
}

template <typename... Ts>
std::string_view label(const std::variant<Ts...>& p) {
  return std::visit([](auto a) { return label(a); }, p);
}

template <typename Atom>
bool find_label_in(std::string_view label, AnyCryptoPurpose& out) {
  const auto& rows = AtomInfo<Atom>::kRows;
  for (std::size_t i = 0; i < rows.size(); ++i) {
    if (rows[i].label == label) {
      out = static_cast<Atom>(i);
      return true;
    }
  }
  return false;
}

template <std::size_t... I>
bool find_purpose_label(
    std::string_view label, AnyCryptoPurpose& out, std::index_sequence<I...>) {
  return (find_label_in<std::variant_alternative_t<I, AnyCryptoPurpose>>(label, out) || ...);
}

inline std::optional<AnyCryptoPurpose> purpose_from_label(std::string_view label) {
  AnyCryptoPurpose out;
  if (!find_purpose_label(label, out, std::make_index_sequence<std::variant_size_v<AnyCryptoPurpose>>{})) {
    return std::nullopt;
  }
  return out;
}

}  // namespace quilt_attribution::crypto

#endif  // QUILT_ATTRIBUTION_CRYPTO_HPP_
