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

using AeadPurpose = std::variant<Aes256GcmPurpose, Aes256GcmSivPurpose, Aes128GcmPurpose>;
using MacPurpose = std::variant<HmacSha256Purpose, SivMacPurpose>;
using KdfPurpose = std::variant<HkdfSha256Purpose>;
using SignPurpose = std::variant<Ed25519PrivatePurpose, Ed25519PublicPurpose,
                                 MlDsa65PrivatePurpose, MlDsa65PublicPurpose, EcdsaP256Purpose,
                                 EcdsaP384Purpose, EcdsaP192Purpose, EcdsaP224Purpose,
                                 EcdsaP521Purpose, EcdsaSecp256k1Purpose, EcdsaUnknownPurpose>;
using AnyCryptoPurpose =
    std::variant<Aes256GcmPurpose, Aes256GcmSivPurpose, Aes128GcmPurpose, HmacSha256Purpose,
                 SivMacPurpose, HkdfSha256Purpose, Ed25519PrivatePurpose, Ed25519PublicPurpose,
                 MlDsa65PrivatePurpose, MlDsa65PublicPurpose, EcdsaP256Purpose,
                 EcdsaP384Purpose, EcdsaP192Purpose, EcdsaP224Purpose,
                                 EcdsaP521Purpose, EcdsaSecp256k1Purpose, EcdsaUnknownPurpose>;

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

inline std::optional<AnyCryptoPurpose> purpose_from_label(std::string_view label) {
  AnyCryptoPurpose out;
  const bool found = find_label_in<Aes256GcmPurpose>(label, out) ||
                     find_label_in<Aes256GcmSivPurpose>(label, out) ||
                     find_label_in<Aes128GcmPurpose>(label, out) ||
                     find_label_in<HmacSha256Purpose>(label, out) ||
                     find_label_in<SivMacPurpose>(label, out) ||
                     find_label_in<HkdfSha256Purpose>(label, out) ||
                     find_label_in<Ed25519PrivatePurpose>(label, out) ||
                     find_label_in<Ed25519PublicPurpose>(label, out) ||
                     find_label_in<MlDsa65PrivatePurpose>(label, out) ||
                     find_label_in<MlDsa65PublicPurpose>(label, out) ||
                     find_label_in<EcdsaP256Purpose>(label, out) ||
                     find_label_in<EcdsaP384Purpose>(label, out) ||
                     find_label_in<EcdsaP192Purpose>(label, out) ||
                     find_label_in<EcdsaP224Purpose>(label, out) ||
                     find_label_in<EcdsaP521Purpose>(label, out) ||
                     find_label_in<EcdsaSecp256k1Purpose>(label, out) ||
                     find_label_in<EcdsaUnknownPurpose>(label, out);
  if (!found) {
    return std::nullopt;
  }
  return out;
}

}  // namespace quilt_attribution::crypto

#endif  // QUILT_ATTRIBUTION_CRYPTO_HPP_
