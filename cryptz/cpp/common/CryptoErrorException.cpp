// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/common/CryptoErrorException.h"

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"

namespace cryptz {
namespace {

// Single source of truth for the CryptoError -> exception mapping. Calls
// `visitor` with the exception type (as an explicit template argument) and the
// matching message for `error`. Both throwOnError and exceptionTypeForError are
// thin wrappers over this, so the thrown type and the logged type cannot drift.
template <typename Visitor>
decltype(auto) visitException(CryptoError error, Visitor&& visitor) {
  switch (error) {
    case CryptoError::NoCurrentKey:
      return visitor.template operator()<CryptoMissingKeyException>(
          "no current key available for encryption");
    case CryptoError::EncryptionFailed:
      return visitor.template operator()<CryptoException>("encryption failed");
    case CryptoError::MissingKey:
      return visitor.template operator()<CryptoMissingKeyException>(
          "no matching key found");
    case CryptoError::DecryptionFailed:
      return visitor.template operator()<CryptoException>("decryption failed");
  }
  __builtin_unreachable();
}

} // namespace

const std::type_info& exceptionTypeForError(CryptoError error) noexcept {
  return visitException(
      error, []<typename Exception>(const char*) -> const std::type_info& {
        return typeid(Exception);
      });
}

void throwOnError(CryptoError error) {
  visitException(error, []<typename Exception>(const char* message) {
    throw Exception(message);
  });
}

} // namespace cryptz
