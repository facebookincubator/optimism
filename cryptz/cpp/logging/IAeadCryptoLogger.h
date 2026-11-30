// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <typeinfo>

namespace cryptz {

struct EncryptSuccessArgs {
  std::span<const std::uint8_t> header;
  std::string algo;
  std::size_t plaintextSize;
  std::size_t ciphertextSize;
  std::int64_t durationUsec;
  bool hasAad = false;
};

struct EncryptFailureArgs {
  // note: the header and algo are only populated when a current key is found to
  // encrypt with
  std::span<const std::uint8_t> header;
  std::string algo;
  std::size_t plaintextSize;
  const std::type_info* exceptionType;
  std::int64_t durationUsec;
  bool hasAad = false;
};

struct DecryptSuccessArgs {
  std::span<const std::uint8_t> header;
  std::string algo;
  std::size_t ciphertextSize;
  std::size_t plaintextSize;
  std::int64_t durationUsec;
  bool hasAad = false;
};

struct DecryptFailureArgs {
  // note: the header and algo are only populated when a key is found with a
  // matching header during decryption
  std::span<const std::uint8_t> header;
  std::string algo;
  std::size_t ciphertextSize;
  const std::type_info* exceptionType;
  std::int64_t durationUsec;
  bool hasAad = false;
};

class IAeadCryptoLogger {
 public:
  virtual ~IAeadCryptoLogger() = default;

  virtual void logEncryptSuccess(const EncryptSuccessArgs& args) noexcept = 0;

  virtual void logEncryptFailure(const EncryptFailureArgs& args) noexcept = 0;

  virtual void logDecryptSuccess(const DecryptSuccessArgs& args) noexcept = 0;

  virtual void logDecryptFailure(const DecryptFailureArgs& args) noexcept = 0;
};

} // namespace cryptz
