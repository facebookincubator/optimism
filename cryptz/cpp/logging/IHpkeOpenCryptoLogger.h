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

struct OpenSuccessArgs {
  std::span<const std::uint8_t> header;
  std::string algo;
  std::size_t ciphertextSize;
  std::size_t plaintextSize;
  std::int64_t durationUsec;
};

struct OpenFailureArgs {
  // note: the header and algo are only populated when a key is found with a
  // matching header during open
  std::span<const std::uint8_t> header;
  std::string algo;
  std::size_t ciphertextSize;
  const std::type_info* exceptionType;
  std::int64_t durationUsec;
};

class IHpkeOpenCryptoLogger {
 public:
  virtual ~IHpkeOpenCryptoLogger() = default;

  virtual void logOpenSuccess(const OpenSuccessArgs& args) noexcept = 0;
  virtual void logOpenFailure(const OpenFailureArgs& args) noexcept = 0;
};

} // namespace cryptz
