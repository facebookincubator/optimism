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

struct MacSuccessArgs {
  std::span<const std::uint8_t> header;
  std::string algo;
  std::size_t messageSize;
  std::size_t macSize;
  std::int64_t durationUsec;
};

struct MacFailureArgs {
  // note: the header and algo are only populated when a current key is found to
  // mac with
  std::span<const std::uint8_t> header;
  std::string algo;
  std::size_t messageSize;
  const std::type_info* exceptionType;
  std::int64_t durationUsec;
};

struct IsValidMacSuccessArgs {
  std::span<const std::uint8_t> header;
  std::string algo;
  std::size_t messageSize;
  bool isValid;
  std::int64_t durationUsec;
};

struct IsValidMacFailureArgs {
  std::span<const std::uint8_t> header;
  std::string algo;
  std::size_t messageSize;
  const std::type_info* exceptionType;
  std::int64_t durationUsec;
};

class IMacCryptoLogger {
 public:
  virtual ~IMacCryptoLogger() = default;

  virtual void logMacSuccess(const MacSuccessArgs& args) noexcept = 0;

  virtual void logMacFailure(const MacFailureArgs& args) noexcept = 0;

  virtual void logIsValidMacSuccess(
      const IsValidMacSuccessArgs& args) noexcept = 0;

  virtual void logIsValidMacFailure(
      const IsValidMacFailureArgs& args) noexcept = 0;
};

} // namespace cryptz
