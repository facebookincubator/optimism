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

struct SealSuccessArgs {
  std::span<const std::uint8_t> header;
  std::string algo;
  std::size_t plaintextSize;
  std::size_t ciphertextSize;
  std::int64_t durationUsec;
};

struct SealFailureArgs {
  // note: the header and algo are only populated when a current key is found to
  // seal with
  std::span<const std::uint8_t> header;
  std::string algo;
  std::size_t plaintextSize;
  const std::type_info* exceptionType;
  std::int64_t durationUsec;
};

class IHpkeSealCryptoLogger {
 public:
  virtual ~IHpkeSealCryptoLogger() = default;

  virtual void logSealSuccess(const SealSuccessArgs& args) noexcept = 0;
  virtual void logSealFailure(const SealFailureArgs& args) noexcept = 0;
};

} // namespace cryptz
