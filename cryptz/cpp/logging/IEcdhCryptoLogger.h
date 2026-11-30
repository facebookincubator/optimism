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

struct EcdhSuccessArgs {
  std::span<const std::uint8_t> selfKeyPrefix;
  std::string algo;
  std::size_t peerPublicKeySize;
  std::size_t sharedSecretSize;
  std::int64_t durationUsec;
};

struct EcdhFailureArgs {
  // note: the algo is only populated when the requested key is found
  std::span<const std::uint8_t> selfKeyPrefix;
  std::string algo;
  std::size_t peerPublicKeySize;
  const std::type_info* exceptionType;
  std::int64_t durationUsec;
};

class IEcdhCryptoLogger {
 public:
  virtual ~IEcdhCryptoLogger() = default;

  virtual void logComputeSharedSecretSuccess(
      const EcdhSuccessArgs& args) noexcept = 0;

  virtual void logComputeSharedSecretFailure(
      const EcdhFailureArgs& args) noexcept = 0;
};

} // namespace cryptz
