// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/kem/mlkem768/MlKem768Decaps.h"

#include "xsec_crypto/cryptz/cpp/memory/SecureBytes.h"
#include "xsec_crypto/cryptz/cpp/primitives/kem/mlkem768/MlKem768.h"

namespace cryptz::algos::kem::mlkem768 {

namespace {

constexpr std::size_t kPrivateKeyLen = 2400;
constexpr std::size_t kCiphertextSize = 1088;
constexpr std::size_t kSharedSecretSize = 32;

class MlKem768DecapsImpl final : public KemDecaps {
 public:
  MlKem768DecapsImpl(
      memory::SecureBytes privateKey,
      std::unique_ptr<primitives::kem::Kem> primitive)
      : privateKey_(std::move(privateKey)), primitive_(std::move(primitive)) {}

  [[nodiscard]] bool decapsulate(
      std::span<const std::uint8_t> ct,
      std::span<std::uint8_t> ss) const noexcept override {
    return primitive_->decapsulate(privateKey_, ct, ss);
  }

  [[nodiscard]] std::size_t ciphertextSize() const noexcept override {
    return kCiphertextSize;
  }

  [[nodiscard]] std::size_t sharedSecretSize() const noexcept override {
    return kSharedSecretSize;
  }

 private:
  memory::SecureBytes privateKey_;
  std::unique_ptr<primitives::kem::Kem> primitive_;
};

} // namespace

auto makeDecaps(std::span<const std::uint8_t> privateKey) noexcept
    -> std::unique_ptr<KemDecaps> {
  if (privateKey.size() != kPrivateKeyLen) {
    return nullptr;
  }

  auto primitive = primitives::kem::mlkem768::make();
  if (!primitive) {
    return nullptr;
  }

  return std::make_unique<MlKem768DecapsImpl>(
      memory::SecureBytes(privateKey.begin(), privateKey.end()),
      std::move(primitive));
}

} // namespace cryptz::algos::kem::mlkem768
