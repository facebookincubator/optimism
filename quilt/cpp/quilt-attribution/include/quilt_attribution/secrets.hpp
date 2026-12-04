// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#ifndef QUILT_ATTRIBUTION_SECRETS_HPP_
#define QUILT_ATTRIBUTION_SECRETS_HPP_

#include <cstddef>
#include <cstdint>
#include <ostream>
#include <utility>
#include <vector>

namespace quilt_attribution {

class SecretBytes {
 public:
  SecretBytes() = default;

  explicit SecretBytes(std::vector<std::uint8_t> bytes) : bytes_(std::move(bytes)) {}

  static SecretBytes from_slice(const std::uint8_t* data, std::size_t size) {
    return SecretBytes(std::vector<std::uint8_t>(data, data + size));
  }

  static SecretBytes from_slice_zeroizing(std::uint8_t* data, std::size_t size) {
    SecretBytes secret = from_slice(data, size);
    secure_zero(data, size);
    return secret;
  }

  SecretBytes(const SecretBytes&) = delete;
  SecretBytes& operator=(const SecretBytes&) = delete;

  SecretBytes(SecretBytes&& other) noexcept : bytes_(std::move(other.bytes_)) {
    other.bytes_.clear();
  }

  SecretBytes& operator=(SecretBytes&& other) noexcept {
    if (this != &other) {
      wipe();
      bytes_ = std::move(other.bytes_);
      other.bytes_.clear();
    }
    return *this;
  }

  ~SecretBytes() { wipe(); }

  const std::uint8_t* data() const { return bytes_.data(); }
  std::size_t size() const { return bytes_.size(); }
  bool empty() const { return bytes_.empty(); }

  friend std::ostream& operator<<(std::ostream& os, const SecretBytes& secret) {
    return os << "SecretBytes { len: " << secret.size() << " }";
  }

 private:
  void wipe() {
    secure_zero(bytes_.data(), bytes_.size());
    bytes_.clear();
  }

  static void secure_zero(std::uint8_t* data, std::size_t size) {
    volatile std::uint8_t* p = data;
    for (std::size_t i = 0; i < size; ++i) {
      p[i] = 0;
    }
  }

  std::vector<std::uint8_t> bytes_;
};

}  // namespace quilt_attribution

#endif  // QUILT_ATTRIBUTION_SECRETS_HPP_
