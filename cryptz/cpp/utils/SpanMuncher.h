// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <span>
#include <string_view>

#include "xsec_crypto/cryptz/cpp/common/CryptoException.h"

namespace cryptz::util {
class SpanMuncher {
 public:
  explicit SpanMuncher(std::span<uint8_t> data) : data_(data) {}

  // Returns a span of the first len bytes, leaving the remaining bytes in the
  // muncher.
  std::span<uint8_t> stripPrefix(size_t len) {
    if (len > data_.size()) {
      throw CryptoInvalidInputException("not enough bytes remaining");
    }
    std::span<uint8_t> result = data_.subspan(0, len);
    data_ = data_.subspan(len);
    return result;
  }

  // Returns a span of the last len bytes, leaving the remaining bytes in the
  // muncher.
  std::span<uint8_t> stripSuffix(size_t len) {
    if (len > data_.size()) {
      throw CryptoInvalidInputException("not enough bytes remaining");
    }
    std::span<uint8_t> result = data_.subspan(data_.size() - len);
    data_ = data_.subspan(0, data_.size() - len);
    return result;
  }

  void writeByte(uint8_t value) {
    std::span<uint8_t> buffer = stripPrefix(sizeof(value));
    buffer[0] = value;
  }

  void writeBytes(std::span<const uint8_t> s) {
    std::span<uint8_t> buffer = stripPrefix(s.size());
    std::copy(s.begin(), s.end(), buffer.begin());
  }

  operator std::span<uint8_t>() const {
    return data_;
  }

  uint8_t* data() const {
    return data_.data();
  }

  size_t size() const {
    return data_.size();
  }

 private:
  std::span<uint8_t> data_;
};

class ConstSpanMuncher {
 public:
  explicit ConstSpanMuncher(std::span<const uint8_t> data) : data_(data) {}

  explicit ConstSpanMuncher(std::string_view data)
      : data_(
            std::span(
                reinterpret_cast<const uint8_t*>(data.data()),
                data.size())) {}

  // Returns a span of the first len bytes, leaving the remaining bytes in the
  // muncher.
  std::span<const uint8_t> stripPrefix(size_t len) {
    if (len > data_.size()) {
      throw CryptoInvalidInputException("not enough bytes remaining");
    }
    std::span<const uint8_t> result = data_.subspan(0, len);
    data_ = data_.subspan(len);
    return result;
  }

  // Returns a span of the last len bytes, leaving the remaining bytes in the
  // muncher.
  std::span<const uint8_t> stripSuffix(size_t len) {
    if (len > data_.size()) {
      throw CryptoInvalidInputException("not enough bytes remaining");
    }
    std::span<const uint8_t> result = data_.subspan(data_.size() - len);
    data_ = data_.subspan(0, data_.size() - len);
    return result;
  }

  uint32_t readLeU32() {
    std::span<const uint8_t> buffer = stripPrefix(sizeof(uint32_t));
    return (static_cast<uint32_t>(buffer[0]) << 0) |
        (static_cast<uint32_t>(buffer[1]) << 8) |
        (static_cast<uint32_t>(buffer[2]) << 16) |
        (static_cast<uint32_t>(buffer[3]) << 24);
  }

  operator std::span<const uint8_t>() const {
    return data_;
  }

  const uint8_t* data() const {
    return data_.data();
  }

  size_t size() const {
    return data_.size();
  }

 private:
  std::span<const uint8_t> data_;
};
} // namespace cryptz::util
