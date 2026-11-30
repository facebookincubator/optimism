// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <utility>
#include <variant>

#include "xsec_crypto/cryptz/cpp/common/CryptoError.h"

namespace cryptz {
namespace internal {

template <class E>
class Unexpected {
 public:
  explicit Unexpected(E error) : error_(std::move(error)) {}

  const E& error() const& noexcept {
    return error_;
  }

  E& error() & noexcept {
    return error_;
  }

  E&& error() && noexcept {
    return std::move(error_);
  }

 private:
  E error_;
};

// Holds either a value of type T or an error of type E, never both. Its API
// resembles std::expected so it can be replaced once C++23 is the default.
template <class T, class E>
class Expected {
 public:
  using value_type = T;
  using error_type = E;

  Expected() : data_(T{}), hasValue_(true) {}

  explicit Expected(const T& value) : data_(value), hasValue_(true) {}

  explicit Expected(T&& value) : data_(std::move(value)), hasValue_(true) {}

  // NOLINTNEXTLINE(google-explicit-constructor)
  Expected(const Unexpected<E>& unexpected)
      : data_(unexpected.error()), hasValue_(false) {}

  // NOLINTNEXTLINE(google-explicit-constructor)
  Expected(Unexpected<E>&& unexpected)
      : data_(std::move(unexpected).error()), hasValue_(false) {}

  Expected(const Expected&) = default;
  Expected(Expected&&) = default;
  Expected& operator=(const Expected&) = default;
  Expected& operator=(Expected&&) = default;

  bool hasValue() const noexcept {
    return hasValue_;
  }

  explicit operator bool() const noexcept {
    return hasValue_;
  }

  T& value() & {
    return std::get<T>(data_);
  }

  const T& value() const& {
    return std::get<T>(data_);
  }

  T&& value() && {
    return std::get<T>(std::move(data_));
  }

  T* operator->() {
    return &std::get<T>(data_);
  }

  const T* operator->() const {
    return &std::get<T>(data_);
  }

  T& operator*() & {
    return std::get<T>(data_);
  }

  const T& operator*() const& {
    return std::get<T>(data_);
  }

  T&& operator*() && {
    return std::get<T>(std::move(data_));
  }

  E& error() & {
    return std::get<E>(data_);
  }

  const E& error() const& {
    return std::get<E>(data_);
  }

  E&& error() && {
    return std::get<E>(std::move(data_));
  }

 private:
  std::variant<T, E> data_;
  bool hasValue_;
};

template <typename T>
struct ExpectedType {
  using type = Expected<T, CryptoError>;
  ExpectedType() = delete;
};

template <>
struct ExpectedType<void> {
  using type = Expected<std::monostate, CryptoError>;
  ExpectedType() = delete;
};

} // namespace internal

template <typename Value>
using Expected = typename internal::ExpectedType<Value>::type;
using Unexpected = internal::Unexpected<CryptoError>;

} // namespace cryptz
