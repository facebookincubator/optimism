// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once
#include <memory>

namespace meta_crypto::osslpp::smartpointers {
template <typename T>
struct SmartImpl {};
struct Smart {
  template <typename T>
  void operator()(T* ptr) {
    SmartImpl<T>::deconstruct(ptr);
  }
};
} // namespace meta_crypto::osslpp::smartpointers

namespace meta_crypto::osslpp {
template <typename T>
using UniquePtr = std::unique_ptr<T, smartpointers::Smart>;

template <typename T, class... Args>
UniquePtr<T> MakeUnique(Args... args) {
  return UniquePtr<T>(smartpointers::SmartImpl<T>::construct(args...));
}
} // namespace meta_crypto::osslpp
