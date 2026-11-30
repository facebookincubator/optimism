// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/memory/SecureAllocatorFactory.h"

#include "xsec_crypto/cryptz/cpp/memory/MallocSecureAllocator.h"
#include "xsec_crypto/cryptz/cpp/memory/MlockSecureAllocator.h"

namespace cryptz::memory {

ISecureAllocator& getSecureAllocator() {
  static auto* instance = new MlockSecureAllocator();
  return *instance;
}

ISecureAllocator& getZeroingAllocator() {
  static auto* instance = new MallocSecureAllocator();
  return *instance;
}

} // namespace cryptz::memory
