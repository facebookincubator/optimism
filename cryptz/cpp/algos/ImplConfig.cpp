// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "xsec_crypto/cryptz/cpp/algos/ImplConfig.h"

#include <mutex>

namespace cryptz::algos {

namespace {
LinuxX86ImplTier globalMaxImplTier{LinuxX86ImplTier::kSkylakex};
std::once_flag maxImplTierFlag;
} // namespace

// This MUST be called before pre main() so that this is set before any reads
void setMaxImplTier(LinuxX86ImplTier tier) {
  std::call_once(maxImplTierFlag, [tier] { globalMaxImplTier = tier; });
}

LinuxX86ImplTier maxImplTier() noexcept {
  return globalMaxImplTier;
}

} // namespace cryptz::algos
