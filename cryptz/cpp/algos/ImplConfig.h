// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

namespace cryptz::algos {

enum class LinuxX86ImplTier {
  kBroadwell = 0,
  kSkylakex = 1,
};

void setMaxImplTier(LinuxX86ImplTier tier);

LinuxX86ImplTier maxImplTier() noexcept;

} // namespace cryptz::algos
