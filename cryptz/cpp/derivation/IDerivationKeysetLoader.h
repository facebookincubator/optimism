// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <memory>
#include <string_view>

#include "xsec_crypto/cryptz/cpp/structs/Keyset.h"

namespace cryptz {

/**
 * @brief Pure virtual interface for loading derivation keysets.
 *
 * Implementations map a keyset identifier (e.g. a crypto project name) to a
 * KDF keyset. This is the pluggable loader that allows callers to bring their
 * own KMS.
 */
class IDerivationKeysetLoader {
 public:
  virtual ~IDerivationKeysetLoader() = default;

  virtual std::unique_ptr<Keyset> load(std::string_view identifier) = 0;
};

} // namespace cryptz
