// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <openssl/ec.h>
#include "meta_crypto/osslpp/smartpointers/SmartPtr.h"

namespace meta_crypto::osslpp::smartpointers {
template <>
struct SmartImpl<EC_GROUP> {
  static EC_GROUP* construct() {
    return nullptr;
  }
  static void deconstruct(EC_GROUP* ptr) {
    EC_GROUP_free(ptr);
  }
};
} // namespace meta_crypto::osslpp::smartpointers
