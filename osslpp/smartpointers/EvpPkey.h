// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <openssl/evp.h>
#include "meta_crypto/osslpp/smartpointers/SmartPtr.h"

namespace meta_crypto::osslpp::smartpointers {
template <>
struct SmartImpl<EVP_PKEY> {
  static EVP_PKEY* construct() {
    return EVP_PKEY_new();
  }
  static void deconstruct(EVP_PKEY* ptr) {
    EVP_PKEY_free(ptr);
  }
};
} // namespace meta_crypto::osslpp::smartpointers
