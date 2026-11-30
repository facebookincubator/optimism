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
struct SmartImpl<EVP_CIPHER_CTX> {
  static EVP_CIPHER_CTX* construct() {
    return EVP_CIPHER_CTX_new();
  }
  static void deconstruct(EVP_CIPHER_CTX* ptr) {
    EVP_CIPHER_CTX_free(ptr);
  }
};
} // namespace meta_crypto::osslpp::smartpointers
