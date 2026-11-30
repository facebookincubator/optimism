// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/BnCtx.h"

#include <openssl/bn.h>

namespace meta_crypto::osslpp {

BnCtx BnCtx::secureNew() noexcept {
  return BnCtx(BN_CTX_secure_new());
}

void BnCtx::start() noexcept {
  BN_CTX_start(ctx_.get());
}

BIGNUM* BnCtx::getBignum() noexcept {
  return BN_CTX_get(ctx_.get());
}

void BnCtx::end() noexcept {
  BN_CTX_end(ctx_.get());
}

} // namespace meta_crypto::osslpp
