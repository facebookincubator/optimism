# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_primitives_ecdh_p256
  SRCS
    P256.cpp
  HEADERS
    P256.h
  EXPORTED_DEPS
    cryptz_primitives_ecdh
    OpenSSL::Crypto
)

cryptz_add_test(cryptz_primitives_ecdh_p256_p256_test
  SRCS
    P256Test.cpp
  DEPS
    cryptz_primitives_ecdh_p256
)
