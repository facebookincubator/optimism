# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_utils_cast
  HEADERS
    Cast.h
)

cryptz_add_library(cryptz_utils_random
  SRCS
    Random.cpp
  HEADERS
    Random.h
  DEPS
    cryptz_common_crypto_exception
  EXPORTED_DEPS
    OpenSSL::Crypto
)

cryptz_add_library(cryptz_utils_span_muncher
  HEADERS
    SpanMuncher.h
  EXPORTED_DEPS
    cryptz_common_crypto_exception
)

cryptz_add_library(cryptz_utils_x25519_test_helpers
  HEADERS
    X25519TestHelpers.h
  EXPORTED_DEPS
    cryptz_primitives_ecdh_x25519
)

cryptz_add_test(cryptz_utils_cast_test
  SRCS
    CastTest.cpp
  DEPS
    cryptz_utils_cast
)

cryptz_add_test(cryptz_utils_span_muncher_test
  SRCS
    SpanMuncherTest.cpp
  DEPS
    cryptz_utils_span_muncher
    cryptz_common_crypto_exception
)
