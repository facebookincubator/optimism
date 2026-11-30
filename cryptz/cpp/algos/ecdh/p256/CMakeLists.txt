# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_algos_ecdh_p256_ecdh_p256
  SRCS
    EcdhP256.cpp
  HEADERS
    EcdhP256.h
  DEPS
    cryptz_memory_secure_bytes
    cryptz_primitives_ecdh_p256
  EXPORTED_DEPS
    cryptz_algos_ecdh
)

cryptz_add_test(cryptz_algos_ecdh_p256_ecdh_p256_test
  SRCS
    EcdhP256Test.cpp
  DEPS
    cryptz_algos_ecdh_p256_ecdh_p256
    cryptz_primitives_ecdh_p256
)
