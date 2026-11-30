# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


# The pinned Haberdashery submodule does not provide X25519. Use the stub,
# whose make() returns nullptr, until a backend is available.
cryptz_add_library(cryptz_primitives_ecdh_x25519
  SRCS
    X25519Stub.cpp
  HEADERS
    X25519.h
  EXPORTED_DEPS
    cryptz_primitives_ecdh
    OpenSSL::Crypto
)

cryptz_add_test(cryptz_primitives_ecdh_x25519_x25519_test
  SRCS
    X25519Test.cpp
  DEPS
    cryptz_primitives_ecdh_x25519
)
