# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


# The pinned Haberdashery submodule does not provide the HMAC-SHA256 backend.
# Build the fallback source on every architecture; without a software binding,
# make() returns nullptr.
cryptz_add_library(cryptz_algos_mac_hmac-sha256_hmac_sha256
  SRCS
    Default.cpp
  HEADERS
    HmacSha256.h
  DEPS
    cryptz_memory_secure_box
    haberdashery_hmacsha256_software
    cryptz_memory_secure_box
    haberdashery_hmacsha256_software
  EXPORTED_DEPS
    cryptz_algos_mac
)

cryptz_add_test(cryptz_algos_mac_hmac-sha256_hmac_sha256_test
  SRCS
    HmacSha256Test.cpp
  DEPS
    cryptz_algos_mac_hmac-sha256_hmac_sha256
)
