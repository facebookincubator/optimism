# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_algos_kdf_expander_kdf_expander
  HEADERS
    KdfExpander.h
)

cryptz_add_library(cryptz_algos_kdf_expander_hkdf_sha256
  SRCS
    HkdfSha256.cpp
  HEADERS
    HkdfSha256.h
  DEPS
    cryptz_algos_mac_hmac-sha256_hmac_sha256
    cryptz_memory_crypto_box
    cryptz_memory_secure_bytes
  EXPORTED_DEPS
    cryptz_algos_kdf_expander_kdf_expander
)

cryptz_add_test(cryptz_algos_kdf_expander_hkdf_sha256_test
  SRCS
    HkdfSha256Test.cpp
  DEPS
    cryptz_algos_kdf_expander_hkdf_sha256
)
