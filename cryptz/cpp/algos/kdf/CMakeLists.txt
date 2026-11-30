# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_algos_kdf
  HEADERS
    Kdf.h
  EXPORTED_DEPS
    cryptz_algos_aead
    cryptz_algos_mac
)

cryptz_add_library(cryptz_algos_kdf_kdf_algo
  HEADERS
    KdfAlgo.h
  EXPORTED_DEPS
    cryptz_algos_aead_aead_algo
    cryptz_algos_mac_mac_algo
    cryptz_derivation_derivation_constants
)

cryptz_add_library(cryptz_algos_kdf_kdf_impl
  SRCS
    KdfImpl.cpp
  HEADERS
    KdfImpl.h
  DEPS
    cryptz_algos_kdf_kdf_algo
    cryptz_algos_aead_aes256gcm
    cryptz_algos_kdf_expander_hkdf_sha256
    cryptz_algos_kdf_expander_kdf_expander
    cryptz_algos_mac_hmac-sha256_hmac_sha256
    cryptz_memory_secure_bytes
  EXPORTED_DEPS
    cryptz_algos_kdf
    cryptz_algos_aead_aead_algo
    cryptz_algos_mac_mac_algo
)

cryptz_add_test(cryptz_algos_kdf_kdf_impl_test
  SRCS
    KdfImplTests.cpp
  DEPS
    cryptz_algos_kdf_kdf_impl
)

add_subdirectory(expander)
