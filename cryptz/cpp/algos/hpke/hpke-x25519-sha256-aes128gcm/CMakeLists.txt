# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_seal_x25519_sha256_aes128gcm
  SRCS
    HpkeSealX25519Sha256Aes128Gcm.cpp
  HEADERS
    HpkeSealX25519Sha256Aes128Gcm.h
  DEPS
    cryptz_primitives_hpke_hpke-x25519-sha256-aes128gcm_hpke_x25519_sha256_aes128gcm
  EXPORTED_DEPS
    cryptz_algos_hpke_hpke_seal
)

cryptz_add_library(cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_open_x25519_sha256_aes128gcm
  SRCS
    HpkeOpenX25519Sha256Aes128Gcm.cpp
  HEADERS
    HpkeOpenX25519Sha256Aes128Gcm.h
  DEPS
    cryptz_memory_secure_bytes
    cryptz_primitives_hpke_hpke-x25519-sha256-aes128gcm_hpke_x25519_sha256_aes128gcm
  EXPORTED_DEPS
    cryptz_algos_hpke_hpke_open
)

cryptz_add_test(cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_x25519_sha256_aes128gcm_seal_open_test
  SRCS
    HpkeX25519Sha256Aes128GcmSealOpenTest.cpp
  DEPS
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_open_x25519_sha256_aes128gcm
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_seal_x25519_sha256_aes128gcm
    cryptz_utils_x25519_test_helpers
)
