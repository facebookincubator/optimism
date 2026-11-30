# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_primitives_hpke_hpke-x25519-sha256-aes128gcm_hpke_x25519_sha256_aes128gcm
  SRCS
    HpkeX25519Sha256Aes128Gcm.cpp
  HEADERS
    HpkeX25519Sha256Aes128Gcm.h
  DEPS
    cryptz_algos_aead_aes128gcm
    cryptz_algos_kdf_expander_hkdf_sha256
    cryptz_algos_mac_hmac-sha256_hmac_sha256
    cryptz_memory_secure_bytes
    cryptz_primitives_ecdh_x25519
  EXPORTED_DEPS
    cryptz_primitives_hpke
)

cryptz_add_test(cryptz_primitives_hpke_hpke-x25519-sha256-aes128gcm_hpke_x25519_sha256_aes128gcm_test
  SRCS
    HpkeX25519Sha256Aes128GcmTest.cpp
  DEPS
    cryptz_primitives_hpke_hpke-x25519-sha256-aes128gcm_hpke_x25519_sha256_aes128gcm
    cryptz_utils_x25519_test_helpers
)
