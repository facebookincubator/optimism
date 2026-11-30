# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_primitives_hpke_hpke-xwing-sha256-aes128gcm_hpke_xwing_sha256_aes128gcm
  SRCS
    HpkeXWingSha256Aes128Gcm.cpp
  HEADERS
    HpkeXWingSha256Aes128Gcm.h
  DEPS
    cryptz_algos_aead_aes128gcm
    cryptz_algos_kdf_expander_hkdf_sha256
    cryptz_algos_mac_hmac-sha256_hmac_sha256
    cryptz_memory_secure_bytes
  EXPORTED_DEPS
    cryptz_primitives_hpke
)

if(CRYPTZ_ENABLE_PQC)
  target_link_libraries(cryptz_primitives_hpke_hpke-xwing-sha256-aes128gcm_hpke_xwing_sha256_aes128gcm PRIVATE
    cryptz_primitives_kem_xwing
  )
endif()

cryptz_add_test(cryptz_primitives_hpke_hpke-xwing-sha256-aes128gcm_hpke_xwing_sha256_aes128gcm_test
  SRCS
    HpkeXWingSha256Aes128GcmTest.cpp
  DEPS
    cryptz_primitives_hpke_hpke-xwing-sha256-aes128gcm_hpke_xwing_sha256_aes128gcm
)

if(CRYPTZ_ENABLE_PQC)
  target_link_libraries(cryptz_primitives_hpke_hpke-xwing-sha256-aes128gcm_hpke_xwing_sha256_aes128gcm_test PRIVATE
    cryptz_primitives_kem_xwing
  )
endif()
