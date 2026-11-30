# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_algos_hpke_hpke-xwing-sha256-aes128gcm_hpke_seal_xwing_sha256_aes128gcm
  SRCS
    HpkeSealXWingSha256Aes128Gcm.cpp
  HEADERS
    HpkeSealXWingSha256Aes128Gcm.h
  EXPORTED_DEPS
    cryptz_algos_hpke_hpke_seal
)

if(CRYPTZ_ENABLE_PQC)
  target_link_libraries(cryptz_algos_hpke_hpke-xwing-sha256-aes128gcm_hpke_seal_xwing_sha256_aes128gcm PRIVATE
    cryptz_primitives_hpke_hpke-xwing-sha256-aes128gcm_hpke_xwing_sha256_aes128gcm
    cryptz_primitives_kem_xwing
  )
endif()

cryptz_add_library(cryptz_algos_hpke_hpke-xwing-sha256-aes128gcm_hpke_open_xwing_sha256_aes128gcm
  SRCS
    HpkeOpenXWingSha256Aes128Gcm.cpp
  HEADERS
    HpkeOpenXWingSha256Aes128Gcm.h
  DEPS
    cryptz_memory_secure_bytes
  EXPORTED_DEPS
    cryptz_algos_hpke_hpke_open
)

if(CRYPTZ_ENABLE_PQC)
  target_link_libraries(cryptz_algos_hpke_hpke-xwing-sha256-aes128gcm_hpke_open_xwing_sha256_aes128gcm PRIVATE
    cryptz_primitives_hpke_hpke-xwing-sha256-aes128gcm_hpke_xwing_sha256_aes128gcm
    cryptz_primitives_kem_xwing
  )
endif()

cryptz_add_test(cryptz_algos_hpke_hpke-xwing-sha256-aes128gcm_hpke_xwing_sha256_aes128gcm_seal_open_test
  SRCS
    HpkeXWingSha256Aes128GcmSealOpenTest.cpp
  DEPS
    cryptz_algos_hpke_hpke-xwing-sha256-aes128gcm_hpke_open_xwing_sha256_aes128gcm
    cryptz_algos_hpke_hpke-xwing-sha256-aes128gcm_hpke_seal_xwing_sha256_aes128gcm
)

if(CRYPTZ_ENABLE_PQC)
  target_link_libraries(cryptz_algos_hpke_hpke-xwing-sha256-aes128gcm_hpke_xwing_sha256_aes128gcm_seal_open_test PRIVATE
    cryptz_primitives_kem_xwing
  )
endif()
