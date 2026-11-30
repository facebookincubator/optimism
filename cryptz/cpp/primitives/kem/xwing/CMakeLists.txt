# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_primitives_kem_xwing
  SRCS
    XWing.cpp
  HEADERS
    XWing.h
  DEPS
    OQS::oqs
    cryptz_memory_crypto_box
    cryptz_primitives_ecdh_x25519
  EXPORTED_DEPS
    cryptz_primitives_kem
)

if(CRYPTZ_ENABLE_PQC)
  target_link_libraries(cryptz_primitives_kem_xwing PRIVATE
    cryptz_primitives_kem_mlkem768
  )
endif()

cryptz_add_test(cryptz_primitives_kem_xwing_xwing_test
  SRCS
    XWingTest.cpp
  DEPS
    OQS::oqs
    cryptz_primitives_kem_xwing
)
