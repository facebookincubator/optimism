# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_algos_kem_mlkem768_mlkem768_encaps
  SRCS
    MlKem768Encaps.cpp
  HEADERS
    MlKem768Encaps.h
  EXPORTED_DEPS
    cryptz_algos_kem_kem_encaps
)

if(CRYPTZ_ENABLE_PQC)
  target_link_libraries(cryptz_algos_kem_mlkem768_mlkem768_encaps PRIVATE
    cryptz_primitives_kem_mlkem768
  )
endif()

cryptz_add_library(cryptz_algos_kem_mlkem768_mlkem768_decaps
  SRCS
    MlKem768Decaps.cpp
  HEADERS
    MlKem768Decaps.h
  DEPS
    cryptz_memory_secure_bytes
  EXPORTED_DEPS
    cryptz_algos_kem_kem_decaps
)

if(CRYPTZ_ENABLE_PQC)
  target_link_libraries(cryptz_algos_kem_mlkem768_mlkem768_decaps PRIVATE
    cryptz_primitives_kem_mlkem768
  )
endif()

cryptz_add_test(cryptz_algos_kem_mlkem768_mlkem768_test
  SRCS
    MlKem768Test.cpp
  DEPS
    cryptz_algos_kem_mlkem768_mlkem768_decaps
    cryptz_algos_kem_mlkem768_mlkem768_encaps
)

if(CRYPTZ_ENABLE_PQC)
  target_link_libraries(cryptz_algos_kem_mlkem768_mlkem768_test PRIVATE
    cryptz_primitives_kem_mlkem768
  )
endif()
