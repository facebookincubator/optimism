# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_algos_hpke_hpke_algo
  HEADERS
    HpkeAlgo.h
)

cryptz_add_library(cryptz_algos_hpke_hpke_seal
  HEADERS
    HpkeSeal.h
)

cryptz_add_library(cryptz_algos_hpke_hpke_open
  HEADERS
    HpkeOpen.h
)

add_subdirectory(hpke-x25519-sha256-aes128gcm)

if(CRYPTZ_ENABLE_PQC)
  add_subdirectory(hpke-xwing-sha256-aes128gcm)
endif()
