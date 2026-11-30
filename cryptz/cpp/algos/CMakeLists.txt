# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_algos_haberdashery_c89
  HEADERS
    HaberdasheryC89.h
)

cryptz_add_library(cryptz_algos_impl_config
  SRCS
    ImplConfig.cpp
  HEADERS
    ImplConfig.h
)

add_subdirectory(aead)
add_subdirectory(ecdh)
add_subdirectory(hpke)
add_subdirectory(kdf)
add_subdirectory(kem)
add_subdirectory(mac)
