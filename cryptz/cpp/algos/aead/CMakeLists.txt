# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_algos_aead
  HEADERS
    Aead.h
)

cryptz_add_library(cryptz_algos_aead_aead_algo
  HEADERS
    AeadAlgo.h
)

add_subdirectory(aes128gcm)
add_subdirectory(aes256gcm)
add_subdirectory(aes256gcmdndk)
add_subdirectory(aes256gcmsiv)
