# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_algos_mac
  HEADERS
    Mac.h
)

cryptz_add_library(cryptz_algos_mac_mac_algo
  HEADERS
    MacAlgo.h
)

add_subdirectory(hmac-sha256)
add_subdirectory(siv-mac)
