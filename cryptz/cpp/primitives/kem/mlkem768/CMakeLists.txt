# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_primitives_kem_mlkem768
  SRCS
    MlKem768.cpp
  HEADERS
    MlKem768.h
  DEPS
    OQS::oqs
  EXPORTED_DEPS
    cryptz_primitives_kem
)

cryptz_add_test(cryptz_primitives_kem_mlkem768_mlkem768_test
  SRCS
    MlKem768Test.cpp
  DEPS
    cryptz_primitives_kem_mlkem768
)
