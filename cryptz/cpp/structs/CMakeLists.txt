# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_structs_keyset
  HEADERS
    Keyset.h
  EXPORTED_DEPS
    cryptz_memory_secure_bytes
)

cryptz_add_library(cryptz_structs_keyset_serializer
  SRCS
    KeysetSerializer.cpp
  HEADERS
    KeysetSerializer.h
  DEPS
    cryptz_common_crypto_exception
    cryptz_utils_cast
    cryptz_utils_span_muncher
  EXPORTED_DEPS
    cryptz_structs_keyset
)

cryptz_add_test(cryptz_structs_keyset_serializer_test
  SRCS
    KeysetSerializerTest.cpp
  DEPS
    cryptz_structs_keyset_serializer
    cryptz_common_crypto_exception
)
