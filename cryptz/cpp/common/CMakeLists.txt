# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_common_crypto_exception
  HEADERS
    CryptoException.h
)

cryptz_add_library(cryptz_common_crypto_error
  HEADERS
    CryptoError.h
)

cryptz_add_library(cryptz_common_expected
  HEADERS
    Expected.h
  EXPORTED_DEPS
    cryptz_common_crypto_error
)

cryptz_add_library(cryptz_common_crypto_error_exception
  SRCS
    CryptoErrorException.cpp
  HEADERS
    CryptoErrorException.h
  DEPS
    cryptz_common_crypto_exception
  EXPORTED_DEPS
    cryptz_common_crypto_error
)

cryptz_add_library(cryptz_common_keyset_loader_interface
  HEADERS
    IKeysetLoader.h
  EXPORTED_DEPS
    cryptz_structs_keyset
)
