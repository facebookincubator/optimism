# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_factories_aead_crypto_factory_interface
  HEADERS
    IAeadCryptoFactory.h
  EXPORTED_DEPS
    cryptz_aead_aead_crypto_interface
)

cryptz_add_library(cryptz_factories_mac_crypto_factory_interface
  HEADERS
    IMacCryptoFactory.h
  EXPORTED_DEPS
    cryptz_mac_mac_crypto_interface
)
