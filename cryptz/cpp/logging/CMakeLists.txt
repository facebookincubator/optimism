# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_logging_aead_crypto_logger_interface
  HEADERS
    IAeadCryptoLogger.h
)

cryptz_add_library(cryptz_logging_mock_aead_crypto_logger
  HEADERS
    MockAeadCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_aead_crypto_logger_interface
)

cryptz_add_library(cryptz_logging_no_op_aead_crypto_logger
  HEADERS
    NoOpAeadCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_aead_crypto_logger_interface
)

cryptz_add_library(cryptz_logging_mac_crypto_logger_interface
  HEADERS
    IMacCryptoLogger.h
)

cryptz_add_library(cryptz_logging_no_op_mac_crypto_logger
  HEADERS
    NoOpMacCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_mac_crypto_logger_interface
)

cryptz_add_library(cryptz_logging_mock_mac_crypto_logger
  HEADERS
    MockMacCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_mac_crypto_logger_interface
)

cryptz_add_library(cryptz_logging_hpke_seal_crypto_logger_interface
  HEADERS
    IHpkeSealCryptoLogger.h
)

cryptz_add_library(cryptz_logging_hpke_open_crypto_logger_interface
  HEADERS
    IHpkeOpenCryptoLogger.h
)

cryptz_add_library(cryptz_logging_no_op_hpke_seal_crypto_logger
  HEADERS
    NoOpHpkeSealCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_hpke_seal_crypto_logger_interface
)

cryptz_add_library(cryptz_logging_no_op_hpke_open_crypto_logger
  HEADERS
    NoOpHpkeOpenCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_hpke_open_crypto_logger_interface
)

cryptz_add_library(cryptz_logging_mock_hpke_seal_crypto_logger
  HEADERS
    MockHpkeSealCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_hpke_seal_crypto_logger_interface
)

cryptz_add_library(cryptz_logging_mock_hpke_open_crypto_logger
  HEADERS
    MockHpkeOpenCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_hpke_open_crypto_logger_interface
)

cryptz_add_library(cryptz_logging_mock_derivation_crypto_logger
  HEADERS
    MockDerivationCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_derivation_crypto_logger_interface
    cryptz_logging_no_op_aead_crypto_logger
    cryptz_logging_no_op_derivation_crypto_logger
    cryptz_logging_no_op_mac_crypto_logger
)

cryptz_add_library(cryptz_logging_derivation_crypto_logger_interface
  HEADERS
    IDerivationCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_aead_crypto_logger_interface
    cryptz_logging_mac_crypto_logger_interface
)

cryptz_add_library(cryptz_logging_no_op_derivation_crypto_logger
  HEADERS
    NoOpDerivationCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_derivation_crypto_logger_interface
    cryptz_logging_no_op_aead_crypto_logger
    cryptz_logging_no_op_mac_crypto_logger
)

cryptz_add_library(cryptz_logging_ecdh_crypto_logger_interface
  HEADERS
    IEcdhCryptoLogger.h
)

cryptz_add_library(cryptz_logging_no_op_ecdh_crypto_logger
  HEADERS
    NoOpEcdhCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_ecdh_crypto_logger_interface
)

cryptz_add_library(cryptz_logging_mock_ecdh_crypto_logger
  HEADERS
    MockEcdhCryptoLogger.h
  EXPORTED_DEPS
    cryptz_logging_ecdh_crypto_logger_interface
)
