# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_mac_mac_key_states_interface
  HEADERS
    IMacKeyStates.h
  EXPORTED_DEPS
    cryptz_algos_mac
)

cryptz_add_library(cryptz_mac_mac_key_states
  SRCS
    MacKeyStates.cpp
  HEADERS
    MacKeyStates.h
  DEPS
    cryptz_common_crypto_exception
  EXPORTED_DEPS
    cryptz_mac_mac_key_states_interface
)

cryptz_add_test(cryptz_mac_mac_key_states_test
  SRCS
    MacKeyStatesTest.cpp
  DEPS
    cryptz_mac_mac_key_states
    cryptz_algos_mac_hmac-sha256_hmac_sha256
    cryptz_common_crypto_exception
    OpenSSL::Crypto
)

cryptz_add_library(cryptz_mac_mac_constants
  HEADERS
    MacConstants.h
)

cryptz_add_library(cryptz_mac_mac_crypto_interface
  HEADERS
    IMacCrypto.h
)

cryptz_add_library(cryptz_mac_loggable_mac_crypto_interface
  HEADERS
    ILoggableMacCrypto.h
  EXPORTED_DEPS
    cryptz_mac_mac_crypto_interface
)

cryptz_add_library(cryptz_mac_mac_crypto
  SRCS
    MacCrypto.cpp
  HEADERS
    MacCrypto.h
  DEPS
    cryptz_common_crypto_exception
    cryptz_logging_no_op_mac_crypto_logger
    cryptz_utils_cast
    cryptz_utils_span_muncher
  EXPORTED_DEPS
    cryptz_mac_loggable_mac_crypto_interface
    cryptz_mac_mac_key_states_interface
    cryptz_logging_mac_crypto_logger_interface
)

cryptz_add_test(cryptz_mac_mac_crypto_test
  SRCS
    MacCryptoTest.cpp
  DEPS
    cryptz_mac_mac_crypto
    cryptz_mac_mac_key_states
    cryptz_mac_mac_key_states_interface
    cryptz_algos_mac
    cryptz_algos_mac_hmac-sha256_hmac_sha256
    cryptz_common_crypto_exception
    cryptz_logging_mac_crypto_logger_interface
    cryptz_logging_mock_mac_crypto_logger
    OpenSSL::Crypto
)

cryptz_add_library(cryptz_mac_mac_crypto_factory
  SRCS
    MacCryptoFactory.cpp
  HEADERS
    MacCryptoFactory.h
  DEPS
    cryptz_mac_mac_constants
    cryptz_mac_mac_crypto
    cryptz_mac_mac_key_states
    cryptz_algos_mac_hmac-sha256_hmac_sha256
    cryptz_algos_mac_siv-mac_siv_mac
    cryptz_common_crypto_exception
    cryptz_logging_no_op_mac_crypto_logger
  EXPORTED_DEPS
    cryptz_mac_mac_crypto_interface
    cryptz_common_keyset_loader_interface
    cryptz_logging_mac_crypto_logger_interface
    cryptz_structs_keyset
)

cryptz_add_test(cryptz_mac_mac_crypto_factory_test
  SRCS
    MacCryptoFactoryTest.cpp
  DEPS
    cryptz_mac_mac_constants
    cryptz_mac_mac_crypto_factory
    cryptz_common_keyset_loader_interface
    cryptz_logging_mock_mac_crypto_logger
    cryptz_memory_secure_bytes
)

cryptz_add_test(cryptz_mac_mac_crypto_logging_test
  SRCS
    MacCryptoLoggingTest.cpp
  DEPS
    cryptz_mac_mac_crypto
    cryptz_mac_mac_key_states
    cryptz_mac_mac_key_states_interface
    cryptz_algos_mac
    cryptz_algos_mac_hmac-sha256_hmac_sha256
    cryptz_common_crypto_exception
    cryptz_logging_mac_crypto_logger_interface
    cryptz_logging_mock_mac_crypto_logger
    OpenSSL::Crypto
)
