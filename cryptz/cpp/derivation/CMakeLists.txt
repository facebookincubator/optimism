# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_derivation_derivation_constants
  HEADERS
    DerivationConstants.h
)

cryptz_add_library(cryptz_derivation_derivation_keyset_loader_interface
  HEADERS
    IDerivationKeysetLoader.h
  EXPORTED_DEPS
    cryptz_structs_keyset
)

cryptz_add_library(cryptz_derivation_derivation_key_states_interface
  HEADERS
    IDerivationKeyStates.h
  EXPORTED_DEPS
    cryptz_algos_kdf
)

cryptz_add_library(cryptz_derivation_derivation_key_states
  SRCS
    DerivationKeyStates.cpp
  HEADERS
    DerivationKeyStates.h
  DEPS
    cryptz_common_crypto_exception
  EXPORTED_DEPS
    cryptz_derivation_derivation_key_states_interface
)

cryptz_add_test(cryptz_derivation_derivation_key_states_test
  SRCS
    DerivationKeyStatesTest.cpp
  DEPS
    cryptz_derivation_derivation_constants
    cryptz_derivation_derivation_key_states
    cryptz_algos_aead_aead_algo
    cryptz_algos_kdf_kdf_impl
    cryptz_common_crypto_exception
    OpenSSL::Crypto
)

cryptz_add_library(cryptz_derivation_derivation_crypto_interface
  HEADERS
    IDerivationCrypto.h
  EXPORTED_DEPS
    cryptz_aead_aead_crypto_interface
    cryptz_mac_mac_crypto_interface
)

cryptz_add_library(cryptz_derivation_loggable_derivation_crypto_interface
  HEADERS
    ILoggableDerivationCrypto.h
  EXPORTED_DEPS
    cryptz_derivation_derivation_crypto_interface
)

cryptz_add_library(cryptz_derivation_derivation_crypto
  SRCS
    DerivationCrypto.cpp
  HEADERS
    DerivationCrypto.h
  DEPS
    cryptz_derivation_derivation_constants
    cryptz_derivation_derivation_key_states
    cryptz_aead_aead_constants
    cryptz_aead_aead_crypto
    cryptz_aead_aead_key_states
    cryptz_algos_aead_aead_algo
    cryptz_algos_kdf_kdf_algo
    cryptz_algos_mac_mac_algo
    cryptz_common_crypto_exception
    cryptz_logging_no_op_derivation_crypto_logger
    cryptz_mac_mac_constants
    cryptz_mac_mac_crypto
    cryptz_mac_mac_key_states
  EXPORTED_DEPS
    cryptz_derivation_derivation_key_states_interface
    cryptz_derivation_loggable_derivation_crypto_interface
    cryptz_logging_derivation_crypto_logger_interface
)

cryptz_add_library(cryptz_derivation_derivation_crypto_factory
  SRCS
    DerivationCryptoFactory.cpp
  HEADERS
    DerivationCryptoFactory.h
  DEPS
    cryptz_derivation_derivation_constants
    cryptz_derivation_derivation_crypto
    cryptz_derivation_derivation_key_states
    cryptz_algos_aead_aead_algo
    cryptz_algos_kdf_kdf_impl
    cryptz_algos_mac_mac_algo
    cryptz_logging_no_op_derivation_crypto_logger
  EXPORTED_DEPS
    cryptz_derivation_derivation_crypto_interface
    cryptz_derivation_derivation_keyset_loader_interface
    cryptz_logging_derivation_crypto_logger_interface
    cryptz_structs_keyset
)

cryptz_add_test(cryptz_derivation_derivation_crypto_test
  SRCS
    DerivationCryptoTest.cpp
  DEPS
    cryptz_derivation_derivation_constants
    cryptz_derivation_derivation_crypto
    cryptz_derivation_derivation_key_states
    cryptz_derivation_derivation_key_states_interface
    cryptz_algos_aead_aead_algo
    cryptz_algos_kdf_kdf_impl
    cryptz_algos_mac_mac_algo
    cryptz_common_crypto_exception
    cryptz_logging_derivation_crypto_logger_interface
    cryptz_logging_mock_derivation_crypto_logger
    OpenSSL::Crypto
)

cryptz_add_test(cryptz_derivation_derivation_crypto_logging_test
  SRCS
    DerivationCryptoLoggingTest.cpp
  DEPS
    cryptz_derivation_derivation_constants
    cryptz_derivation_derivation_crypto
    cryptz_derivation_derivation_key_states
    cryptz_aead_aead_constants
    cryptz_algos_aead_aead_algo
    cryptz_algos_kdf_kdf_algo
    cryptz_algos_kdf_kdf_impl
    cryptz_algos_mac_mac_algo
    cryptz_common_crypto_exception
    cryptz_logging_mock_aead_crypto_logger
    cryptz_logging_mock_derivation_crypto_logger
    cryptz_logging_mock_mac_crypto_logger
    cryptz_mac_mac_constants
    OpenSSL::Crypto
)

cryptz_add_test(cryptz_derivation_derivation_crypto_factory_test
  SRCS
    DerivationCryptoFactoryTest.cpp
  DEPS
    cryptz_derivation_derivation_constants
    cryptz_derivation_derivation_crypto_factory
    cryptz_logging_no_op_derivation_crypto_logger
    cryptz_memory_secure_bytes
    cryptz_structs_keyset
    OpenSSL::Crypto
)
