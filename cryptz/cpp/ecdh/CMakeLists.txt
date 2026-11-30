# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_ecdh_ecdh_crypto_interface
  HEADERS
    IEcdhCrypto.h
  EXPORTED_DEPS
    cryptz_memory_secure_bytes
)

cryptz_add_library(cryptz_ecdh_ecdh_key_states_interface
  HEADERS
    IEcdhKeyStates.h
  EXPORTED_DEPS
    cryptz_algos_ecdh
)

cryptz_add_library(cryptz_ecdh_ecdh_key_states
  SRCS
    EcdhKeyStates.cpp
  HEADERS
    EcdhKeyStates.h
  DEPS
    cryptz_common_crypto_exception
  EXPORTED_DEPS
    cryptz_ecdh_ecdh_key_states_interface
)

cryptz_add_test(cryptz_ecdh_ecdh_key_states_test
  SRCS
    EcdhKeyStatesTest.cpp
  DEPS
    cryptz_ecdh_ecdh_key_states
    cryptz_algos_ecdh_p256_ecdh_p256
    cryptz_common_crypto_exception
    cryptz_primitives_ecdh_p256
)

cryptz_add_library(cryptz_ecdh_ecdh_crypto
  SRCS
    EcdhCrypto.cpp
  HEADERS
    EcdhCrypto.h
  DEPS
    cryptz_common_crypto_exception
    cryptz_logging_no_op_ecdh_crypto_logger
  EXPORTED_DEPS
    cryptz_ecdh_ecdh_crypto_interface
    cryptz_ecdh_ecdh_key_states_interface
    cryptz_logging_ecdh_crypto_logger_interface
)

cryptz_add_test(cryptz_ecdh_ecdh_crypto_test
  SRCS
    EcdhCryptoTest.cpp
  DEPS
    cryptz_ecdh_ecdh_crypto
    cryptz_ecdh_ecdh_key_states
    cryptz_ecdh_ecdh_key_states_interface
    cryptz_algos_ecdh_p256_ecdh_p256
    cryptz_common_crypto_exception
    cryptz_logging_ecdh_crypto_logger_interface
    cryptz_primitives_ecdh_p256
)

cryptz_add_library(cryptz_ecdh_ecdh_constants
  HEADERS
    EcdhConstants.h
)

cryptz_add_library(cryptz_ecdh_ecdh_crypto_factory
  SRCS
    EcdhCryptoFactory.cpp
  HEADERS
    EcdhCryptoFactory.h
  DEPS
    cryptz_ecdh_ecdh_constants
    cryptz_ecdh_ecdh_crypto
    cryptz_ecdh_ecdh_key_states
    cryptz_algos_ecdh_p256_ecdh_p256
    cryptz_common_crypto_exception
    cryptz_logging_no_op_ecdh_crypto_logger
  EXPORTED_DEPS
    cryptz_ecdh_ecdh_crypto_interface
    cryptz_common_keyset_loader_interface
    cryptz_logging_ecdh_crypto_logger_interface
    cryptz_structs_keyset
)

cryptz_add_test(cryptz_ecdh_ecdh_crypto_factory_test
  SRCS
    EcdhCryptoFactoryTest.cpp
  DEPS
    cryptz_ecdh_ecdh_constants
    cryptz_ecdh_ecdh_crypto_factory
    cryptz_common_crypto_exception
    cryptz_common_keyset_loader_interface
    cryptz_logging_mock_ecdh_crypto_logger
    cryptz_memory_secure_bytes
    cryptz_primitives_ecdh
    cryptz_primitives_ecdh_p256
)

cryptz_add_test(cryptz_ecdh_ecdh_crypto_logging_test
  SRCS
    EcdhCryptoLoggingTest.cpp
  DEPS
    cryptz_ecdh_ecdh_crypto
    cryptz_ecdh_ecdh_key_states
    cryptz_ecdh_ecdh_key_states_interface
    cryptz_algos_ecdh_p256_ecdh_p256
    cryptz_common_crypto_exception
    cryptz_logging_ecdh_crypto_logger_interface
    cryptz_logging_mock_ecdh_crypto_logger
    cryptz_primitives_ecdh_p256
)
