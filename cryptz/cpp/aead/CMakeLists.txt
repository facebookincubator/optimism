# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_aead_aead_key_states_interface
  HEADERS
    IAeadKeyStates.h
  EXPORTED_DEPS
    cryptz_algos_aead
)

cryptz_add_library(cryptz_aead_aead_key_states
  SRCS
    AeadKeyStates.cpp
  HEADERS
    AeadKeyStates.h
  DEPS
    cryptz_common_crypto_exception
  EXPORTED_DEPS
    cryptz_aead_aead_key_states_interface
)

cryptz_add_test(cryptz_aead_aead_key_states_test
  SRCS
    AeadKeyStatesTest.cpp
  DEPS
    cryptz_aead_aead_key_states
    cryptz_algos_aead_aes256gcm
    cryptz_common_crypto_exception
    OpenSSL::Crypto
)

cryptz_add_library(cryptz_aead_aead_constants
  HEADERS
    AeadConstants.h
)

cryptz_add_library(cryptz_aead_aead_crypto_interface
  HEADERS
    IAeadCrypto.h
)

cryptz_add_library(cryptz_aead_loggable_aead_crypto_interface
  HEADERS
    ILoggableAeadCrypto.h
  EXPORTED_DEPS
    cryptz_aead_aead_crypto_interface
)

cryptz_add_library(cryptz_aead_no_throw_aead_crypto_interface
  HEADERS
    INoThrowAeadCrypto.h
  EXPORTED_DEPS
    cryptz_common_expected
)

cryptz_add_library(cryptz_aead_aead_crypto
  SRCS
    AeadCrypto.cpp
  HEADERS
    AeadCrypto.h
  DEPS
    cryptz_common_crypto_error_exception
    cryptz_common_crypto_exception
    cryptz_logging_no_op_aead_crypto_logger
    cryptz_utils_cast
    cryptz_utils_random
    cryptz_utils_span_muncher
  EXPORTED_DEPS
    cryptz_aead_aead_key_states_interface
    cryptz_aead_loggable_aead_crypto_interface
    cryptz_aead_no_throw_aead_crypto_interface
    cryptz_logging_aead_crypto_logger_interface
)

cryptz_add_library(cryptz_aead_aead_crypto_factory
  SRCS
    AeadCryptoFactory.cpp
  HEADERS
    AeadCryptoFactory.h
  DEPS
    cryptz_aead_aead_constants
    cryptz_aead_aead_crypto
    cryptz_aead_aead_key_states
    cryptz_algos_aead_aes256gcm
    cryptz_algos_aead_aes256gcmdndk
    cryptz_algos_aead_aes256gcmsiv
    cryptz_common_crypto_exception
    cryptz_logging_no_op_aead_crypto_logger
  EXPORTED_DEPS
    cryptz_aead_aead_crypto_interface
    cryptz_aead_no_throw_aead_crypto_interface
    cryptz_common_keyset_loader_interface
    cryptz_logging_aead_crypto_logger_interface
)

cryptz_add_test(cryptz_aead_aead_crypto_factory_test
  SRCS
    AeadCryptoFactoryTest.cpp
  DEPS
    cryptz_aead_aead_constants
    cryptz_aead_aead_crypto_factory
    cryptz_common_crypto_error
    cryptz_common_crypto_exception
    cryptz_common_keyset_loader_interface
    cryptz_logging_aead_crypto_logger_interface
    cryptz_logging_mock_aead_crypto_logger
    cryptz_memory_secure_bytes
)

cryptz_add_test(cryptz_aead_aead_crypto_test
  SRCS
    AeadCryptoTest.cpp
  DEPS
    cryptz_aead_aead_crypto
    cryptz_aead_aead_key_states
    cryptz_algos_aead
    cryptz_algos_aead_aes256gcm
    cryptz_common_crypto_exception
    cryptz_logging_aead_crypto_logger_interface
    cryptz_logging_mock_aead_crypto_logger
    OpenSSL::Crypto
)

cryptz_add_test(cryptz_aead_aead_crypto_logging_test
  SRCS
    AeadCryptoLoggingTest.cpp
  DEPS
    cryptz_aead_aead_crypto
    cryptz_aead_aead_key_states
    cryptz_algos_aead
    cryptz_algos_aead_aes256gcm
    cryptz_common_crypto_exception
    cryptz_logging_aead_crypto_logger_interface
    cryptz_logging_mock_aead_crypto_logger
    OpenSSL::Crypto
)

cryptz_add_test(cryptz_aead_no_throw_aead_crypto_test
  SRCS
    NoThrowAeadCryptoTest.cpp
  DEPS
    cryptz_aead_aead_crypto
    cryptz_aead_aead_key_states
    cryptz_algos_aead
    cryptz_algos_aead_aes256gcm
    cryptz_common_crypto_error
    OpenSSL::Crypto
)
