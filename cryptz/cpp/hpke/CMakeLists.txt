# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_hpke_hpke_constants
  HEADERS
    HpkeConstants.h
)

cryptz_add_library(cryptz_hpke_hpke_seal_key_states_interface
  HEADERS
    IHpkeSealKeyStates.h
  EXPORTED_DEPS
    cryptz_algos_hpke_hpke_seal
)

cryptz_add_library(cryptz_hpke_hpke_open_key_states_interface
  HEADERS
    IHpkeOpenKeyStates.h
  EXPORTED_DEPS
    cryptz_algos_hpke_hpke_open
)

cryptz_add_library(cryptz_hpke_hpke_seal_key_states
  SRCS
    HpkeSealKeyStates.cpp
  HEADERS
    HpkeSealKeyStates.h
  DEPS
    cryptz_common_crypto_exception
  EXPORTED_DEPS
    cryptz_hpke_hpke_seal_key_states_interface
)

cryptz_add_library(cryptz_hpke_hpke_open_key_states
  SRCS
    HpkeOpenKeyStates.cpp
  HEADERS
    HpkeOpenKeyStates.h
  DEPS
    cryptz_common_crypto_exception
  EXPORTED_DEPS
    cryptz_hpke_hpke_open_key_states_interface
)

cryptz_add_library(cryptz_hpke_hpke_seal_crypto_interface
  HEADERS
    IHpkeSealCrypto.h
)

cryptz_add_library(cryptz_hpke_hpke_open_crypto_interface
  HEADERS
    IHpkeOpenCrypto.h
)

cryptz_add_library(cryptz_hpke_hpke_seal_crypto
  SRCS
    HpkeSealCrypto.cpp
  HEADERS
    HpkeSealCrypto.h
  DEPS
    cryptz_common_crypto_exception
    cryptz_logging_no_op_hpke_seal_crypto_logger
    cryptz_utils_cast
    cryptz_utils_span_muncher
  EXPORTED_DEPS
    cryptz_hpke_hpke_seal_crypto_interface
    cryptz_hpke_hpke_seal_key_states_interface
    cryptz_logging_hpke_seal_crypto_logger_interface
)

cryptz_add_library(cryptz_hpke_hpke_open_crypto
  SRCS
    HpkeOpenCrypto.cpp
  HEADERS
    HpkeOpenCrypto.h
  DEPS
    cryptz_common_crypto_exception
    cryptz_logging_no_op_hpke_open_crypto_logger
    cryptz_utils_cast
    cryptz_utils_span_muncher
  EXPORTED_DEPS
    cryptz_hpke_hpke_open_crypto_interface
    cryptz_hpke_hpke_open_key_states_interface
    cryptz_logging_hpke_open_crypto_logger_interface
)

cryptz_add_test(cryptz_hpke_hpke_seal_key_states_test
  SRCS
    HpkeSealKeyStatesTest.cpp
  DEPS
    cryptz_hpke_hpke_seal_key_states
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_seal_x25519_sha256_aes128gcm
    cryptz_common_crypto_exception
    cryptz_utils_x25519_test_helpers
)

cryptz_add_test(cryptz_hpke_hpke_open_key_states_test
  SRCS
    HpkeOpenKeyStatesTest.cpp
  DEPS
    cryptz_hpke_hpke_open_key_states
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_open_x25519_sha256_aes128gcm
    cryptz_common_crypto_exception
    cryptz_utils_x25519_test_helpers
)

cryptz_add_test(cryptz_hpke_hpke_seal_crypto_test
  SRCS
    HpkeSealCryptoTest.cpp
  DEPS
    cryptz_hpke_hpke_open_crypto
    cryptz_hpke_hpke_open_key_states
    cryptz_hpke_hpke_seal_crypto
    cryptz_hpke_hpke_seal_key_states
    cryptz_hpke_hpke_seal_key_states_interface
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_open_x25519_sha256_aes128gcm
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_seal_x25519_sha256_aes128gcm
    cryptz_common_crypto_exception
    cryptz_utils_x25519_test_helpers
)

cryptz_add_test(cryptz_hpke_hpke_open_crypto_test
  SRCS
    HpkeOpenCryptoTest.cpp
  DEPS
    cryptz_hpke_hpke_open_crypto
    cryptz_hpke_hpke_open_key_states
    cryptz_hpke_hpke_seal_crypto
    cryptz_hpke_hpke_seal_key_states
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_open_x25519_sha256_aes128gcm
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_seal_x25519_sha256_aes128gcm
    cryptz_common_crypto_exception
    cryptz_utils_x25519_test_helpers
)

cryptz_add_library(cryptz_hpke_hpke_seal_crypto_factory
  SRCS
    HpkeSealCryptoFactory.cpp
  HEADERS
    HpkeSealCryptoFactory.h
  DEPS
    cryptz_hpke_hpke_constants
    cryptz_hpke_hpke_seal_crypto
    cryptz_hpke_hpke_seal_key_states
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_seal_x25519_sha256_aes128gcm
    cryptz_common_crypto_exception
    cryptz_logging_no_op_hpke_seal_crypto_logger
  EXPORTED_DEPS
    cryptz_hpke_hpke_seal_crypto_interface
    cryptz_common_keyset_loader_interface
    cryptz_logging_hpke_seal_crypto_logger_interface
)

if(CRYPTZ_ENABLE_PQC)
  target_link_libraries(cryptz_hpke_hpke_seal_crypto_factory PRIVATE
    cryptz_algos_hpke_hpke-xwing-sha256-aes128gcm_hpke_seal_xwing_sha256_aes128gcm
  )
endif()

cryptz_add_test(cryptz_hpke_hpke_seal_crypto_factory_test
  SRCS
    HpkeSealCryptoFactoryTest.cpp
  DEPS
    cryptz_hpke_hpke_open_crypto
    cryptz_hpke_hpke_open_key_states
    cryptz_hpke_hpke_seal_crypto_factory
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_open_x25519_sha256_aes128gcm
    cryptz_common_keyset_loader_interface
    cryptz_logging_mock_hpke_seal_crypto_logger
    cryptz_memory_secure_bytes
    cryptz_structs_keyset
    OpenSSL::Crypto
)

cryptz_add_library(cryptz_hpke_hpke_open_crypto_factory
  SRCS
    HpkeOpenCryptoFactory.cpp
  HEADERS
    HpkeOpenCryptoFactory.h
  DEPS
    cryptz_hpke_hpke_constants
    cryptz_hpke_hpke_open_crypto
    cryptz_hpke_hpke_open_key_states
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_open_x25519_sha256_aes128gcm
    cryptz_common_crypto_exception
    cryptz_logging_no_op_hpke_open_crypto_logger
  EXPORTED_DEPS
    cryptz_hpke_hpke_open_crypto_interface
    cryptz_common_keyset_loader_interface
    cryptz_logging_hpke_open_crypto_logger_interface
)

if(CRYPTZ_ENABLE_PQC)
  target_link_libraries(cryptz_hpke_hpke_open_crypto_factory PRIVATE
    cryptz_algos_hpke_hpke-xwing-sha256-aes128gcm_hpke_open_xwing_sha256_aes128gcm
  )
endif()

cryptz_add_test(cryptz_hpke_hpke_open_crypto_factory_test
  SRCS
    HpkeOpenCryptoFactoryTest.cpp
  DEPS
    cryptz_hpke_hpke_open_crypto_factory
    cryptz_hpke_hpke_seal_crypto
    cryptz_hpke_hpke_seal_key_states
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_seal_x25519_sha256_aes128gcm
    cryptz_common_keyset_loader_interface
    cryptz_logging_mock_hpke_open_crypto_logger
    cryptz_memory_secure_bytes
    cryptz_structs_keyset
    OpenSSL::Crypto
)

cryptz_add_test(cryptz_hpke_hpke_seal_crypto_logging_test
  SRCS
    HpkeSealCryptoLoggingTest.cpp
  DEPS
    cryptz_hpke_hpke_seal_crypto
    cryptz_hpke_hpke_seal_key_states
    cryptz_algos_hpke_hpke_seal
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_seal_x25519_sha256_aes128gcm
    cryptz_common_crypto_exception
    cryptz_logging_hpke_seal_crypto_logger_interface
    cryptz_logging_mock_hpke_seal_crypto_logger
    cryptz_utils_x25519_test_helpers
)

cryptz_add_test(cryptz_hpke_hpke_open_crypto_logging_test
  SRCS
    HpkeOpenCryptoLoggingTest.cpp
  DEPS
    cryptz_hpke_hpke_open_crypto
    cryptz_hpke_hpke_open_key_states
    cryptz_hpke_hpke_seal_crypto
    cryptz_hpke_hpke_seal_key_states
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_open_x25519_sha256_aes128gcm
    cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_seal_x25519_sha256_aes128gcm
    cryptz_common_crypto_exception
    cryptz_logging_hpke_open_crypto_logger_interface
    cryptz_logging_mock_hpke_open_crypto_logger
    cryptz_utils_x25519_test_helpers
)
