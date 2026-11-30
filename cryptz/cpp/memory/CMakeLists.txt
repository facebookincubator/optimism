# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


cryptz_add_library(cryptz_memory_secure_allocator
  HEADERS
    ISecureAllocator.h
)

cryptz_add_library(cryptz_memory_malloc_secure_allocator
  HEADERS
    MallocSecureAllocator.h
  EXPORTED_DEPS
    cryptz_memory_secure_allocator
    OpenSSL::Crypto
)

cryptz_add_library(cryptz_memory_mlock_secure_allocator
  SRCS
    MlockSecureAllocator.cpp
  HEADERS
    MlockSecureAllocator.h
  EXPORTED_DEPS
    cryptz_memory_secure_allocator
    OpenSSL::Crypto
)

cryptz_add_library(cryptz_memory_secure_allocator_factory
  SRCS
    SecureAllocatorFactory.cpp
  HEADERS
    SecureAllocatorFactory.h
  DEPS
    cryptz_memory_malloc_secure_allocator
    cryptz_memory_mlock_secure_allocator
  EXPORTED_DEPS
    cryptz_memory_secure_allocator
)

cryptz_add_library(cryptz_memory_secure_box
  HEADERS
    SecureBox.h
  EXPORTED_DEPS
    cryptz_memory_secure_allocator_factory
)

cryptz_add_library(cryptz_memory_crypto_box
  HEADERS
    CryptoBox.h
  EXPORTED_DEPS
    cryptz_memory_secure_allocator_factory
)

cryptz_add_library(cryptz_memory_secure_stl_allocator
  HEADERS
    SecureStlAllocator.h
  EXPORTED_DEPS
    cryptz_memory_secure_allocator_factory
)

cryptz_add_library(cryptz_memory_secure_bytes
  HEADERS
    SecureBytes.h
  EXPORTED_DEPS
    cryptz_memory_secure_stl_allocator
    OpenSSL::Crypto
)

cryptz_add_test(cryptz_memory_crypto_box_tests
  SRCS
    CryptoBoxTests.cpp
  DEPS
    cryptz_memory_crypto_box
)

cryptz_add_test(cryptz_memory_secure_box_tests
  SRCS
    SecureBoxTests.cpp
  DEPS
    cryptz_memory_secure_box
)

cryptz_add_test(cryptz_memory_secure_bytes_tests
  SRCS
    SecureBytesTests.cpp
  DEPS
    cryptz_memory_secure_bytes
)

cryptz_add_test(cryptz_memory_secure_stl_allocator_tests
  SRCS
    SecureStlAllocatorTests.cpp
  DEPS
    cryptz_memory_secure_stl_allocator
)

cryptz_add_test(cryptz_memory_mlock_secure_allocator_tests
  SRCS
    MlockSecureAllocatorTests.cpp
  DEPS
    cryptz_memory_mlock_secure_allocator
)
