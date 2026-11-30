# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.
#
# Root CMake configuration for cryptz. Subdirectory CMake files define the
# individual libraries and tests.

cmake_minimum_required(VERSION 3.16)
project(cryptz LANGUAGES CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ---------------------------------------------------------------------------
# Source headers use the xsec_crypto/cryptz/cpp include prefix. Create a
# build-tree alias so the same paths work in a standalone checkout:
#   <build>/generated-include/xsec_crypto/cryptz/cpp  ->  <source>
# ---------------------------------------------------------------------------
set(CRYPTZ_GENERATED_INCLUDE_DIR "${CMAKE_BINARY_DIR}/generated-include")
file(MAKE_DIRECTORY "${CRYPTZ_GENERATED_INCLUDE_DIR}/xsec_crypto/cryptz")
file(CREATE_LINK
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CRYPTZ_GENERATED_INCLUDE_DIR}/xsec_crypto/cryptz/cpp"
  SYMBOLIC
)

# ---------------------------------------------------------------------------
# Haberdashery: create symlink so that includes like
#   #include "xsec_crypto/haberdashery/bindings/cpp20/mac/hmacsha256_skylakex.h"
# resolve correctly.
# ---------------------------------------------------------------------------
set(HABERDASHERY_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../haberdashery")
file(MAKE_DIRECTORY "${CRYPTZ_GENERATED_INCLUDE_DIR}/xsec_crypto")
file(CREATE_LINK
  "${HABERDASHERY_ROOT}"
  "${CRYPTZ_GENERATED_INCLUDE_DIR}/xsec_crypto/haberdashery"
  SYMBOLIC
)

set(CRYPTZ_INCLUDE_DIR "${CRYPTZ_GENERATED_INCLUDE_DIR}")

# ---------------------------------------------------------------------------
# Required dependencies
# ---------------------------------------------------------------------------
find_package(OpenSSL REQUIRED)

option(CRYPTZ_ENABLE_PQC "Enable post-quantum cryptography (ML-KEM-768). Requires liboqs." OFF)
if(CRYPTZ_ENABLE_PQC)
  find_package(liboqs REQUIRED)
  add_compile_definitions(CRYPTZ_ENABLE_PQC)
endif()

# Prefer an installed GoogleTest, otherwise fetch a pinned public release.
# Offline builds can set -DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=<local path>.
find_package(GTest QUIET)
if(NOT GTest_FOUND)
  include(FetchContent)
  FetchContent_Declare(
    googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG v1.17.0
  )
  FetchContent_MakeAvailable(googletest)
endif()

# ---------------------------------------------------------------------------
# Haberdashery Rust software implementations are optional. If the pinned
# submodule does not provide them, C++ sources omit those fallback paths and
# the corresponding bindings become empty stubs.
# ---------------------------------------------------------------------------
if(EXISTS "${HABERDASHERY_ROOT}/cmake/BuildRustSoftware.cmake")
  include("${HABERDASHERY_ROOT}/cmake/BuildRustSoftware.cmake")
endif()

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
include(cmake/CryptzFunctions.cmake)

# Haberdashery binding targets for the algorithms included here.
include(cmake/haberdashery_deps.cmake)

# The pinned Haberdashery submodule does not yet provide HMAC-SHA256 or
# X25519. Those factories return nullptr, so disable their dependent tests
# until the required backends are available.
set(CRYPTZ_DISABLED_TESTS
  # hmacsha256
  cryptz_algos_mac_hmac-sha256_hmac_sha256_test
  cryptz_algos_kdf_expander_hkdf_sha256_test
  cryptz_mac_mac_crypto_test
  cryptz_mac_mac_crypto_factory_test
  cryptz_mac_mac_crypto_logging_test
  # hmacsha256 (derivation)
  cryptz_algos_kdf_kdf_impl_test
  cryptz_derivation_derivation_crypto_test
  cryptz_derivation_derivation_crypto_factory_test
  cryptz_derivation_derivation_crypto_logging_test
  # x25519 (HPKE also uses hmacsha256)
  cryptz_primitives_ecdh_x25519_x25519_test
  cryptz_primitives_hpke_hpke-x25519-sha256-aes128gcm_hpke_x25519_sha256_aes128gcm_test
  cryptz_algos_hpke_hpke-x25519-sha256-aes128gcm_hpke_x25519_sha256_aes128gcm_seal_open_test
  cryptz_hpke_hpke_open_crypto_test
  cryptz_hpke_hpke_open_crypto_factory_test
  cryptz_hpke_hpke_open_crypto_logging_test
  cryptz_hpke_hpke_open_key_states_test
  cryptz_hpke_hpke_seal_crypto_test
  cryptz_hpke_hpke_seal_crypto_factory_test
  cryptz_hpke_hpke_seal_crypto_logging_test
  cryptz_hpke_hpke_seal_key_states_test
  # X-Wing also needs the X25519 backend before its tests can run.
  cryptz_primitives_kem_xwing_xwing_test
  cryptz_primitives_hpke_hpke-xwing-sha256-aes128gcm_hpke_xwing_sha256_aes128gcm_test
  cryptz_algos_hpke_hpke-xwing-sha256-aes128gcm_hpke_xwing_sha256_aes128gcm_seal_open_test
)

enable_testing()

# ---------------------------------------------------------------------------
# Subdirectories defining public library and test targets.
# ---------------------------------------------------------------------------
# auto-subdirectories-begin
add_subdirectory(aead)
add_subdirectory(algos)
add_subdirectory(common)
add_subdirectory(derivation)
add_subdirectory(ecdh)
add_subdirectory(factories)
add_subdirectory(hpke)
add_subdirectory(logging)
add_subdirectory(mac)
add_subdirectory(memory)
add_subdirectory(primitives/ecdh)
add_subdirectory(primitives/hpke)
add_subdirectory(primitives/kem)
add_subdirectory(structs)
add_subdirectory(utils)
