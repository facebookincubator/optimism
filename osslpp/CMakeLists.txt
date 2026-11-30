# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.
#
# Root CMakeLists.txt for osslpp, the C++ wrappers around OpenSSL.

cmake_minimum_required(VERSION 3.16)
project(osslpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ---------------------------------------------------------------------------
# Public source headers use the meta_crypto/osslpp and meta_crypto/util
# include prefixes. Create build-tree aliases for those paths:
#   <build>/generated-include/meta_crypto/osslpp  ->  <source>
#   <build>/generated-include/meta_crypto/util    ->  <source>/util
# ---------------------------------------------------------------------------
set(OSSLPP_GENERATED_INCLUDE_DIR "${CMAKE_BINARY_DIR}/generated-include")
file(MAKE_DIRECTORY "${OSSLPP_GENERATED_INCLUDE_DIR}/meta_crypto")
file(CREATE_LINK
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${OSSLPP_GENERATED_INCLUDE_DIR}/meta_crypto/osslpp"
  SYMBOLIC
)
file(CREATE_LINK
  "${CMAKE_CURRENT_SOURCE_DIR}/util"
  "${OSSLPP_GENERATED_INCLUDE_DIR}/meta_crypto/util"
  SYMBOLIC
)

set(OSSLPP_INCLUDE_DIR "${OSSLPP_GENERATED_INCLUDE_DIR}")

# ---------------------------------------------------------------------------
# Required dependencies
# ---------------------------------------------------------------------------
find_package(OpenSSL REQUIRED)

# GTest — prefer an installed copy; otherwise fetch it. To build offline, point
# FetchContent at a local checkout with
#   -DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=<path/to/googletest>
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

# Some sources use Clang's nullability qualifiers (for example,
# `const BIGNUM* _Nullable`). Define them to be empty for other compilers.
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_compile_definitions(_Nullable= _Nonnull= _Null_unspecified=)
endif()

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
include(cmake/OsslppFunctions.cmake)

enable_testing()

add_subdirectory(smartpointers)
add_subdirectory(util)

# ---------------------------------------------------------------------------
# Wrappers
# ---------------------------------------------------------------------------
osslpp_add_library(osslpp_cipher
  HEADERS
    Cipher.h
  EXPORTED_DEPS
    osslpp_evpcipherctx
)

osslpp_add_library(osslpp_cmacctx
  SRCS
    CmacCtx.cpp
  HEADERS
    CmacCtx.h
  EXPORTED_DEPS
    osslpp_smartpointers_cmac_ctx
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_cmacctx_test
  SRCS
    CmacCtxTest.cpp
  DEPS
    osslpp_cmacctx
    osslpp_smartpointers_cmac_ctx
    osslpp_util_hex
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_rsa
  SRCS
    Rsa.cpp
  HEADERS
    Rsa.h
  EXPORTED_DEPS
    osslpp_smartpointers_rsa
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_rsa_test
  SRCS
    RsaTest.cpp
  DEPS
    osslpp_rsa
    osslpp_smartpointers_rsa
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_evpcipherctx
  SRCS
    EvpCipherCtx.cpp
  HEADERS
    EvpCipherCtx.h
  DEPS
    osslpp_util_port
  EXPORTED_DEPS
    osslpp_smartpointers_evp_cipher_ctx
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_evpcipherctx_test
  SRCS
    EvpCipherCtxTest.cpp
  DEPS
    osslpp_evpcipherctx
    osslpp_smartpointers_evp_cipher_ctx
    osslpp_util_hex
    OpenSSL::Crypto
  SKIP_ON_OPENSSL3
    # EVP_CIPHER_CTX_cipher() returns a provider-fetched cipher, not the static
    # EVP_aes_*() pointer the test compares against.
    EvpCipherCtxTest.AlgorithmSpecificInitHelpers
    # Key-wrap ciphers no longer require EVP_CIPHER_CTX_FLAG_WRAP_ALLOW.
    EvpCipherCtxTest.WrapAllowGatesKeyWrapCipher
    EvpCipherCtxTest.WrapAllowCanBeCleared
)

osslpp_add_library(osslpp_evpmdctx
  SRCS
    EvpMdCtx.cpp
  HEADERS
    EvpMdCtx.h
  EXPORTED_DEPS
    osslpp_smartpointers_evp_md_ctx
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_evpmdctx_test
  SRCS
    EvpMdCtxTest.cpp
  DEPS
    osslpp_evpmdctx
    osslpp_smartpointers_evp_md_ctx
    osslpp_util_hex
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_digest
  SRCS
    Digest.cpp
  HEADERS
    Digest.h
  EXPORTED_DEPS
    osslpp_evpmdctx
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_digest_test
  SRCS
    DigestTest.cpp
  DEPS
    osslpp_digest
    osslpp_util_hex
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_evpmdctx_md5
  SRCS
    EvpMdCtxMd5.cpp
  HEADERS
    EvpMdCtxMd5.h
  DEPS
    OpenSSL::Crypto
  EXPORTED_DEPS
    osslpp_evpmdctx
)

osslpp_add_test(osslpp_evpmdctx_md5_test
  SRCS
    EvpMdCtxMd5Test.cpp
  DEPS
    osslpp_evpmdctx_md5
    osslpp_util_hex
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_evppkeyctx
  SRCS
    EvpPkeyCtx.cpp
  HEADERS
    EvpPkeyCtx.h
  EXPORTED_DEPS
    osslpp_smartpointers_evp_pkey_ctx
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_evppkeyctx_test
  SRCS
    EvpPkeyCtxTest.cpp
  DEPS
    osslpp_evppkeyctx
    osslpp_smartpointers_evp_pkey_ctx
    OpenSSL::Crypto
  SKIP_ON_OPENSSL3
    # EVP_PKEY_CTX_dup() fails on a provider context that has no key.
    EvpPkeyCtxTest.Dup
)

osslpp_add_library(osslpp_hmacctx
  SRCS
    HmacCtx.cpp
  HEADERS
    HmacCtx.h
  EXPORTED_DEPS
    osslpp_smartpointers_hmac_ctx
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_hmacctx_test
  SRCS
    HmacCtxTest.cpp
  DEPS
    osslpp_hmacctx
    osslpp_smartpointers_hmac_ctx
    osslpp_util_hex
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_dh
  SRCS
    Dh.cpp
  HEADERS
    Dh.h
  EXPORTED_DEPS
    osslpp_smartpointers_dh
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_dh_test
  SRCS
    DhTest.cpp
  DEPS
    osslpp_dh
    osslpp_smartpointers_dh
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_evppkey
  SRCS
    EvpPkey.cpp
  HEADERS
    EvpPkey.h
  DEPS
    osslpp_rsa
  EXPORTED_DEPS
    osslpp_smartpointers_evp_pkey
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_evppkey_test
  SRCS
    EvpPkeyTest.cpp
  DEPS
    osslpp_evppkey
    osslpp_rsa
    osslpp_smartpointers_evp_pkey
    osslpp_util_hex
    OpenSSL::Crypto
  SKIP_ON_OPENSSL3
    # EVP_PKEY_bits() reports 256 for Ed25519 keys instead of 253.
    EvpPkeyTest.Ed25519NewRawKeys
    EvpPkeyTest.Ed25519KeyProperties
    EvpPkeyTest.CallTemplate
    # CMAC keys are provider-based, so EVP_PKEY_id() returns -1 instead of
    # EVP_PKEY_CMAC.
    EvpPkeyTest.CmacKey
    EvpPkeyTest.CmacKeyWithoutEngine
)

osslpp_add_library(osslpp_dsa
  SRCS
    Dsa.cpp
  HEADERS
    Dsa.h
  EXPORTED_DEPS
    osslpp_smartpointers_dsa
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_dsa_test
  SRCS
    DsaTest.cpp
  DEPS
    osslpp_dsa
    osslpp_smartpointers_dsa
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_ecgroup
  SRCS
    EcGroup.cpp
  HEADERS
    EcGroup.h
  EXPORTED_DEPS
    osslpp_smartpointers_ec_group
    osslpp_util_port
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_ecgroup_test
  SRCS
    EcGroupTest.cpp
  DEPS
    osslpp_ecgroup
    osslpp_smartpointers_ec_group
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_ecpoint
  SRCS
    EcPoint.cpp
  HEADERS
    EcPoint.h
  EXPORTED_DEPS
    osslpp_smartpointers_ec_point
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_ecpoint_test
  SRCS
    EcPointTest.cpp
  DEPS
    osslpp_ecpoint
    osslpp_smartpointers_ec_point
    osslpp_util_hex
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_eckey
  SRCS
    EcKey.cpp
  HEADERS
    EcKey.h
  EXPORTED_DEPS
    osslpp_smartpointers_ec_key
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_eckey_test
  SRCS
    EcKeyTest.cpp
  DEPS
    osslpp_eckey
    osslpp_smartpointers_ec_key
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_bignum
  SRCS
    Bignum.cpp
  HEADERS
    Bignum.h
  EXPORTED_DEPS
    osslpp_smartpointers_bignum
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_bignum_test
  SRCS
    BignumTest.cpp
  DEPS
    osslpp_bignum
    osslpp_smartpointers_bignum
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_bnctx
  SRCS
    BnCtx.cpp
  HEADERS
    BnCtx.h
  EXPORTED_DEPS
    osslpp_smartpointers_bn_ctx
    osslpp_util_port
    OpenSSL::Crypto
)

osslpp_add_test(osslpp_bnctx_test
  SRCS
    BnCtxTest.cpp
  DEPS
    osslpp_bnctx
    osslpp_smartpointers_bn_ctx
    OpenSSL::Crypto
)
