# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.
#
# CMake helper functions for osslpp libraries and tests.

# osslpp_add_library(target_name
#   [SRCS src1 src2 ...]
#   [HEADERS hdr1 hdr2 ...]
#   [DEPS dep1 dep2 ...]
#   [EXPORTED_DEPS dep1 dep2 ...]
# )
#
# If no SRCS are given, creates an INTERFACE library (header-only).
# Otherwise creates a STATIC library.
# DEPS are linked PRIVATE, EXPORTED_DEPS are linked PUBLIC (or INTERFACE for
# header-only targets).
function(osslpp_add_library TARGET_NAME)
  cmake_parse_arguments(
    ARG
    ""
    ""
    "SRCS;HEADERS;DEPS;EXPORTED_DEPS"
    ${ARGN}
  )

  if(NOT ARG_SRCS)
    add_library(${TARGET_NAME} INTERFACE)

    if(ARG_HEADERS)
      target_sources(${TARGET_NAME} INTERFACE ${ARG_HEADERS})
    endif()

    target_include_directories(${TARGET_NAME}
      INTERFACE ${OSSLPP_INCLUDE_DIR}
    )

    if(ARG_EXPORTED_DEPS)
      target_link_libraries(${TARGET_NAME} INTERFACE ${ARG_EXPORTED_DEPS})
    endif()
  else()
    add_library(${TARGET_NAME} STATIC ${ARG_SRCS})

    if(ARG_HEADERS)
      target_sources(${TARGET_NAME} PUBLIC ${ARG_HEADERS})
    endif()

    target_include_directories(${TARGET_NAME}
      PUBLIC ${OSSLPP_INCLUDE_DIR}
    )

    if(ARG_DEPS)
      target_link_libraries(${TARGET_NAME} PRIVATE ${ARG_DEPS})
    endif()

    if(ARG_EXPORTED_DEPS)
      target_link_libraries(${TARGET_NAME} PUBLIC ${ARG_EXPORTED_DEPS})
    endif()
  endif()

  add_library(osslpp::${TARGET_NAME} ALIAS ${TARGET_NAME})
endfunction()

# osslpp_add_test(target_name
#   SRCS src1 src2 ...
#   [DEPS dep1 dep2 ...]
#   [SKIP_ON_OPENSSL3 Suite.Case1 Suite.Case2 ...]
# )
#
# Creates a test executable linked against GTest and the given deps.
#
# OpenSSL 1.1.1 and 3.x differ in some test-observable behavior. On 3.x,
# exclude only the cases listed in SKIP_ON_OPENSSL3; run the rest of the binary.
function(osslpp_add_test TARGET_NAME)
  cmake_parse_arguments(
    ARG
    ""
    ""
    "SRCS;DEPS;SKIP_ON_OPENSSL3"
    ${ARGN}
  )

  add_executable(${TARGET_NAME} ${ARG_SRCS})

  target_include_directories(${TARGET_NAME}
    PRIVATE ${OSSLPP_INCLUDE_DIR}
  )

  target_link_libraries(${TARGET_NAME}
    PRIVATE
      ${ARG_DEPS}
      GTest::gtest
      GTest::gtest_main
  )

  if(ARG_SKIP_ON_OPENSSL3 AND OPENSSL_VERSION VERSION_GREATER_EQUAL "3.0")
    list(JOIN ARG_SKIP_ON_OPENSSL3 ":" skipped)
    add_test(NAME ${TARGET_NAME}
      COMMAND ${TARGET_NAME} "--gtest_filter=-${skipped}")
  else()
    add_test(NAME ${TARGET_NAME} COMMAND ${TARGET_NAME})
  endif()
endfunction()
