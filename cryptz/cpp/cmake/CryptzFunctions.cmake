# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.
#
# CMake helper functions for cryptz libraries and tests.

# cryptz_add_library(target_name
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
function(cryptz_add_library TARGET_NAME)
  cmake_parse_arguments(
    ARG                          # prefix
    ""                           # options (flags)
    ""                           # one-value keywords
    "SRCS;HEADERS;DEPS;EXPORTED_DEPS"  # multi-value keywords
    ${ARGN}
  )

  if(NOT ARG_SRCS)
    # Header-only / interface library
    add_library(${TARGET_NAME} INTERFACE)

    if(ARG_HEADERS)
      target_sources(${TARGET_NAME} INTERFACE ${ARG_HEADERS})
    endif()

    target_include_directories(${TARGET_NAME}
      INTERFACE ${CRYPTZ_INCLUDE_DIR}
    )

    if(ARG_EXPORTED_DEPS)
      target_link_libraries(${TARGET_NAME} INTERFACE ${ARG_EXPORTED_DEPS})
    endif()
  else()
    # Static library
    add_library(${TARGET_NAME} STATIC ${ARG_SRCS})

    if(ARG_HEADERS)
      target_sources(${TARGET_NAME} PUBLIC ${ARG_HEADERS})
    endif()

    target_include_directories(${TARGET_NAME}
      PUBLIC ${CRYPTZ_INCLUDE_DIR}
    )

    set_target_properties(${TARGET_NAME} PROPERTIES
      CXX_STANDARD 20
      CXX_STANDARD_REQUIRED ON
      CXX_EXTENSIONS OFF
    )

    if(ARG_DEPS)
      target_link_libraries(${TARGET_NAME} PRIVATE ${ARG_DEPS})
    endif()

    if(ARG_EXPORTED_DEPS)
      target_link_libraries(${TARGET_NAME} PUBLIC ${ARG_EXPORTED_DEPS})
    endif()
  endif()

  # Create namespaced alias
  add_library(cryptz::${TARGET_NAME} ALIAS ${TARGET_NAME})
endfunction()

# cryptz_add_test(target_name
#   SRCS src1 src2 ...
#   [DEPS dep1 dep2 ...]
# )
#
# Creates a test executable linked against GTest and the given deps.
function(cryptz_add_test TARGET_NAME)
  cmake_parse_arguments(
    ARG
    ""
    ""
    "SRCS;DEPS"
    ${ARGN}
  )

  add_executable(${TARGET_NAME} ${ARG_SRCS})

  set_target_properties(${TARGET_NAME} PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
  )

  target_include_directories(${TARGET_NAME}
    PRIVATE ${CRYPTZ_INCLUDE_DIR}
  )

  target_link_libraries(${TARGET_NAME}
    PRIVATE
      ${ARG_DEPS}
      GTest::gtest
      GTest::gtest_main
      GTest::gmock
  )

  add_test(NAME ${TARGET_NAME} COMMAND ${TARGET_NAME})

  # Still built, but reported by ctest as "Not Run (Disabled)".
  if(TARGET_NAME IN_LIST CRYPTZ_DISABLED_TESTS)
    set_tests_properties(${TARGET_NAME} PROPERTIES DISABLED TRUE)
  endif()
endfunction()

# cryptz_add_haberdashery_binding(target_name BINDING_SUBDIR [ASM_ARCH])
#
# Builds a haberdashery assembly source as a static library.  The asm exports
# the C ABI declared by haberdashery's c89 bindings, which cryptz wraps with
# algos/HaberdasheryC89.h.  Requires HABERDASHERY_ROOT to be set by the caller.
#
# BINDING_SUBDIR (aead/mac) is unused; it is kept so the calls generated into
# haberdashery_deps.cmake keep their shape.
# ASM_ARCH defaults to "x86_64".  Pass "aarch64" for ARM bindings.
#
# Example:
#   cryptz_add_haberdashery_binding(sivmac_broadwell mac)
#   cryptz_add_haberdashery_binding(aes256gcm_neoversev2 aead aarch64)
#
# And creates a target named "haberdashery_<target_name>".
function(cryptz_add_haberdashery_binding TARGET_NAME BINDING_SUBDIR)
  set(extra_args ${ARGN})
  list(LENGTH extra_args extra_count)
  if(extra_count GREATER 0)
    list(GET extra_args 0 ASM_ARCH)
  else()
    set(ASM_ARCH "x86_64")
  endif()

  set(FULL_TARGET "haberdashery_${TARGET_NAME}")

  set(ASM_SRC
    "${HABERDASHERY_ROOT}/asm/${ASM_ARCH}/${TARGET_NAME}.s")

  add_library(${FULL_TARGET} STATIC ${ASM_SRC})

  set_target_properties(${FULL_TARGET} PROPERTIES
    LINKER_LANGUAGE CXX
  )

  if(ASM_ARCH STREQUAL "aarch64")
    set_source_files_properties(${ASM_SRC} PROPERTIES
      COMPILE_OPTIONS "-march=armv8.2-a"
    )
  endif()
endfunction()

# cryptz_add_haberdashery_asm_binding(ASM_STEM)
#
# Builds a haberdashery assembly-only binding as a static library.
# Used for bindings that expose C ABI symbols directly from assembly
# without a C++20 wrapper (e.g. x25519).
#
# Example:
#   cryptz_add_haberdashery_asm_binding(x25519_skylakex)
#
# This compiles:
#   ${HABERDASHERY_ROOT}/asm/x86_64/x25519_skylakex.s
#
# And creates a target named "haberdashery_asm_binding_x25519_skylakex".
function(cryptz_add_haberdashery_asm_binding ASM_STEM)
  set(FULL_TARGET "haberdashery_asm_binding_${ASM_STEM}")

  set(ASM_SRC
    "${HABERDASHERY_ROOT}/asm/x86_64/${ASM_STEM}.s")

  add_library(${FULL_TARGET} STATIC ${ASM_SRC})

  set_target_properties(${FULL_TARGET} PROPERTIES
    LINKER_LANGUAGE CXX
  )
endfunction()

# cryptz_add_haberdashery_rust_binding(TARGET_NAME BINDING_SUBDIR)
#
# Builds a haberdashery C++20 binding that links against the Rust software
# static library (built automatically via Cargo during the CMake build).
#
# Unlike cryptz_add_haberdashery_binding() which compiles an assembly .s file,
# this links against the combined Rust staticlib that provides the C-ABI symbols.
#
# Requires the haberdashery_software_rust target to exist (created by
# cmake/BuildRustSoftware.cmake included from the parent CMakeLists.txt).
#
# Example:
#   cryptz_add_haberdashery_rust_binding(aes128gcm_software aead)
#
# Creates target "haberdashery_aes128gcm_software".
function(cryptz_add_haberdashery_rust_binding TARGET_NAME BINDING_SUBDIR)
  set(FULL_TARGET "haberdashery_${TARGET_NAME}")

  set(BINDING_SRC
    "${HABERDASHERY_ROOT}/bindings/cpp20/${BINDING_SUBDIR}/${TARGET_NAME}.cpp")

  # Rust software bindings are optional. If the binding source is absent,
  # define an empty INTERFACE target; C++ sources omit the software backend
  # through their matching __has_include checks.
  if(NOT EXISTS "${BINDING_SRC}")
    add_library(${FULL_TARGET} INTERFACE)
    return()
  endif()

  add_library(${FULL_TARGET} STATIC ${BINDING_SRC})

  target_include_directories(${FULL_TARGET}
    PUBLIC ${CRYPTZ_INCLUDE_DIR}
  )

  # Link against the Rust static library (built by Cargo during cmake --build).
  # All software bindings share the same .a since it contains all algorithms.
  target_link_libraries(${FULL_TARGET} PRIVATE haberdashery_software_rust)

  set_target_properties(${FULL_TARGET} PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
  )
endfunction()
