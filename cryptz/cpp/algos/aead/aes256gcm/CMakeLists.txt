# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated


if(CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
  cryptz_add_library(cryptz_algos_aead_aes256gcm
    SRCS
      Linux_x86_64.cpp
    HEADERS
      Aes256Gcm.h
    DEPS
      cryptz_memory_secure_box
      haberdashery_aes256gcm_software
      cryptz_algos_impl_config
      cryptz_memory_secure_box
      haberdashery_aes256gcm_broadwell
      haberdashery_aes256gcm_skylakex
      cryptz_algos_haberdashery_c89
      haberdashery_aes256gcm_software
    EXPORTED_DEPS
      cryptz_algos_aead
  )
elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "aarch64")
  cryptz_add_library(cryptz_algos_aead_aes256gcm
    SRCS
      Linux_aarch64.cpp
    HEADERS
      Aes256Gcm.h
    DEPS
      cryptz_memory_secure_box
      haberdashery_aes256gcm_software
      cryptz_memory_secure_box
      haberdashery_aes256gcm_neoversev2
      cryptz_algos_haberdashery_c89
      haberdashery_aes256gcm_software
    EXPORTED_DEPS
      cryptz_algos_aead
  )
else()
  cryptz_add_library(cryptz_algos_aead_aes256gcm
    SRCS
      Default.cpp
    HEADERS
      Aes256Gcm.h
    DEPS
      cryptz_memory_secure_box
      haberdashery_aes256gcm_software
      cryptz_memory_secure_box
      haberdashery_aes256gcm_software
    EXPORTED_DEPS
      cryptz_algos_aead
  )
endif()

cryptz_add_test(cryptz_algos_aead_aes256gcm_aes256gcm_test
  SRCS
    Aes256GcmTest.cpp
  DEPS
    cryptz_algos_aead_aes256gcm
)
