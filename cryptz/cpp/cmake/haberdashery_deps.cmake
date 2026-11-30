# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

# @generated

# Haberdashery binding targets used by cryptz.
#
# HMAC-SHA256 and X25519 bindings are unavailable in the pinned submodule.
# Their cryptz factories return nullptr, and dependent tests are disabled.

if(CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
  cryptz_add_haberdashery_binding(aes128gcm_broadwell aead)
  cryptz_add_haberdashery_binding(aes128gcm_skylakex aead)
  cryptz_add_haberdashery_binding(aes256gcm_broadwell aead)
  cryptz_add_haberdashery_binding(aes256gcm_skylakex aead)
  cryptz_add_haberdashery_binding(aes256gcmdndkv2_broadwell aead)
  cryptz_add_haberdashery_binding(aes256gcmdndkv2_skylakex aead)
  cryptz_add_haberdashery_binding(aes256gcmsiv_broadwell aead)
  cryptz_add_haberdashery_binding(aes256gcmsiv_skylakex aead)
  cryptz_add_haberdashery_binding(sivmac_broadwell mac)
  cryptz_add_haberdashery_binding(sivmac_skylakex mac)
elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "aarch64")
  cryptz_add_haberdashery_binding(aes256gcm_neoversev2 aead aarch64)
  cryptz_add_haberdashery_binding(aes256gcmdndkv2_neoversev2 aead aarch64)
  cryptz_add_haberdashery_binding(aes256gcmsiv_neoversev2 aead aarch64)
  cryptz_add_haberdashery_binding(sivmac_neoversev2 mac aarch64)
endif()

# Rust software bindings (platform-independent, built via Cargo).
cryptz_add_haberdashery_rust_binding(aes128gcm_software aead)
cryptz_add_haberdashery_rust_binding(aes256gcm_software aead)
cryptz_add_haberdashery_rust_binding(aes256gcmdndkv2_software aead)
cryptz_add_haberdashery_rust_binding(aes256gcmsiv_software aead)
cryptz_add_haberdashery_rust_binding(hmacsha256_software mac)
cryptz_add_haberdashery_rust_binding(sivmac_software mac)
