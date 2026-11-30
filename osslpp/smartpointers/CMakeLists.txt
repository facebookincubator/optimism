# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is dual-licensed under either the MIT license found in the
# LICENSE-MIT file in the root directory of this source tree or the Apache
# License, Version 2.0 found in the LICENSE-APACHE file in the root directory
# of this source tree. You may select, at your option, one of the above-listed licenses.

osslpp_add_library(osslpp_smartpointers_smart_ptr
  HEADERS
    SmartPtr.h
)

osslpp_add_library(osslpp_smartpointers_bignum
  HEADERS
    Bignum.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_bn_ctx
  HEADERS
    BnCtx.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_cmac_ctx
  HEADERS
    CmacCtx.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_dh
  HEADERS
    Dh.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_dsa
  HEADERS
    Dsa.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_ec_group
  HEADERS
    EcGroup.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_ec_key
  HEADERS
    EcKey.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_ec_point
  HEADERS
    EcPoint.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_evp_cipher_ctx
  HEADERS
    EvpCipherCtx.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_evp_md_ctx
  HEADERS
    EvpMdCtx.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_evp_pkey
  HEADERS
    EvpPkey.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_evp_pkey_ctx
  HEADERS
    EvpPkeyCtx.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_hmac_ctx
  HEADERS
    HmacCtx.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)

osslpp_add_library(osslpp_smartpointers_rsa
  HEADERS
    Rsa.h
  EXPORTED_DEPS
    osslpp_smartpointers_smart_ptr
    OpenSSL::Crypto
)
