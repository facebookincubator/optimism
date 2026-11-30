// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/EvpMdCtx.h"

#include <openssl/evp.h>

namespace meta_crypto::osslpp {
bool EvpMdCtx::digestInitSha1() noexcept {
  return digestInit(EVP_sha1());
}
bool EvpMdCtx::digestInitSha224() noexcept {
  return digestInit(EVP_sha224());
}
bool EvpMdCtx::digestInitSha256() noexcept {
  return digestInit(EVP_sha256());
}
bool EvpMdCtx::digestInitSha384() noexcept {
  return digestInit(EVP_sha384());
}
bool EvpMdCtx::digestInitSha512() noexcept {
  return digestInit(EVP_sha512());
}
bool EvpMdCtx::digestInitSha512_256() noexcept {
  return digestInit(EVP_sha512_256());
}
bool EvpMdCtx::digestInitSha3_256() noexcept {
  return digestInit(EVP_sha3_256());
}
bool EvpMdCtx::digestInit(const EVP_MD* type) noexcept {
  return 1 == EVP_DigestInit(ctx_.get(), type);
}
bool EvpMdCtx::digestInitEx(const EVP_MD* type) noexcept {
  return 1 == EVP_DigestInit_ex(ctx_.get(), type, nullptr);
}
bool EvpMdCtx::digestUpdate(std::span<const uint8_t> data) noexcept {
  return digestUpdate(data.data(), data.size());
}
bool EvpMdCtx::digestUpdate(const void* data, size_t count) noexcept {
  return 1 == EVP_DigestUpdate(ctx_.get(), data, count);
}
bool EvpMdCtx::digestFinal(std::span<uint8_t> md, uint32_t* size) noexcept {
  return digestFinal(md.data(), size);
}
bool EvpMdCtx::digestFinal(uint8_t* md, uint32_t* size) noexcept {
  return 1 == EVP_DigestFinal(ctx_.get(), md, size);
}
bool EvpMdCtx::digestFinalEx(std::span<uint8_t> md, uint32_t* size) noexcept {
  return digestFinalEx(md.data(), size);
}
bool EvpMdCtx::digestFinalEx(uint8_t* md, uint32_t* size) noexcept {
  return 1 == EVP_DigestFinal_ex(ctx_.get(), md, size);
}
bool EvpMdCtx::digestFinalXof(std::span<uint8_t> md) noexcept {
  return digestFinalXof(md.data(), md.size());
}
bool EvpMdCtx::digestFinalXof(uint8_t* md, size_t len) noexcept {
  return 1 == EVP_DigestFinalXOF(ctx_.get(), md, len);
}
bool EvpMdCtx::reset() noexcept {
  return 1 == EVP_MD_CTX_reset(ctx_.get());
}
EvpMdCtx EvpMdCtx::copy() const noexcept {
  EvpMdCtx result;
  if (0 == EVP_MD_CTX_copy_ex(result.ctx_.get(), ctx_.get())) {
    return EvpMdCtx(nullptr);
  }
  return result;
}
const EVP_MD* EvpMdCtx::md() const noexcept {
  return EVP_MD_CTX_md(ctx_.get());
}
EVP_PKEY_CTX* EvpMdCtx::pkeyCtx() const noexcept {
  return EVP_MD_CTX_pkey_ctx(ctx_.get());
}
void EvpMdCtx::setPkeyCtx(EVP_PKEY_CTX* pctx) noexcept {
  EVP_MD_CTX_set_pkey_ctx(ctx_.get(), pctx);
}
bool EvpMdCtx::ctrl(int cmd, int p1, void* p2) noexcept {
  return 1 == EVP_MD_CTX_ctrl(ctx_.get(), cmd, p1, p2);
}
void EvpMdCtx::setFlags(int flags) noexcept {
  EVP_MD_CTX_set_flags(ctx_.get(), flags);
}
void EvpMdCtx::clearFlags(int flags) noexcept {
  EVP_MD_CTX_clear_flags(ctx_.get(), flags);
}
int EvpMdCtx::testFlags(int flags) const noexcept {
  return EVP_MD_CTX_test_flags(ctx_.get(), flags);
}
bool EvpMdCtx::digestSignInit(
    EVP_PKEY_CTX** pctx,
    const EVP_MD* type,
    EVP_PKEY* pkey) noexcept {
  return 1 == EVP_DigestSignInit(ctx_.get(), pctx, type, nullptr, pkey);
}
bool EvpMdCtx::digestSignUpdate(std::span<const uint8_t> data) noexcept {
  return digestSignUpdate(data.data(), data.size());
}
bool EvpMdCtx::digestSignUpdate(const void* data, size_t count) noexcept {
  // EVP_DigestSignUpdate is a macro that calls EVP_DigestUpdate
  return 1 == EVP_DigestUpdate(ctx_.get(), data, count);
}
bool EvpMdCtx::digestSignFinal(
    std::span<uint8_t> sig,
    size_t* siglen) noexcept {
  return digestSignFinal(sig.data(), siglen);
}
bool EvpMdCtx::digestSignFinal(uint8_t* sig, size_t* siglen) noexcept {
  return 1 == EVP_DigestSignFinal(ctx_.get(), sig, siglen);
}
bool EvpMdCtx::digestSign(
    std::span<uint8_t> sig,
    size_t* siglen,
    std::span<const uint8_t> tbs) noexcept {
  return digestSign(sig.data(), siglen, tbs.data(), tbs.size());
}
bool EvpMdCtx::digestSign(
    uint8_t* sig,
    size_t* siglen,
    const uint8_t* tbs,
    size_t tbslen) noexcept {
  return 1 == EVP_DigestSign(ctx_.get(), sig, siglen, tbs, tbslen);
}
bool EvpMdCtx::digestVerifyInit(
    EVP_PKEY_CTX** pctx,
    const EVP_MD* type,
    EVP_PKEY* pkey) noexcept {
  return 1 == EVP_DigestVerifyInit(ctx_.get(), pctx, type, nullptr, pkey);
}
bool EvpMdCtx::digestVerifyUpdate(std::span<const uint8_t> data) noexcept {
  return digestVerifyUpdate(data.data(), data.size());
}
bool EvpMdCtx::digestVerifyUpdate(const void* data, size_t count) noexcept {
  // EVP_DigestVerifyUpdate is a macro that calls EVP_DigestUpdate
  return 1 == EVP_DigestUpdate(ctx_.get(), data, count);
}
bool EvpMdCtx::digestVerifyFinal(std::span<const uint8_t> sig) noexcept {
  return digestVerifyFinal(sig.data(), sig.size());
}
bool EvpMdCtx::digestVerifyFinal(const uint8_t* sig, size_t siglen) noexcept {
  return 1 == EVP_DigestVerifyFinal(ctx_.get(), sig, siglen);
}
bool EvpMdCtx::digestVerify(
    std::span<const uint8_t> sig,
    std::span<const uint8_t> tbs) noexcept {
  return digestVerify(sig.data(), sig.size(), tbs.data(), tbs.size());
}
bool EvpMdCtx::digestVerify(
    const uint8_t* sig,
    size_t siglen,
    const uint8_t* tbs,
    size_t tbslen) noexcept {
  return 1 == EVP_DigestVerify(ctx_.get(), sig, siglen, tbs, tbslen);
}
bool EvpMdCtx::signInit(const EVP_MD* type) noexcept {
  // EVP_SignInit is a macro that calls EVP_DigestInit
  return 1 == EVP_DigestInit(ctx_.get(), type);
}
bool EvpMdCtx::signUpdate(std::span<const uint8_t> data) noexcept {
  return signUpdate(data.data(), data.size());
}
bool EvpMdCtx::signUpdate(const void* data, size_t count) noexcept {
  // EVP_SignUpdate is a macro that calls EVP_DigestUpdate
  return 1 == EVP_DigestUpdate(ctx_.get(), data, count);
}
bool EvpMdCtx::signFinal(
    std::span<uint8_t> sig,
    uint32_t* siglen,
    EVP_PKEY* pkey) noexcept {
  return signFinal(sig.data(), siglen, pkey);
}
bool EvpMdCtx::signFinal(
    uint8_t* sig,
    uint32_t* siglen,
    EVP_PKEY* pkey) noexcept {
  return 1 == EVP_SignFinal(ctx_.get(), sig, siglen, pkey);
}
bool EvpMdCtx::verifyInit(const EVP_MD* type) noexcept {
  // EVP_VerifyInit is a macro that calls EVP_DigestInit
  return 1 == EVP_DigestInit(ctx_.get(), type);
}
bool EvpMdCtx::verifyUpdate(std::span<const uint8_t> data) noexcept {
  return verifyUpdate(data.data(), data.size());
}
bool EvpMdCtx::verifyUpdate(const void* data, size_t count) noexcept {
  // EVP_VerifyUpdate is a macro that calls EVP_DigestUpdate
  return 1 == EVP_DigestUpdate(ctx_.get(), data, count);
}
bool EvpMdCtx::verifyFinal(
    std::span<const uint8_t> sig,
    EVP_PKEY* pkey) noexcept {
  return verifyFinal(sig.data(), static_cast<uint32_t>(sig.size()), pkey);
}
bool EvpMdCtx::verifyFinal(
    const uint8_t* sig,
    uint32_t siglen,
    EVP_PKEY* pkey) noexcept {
  return 1 == EVP_VerifyFinal(ctx_.get(), sig, siglen, pkey);
}

} // namespace meta_crypto::osslpp
