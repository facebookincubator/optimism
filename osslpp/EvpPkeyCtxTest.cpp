// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/ossl_typ.h>
#include <openssl/rsa.h>
#include <stddef.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "meta_crypto/osslpp/EvpPkeyCtx.h"
#include "meta_crypto/osslpp/smartpointers/EvpPkeyCtx.h"

namespace meta_crypto::osslpp {
namespace {

TEST(EvpPkeyCtxTest, MakeWithId) {
  auto ctx = EvpPkeyCtx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
  ASSERT_NE(ctx.get(), nullptr);
}

TEST(EvpPkeyCtxTest, FromId) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);
  ASSERT_NE(ctx.get(), nullptr);
}

TEST(EvpPkeyCtxTest, FromIdEc) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_EC);
  ASSERT_NE(ctx.get(), nullptr);
}

TEST(EvpPkeyCtxTest, FromIdHkdf) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_HKDF);
  ASSERT_NE(ctx.get(), nullptr);
}

TEST(EvpPkeyCtxTest, ConstructorFromEvpPkey) {
  // Generate a key first
  auto keygen_ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);
  ASSERT_NE(keygen_ctx.get(), nullptr);

  ASSERT_TRUE(keygen_ctx.keygenInit());
  ASSERT_TRUE(keygen_ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(keygen_ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  // Create context from the key using the new constructor
  auto ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(ctx.get(), nullptr);

  // Verify we can use the context
  ASSERT_TRUE(ctx.signInit());

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, FromSmartPtr) {
  auto ctx_ptr =
      UniquePtr<EVP_PKEY_CTX>(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
  ASSERT_NE(ctx_ptr.get(), nullptr);

  auto ctx = EvpPkeyCtx(std::move(ctx_ptr));
  ASSERT_NE(ctx.get(), nullptr);
}

TEST(EvpPkeyCtxTest, SetRsaKeygenBits) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);
  ASSERT_NE(ctx.get(), nullptr);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  // Verify the key size
  ASSERT_EQ(EVP_PKEY_bits(pkey), 2048);

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, SetRsaPadding) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);
  ASSERT_NE(ctx.get(), nullptr);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  auto sign_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(sign_ctx.get(), nullptr);

  ASSERT_TRUE(sign_ctx.signInit());
  ASSERT_TRUE(sign_ctx.setRsaPadding(RSA_PKCS1_PSS_PADDING));

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, SetSignatureMd) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);
  ASSERT_NE(ctx.get(), nullptr);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  auto sign_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(sign_ctx.get(), nullptr);

  ASSERT_TRUE(sign_ctx.signInit());
  ASSERT_TRUE(sign_ctx.setSignatureMd(EVP_sha256()));

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, SetRsaOaepMd) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);
  ASSERT_NE(ctx.get(), nullptr);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  auto enc_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(enc_ctx.get(), nullptr);

  ASSERT_TRUE(enc_ctx.encryptInit());
  ASSERT_TRUE(enc_ctx.setRsaPadding(RSA_PKCS1_OAEP_PADDING));
  ASSERT_TRUE(enc_ctx.setRsaOaepMd(EVP_sha256()));

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, HkdfDerivation) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_HKDF);
  ASSERT_NE(ctx.get(), nullptr);

  ASSERT_TRUE(ctx.deriveInit());
  ASSERT_TRUE(ctx.setHkdfMd(EVP_sha256()));

  std::vector<uint8_t> salt = {0x00, 0x01, 0x02, 0x03};
  std::vector<uint8_t> key = {
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b};
  std::vector<uint8_t> info = {0xf0, 0xf1, 0xf2, 0xf3};

  ASSERT_TRUE(ctx.setHkdfSalt(salt.data(), static_cast<int>(salt.size())));
  ASSERT_TRUE(ctx.setHkdfKey(key.data(), static_cast<int>(key.size())));
  ASSERT_TRUE(ctx.addHkdfInfo(info.data(), static_cast<int>(info.size())));

  size_t outlen = 32;
  std::vector<uint8_t> out(outlen);
  ASSERT_TRUE(ctx.derive(out.data(), &outlen));
  ASSERT_EQ(outlen, 32);
}

TEST(EvpPkeyCtxTest, HkdfDerivationWithSpan) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_HKDF);
  ASSERT_NE(ctx.get(), nullptr);

  ASSERT_TRUE(ctx.deriveInit());
  ASSERT_TRUE(ctx.setHkdfMd(EVP_sha256()));

  std::vector<uint8_t> salt = {0x00, 0x01, 0x02, 0x03};
  std::vector<uint8_t> key = {
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b,
      0x0b};
  std::vector<uint8_t> info = {0xf0, 0xf1, 0xf2, 0xf3};

  ASSERT_TRUE(ctx.setHkdfSalt(std::span<const uint8_t>(salt)));
  ASSERT_TRUE(ctx.setHkdfKey(std::span<const uint8_t>(key)));
  ASSERT_TRUE(ctx.addHkdfInfo(std::span<const uint8_t>(info)));

  size_t outlen = 32;
  std::vector<uint8_t> out(outlen);
  ASSERT_TRUE(ctx.derive(std::span<uint8_t>(out), &outlen));
  ASSERT_EQ(outlen, 32);
}

TEST(EvpPkeyCtxTest, RsaKeygenAndSign) {
  // Generate RSA key
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  // Create signing context
  auto sign_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(sign_ctx, nullptr);

  // Sign data
  const std::string message = "Hello, World!";
  std::vector<uint8_t> tbs(32, 0);
  // Simple hash for testing
  for (size_t i = 0; i < message.size(); i++) {
    tbs[i % 32] ^= message[i];
  }

  ASSERT_TRUE(sign_ctx.signInit());

  size_t siglen = 0;
  ASSERT_TRUE(sign_ctx.sign(nullptr, &siglen, tbs.data(), tbs.size()));
  ASSERT_GT(siglen, 0);

  std::vector<uint8_t> signature(siglen);
  ASSERT_TRUE(sign_ctx.sign(signature.data(), &siglen, tbs.data(), tbs.size()));

  // Verify signature
  auto verify_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(verify_ctx, nullptr);

  ASSERT_TRUE(verify_ctx.verifyInit());
  ASSERT_TRUE(
      verify_ctx.verify(signature.data(), siglen, tbs.data(), tbs.size()));

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, RsaSignWithPssPadding) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  auto sign_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(sign_ctx, nullptr);

  std::vector<uint8_t> tbs(32, 0x42);

  ASSERT_TRUE(sign_ctx.signInit());
  ASSERT_TRUE(sign_ctx.setRsaPadding(RSA_PKCS1_PSS_PADDING));
  ASSERT_TRUE(sign_ctx.setSignatureMd(EVP_sha256()));

  size_t siglen = 0;
  ASSERT_TRUE(sign_ctx.sign(nullptr, &siglen, tbs.data(), tbs.size()));
  ASSERT_GT(siglen, 0);

  std::vector<uint8_t> signature(siglen);
  ASSERT_TRUE(sign_ctx.sign(signature.data(), &siglen, tbs.data(), tbs.size()));

  // Verify
  auto verify_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(verify_ctx, nullptr);

  ASSERT_TRUE(verify_ctx.verifyInit());
  ASSERT_TRUE(verify_ctx.setRsaPadding(RSA_PKCS1_PSS_PADDING));
  ASSERT_TRUE(verify_ctx.setSignatureMd(EVP_sha256()));
  ASSERT_TRUE(
      verify_ctx.verify(signature.data(), siglen, tbs.data(), tbs.size()));

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, RsaEncryptDecrypt) {
  // Generate RSA key
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  // Encrypt
  const std::string plaintext = "Secret message";
  std::vector<uint8_t> plaintext_buf(plaintext.begin(), plaintext.end());

  auto enc_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(enc_ctx, nullptr);
  ASSERT_TRUE(enc_ctx.encryptInit());

  size_t outlen = 0;
  ASSERT_TRUE(enc_ctx.encrypt(
      nullptr, &outlen, plaintext_buf.data(), plaintext_buf.size()));
  ASSERT_GT(outlen, 0);

  std::vector<uint8_t> ciphertext(outlen);
  ASSERT_TRUE(enc_ctx.encrypt(
      ciphertext.data(), &outlen, plaintext_buf.data(), plaintext_buf.size()));
  ciphertext.resize(outlen);

  // Decrypt
  auto dec_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(dec_ctx, nullptr);
  ASSERT_TRUE(dec_ctx.decryptInit());

  outlen = 0;
  ASSERT_TRUE(
      dec_ctx.decrypt(nullptr, &outlen, ciphertext.data(), ciphertext.size()));
  ASSERT_GT(outlen, 0);

  std::vector<uint8_t> decrypted(outlen);
  ASSERT_TRUE(dec_ctx.decrypt(
      decrypted.data(), &outlen, ciphertext.data(), ciphertext.size()));
  decrypted.resize(outlen);

  ASSERT_EQ(plaintext_buf, decrypted);

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, RsaOaepEncryptDecrypt) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  // Encrypt with OAEP
  const std::string plaintext = "Secret message";
  std::vector<uint8_t> plaintext_buf(plaintext.begin(), plaintext.end());

  auto enc_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(enc_ctx, nullptr);
  ASSERT_TRUE(enc_ctx.encryptInit());
  ASSERT_TRUE(enc_ctx.setRsaPadding(RSA_PKCS1_OAEP_PADDING));
  ASSERT_TRUE(enc_ctx.setRsaOaepMd(EVP_sha256()));

  size_t outlen = 0;
  ASSERT_TRUE(enc_ctx.encrypt(
      nullptr, &outlen, plaintext_buf.data(), plaintext_buf.size()));
  ASSERT_GT(outlen, 0);

  std::vector<uint8_t> ciphertext(outlen);
  ASSERT_TRUE(enc_ctx.encrypt(
      ciphertext.data(), &outlen, plaintext_buf.data(), plaintext_buf.size()));
  ciphertext.resize(outlen);

  // Decrypt with OAEP
  auto dec_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(dec_ctx, nullptr);
  ASSERT_TRUE(dec_ctx.decryptInit());
  ASSERT_TRUE(dec_ctx.setRsaPadding(RSA_PKCS1_OAEP_PADDING));
  ASSERT_TRUE(dec_ctx.setRsaOaepMd(EVP_sha256()));

  outlen = 0;
  ASSERT_TRUE(
      dec_ctx.decrypt(nullptr, &outlen, ciphertext.data(), ciphertext.size()));
  ASSERT_GT(outlen, 0);

  std::vector<uint8_t> decrypted(outlen);
  ASSERT_TRUE(dec_ctx.decrypt(
      decrypted.data(), &outlen, ciphertext.data(), ciphertext.size()));
  decrypted.resize(outlen);

  ASSERT_EQ(plaintext_buf, decrypted);

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, SpanAPIs) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  auto sign_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(sign_ctx, nullptr);

  const std::string message = "Test message";
  std::vector<uint8_t> tbs(32, 0);
  for (size_t i = 0; i < message.size(); i++) {
    tbs[i % 32] ^= message[i];
  }

  ASSERT_TRUE(sign_ctx.signInit());

  size_t siglen = 0;
  ASSERT_TRUE(sign_ctx.sign(
      std::span<uint8_t>(), &siglen, std::span<const uint8_t>(tbs)));
  ASSERT_GT(siglen, 0);

  std::vector<uint8_t> signature(siglen);
  ASSERT_TRUE(sign_ctx.sign(
      std::span<uint8_t>(signature), &siglen, std::span<const uint8_t>(tbs)));

  auto verify_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(verify_ctx, nullptr);

  ASSERT_TRUE(verify_ctx.verifyInit());
  ASSERT_TRUE(verify_ctx.verify(
      std::span<const uint8_t>(signature), std::span<const uint8_t>(tbs)));

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, EcdhKeyDerivation) {
  // Generate first EC key
  auto ctx1 = EvpPkeyCtx::fromId(EVP_PKEY_EC);
  ASSERT_NE(ctx1, nullptr);

  ASSERT_TRUE(ctx1.keygenInit());
  ASSERT_TRUE(ctx1.ctrl(
      EVP_PKEY_EC,
      EVP_PKEY_OP_KEYGEN,
      EVP_PKEY_CTRL_EC_PARAMGEN_CURVE_NID,
      NID_X9_62_prime256v1,
      nullptr));

  EVP_PKEY* pkey1 = nullptr;
  ASSERT_TRUE(ctx1.keygen(&pkey1));
  ASSERT_NE(pkey1, nullptr);

  // Generate second EC key
  auto ctx2 = EvpPkeyCtx::fromId(EVP_PKEY_EC);
  ASSERT_NE(ctx2, nullptr);

  ASSERT_TRUE(ctx2.keygenInit());
  ASSERT_TRUE(ctx2.ctrl(
      EVP_PKEY_EC,
      EVP_PKEY_OP_KEYGEN,
      EVP_PKEY_CTRL_EC_PARAMGEN_CURVE_NID,
      NID_X9_62_prime256v1,
      nullptr));

  EVP_PKEY* pkey2 = nullptr;
  ASSERT_TRUE(ctx2.keygen(&pkey2));
  ASSERT_NE(pkey2, nullptr);

  // Derive shared secret from pkey1's perspective
  auto derive_ctx1 = EvpPkeyCtx(pkey1);
  ASSERT_NE(derive_ctx1, nullptr);

  ASSERT_TRUE(derive_ctx1.deriveInit());
  ASSERT_TRUE(derive_ctx1.deriveSetPeer(pkey2));

  size_t keylen1 = 0;
  ASSERT_TRUE(derive_ctx1.derive(nullptr, &keylen1));
  ASSERT_GT(keylen1, 0);

  std::vector<uint8_t> secret1(keylen1);
  ASSERT_TRUE(derive_ctx1.derive(secret1.data(), &keylen1));
  secret1.resize(keylen1);

  // Derive shared secret from pkey2's perspective
  auto derive_ctx2 = EvpPkeyCtx(pkey2);
  ASSERT_NE(derive_ctx2, nullptr);

  ASSERT_TRUE(derive_ctx2.deriveInit());
  ASSERT_TRUE(derive_ctx2.deriveSetPeer(pkey1));

  size_t keylen2 = 0;
  ASSERT_TRUE(derive_ctx2.derive(nullptr, &keylen2));
  ASSERT_GT(keylen2, 0);

  std::vector<uint8_t> secret2(keylen2);
  ASSERT_TRUE(derive_ctx2.derive(secret2.data(), &keylen2));
  secret2.resize(keylen2);

  // Shared secrets should match
  ASSERT_EQ(secret1, secret2);

  EVP_PKEY_free(pkey1);
  EVP_PKEY_free(pkey2);
}

TEST(EvpPkeyCtxTest, CtrlOperations) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);

  ASSERT_TRUE(ctx.keygenInit());

  // Test ctrl operation
  ASSERT_TRUE(ctx.ctrl(
      EVP_PKEY_RSA,
      EVP_PKEY_OP_KEYGEN,
      EVP_PKEY_CTRL_RSA_KEYGEN_BITS,
      2048,
      nullptr));

  // Test getOperation
  int op = ctx.getOperation();
  ASSERT_EQ(op, EVP_PKEY_OP_KEYGEN);
}

TEST(EvpPkeyCtxTest, Dup) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);

  ASSERT_TRUE(ctx.keygenInit());

  auto dup_ctx = ctx.dup();
  ASSERT_NE(dup_ctx, nullptr);
  ASSERT_NE(dup_ctx.get(), nullptr);
  ASSERT_NE(dup_ctx.get(), ctx.get());

  // Both contexts should be able to perform operations
  int op1 = ctx.getOperation();
  int op2 = dup_ctx.getOperation();
  ASSERT_EQ(op1, op2);
  ASSERT_EQ(op1, EVP_PKEY_OP_KEYGEN);
}

TEST(EvpPkeyCtxTest, ConvertionFrom) {
  EvpPkeyCtx ctx(
      UniquePtr<EVP_PKEY_CTX>(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)));
  ASSERT_NE(ctx.get(), nullptr);

  std::unique_ptr<EVP_PKEY_CTX, decltype([](EVP_PKEY_CTX* ptr) {
                    EVP_PKEY_CTX_free(ptr);
                  })>
      ctx_ptr = std::move(ctx);

  ASSERT_NE(ctx_ptr.get(), nullptr);
}

TEST(EvpPkeyCtxTest, ConvertionTo) {
  std::unique_ptr<EVP_PKEY_CTX, decltype([](EVP_PKEY_CTX* ptr) {
                    EVP_PKEY_CTX_free(ptr);
                  })>
      ctx_ptr(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
  EvpPkeyCtx ctx(std::move(ctx_ptr));
  ASSERT_NE(ctx.get(), nullptr);
}

TEST(EvpPkeyCtxTest, CallAPI) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);

  ASSERT_EQ(1, ctx.call(EVP_PKEY_keygen_init));

  int result = ctx.call(
      EVP_PKEY_CTX_ctrl,
      EVP_PKEY_RSA,
      EVP_PKEY_OP_KEYGEN,
      EVP_PKEY_CTRL_RSA_KEYGEN_BITS,
      2048,
      nullptr);
  ASSERT_TRUE(result > 0);

  EVP_PKEY* pkey = nullptr;
  ASSERT_EQ(1, ctx.call(EVP_PKEY_keygen, &pkey));
  ASSERT_NE(pkey, nullptr);

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, SetRsaPssSaltlen) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);
  ASSERT_NE(ctx.get(), nullptr);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  auto sign_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(sign_ctx.get(), nullptr);

  ASSERT_TRUE(sign_ctx.signInit());
  ASSERT_TRUE(sign_ctx.setRsaPadding(RSA_PKCS1_PSS_PADDING));
  ASSERT_TRUE(sign_ctx.setRsaPssSaltlen(RSA_PSS_SALTLEN_DIGEST));

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, SetRsaMgf1Md) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);
  ASSERT_NE(ctx.get(), nullptr);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  auto sign_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(sign_ctx.get(), nullptr);

  ASSERT_TRUE(sign_ctx.signInit());
  ASSERT_TRUE(sign_ctx.setRsaPadding(RSA_PKCS1_PSS_PADDING));
  ASSERT_TRUE(sign_ctx.setRsaMgf1Md(EVP_sha256()));

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, SetRsaKeygenPubexp) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);
  ASSERT_NE(ctx.get(), nullptr);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  // Set public exponent to 65537 (F4)
  BIGNUM* pubexp = BN_new();
  ASSERT_NE(pubexp, nullptr);
  ASSERT_TRUE(BN_set_word(pubexp, RSA_F4));

  // Note: setRsaKeygenPubexp takes ownership of the BIGNUM
  ASSERT_TRUE(ctx.setRsaKeygenPubexp(pubexp));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  // Verify the public exponent
  const RSA* rsa = EVP_PKEY_get0_RSA(pkey);
  ASSERT_NE(rsa, nullptr);
  const BIGNUM* e = RSA_get0_e(rsa);
  ASSERT_NE(e, nullptr);
  ASSERT_EQ(BN_get_word(e), RSA_F4);

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, SetEcParamgenCurveNid) {
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_EC);
  ASSERT_NE(ctx.get(), nullptr);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setEcParamgenCurveNid(NID_X9_62_prime256v1));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  // Verify the curve
  const EC_KEY* ec_key = EVP_PKEY_get0_EC_KEY(pkey);
  ASSERT_NE(ec_key, nullptr);
  const EC_GROUP* group = EC_KEY_get0_group(ec_key);
  ASSERT_NE(group, nullptr);
  ASSERT_EQ(EC_GROUP_get_curve_name(group), NID_X9_62_prime256v1);

  EVP_PKEY_free(pkey);
}

TEST(EvpPkeyCtxTest, RsaPssSignVerifyComplete) {
  // Generate RSA key
  auto ctx = EvpPkeyCtx::fromId(EVP_PKEY_RSA);
  ASSERT_NE(ctx.get(), nullptr);

  ASSERT_TRUE(ctx.keygenInit());
  ASSERT_TRUE(ctx.setRsaKeygenBits(2048));

  EVP_PKEY* pkey = nullptr;
  ASSERT_TRUE(ctx.keygen(&pkey));
  ASSERT_NE(pkey, nullptr);

  // Sign with PSS padding
  auto sign_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(sign_ctx.get(), nullptr);

  ASSERT_TRUE(sign_ctx.signInit());
  ASSERT_TRUE(sign_ctx.setRsaPadding(RSA_PKCS1_PSS_PADDING));
  ASSERT_TRUE(sign_ctx.setSignatureMd(EVP_sha256()));
  ASSERT_TRUE(sign_ctx.setRsaMgf1Md(EVP_sha256()));
  ASSERT_TRUE(sign_ctx.setRsaPssSaltlen(RSA_PSS_SALTLEN_DIGEST));

  // Create a test hash (SHA-256 output is 32 bytes)
  std::vector<uint8_t> tbs(32, 0x42);

  // Get signature length
  size_t siglen = 0;
  ASSERT_TRUE(sign_ctx.sign(nullptr, &siglen, tbs.data(), tbs.size()));
  ASSERT_GT(siglen, 0);

  // Sign
  std::vector<uint8_t> signature(siglen);
  ASSERT_TRUE(sign_ctx.sign(signature.data(), &siglen, tbs.data(), tbs.size()));
  signature.resize(siglen);

  // Verify with PSS padding
  auto verify_ctx = EvpPkeyCtx(pkey);
  ASSERT_NE(verify_ctx.get(), nullptr);

  ASSERT_TRUE(verify_ctx.verifyInit());
  ASSERT_TRUE(verify_ctx.setRsaPadding(RSA_PKCS1_PSS_PADDING));
  ASSERT_TRUE(verify_ctx.setSignatureMd(EVP_sha256()));
  ASSERT_TRUE(verify_ctx.setRsaMgf1Md(EVP_sha256()));
  ASSERT_TRUE(verify_ctx.setRsaPssSaltlen(RSA_PSS_SALTLEN_DIGEST));

  ASSERT_TRUE(verify_ctx.verify(
      signature.data(), signature.size(), tbs.data(), tbs.size()));

  EVP_PKEY_free(pkey);
}

} // namespace
} // namespace meta_crypto::osslpp
