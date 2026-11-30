// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/ossl_typ.h>
#include <stddef.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "meta_crypto/osslpp/EvpCipherCtx.h"
#include "meta_crypto/osslpp/smartpointers/EvpCipherCtx.h"
#include "meta_crypto/util/Hex.h"

namespace meta_crypto::osslpp {
namespace {
const size_t kKeyLength = 32;
const size_t kNonceLength = 12;
const size_t kTagLength = 16;
const EVP_CIPHER* (*EVP_algorithm)() = EVP_aes_256_gcm;

struct TestVector {
  const std::string_view key_hex;
  const std::string_view nonce_hex;
  const std::string_view aad_hex;
  const std::string_view plaintext_hex;
  const std::string_view ciphertext_hex;
  const std::string_view tag_hex;

  std::vector<uint8_t> key() const {
    return hex::toBytes(key_hex);
  }

  std::vector<uint8_t> nonce() const {
    return hex::toBytes(nonce_hex);
  }

  std::vector<uint8_t> plaintext() const {
    return hex::toBytes(plaintext_hex);
  }

  std::vector<uint8_t> ciphertext() const {
    return hex::toBytes(ciphertext_hex);
  }

  std::vector<uint8_t> tag() const {
    return hex::toBytes(tag_hex);
  }

  std::vector<uint8_t> aad() const {
    return hex::toBytes(aad_hex);
  }
};

std::span<const TestVector> testVectors() {
  static const std::vector<TestVector>* kTestVectors =
      new std::vector<TestVector>(
          {// Test Vector #1: Empty plaintext (zeros test case)
           TestVector{
               .key_hex = "00000000000000000000000000000000"
                          "00000000000000000000000000000000",
               .nonce_hex = "000000000000000000000000",
               .aad_hex = "",
               .plaintext_hex = "",
               .ciphertext_hex = "",
               .tag_hex = "530f8afbc74536b9a963b4f1c4cb738b",
           },
           // Test Vector #2: Plaintext test case
           TestVector{
               .key_hex = "feffe9928665731c6d6a8f9467308308"
                          "feffe9928665731c6d6a8f9467308308",
               .nonce_hex = "cafebabefacedbaddecaf888",
               .aad_hex = "",
               .plaintext_hex = "d9313225f88406e5a55909c5aff5269a"
                                "86a7a9531534f7da2e4c303d8a318a72"
                                "1c3c0c95956809532fcf0e2449a6b525"
                                "b16aedf5aa0de657ba637b391aafd255",
               .ciphertext_hex = "522dc1f099567d07f47f37a32a84427d"
                                 "643a8cdcbfe5c0c97598a2bd2555d1aa"
                                 "8cb08e48590dbb3da7b08b1056828838"
                                 "c5f61e6393ba7a0abcc9f662898015ad",
               .tag_hex = "b094dac5d93471bdec1a502270e3cc6c",
           },
           // Test Vector #3: AAD test case
           TestVector{
               .key_hex = "feffe9928665731c6d6a8f9467308308"
                          "feffe9928665731c6d6a8f9467308308",
               .nonce_hex = "cafebabefacedbaddecaf888",
               .aad_hex = "feedfacedeadbeeffeedfacedeadbeef"
                          "abaddad2",
               .plaintext_hex = "d9313225f88406e5a55909c5aff5269a"
                                "86a7a9531534f7da2e4c303d8a318a72"
                                "1c3c0c95956809532fcf0e2449a6b525"
                                "b16aedf5aa0de657ba637b39",
               .ciphertext_hex = "522dc1f099567d07f47f37a32a84427d"
                                 "643a8cdcbfe5c0c97598a2bd2555d1aa"
                                 "8cb08e48590dbb3da7b08b1056828838"
                                 "c5f61e6393ba7a0abcc9f662",
               .tag_hex = "76fc6ece0f4e1768cddf8853bb2d551b",
           }});
  return *kTestVectors;
}

void expectEncryptInitUsesCipher(
    auto init_fn,
    const EVP_CIPHER* (*algorithm)()) {
  std::vector<uint8_t> key(EVP_CIPHER_key_length(algorithm()), 0x00);
  std::vector<uint8_t> nonce(EVP_CIPHER_iv_length(algorithm()), 0x00);

  auto cipher = EvpCipherCtx::make();
  ASSERT_TRUE(init_fn(*cipher, key, nonce));
  ASSERT_EQ(EVP_CIPHER_CTX_cipher(cipher->get()), algorithm());
}

void expectDecryptInitUsesCipher(
    auto init_fn,
    const EVP_CIPHER* (*algorithm)()) {
  std::vector<uint8_t> key(EVP_CIPHER_key_length(algorithm()), 0x00);
  std::vector<uint8_t> nonce(EVP_CIPHER_iv_length(algorithm()), 0x00);

  auto cipher = EvpCipherCtx::make();
  ASSERT_TRUE(init_fn(*cipher, key, nonce));
  ASSERT_EQ(EVP_CIPHER_CTX_cipher(cipher->get()), algorithm());
}

void expectEncryptInitTypeUsesCipher(
    auto init_fn,
    const EVP_CIPHER* (*algorithm)()) {
  auto cipher = EvpCipherCtx::make();
  ASSERT_TRUE(init_fn(*cipher));
  ASSERT_EQ(EVP_CIPHER_CTX_cipher(cipher->get()), algorithm());
}

void expectDecryptInitTypeUsesCipher(
    auto init_fn,
    const EVP_CIPHER* (*algorithm)()) {
  auto cipher = EvpCipherCtx::make();
  ASSERT_TRUE(init_fn(*cipher));
  ASSERT_EQ(EVP_CIPHER_CTX_cipher(cipher->get()), algorithm());
}

} // namespace

TEST(EvpCipherCtxTest, MakeUnique) {
  auto cipher = EvpCipherCtx::make();
  ASSERT_NE(cipher, nullptr);
  ASSERT_NE(cipher->get(), nullptr);
}

TEST(EvpCipherCtxTest, FromSmartPtr) {
  UniquePtr<EVP_CIPHER_CTX> ctx = MakeUnique<EVP_CIPHER_CTX>();
  ASSERT_NE(ctx.get(), nullptr);

  auto cipher = std::make_unique<EvpCipherCtx>(std::move(ctx));
  ASSERT_NE(cipher, nullptr);
  ASSERT_NE(cipher->get(), nullptr);
}

TEST(EvpCipherCtxTest, EncryptDecrypt) {
  std::vector<uint8_t> empty;
  std::vector<uint8_t> key(kKeyLength, 0x00);
  std::vector<uint8_t> nonce(kNonceLength, 0x00);
  std::string plaintext_string = "Hello, World!";
  std::span<const uint8_t> plaintext(
      reinterpret_cast<const uint8_t*>(plaintext_string.data()),
      plaintext_string.size());

  std::vector<uint8_t> ciphertext(plaintext.size(), 0x00);
  std::vector<uint8_t> tag(kTagLength, 0x00);
  std::vector<uint8_t> decrypted(plaintext.size(), 0x00);

  {
    auto cipher = EvpCipherCtx::make();
    ASSERT_TRUE(cipher->encryptInitType(EVP_algorithm()));
    ASSERT_TRUE(cipher->encryptInitKey(key));
    ASSERT_TRUE(cipher->encryptInitNonce(nonce));
    int32_t ciphertext_out_size = ciphertext.size();
    ASSERT_TRUE(cipher->update(plaintext, ciphertext, &ciphertext_out_size));
    ASSERT_EQ(ciphertext.size(), ciphertext_out_size);
    ASSERT_TRUE(cipher->doFinal());
    ASSERT_TRUE(cipher->getTag(tag));
  }

  {
    auto cipher = EvpCipherCtx::make();
    ASSERT_TRUE(cipher->decryptInitType(EVP_algorithm()));
    ASSERT_TRUE(cipher->decryptInitKey(key));
    ASSERT_TRUE(cipher->decryptInitNonce(nonce));
    int32_t plaintext_out_size = plaintext.size();
    ASSERT_TRUE(cipher->update(ciphertext, decrypted, &plaintext_out_size));
    ASSERT_EQ(plaintext.size(), plaintext_out_size);
    ASSERT_TRUE(cipher->setTag(tag));
    ASSERT_TRUE(cipher->doFinal());
  }

  ASSERT_EQ(
      std::string_view(
          reinterpret_cast<const char*>(decrypted.data()), decrypted.size()),
      plaintext_string);
}

TEST(EvpCipherCtxTest, AlgorithmSpecificInitHelpers) {
  expectEncryptInitTypeUsesCipher(
      [](EvpCipherCtx& cipher) { return cipher.encryptInitAes128Cbc(); },
      EVP_aes_128_cbc);
  expectDecryptInitTypeUsesCipher(
      [](EvpCipherCtx& cipher) { return cipher.decryptInitAes128Cbc(); },
      EVP_aes_128_cbc);
  expectEncryptInitUsesCipher(
      [](EvpCipherCtx& cipher,
         const std::vector<uint8_t>& key,
         const std::vector<uint8_t>& nonce) {
        return cipher.encryptInitAes128Cbc(key, nonce);
      },
      EVP_aes_128_cbc);
  expectDecryptInitUsesCipher(
      [](EvpCipherCtx& cipher,
         const std::vector<uint8_t>& key,
         const std::vector<uint8_t>& nonce) {
        return cipher.decryptInitAes128Cbc(key, nonce);
      },
      EVP_aes_128_cbc);
  expectEncryptInitTypeUsesCipher(
      [](EvpCipherCtx& cipher) { return cipher.encryptInitAes256Cbc(); },
      EVP_aes_256_cbc);
  expectDecryptInitTypeUsesCipher(
      [](EvpCipherCtx& cipher) { return cipher.decryptInitAes256Cbc(); },
      EVP_aes_256_cbc);
  expectEncryptInitUsesCipher(
      [](EvpCipherCtx& cipher,
         const std::vector<uint8_t>& key,
         const std::vector<uint8_t>& nonce) {
        return cipher.encryptInitAes256Cbc(key, nonce);
      },
      EVP_aes_256_cbc);
  expectDecryptInitUsesCipher(
      [](EvpCipherCtx& cipher,
         const std::vector<uint8_t>& key,
         const std::vector<uint8_t>& nonce) {
        return cipher.decryptInitAes256Cbc(key, nonce);
      },
      EVP_aes_256_cbc);
  expectEncryptInitTypeUsesCipher(
      [](EvpCipherCtx& cipher) { return cipher.encryptInitAes128Ctr(); },
      EVP_aes_128_ctr);
  expectDecryptInitTypeUsesCipher(
      [](EvpCipherCtx& cipher) { return cipher.decryptInitAes128Ctr(); },
      EVP_aes_128_ctr);
  expectEncryptInitUsesCipher(
      [](EvpCipherCtx& cipher,
         const std::vector<uint8_t>& key,
         const std::vector<uint8_t>& nonce) {
        return cipher.encryptInitAes128Ctr(key, nonce);
      },
      EVP_aes_128_ctr);
  expectDecryptInitUsesCipher(
      [](EvpCipherCtx& cipher,
         const std::vector<uint8_t>& key,
         const std::vector<uint8_t>& nonce) {
        return cipher.decryptInitAes128Ctr(key, nonce);
      },
      EVP_aes_128_ctr);
  expectEncryptInitTypeUsesCipher(
      [](EvpCipherCtx& cipher) { return cipher.encryptInitAes256Ctr(); },
      EVP_aes_256_ctr);
  expectDecryptInitTypeUsesCipher(
      [](EvpCipherCtx& cipher) { return cipher.decryptInitAes256Ctr(); },
      EVP_aes_256_ctr);
  expectEncryptInitUsesCipher(
      [](EvpCipherCtx& cipher,
         const std::vector<uint8_t>& key,
         const std::vector<uint8_t>& nonce) {
        return cipher.encryptInitAes256Ctr(key, nonce);
      },
      EVP_aes_256_ctr);
  expectDecryptInitUsesCipher(
      [](EvpCipherCtx& cipher,
         const std::vector<uint8_t>& key,
         const std::vector<uint8_t>& nonce) {
        return cipher.decryptInitAes256Ctr(key, nonce);
      },
      EVP_aes_256_ctr);
  expectEncryptInitTypeUsesCipher(
      [](EvpCipherCtx& cipher) { return cipher.encryptInitAes128Gcm(); },
      EVP_aes_128_gcm);
  expectDecryptInitTypeUsesCipher(
      [](EvpCipherCtx& cipher) { return cipher.decryptInitAes128Gcm(); },
      EVP_aes_128_gcm);
  expectEncryptInitUsesCipher(
      [](EvpCipherCtx& cipher,
         const std::vector<uint8_t>& key,
         const std::vector<uint8_t>& nonce) {
        return cipher.encryptInitAes128Gcm(key, nonce);
      },
      EVP_aes_128_gcm);
  expectDecryptInitUsesCipher(
      [](EvpCipherCtx& cipher,
         const std::vector<uint8_t>& key,
         const std::vector<uint8_t>& nonce) {
        return cipher.decryptInitAes128Gcm(key, nonce);
      },
      EVP_aes_128_gcm);
  expectEncryptInitTypeUsesCipher(
      [](EvpCipherCtx& cipher) { return cipher.encryptInitAes256Gcm(); },
      EVP_aes_256_gcm);
  expectDecryptInitTypeUsesCipher(
      [](EvpCipherCtx& cipher) { return cipher.decryptInitAes256Gcm(); },
      EVP_aes_256_gcm);
  expectEncryptInitUsesCipher(
      [](EvpCipherCtx& cipher,
         const std::vector<uint8_t>& key,
         const std::vector<uint8_t>& nonce) {
        return cipher.encryptInitAes256Gcm(key, nonce);
      },
      EVP_aes_256_gcm);
  expectDecryptInitUsesCipher(
      [](EvpCipherCtx& cipher,
         const std::vector<uint8_t>& key,
         const std::vector<uint8_t>& nonce) {
        return cipher.decryptInitAes256Gcm(key, nonce);
      },
      EVP_aes_256_gcm);
}

TEST(EvpCipherCtxTest, WrapAllowGatesKeyWrapCipher) {
  std::vector<uint8_t> key(EVP_CIPHER_key_length(EVP_aes_128_wrap()), 0x00);
  std::vector<uint8_t> nonce(EVP_CIPHER_iv_length(EVP_aes_128_wrap()), 0xa6);

  auto rejected = EvpCipherCtx::make();
  EXPECT_FALSE(rejected->encryptInit(EVP_aes_128_wrap(), key, nonce));

  auto allowed = EvpCipherCtx::make();
  allowed->setWrapAllow(true);
  EXPECT_TRUE(allowed->encryptInit(EVP_aes_128_wrap(), key, nonce));
}

TEST(EvpCipherCtxTest, WrapAllowCanBeCleared) {
  std::vector<uint8_t> key(EVP_CIPHER_key_length(EVP_aes_256_wrap()), 0x00);
  std::vector<uint8_t> nonce(EVP_CIPHER_iv_length(EVP_aes_256_wrap()), 0xa6);

  auto cipher = EvpCipherCtx::make();
  cipher->setWrapAllow(true);
  cipher->setWrapAllow(false);
  EXPECT_FALSE(cipher->encryptInit(EVP_aes_256_wrap(), key, nonce));
}

TEST(EvpCipherCtxTest, BlockSizeMatchesInitializedCipher) {
  EXPECT_EQ(
      EvpCipherCtx::kAes128BlockSize,
      static_cast<size_t>(EVP_CIPHER_block_size(EVP_aes_128_cbc())));

  std::vector<uint8_t> key(EVP_CIPHER_key_length(EVP_aes_256_cbc()), 0x00);
  std::vector<uint8_t> nonce(EVP_CIPHER_iv_length(EVP_aes_256_cbc()), 0x00);
  auto expected = static_cast<size_t>(EVP_CIPHER_block_size(EVP_aes_256_cbc()));

  auto cipher = EvpCipherCtx::make();
  ASSERT_TRUE(cipher->encryptInitAes256Cbc(key, nonce));
  EXPECT_EQ(EvpCipherCtx::kAes256BlockSize, expected);
  EXPECT_EQ(cipher->blockSize(), expected);
}

TEST(EvpCipherCtxTest, SetNonceLengthUpdatesGcmContext) {
  auto cipher = EvpCipherCtx::make();
  ASSERT_TRUE(cipher->encryptInitAes256Gcm());

  EXPECT_EQ(
      EVP_CIPHER_CTX_iv_length(cipher->get()),
      EVP_CIPHER_iv_length(EVP_aes_256_gcm()));
  ASSERT_TRUE(cipher->setNonceLength(13));
  EXPECT_EQ(EVP_CIPHER_CTX_iv_length(cipher->get()), 13);
}

TEST(EvpCipherCtxTest, TestVectorRaw) {
  auto cipher = EvpCipherCtx::make();
  ASSERT_NE(cipher, nullptr);
  ASSERT_NE(cipher->get(), nullptr);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> nonce = v.nonce();
    std::vector<uint8_t> plaintext = v.plaintext();
    std::vector<uint8_t> aad = v.aad();

    std::vector<uint8_t> ciphertext(plaintext.size(), 0x00);
    std::vector<uint8_t> tag(kTagLength, 0x00);

    ASSERT_NE(
        EVP_EncryptInit_ex(
            cipher->get(), EVP_algorithm(), nullptr, key.data(), nonce.data()),
        0);

    int outlen = 0;
    ASSERT_NE(
        EVP_EncryptUpdate(
            cipher->get(),
            nullptr,
            &outlen,
            aad.data(),
            static_cast<int>(aad.size())),
        0);

    outlen = 0;
    ASSERT_NE(
        EVP_EncryptUpdate(
            cipher->get(),
            ciphertext.data(),
            &outlen,
            plaintext.data(),
            static_cast<int>(plaintext.size())),
        0);
    ASSERT_EQ(outlen, static_cast<int>(ciphertext.size()));

    outlen = 0;
    ASSERT_NE(EVP_EncryptFinal_ex(cipher->get(), nullptr, &outlen), 0);
    ASSERT_EQ(outlen, 0);
    ASSERT_NE(
        EVP_CIPHER_CTX_ctrl(
            cipher->get(), EVP_CTRL_GCM_GET_TAG, kTagLength, tag.data()),
        0);

    ASSERT_EQ(hex::fromBytes(tag), v.tag_hex);
    ASSERT_EQ(hex::fromBytes(ciphertext), v.ciphertext_hex);
  }
}

TEST(EvpCipherCtxTest, TestVectorCall) {
  auto cipher = EvpCipherCtx::make();
  ASSERT_NE(cipher, nullptr);
  ASSERT_NE(cipher->get(), nullptr);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> nonce = v.nonce();
    std::vector<uint8_t> plaintext = v.plaintext();
    std::vector<uint8_t> aad = v.aad();

    std::vector<uint8_t> ciphertext(plaintext.size(), 0x00);
    std::vector<uint8_t> tag(kTagLength, 0x00);

    ASSERT_NE(
        cipher->call(
            EVP_EncryptInit_ex,
            EVP_algorithm(),
            nullptr,
            key.data(),
            nonce.data()),
        0);

    int outlen = 0;
    ASSERT_NE(
        cipher->call(
            EVP_EncryptUpdate,
            nullptr,
            &outlen,
            aad.data(),
            static_cast<int>(aad.size())),
        0);

    outlen = 0;
    ASSERT_NE(
        cipher->call(
            EVP_EncryptUpdate,
            ciphertext.data(),
            &outlen,
            plaintext.data(),
            static_cast<int>(plaintext.size())),
        0);
    ASSERT_EQ(outlen, static_cast<int>(ciphertext.size()));

    outlen = 0;
    ASSERT_NE(cipher->call(EVP_EncryptFinal_ex, nullptr, &outlen), 0);
    ASSERT_EQ(outlen, 0);
    ASSERT_NE(
        cipher->call(
            EVP_CIPHER_CTX_ctrl, EVP_CTRL_GCM_GET_TAG, kTagLength, tag.data()),
        0);

    ASSERT_EQ(hex::fromBytes(tag), v.tag_hex);
    ASSERT_EQ(hex::fromBytes(ciphertext), v.ciphertext_hex);
  }
}

TEST(EvpCipherCtxTest, TestVectorErgonomic) {
  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> nonce = v.nonce();
    std::vector<uint8_t> plaintext = v.plaintext();
    std::vector<uint8_t> expected_ciphertext = v.ciphertext();
    std::vector<uint8_t> expected_tag = v.tag();
    std::vector<uint8_t> aad = v.aad();

    // Test encryption
    {
      std::vector<uint8_t> ciphertext(plaintext.size(), 0x00);
      std::vector<uint8_t> tag(kTagLength, 0x00);

      auto cipher = EvpCipherCtx::make();
      ASSERT_TRUE(cipher->encryptInitType(EVP_algorithm()));
      ASSERT_TRUE(cipher->encryptInitKey(key));
      ASSERT_TRUE(cipher->encryptInitNonce(nonce));
      ASSERT_TRUE(cipher->updateAad(aad));
      int32_t ciphertext_out_size = ciphertext.size();
      ASSERT_TRUE(cipher->update(plaintext, ciphertext, &ciphertext_out_size));
      ASSERT_EQ(ciphertext.size(), ciphertext_out_size);
      ASSERT_TRUE(cipher->doFinal());
      ASSERT_TRUE(cipher->getTag(tag));

      ASSERT_EQ(hex::fromBytes(tag), v.tag_hex);
      ASSERT_EQ(hex::fromBytes(ciphertext), v.ciphertext_hex);
    }

    // Test decryption
    {
      std::vector<uint8_t> decrypted(expected_ciphertext.size(), 0x00);

      auto cipher = EvpCipherCtx::make();
      ASSERT_TRUE(cipher->decryptInitType(EVP_algorithm()));
      ASSERT_TRUE(cipher->decryptInitKey(key));
      ASSERT_TRUE(cipher->decryptInitNonce(nonce));
      ASSERT_TRUE(cipher->updateAad(aad));
      int32_t decrypted_out_size = decrypted.size();
      ASSERT_TRUE(
          cipher->update(expected_ciphertext, decrypted, &decrypted_out_size));
      ASSERT_EQ(decrypted.size(), decrypted_out_size);
      ASSERT_TRUE(cipher->setTag(expected_tag));
      ASSERT_TRUE(cipher->doFinal());

      ASSERT_EQ(hex::fromBytes(decrypted), v.plaintext_hex);
    }
  }
}

TEST(EvpCipherCtxTest, ConvertionFrom) {
  EvpCipherCtx cipher;
  ASSERT_NE(cipher.get(), nullptr);

  std::unique_ptr<EVP_CIPHER_CTX, decltype([](EVP_CIPHER_CTX* ptr) {
                    EVP_CIPHER_CTX_free(ptr);
                  })>
      cipher_ctx = std::move(cipher);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> nonce = v.nonce();
    std::vector<uint8_t> plaintext = v.plaintext();
    std::vector<uint8_t> expected_ciphertext = v.ciphertext();
    std::vector<uint8_t> expected_tag = v.tag();
    std::vector<uint8_t> aad = v.aad();

    std::vector<uint8_t> ciphertext(plaintext.size(), 0x00);
    std::vector<uint8_t> tag(kTagLength, 0x00);

    ASSERT_NE(
        EVP_EncryptInit_ex(
            cipher_ctx.get(),
            EVP_algorithm(),
            nullptr,
            key.data(),
            nonce.data()),
        0);

    int outlen = 0;
    ASSERT_NE(
        EVP_EncryptUpdate(
            cipher_ctx.get(),
            nullptr,
            &outlen,
            aad.data(),
            static_cast<int>(aad.size())),
        0);

    outlen = 0;
    ASSERT_NE(
        EVP_EncryptUpdate(
            cipher_ctx.get(),
            ciphertext.data(),
            &outlen,
            plaintext.data(),
            static_cast<int>(plaintext.size())),
        0);
    ASSERT_EQ(outlen, static_cast<int>(ciphertext.size()));

    outlen = 0;
    ASSERT_NE(EVP_EncryptFinal_ex(cipher_ctx.get(), nullptr, &outlen), 0);
    ASSERT_EQ(outlen, 0);
    ASSERT_NE(
        EVP_CIPHER_CTX_ctrl(
            cipher_ctx.get(), EVP_CTRL_GCM_GET_TAG, kTagLength, tag.data()),
        0);

    ASSERT_EQ(hex::fromBytes(tag), v.tag_hex);
    ASSERT_EQ(hex::fromBytes(ciphertext), v.ciphertext_hex);
  }
}

TEST(EvpCipherCtxTest, ConvertionTo) {
  std::unique_ptr<EVP_CIPHER_CTX, decltype([](EVP_CIPHER_CTX* ptr) {
                    EVP_CIPHER_CTX_free(ptr);
                  })>
      cipher_ctx(EVP_CIPHER_CTX_new());
  EvpCipherCtx cipher(std::move(cipher_ctx));
  ASSERT_NE(cipher.get(), nullptr);

  for (const TestVector& v : testVectors()) {
    std::vector<uint8_t> key = v.key();
    std::vector<uint8_t> nonce = v.nonce();
    std::vector<uint8_t> plaintext = v.plaintext();
    std::vector<uint8_t> aad = v.aad();

    std::vector<uint8_t> ciphertext(v.ciphertext_hex.size() / 2, 0x00);
    std::vector<uint8_t> tag(v.tag_hex.size() / 2, 0x00);

    ASSERT_TRUE(cipher.encryptInitType(EVP_algorithm()));
    ASSERT_TRUE(cipher.encryptInitKey(key));
    ASSERT_TRUE(cipher.encryptInitNonce(nonce));
    ASSERT_TRUE(cipher.updateAad(aad));
    int32_t ciphertext_out_size = ciphertext.size();
    ASSERT_TRUE(cipher.update(plaintext, ciphertext, &ciphertext_out_size));
    ASSERT_EQ(ciphertext.size(), ciphertext_out_size);
    ASSERT_TRUE(cipher.doFinal());
    ASSERT_TRUE(cipher.getTag(tag));

    ASSERT_EQ(hex::fromBytes(tag), v.tag_hex);
    ASSERT_EQ(hex::fromBytes(ciphertext), v.ciphertext_hex);
  }
}

} // namespace meta_crypto::osslpp
