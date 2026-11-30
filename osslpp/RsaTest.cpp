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
#include <openssl/rsa.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "meta_crypto/osslpp/Rsa.h"
#include "meta_crypto/osslpp/smartpointers/Rsa.h"

namespace meta_crypto::osslpp {
namespace {

const int kKeyBits = 2048;
const uint64_t kExponent = RSA_F4;

} // namespace

TEST(RsaTest, MakeUnique) {
  auto rsa = Rsa();
  ASSERT_NE(rsa.get(), nullptr);
}

TEST(RsaTest, FromSmartPtr) {
  UniquePtr<RSA> rsa_ptr = MakeUnique<RSA>();
  ASSERT_NE(rsa_ptr.get(), nullptr);

  auto rsa = Rsa(std::move(rsa_ptr));
  ASSERT_NE(rsa.get(), nullptr);
}

TEST(RsaTest, GenerateKey) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));
  ASSERT_EQ(rsa.bits(), kKeyBits);
  ASSERT_GT(rsa.size(), 0);
  ASSERT_GT(rsa.securityBits(), 0);
  ASSERT_TRUE(rsa.checkKey());
}

TEST(RsaTest, PublicEncryptPrivateDecrypt) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  std::string plaintext_string = "Hello, World!";
  std::span<const uint8_t> plaintext(
      reinterpret_cast<const uint8_t*>(plaintext_string.data()),
      plaintext_string.size());

  std::vector<uint8_t> encrypted(rsa.size());
  std::vector<uint8_t> decrypted(rsa.size());

  int encrypted_len =
      rsa.publicEncrypt(plaintext, encrypted, RSA_PKCS1_OAEP_PADDING);
  ASSERT_GT(encrypted_len, 0);
  encrypted.resize(encrypted_len);

  int decrypted_len =
      rsa.privateDecrypt(encrypted, decrypted, RSA_PKCS1_OAEP_PADDING);
  ASSERT_GT(decrypted_len, 0);
  decrypted.resize(decrypted_len);

  ASSERT_EQ(
      std::string_view(
          reinterpret_cast<const char*>(decrypted.data()), decrypted.size()),
      plaintext_string);
}

TEST(RsaTest, PrivateEncryptPublicDecrypt) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  std::string plaintext_string = "Test message";
  std::span<const uint8_t> plaintext(
      reinterpret_cast<const uint8_t*>(plaintext_string.data()),
      plaintext_string.size());

  std::vector<uint8_t> encrypted(rsa.size());
  std::vector<uint8_t> decrypted(rsa.size());

  int encrypted_len =
      rsa.privateEncrypt(plaintext, encrypted, RSA_PKCS1_PADDING);
  ASSERT_GT(encrypted_len, 0);
  encrypted.resize(encrypted_len);

  int decrypted_len =
      rsa.publicDecrypt(encrypted, decrypted, RSA_PKCS1_PADDING);
  ASSERT_GT(decrypted_len, 0);
  decrypted.resize(decrypted_len);

  ASSERT_EQ(
      std::string_view(
          reinterpret_cast<const char*>(decrypted.data()), decrypted.size()),
      plaintext_string);
}

TEST(RsaTest, SignVerify) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  // Hash a message with SHA256
  std::string message_string = "Message to sign";
  std::vector<uint8_t> message_hash(EVP_MD_size(EVP_sha256()));

  EVP_MD_CTX* md_ctx = EVP_MD_CTX_new();
  ASSERT_NE(md_ctx, nullptr);
  ASSERT_EQ(EVP_DigestInit_ex(md_ctx, EVP_sha256(), nullptr), 1);
  ASSERT_EQ(
      EVP_DigestUpdate(md_ctx, message_string.data(), message_string.size()),
      1);
  unsigned int hash_len = 0;
  ASSERT_EQ(EVP_DigestFinal_ex(md_ctx, message_hash.data(), &hash_len), 1);
  EVP_MD_CTX_free(md_ctx);
  message_hash.resize(hash_len);

  std::vector<uint8_t> signature(rsa.size());
  uint32_t signature_len = 0;

  ASSERT_TRUE(rsa.sign(NID_sha256, message_hash, signature, &signature_len));
  ASSERT_GT(signature_len, 0);
  signature.resize(signature_len);

  ASSERT_TRUE(rsa.verify(NID_sha256, message_hash, signature));
}

TEST(RsaTest, GetSetKey) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  const BIGNUM* n = nullptr;
  const BIGNUM* e = nullptr;
  const BIGNUM* d = nullptr;
  rsa.getKey(&n, &e, &d);

  ASSERT_NE(n, nullptr);
  ASSERT_NE(e, nullptr);
  ASSERT_NE(d, nullptr);

  // Check exponent is correct
  ASSERT_EQ(BN_get_word(e), kExponent);
}

TEST(RsaTest, RawApiCall) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  int size = rsa.call(RSA_size);
  ASSERT_GT(size, 0);
  ASSERT_EQ(size, rsa.size());

  int bits = rsa.call(RSA_bits);
  ASSERT_EQ(bits, kKeyBits);
}

TEST(RsaTest, ConvertionFrom) {
  Rsa rsa;
  ASSERT_NE(rsa.get(), nullptr);

  std::unique_ptr<RSA, decltype([](RSA* ptr) { RSA_free(ptr); })> rsa_ptr =
      std::move(rsa);
  ASSERT_NE(rsa_ptr.get(), nullptr);

  ASSERT_EQ(
      RSA_generate_key_ex(
          rsa_ptr.get(),
          kKeyBits,
          [] {
            BIGNUM* bn = BN_new();
            BN_set_word(bn, kExponent);
            return bn;
          }(),
          nullptr),
      1);
}

TEST(RsaTest, ConvertionTo) {
  std::unique_ptr<RSA, decltype([](RSA* ptr) { RSA_free(ptr); })> rsa_ptr(
      RSA_new());
  Rsa rsa(std::move(rsa_ptr));
  ASSERT_NE(rsa.get(), nullptr);

  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));
  ASSERT_EQ(rsa.bits(), kKeyBits);
}

TEST(RsaTest, EncryptDecryptRaw) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  std::string plaintext_string = "Raw API test";
  std::span<const uint8_t> plaintext(
      reinterpret_cast<const uint8_t*>(plaintext_string.data()),
      plaintext_string.size());

  std::vector<uint8_t> encrypted(rsa.size());
  std::vector<uint8_t> decrypted(rsa.size());

  int encrypted_len = RSA_public_encrypt(
      static_cast<int>(plaintext.size()),
      plaintext.data(),
      encrypted.data(),
      rsa.get(),
      RSA_PKCS1_OAEP_PADDING);
  ASSERT_GT(encrypted_len, 0);

  int decrypted_len = RSA_private_decrypt(
      encrypted_len,
      encrypted.data(),
      decrypted.data(),
      rsa.get(),
      RSA_PKCS1_OAEP_PADDING);
  ASSERT_GT(decrypted_len, 0);
  decrypted.resize(decrypted_len);

  ASSERT_EQ(
      std::string_view(
          reinterpret_cast<const char*>(decrypted.data()), decrypted.size()),
      plaintext_string);
}

TEST(RsaTest, I2dD2iRSAPublicKey) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  // Serialize the public key
  std::vector<uint8_t> der_buffer(rsa.size() * 2);
  uint8_t* der_ptr = der_buffer.data();
  int der_len = rsa.i2dRSAPublicKey(&der_ptr);
  ASSERT_GT(der_len, 0);
  der_buffer.resize(der_len);

  // Deserialize the public key
  const uint8_t* der_read_ptr = der_buffer.data();
  Rsa rsa2 = Rsa::d2iRSAPublicKey(&der_read_ptr, der_len);
  ASSERT_NE(rsa2, nullptr);

  // Verify the key components match
  const BIGNUM* n1 = rsa.getN();
  const BIGNUM* e1 = rsa.getE();
  const BIGNUM* n2 = rsa2.getN();
  const BIGNUM* e2 = rsa2.getE();

  ASSERT_NE(n1, nullptr);
  ASSERT_NE(e1, nullptr);
  ASSERT_NE(n2, nullptr);
  ASSERT_NE(e2, nullptr);

  ASSERT_EQ(BN_cmp(n1, n2), 0);
  ASSERT_EQ(BN_cmp(e1, e2), 0);
}

TEST(RsaTest, GetNGetE) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  const BIGNUM* n = rsa.getN();
  const BIGNUM* e = rsa.getE();

  ASSERT_NE(n, nullptr);
  ASSERT_NE(e, nullptr);

  // Check exponent matches what we used for generation
  ASSERT_EQ(BN_get_word(e), kExponent);

  // Check modulus has correct bit size
  ASSERT_EQ(BN_num_bits(n), kKeyBits);
}

TEST(RsaTest, GetFactors) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  const BIGNUM* p = nullptr;
  const BIGNUM* q = nullptr;
  rsa.getFactors(&p, &q);

  ASSERT_NE(p, nullptr);
  ASSERT_NE(q, nullptr);

  // p and q should be prime factors, so they should have roughly half the bits
  ASSERT_GT(BN_num_bits(p), kKeyBits / 2 - 10);
  ASSERT_GT(BN_num_bits(q), kKeyBits / 2 - 10);
}

TEST(RsaTest, GetCrtParams) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  const BIGNUM* dmp1 = nullptr;
  const BIGNUM* dmq1 = nullptr;
  const BIGNUM* iqmp = nullptr;
  rsa.getCrtParams(&dmp1, &dmq1, &iqmp);

  ASSERT_NE(dmp1, nullptr);
  ASSERT_NE(dmq1, nullptr);
  ASSERT_NE(iqmp, nullptr);
}

TEST(RsaTest, PaddingCheckPKCS1Type2) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  std::string plaintext_string = "Test PKCS1 Type 2";
  std::span<const uint8_t> plaintext(
      reinterpret_cast<const uint8_t*>(plaintext_string.data()),
      plaintext_string.size());

  // Encrypt with raw RSA (no padding applied by wrapper)
  std::vector<uint8_t> encrypted(rsa.size());
  int encrypted_len =
      rsa.publicEncrypt(plaintext, encrypted, RSA_PKCS1_PADDING);
  ASSERT_GT(encrypted_len, 0);

  // Decrypt with no padding to get the padded message
  std::vector<uint8_t> decrypted_raw(rsa.size());
  int decrypted_raw_len = RSA_private_decrypt(
      encrypted_len,
      encrypted.data(),
      decrypted_raw.data(),
      rsa.get(),
      RSA_NO_PADDING);
  ASSERT_GT(decrypted_raw_len, 0);

  // Now use paddingCheckPKCS1Type2 to remove the padding
  std::vector<uint8_t> decrypted(rsa.size());
  int decrypted_len = rsa.paddingCheckPKCS1Type2(
      decrypted.data(),
      static_cast<int>(decrypted.size()),
      decrypted_raw.data() + 1, // Skip the first byte (block type)
      decrypted_raw_len - 1,
      rsa.size());
  ASSERT_GT(decrypted_len, 0);
  decrypted.resize(decrypted_len);

  ASSERT_EQ(
      std::string_view(
          reinterpret_cast<const char*>(decrypted.data()), decrypted.size()),
      plaintext_string);
}

TEST(RsaTest, PaddingCheckPKCS1OAEPMgf1) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  std::string plaintext_string = "Test OAEP MGF1";
  std::span<const uint8_t> plaintext(
      reinterpret_cast<const uint8_t*>(plaintext_string.data()),
      plaintext_string.size());

  // Encrypt with OAEP padding
  std::vector<uint8_t> encrypted(rsa.size());
  int encrypted_len =
      rsa.publicEncrypt(plaintext, encrypted, RSA_PKCS1_OAEP_PADDING);
  ASSERT_GT(encrypted_len, 0);

  // Decrypt with no padding to get the padded message
  std::vector<uint8_t> decrypted_raw(rsa.size());
  int decrypted_raw_len = RSA_private_decrypt(
      encrypted_len,
      encrypted.data(),
      decrypted_raw.data(),
      rsa.get(),
      RSA_NO_PADDING);
  ASSERT_GT(decrypted_raw_len, 0);

  // Now use paddingCheckPKCS1OAEPMgf1 to remove the padding
  std::vector<uint8_t> decrypted(rsa.size());
  int decrypted_len = rsa.paddingCheckPKCS1OAEPMgf1(
      decrypted.data(),
      static_cast<int>(decrypted.size()),
      decrypted_raw.data() + 1, // Skip the first byte
      decrypted_raw_len - 1,
      rsa.size(),
      nullptr, // No label
      0,
      EVP_sha1(), // Default hash for OAEP
      EVP_sha1()); // Default MGF1 hash
  ASSERT_GT(decrypted_len, 0);
  decrypted.resize(decrypted_len);

  ASSERT_EQ(
      std::string_view(
          reinterpret_cast<const char*>(decrypted.data()), decrypted.size()),
      plaintext_string);
}

TEST(RsaTest, PaddingAddAndVerifyPKCS1PSS) {
  auto rsa = Rsa();
  ASSERT_TRUE(rsa.generateKey(kKeyBits, kExponent));

  // Create a hash of a message
  std::string message_string = "Test PSS padding";
  std::vector<uint8_t> message_hash(EVP_MD_size(EVP_sha256()));

  EVP_MD_CTX* md_ctx = EVP_MD_CTX_new();
  ASSERT_NE(md_ctx, nullptr);
  ASSERT_EQ(EVP_DigestInit_ex(md_ctx, EVP_sha256(), nullptr), 1);
  ASSERT_EQ(
      EVP_DigestUpdate(md_ctx, message_string.data(), message_string.size()),
      1);
  unsigned int hash_len = 0;
  ASSERT_EQ(EVP_DigestFinal_ex(md_ctx, message_hash.data(), &hash_len), 1);
  EVP_MD_CTX_free(md_ctx);
  message_hash.resize(hash_len);

  // Add PSS padding
  std::vector<uint8_t> padded_message(rsa.size());
  int result = rsa.paddingAddPKCS1PSS(
      padded_message.data(),
      message_hash.data(),
      EVP_sha256(),
      RSA_PSS_SALTLEN_DIGEST);
  ASSERT_EQ(result, 1);

  // Verify PSS padding
  int verify_result = rsa.verifyPKCS1PSS(
      message_hash.data(),
      EVP_sha256(),
      padded_message.data(),
      RSA_PSS_SALTLEN_DIGEST);
  ASSERT_EQ(verify_result, 1);
}

} // namespace meta_crypto::osslpp
