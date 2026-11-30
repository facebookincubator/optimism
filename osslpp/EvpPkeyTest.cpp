// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <stddef.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "meta_crypto/osslpp/EvpPkey.h"
#include "meta_crypto/osslpp/Rsa.h"
#include "meta_crypto/osslpp/smartpointers/EvpPkey.h"
#include "meta_crypto/util/Hex.h"

namespace meta_crypto::osslpp {
namespace {

// Test vectors for Ed25519
struct Ed25519TestVector {
  const std::string_view private_key_hex;
  const std::string_view public_key_hex;
  const std::string_view message_hex;
  const std::string_view signature_hex;

  std::vector<uint8_t> privateKey() const {
    return hex::toBytes(private_key_hex);
  }

  std::vector<uint8_t> publicKey() const {
    return hex::toBytes(public_key_hex);
  }

  std::vector<uint8_t> message() const {
    return hex::toBytes(message_hex);
  }

  std::vector<uint8_t> signature() const {
    return hex::toBytes(signature_hex);
  }
};

std::span<const Ed25519TestVector> ed25519TestVectors() {
  static const std::vector<Ed25519TestVector>* kTestVectors = new std::vector<
      Ed25519TestVector>({
      // RFC 8032 Test Vector 1
      Ed25519TestVector{
          .private_key_hex =
              "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
          .public_key_hex =
              "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
          .message_hex = "",
          .signature_hex =
              "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
              "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
      },
      // RFC 8032 Test Vector 2
      Ed25519TestVector{
          .private_key_hex =
              "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
          .public_key_hex =
              "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
          .message_hex = "72",
          .signature_hex =
              "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
              "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
      },
  });
  return *kTestVectors;
}

// Helper to generate a test RSA key
EvpPkey generateRsaKey() {
  auto ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  if (!ctx) {
    return EvpPkey(nullptr);
  }
  if (EVP_PKEY_keygen_init(ctx) != 1) {
    EVP_PKEY_CTX_free(ctx);
    return EvpPkey(nullptr);
  }
  if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) != 1) {
    EVP_PKEY_CTX_free(ctx);
    return EvpPkey(nullptr);
  }
  EVP_PKEY* pkey = nullptr;
  if (EVP_PKEY_keygen(ctx, &pkey) != 1) {
    EVP_PKEY_CTX_free(ctx);
    return EvpPkey(nullptr);
  }
  EVP_PKEY_CTX_free(ctx);
  return EvpPkey(pkey);
}

// Helper to generate a test EC key (EC keys have algorithm parameters)
EvpPkey generateEcKey() {
  auto ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  if (!ctx) {
    return EvpPkey(nullptr);
  }
  if (EVP_PKEY_keygen_init(ctx) != 1) {
    EVP_PKEY_CTX_free(ctx);
    return EvpPkey(nullptr);
  }
  if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) != 1) {
    EVP_PKEY_CTX_free(ctx);
    return EvpPkey(nullptr);
  }
  EVP_PKEY* pkey = nullptr;
  if (EVP_PKEY_keygen(ctx, &pkey) != 1) {
    EVP_PKEY_CTX_free(ctx);
    return EvpPkey(nullptr);
  }
  EVP_PKEY_CTX_free(ctx);
  return EvpPkey(pkey);
}

static_assert(std::is_same_v<
              decltype(&EvpPkey::get0Rsa),
              const RSA* (EvpPkey::*)() const noexcept>);
static_assert(std::is_same_v<
              decltype(&EvpPkey::get1Rsa),
              RSA* (EvpPkey::*)() const noexcept>);
static_assert(std::is_same_v<
              decltype(&EvpPkey::get0Dsa),
              const DSA* (EvpPkey::*)() const noexcept>);
static_assert(std::is_same_v<
              decltype(&EvpPkey::get1Dsa),
              DSA* (EvpPkey::*)() const noexcept>);
static_assert(std::is_same_v<
              decltype(&EvpPkey::get0Dh),
              const DH* (EvpPkey::*)() const noexcept>);
static_assert(std::is_same_v<
              decltype(&EvpPkey::get1Dh),
              DH* (EvpPkey::*)() const noexcept>);
static_assert(std::is_same_v<
              decltype(&EvpPkey::get0EcKey),
              const EC_KEY* (EvpPkey::*)() const noexcept>);
static_assert(std::is_same_v<
              decltype(&EvpPkey::get1EcKey),
              EC_KEY* (EvpPkey::*)() const noexcept>);

} // namespace

TEST(EvpPkeyTest, MakeUnique) {
  auto pkey = EvpPkey();
  ASSERT_NE(pkey.get(), nullptr);
}

TEST(EvpPkeyTest, FromSmartPtr) {
  UniquePtr<EVP_PKEY> pkey = MakeUnique<EVP_PKEY>();
  ASSERT_NE(pkey.get(), nullptr);

  auto evp_pkey = EvpPkey(std::move(pkey));
  ASSERT_NE(evp_pkey.get(), nullptr);
}

TEST(EvpPkeyTest, ConstructorFromEvpPkeyPtr) {
  EVP_PKEY* raw = EVP_PKEY_new();
  ASSERT_NE(raw, nullptr);

  auto pkey = EvpPkey(raw);
  ASSERT_NE(pkey.get(), nullptr);
  EXPECT_EQ(pkey.get(), raw);
}

TEST(EvpPkeyTest, ConstructorFromRsa) {
  Rsa rsa;
  ASSERT_TRUE(rsa.generateKey(2048, RSA_F4));

  auto pkey = EvpPkey(std::move(rsa));
  ASSERT_NE(pkey, nullptr);
  EXPECT_EQ(pkey.id(), EVP_PKEY_RSA);
  EXPECT_EQ(pkey.bits(), 2048);

  // The original Rsa should have been moved from
  EXPECT_EQ(rsa.get(), nullptr); // NOLINT(bugprone-use-after-move)
}

TEST(EvpPkeyTest, ConstructorFromRsaNoLeak) {
  // Test that if we create a valid RSA key and move it to EvpPkey,
  // there's no leak even if something goes wrong
  Rsa rsa;
  ASSERT_TRUE(rsa.generateKey(2048, RSA_F4));
  RSA* rsa_ptr = rsa.get();
  ASSERT_NE(rsa_ptr, nullptr);

  auto pkey = EvpPkey(std::move(rsa));
  ASSERT_NE(pkey, nullptr);

  // After successful construction, the RSA key should be owned by EVP_PKEY
  EXPECT_EQ(pkey.get0Rsa(), rsa_ptr);
}

TEST(EvpPkeyTest, RsaAccessorsPreserveOwnershipThroughConstEvpPkey) {
  UniquePtr<RSA> shared;

  {
    auto pkey = generateRsaKey();
    ASSERT_NE(pkey, nullptr);

    const EvpPkey& const_pkey = pkey;
    const RSA* borrowed = const_pkey.get0Rsa();
    ASSERT_NE(borrowed, nullptr);

    shared.reset(const_pkey.get1Rsa());
    ASSERT_NE(shared, nullptr);
    EXPECT_EQ(shared.get(), borrowed);
  }

  EXPECT_EQ(RSA_check_key(shared.get()), 1);
}

TEST(EvpPkeyTest, DupFrom) {
  auto pkey = generateRsaKey();
  ASSERT_NE(pkey, nullptr);

  auto dup = EvpPkey::dup_from(pkey.get());
  ASSERT_NE(dup, nullptr);

  // Both should point to the same underlying key (reference counted)
  EXPECT_EQ(pkey.cmp(dup), 1);
}

TEST(EvpPkeyTest, DupFromNull) {
  auto dup = EvpPkey::dup_from(nullptr);
  EXPECT_EQ(dup, nullptr);
}

TEST(EvpPkeyTest, Release) {
  auto pkey = EvpPkey();
  ASSERT_NE(pkey.get(), nullptr);

  EVP_PKEY* raw = pkey.release();
  ASSERT_NE(raw, nullptr);
  EXPECT_EQ(pkey.get(), nullptr);

  // Clean up the released pointer
  EVP_PKEY_free(raw);
}

TEST(EvpPkeyTest, BoolOperator) {
  auto pkey = EvpPkey();
  EXPECT_TRUE(pkey);

  auto null_pkey = EvpPkey(nullptr);
  EXPECT_FALSE(null_pkey);
}

TEST(EvpPkeyTest, NullptrComparison) {
  auto pkey = EvpPkey();
  EXPECT_NE(pkey, nullptr);
  EXPECT_FALSE(pkey == nullptr);

  auto null_pkey = EvpPkey(nullptr);
  EXPECT_EQ(null_pkey, nullptr);
  EXPECT_TRUE(null_pkey == nullptr);
}

TEST(EvpPkeyTest, Type) {
  auto pkey = generateRsaKey();
  ASSERT_NE(pkey, nullptr);

  int t = pkey.type();
  EXPECT_EQ(t, EVP_PKEY_RSA);
}

TEST(EvpPkeyTest, CmpOverloads) {
  auto pkey1 = generateRsaKey();
  auto pkey2 = generateRsaKey();
  ASSERT_NE(pkey1, nullptr);
  ASSERT_NE(pkey2, nullptr);

  // Compare with EvpPkey
  EXPECT_EQ(pkey1.cmp(pkey1), 1); // Same key
  EXPECT_NE(pkey1.cmp(pkey2), 1); // Different keys

  // Compare with EVP_PKEY*
  EXPECT_EQ(pkey1.cmp(pkey1.get()), 1);
  EXPECT_NE(pkey1.cmp(pkey2.get()), 1);
}

TEST(EvpPkeyTest, CmpParametersOverloads) {
  // Use EC keys which have algorithm parameters (curve)
  auto pkey1 = generateEcKey();
  auto pkey2 = generateEcKey();
  ASSERT_NE(pkey1, nullptr);
  ASSERT_NE(pkey2, nullptr);

  // Both EC keys use the same curve, so parameters should match
  EXPECT_EQ(pkey1.cmpParameters(pkey1), 1);
  EXPECT_EQ(pkey1.cmpParameters(pkey1.get()), 1);
  EXPECT_EQ(pkey1.cmpParameters(pkey2), 1);
  EXPECT_EQ(pkey1.cmpParameters(pkey2.get()), 1);
}

TEST(EvpPkeyTest, CopyParametersOverloads) {
  // For EC keys, copyParameters is more meaningful
  auto ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  ASSERT_NE(ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(ctx), 1);
  ASSERT_EQ(
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1), 1);

  EVP_PKEY* raw_pkey1 = nullptr;
  ASSERT_EQ(EVP_PKEY_keygen(ctx, &raw_pkey1), 1);
  auto pkey1 = EvpPkey(raw_pkey1);
  EVP_PKEY_CTX_free(ctx);

  // Create an empty key
  auto pkey2 = EvpPkey();

  // Copy parameters from EvpPkey
  EXPECT_TRUE(pkey2.copyParameters(pkey1));
  EXPECT_EQ(pkey2.cmpParameters(pkey1), 1);

  // Copy parameters from EVP_PKEY*
  auto pkey3 = EvpPkey();
  EXPECT_TRUE(pkey3.copyParameters(pkey1.get()));
  EXPECT_EQ(pkey3.cmpParameters(pkey1.get()), 1);
}

TEST(EvpPkeyTest, WriteBioReadBioPrivateKey) {
  auto pkey = generateRsaKey();
  ASSERT_NE(pkey, nullptr);

  // Write to BIO
  BIO* bio = BIO_new(BIO_s_mem());
  ASSERT_NE(bio, nullptr);

  ASSERT_TRUE(pkey.writeBioPrivateKey(bio));

  // Get the data from BIO and create a new BIO for reading
  char* data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  ASSERT_GT(len, 0);

  BIO* bio_read = BIO_new_mem_buf(data, len);
  ASSERT_NE(bio_read, nullptr);

  // Read back
  auto pkey2 = EvpPkey::readBioPrivateKey(bio_read);
  ASSERT_NE(pkey2, nullptr);

  EXPECT_EQ(pkey.cmp(pkey2), 1);

  BIO_free(bio_read);
  BIO_free(bio);
}

TEST(EvpPkeyTest, WriteBioReadBioPubKey) {
  auto pkey = generateRsaKey();
  ASSERT_NE(pkey, nullptr);

  // Write public key to BIO
  BIO* bio = BIO_new(BIO_s_mem());
  ASSERT_NE(bio, nullptr);

  ASSERT_TRUE(pkey.writeBioPubKey(bio));

  // Get the data from BIO and create a new BIO for reading
  char* data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  ASSERT_GT(len, 0);

  BIO* bio_read = BIO_new_mem_buf(data, len);
  ASSERT_NE(bio_read, nullptr);

  // Read back public key
  auto pkey2 = EvpPkey::readBioPubKey(bio_read);
  ASSERT_NE(pkey2, nullptr);

  // Public keys should match
  EXPECT_EQ(pkey.cmp(pkey2), 1);

  BIO_free(bio_read);
  BIO_free(bio);
}

TEST(EvpPkeyTest, WriteBioPkcs8PrivateKey) {
  auto pkey = generateRsaKey();
  ASSERT_NE(pkey, nullptr);

  BIO* bio = BIO_new(BIO_s_mem());
  ASSERT_NE(bio, nullptr);

  ASSERT_TRUE(pkey.writeBioPkcs8PrivateKey(bio));

  // Verify something was written
  char* data;
  long len = BIO_get_mem_data(bio, &data);
  EXPECT_GT(len, 0);
  EXPECT_NE(data, nullptr);

  BIO_free(bio);
}

TEST(EvpPkeyTest, FromX509PubKey) {
  // Generate a key
  auto pkey = generateRsaKey();
  ASSERT_NE(pkey, nullptr);

  // Create a self-signed certificate
  X509* x509 = X509_new();
  ASSERT_NE(x509, nullptr);

  X509_set_version(x509, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
  X509_gmtime_adj(X509_get_notBefore(x509), 0);
  X509_gmtime_adj(X509_get_notAfter(x509), 31536000L);
  X509_set_pubkey(x509, pkey.get());

  // Set subject name
  X509_NAME* name = X509_get_subject_name(x509);
  X509_NAME_add_entry_by_txt(
      name, "CN", MBSTRING_ASC, (const unsigned char*)"Test", -1, -1, 0);
  X509_set_issuer_name(x509, name);

  // Self-sign
  ASSERT_GT(X509_sign(x509, pkey.get(), EVP_sha256()), 0);

  // Extract public key from certificate
  auto extracted = EvpPkey::fromX509PubKey(x509);
  ASSERT_NE(extracted, nullptr);

  // Public keys should match
  EXPECT_EQ(pkey.cmp(extracted), 1);

  X509_free(x509);
}

TEST(EvpPkeyTest, FromX509PubKeyNull) {
  auto pkey = EvpPkey::fromX509PubKey(nullptr);
  EXPECT_EQ(pkey, nullptr);
}

TEST(EvpPkeyTest, D2iPrivateKey) {
  auto pkey = generateRsaKey();
  ASSERT_NE(pkey, nullptr);

  // Serialize private key to DER
  unsigned char* der = nullptr;
  int der_len = i2d_PrivateKey(pkey.get(), &der);
  ASSERT_GT(der_len, 0);
  ASSERT_NE(der, nullptr);

  // Deserialize
  const unsigned char* p = der;
  auto pkey2 = EvpPkey::d2iPrivateKey(EVP_PKEY_RSA, &p, der_len);
  ASSERT_NE(pkey2, nullptr);

  EXPECT_EQ(pkey.cmp(pkey2), 1);

  OPENSSL_free(der);
}

TEST(EvpPkeyTest, D2iPubKey) {
  auto pkey = generateRsaKey();
  ASSERT_NE(pkey, nullptr);

  // Serialize public key to DER
  unsigned char* der = nullptr;
  int der_len = i2d_PUBKEY(pkey.get(), &der);
  ASSERT_GT(der_len, 0);
  ASSERT_NE(der, nullptr);

  // Deserialize
  const unsigned char* p = der;
  auto pkey2 = EvpPkey::d2iPubKey(&p, der_len);
  ASSERT_NE(pkey2, nullptr);

  // Public keys should match
  EXPECT_EQ(pkey.cmp(pkey2), 1);

  OPENSSL_free(der);
}

TEST(EvpPkeyTest, GetRawPublicKeyEd25519) {
  auto v = ed25519TestVectors()[0];
  std::vector<uint8_t> private_key = v.privateKey();

  auto pkey = EvpPkey::newRawPrivateKey(EVP_PKEY_ED25519, nullptr, private_key);
  ASSERT_NE(pkey, nullptr);

  // Get raw public key size first
  size_t len = 0;
  ASSERT_TRUE(pkey.getRawPublicKey(nullptr, &len));
  EXPECT_EQ(len, 32);

  // Get raw public key
  std::vector<uint8_t> pub(len);
  ASSERT_TRUE(pkey.getRawPublicKey(pub, &len));
  EXPECT_EQ(hex::fromBytes(pub), v.public_key_hex);
}

TEST(EvpPkeyTest, Ed25519NewRawKeys) {
  for (const auto& v : ed25519TestVectors()) {
    std::vector<uint8_t> private_key = v.privateKey();
    std::vector<uint8_t> public_key = v.publicKey();

    // Create key from raw private key
    auto pkey_priv =
        EvpPkey::newRawPrivateKey(EVP_PKEY_ED25519, nullptr, private_key);
    ASSERT_NE(pkey_priv.get(), nullptr);
    EXPECT_EQ(pkey_priv.id(), EVP_PKEY_ED25519);
    EXPECT_EQ(pkey_priv.bits(), 253);

    // Extract public key and verify
    std::vector<uint8_t> extracted_pub(32);
    size_t extracted_pub_len = extracted_pub.size();
    ASSERT_TRUE(pkey_priv.getRawPublicKey(extracted_pub, &extracted_pub_len));
    EXPECT_EQ(extracted_pub_len, 32);
    EXPECT_EQ(hex::fromBytes(extracted_pub), v.public_key_hex);

    // Create key from raw public key
    auto pkey_pub =
        EvpPkey::newRawPublicKey(EVP_PKEY_ED25519, nullptr, public_key);
    ASSERT_NE(pkey_pub.get(), nullptr);
    EXPECT_EQ(pkey_pub.id(), EVP_PKEY_ED25519);
  }
}

TEST(EvpPkeyTest, NewRawKeysWithoutEngine) {
  auto v = ed25519TestVectors()[0];
  std::vector<uint8_t> private_key = v.privateKey();
  std::vector<uint8_t> public_key = v.publicKey();

  // Test versions without ENGINE parameter
  auto pkey_priv = EvpPkey::newRawPrivateKey(EVP_PKEY_ED25519, private_key);
  ASSERT_NE(pkey_priv, nullptr);
  EXPECT_EQ(pkey_priv.id(), EVP_PKEY_ED25519);

  auto pkey_pub = EvpPkey::newRawPublicKey(EVP_PKEY_ED25519, public_key);
  ASSERT_NE(pkey_pub, nullptr);
  EXPECT_EQ(pkey_pub.id(), EVP_PKEY_ED25519);
}

TEST(EvpPkeyTest, Ed25519KeyProperties) {
  auto v = ed25519TestVectors()[0];
  std::vector<uint8_t> private_key = v.privateKey();

  auto pkey = EvpPkey::newRawPrivateKey(EVP_PKEY_ED25519, nullptr, private_key);

  EXPECT_EQ(pkey.id(), EVP_PKEY_ED25519);
  EXPECT_EQ(pkey.baseId(), EVP_PKEY_ED25519);
  EXPECT_EQ(pkey.bits(), 253);
  EXPECT_GT(pkey.securityBits(), 0);
  EXPECT_GT(pkey.size(), 0);
  EXPECT_EQ(pkey.type(), EVP_PKEY_ED25519);
}

TEST(EvpPkeyTest, Ed25519Comparison) {
  auto v = ed25519TestVectors()[0];
  std::vector<uint8_t> private_key = v.privateKey();

  auto pkey1 =
      EvpPkey::newRawPrivateKey(EVP_PKEY_ED25519, nullptr, private_key);
  auto pkey2 =
      EvpPkey::newRawPrivateKey(EVP_PKEY_ED25519, nullptr, private_key);

  EXPECT_EQ(pkey1.cmp(pkey2), 1);
}

TEST(EvpPkeyTest, X25519KeyExchange) {
  // Generate two X25519 keys
  auto pctx1 = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
  ASSERT_NE(pctx1, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(pctx1), 1);
  EVP_PKEY* raw_pkey1 = nullptr;
  ASSERT_EQ(EVP_PKEY_keygen(pctx1, &raw_pkey1), 1);
  auto pkey1 = EvpPkey(raw_pkey1);
  EVP_PKEY_CTX_free(pctx1);

  auto pctx2 = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
  ASSERT_NE(pctx2, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(pctx2), 1);
  EVP_PKEY* raw_pkey2 = nullptr;
  ASSERT_EQ(EVP_PKEY_keygen(pctx2, &raw_pkey2), 1);
  auto pkey2 = EvpPkey(raw_pkey2);
  EVP_PKEY_CTX_free(pctx2);

  EXPECT_EQ(pkey1.id(), EVP_PKEY_X25519);
  EXPECT_EQ(pkey2.id(), EVP_PKEY_X25519);
  EXPECT_EQ(pkey1.bits(), 253);
  EXPECT_EQ(pkey2.bits(), 253);

  // Extract public keys
  std::vector<uint8_t> pub1(32);
  size_t pub1_len = pub1.size();
  ASSERT_TRUE(pkey1.getRawPublicKey(pub1, &pub1_len));
  EXPECT_EQ(pub1_len, 32);

  std::vector<uint8_t> pub2(32);
  size_t pub2_len = pub2.size();
  ASSERT_TRUE(pkey2.getRawPublicKey(pub2, &pub2_len));
  EXPECT_EQ(pub2_len, 32);

  // Verify keys are different
  EXPECT_NE(pkey1.cmp(pkey2), 1);
}

TEST(EvpPkeyTest, HmacKey) {
  std::vector<uint8_t> key(32, 0x42);
  auto pkey = EvpPkey::newMacKey(EVP_PKEY_HMAC, nullptr, key);
  EXPECT_EQ(pkey.id(), EVP_PKEY_HMAC);
}

TEST(EvpPkeyTest, HmacKeyWithoutEngine) {
  std::vector<uint8_t> key(32, 0x42);
  auto pkey = EvpPkey::newMacKey(EVP_PKEY_HMAC, key);
  EXPECT_EQ(pkey.id(), EVP_PKEY_HMAC);
}

TEST(EvpPkeyTest, CmacKey) {
  std::vector<uint8_t> key(16, 0x42);
  auto pkey = EvpPkey::newCmacKey(nullptr, key, EVP_aes_128_cbc());
  EXPECT_EQ(pkey.id(), EVP_PKEY_CMAC);
}

TEST(EvpPkeyTest, CmacKeyWithoutEngine) {
  std::vector<uint8_t> key(16, 0x42);
  auto pkey = EvpPkey::newCmacKey(key, EVP_aes_128_cbc());
  EXPECT_EQ(pkey.id(), EVP_PKEY_CMAC);
}

TEST(EvpPkeyTest, SetType) {
  auto pkey = EvpPkey();

  ASSERT_TRUE(pkey.setType(EVP_PKEY_RSA));
  EXPECT_EQ(pkey.id(), EVP_PKEY_RSA);
}

TEST(EvpPkeyTest, ConversionFrom) {
  EvpPkey pkey;
  ASSERT_NE(pkey.get(), nullptr);

  std::unique_ptr<EVP_PKEY, decltype([](EVP_PKEY* ptr) { EVP_PKEY_free(ptr); })>
      evp_pkey = std::move(pkey);
  ASSERT_NE(evp_pkey.get(), nullptr);
}

TEST(EvpPkeyTest, ConversionTo) {
  std::unique_ptr<EVP_PKEY, decltype([](EVP_PKEY* ptr) { EVP_PKEY_free(ptr); })>
      evp_pkey(EVP_PKEY_new());
  EvpPkey pkey(std::move(evp_pkey));
  ASSERT_NE(pkey.get(), nullptr);
}

TEST(EvpPkeyTest, CallTemplate) {
  auto v = ed25519TestVectors()[0];
  std::vector<uint8_t> private_key = v.privateKey();

  auto pkey = EvpPkey::newRawPrivateKey(EVP_PKEY_ED25519, nullptr, private_key);

  int id = pkey.call(EVP_PKEY_id);
  EXPECT_EQ(id, EVP_PKEY_ED25519);

  int bits = pkey.call(EVP_PKEY_bits);
  EXPECT_EQ(bits, 253);
}

} // namespace meta_crypto::osslpp
