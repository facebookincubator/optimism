// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/ossl_typ.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "meta_crypto/osslpp/EcKey.h"
#include "meta_crypto/osslpp/smartpointers/EcKey.h"

namespace meta_crypto::osslpp {
namespace {

TEST(EcKeyTest, MakeUnique) {
  auto ecKey = EcKey();
  ASSERT_NE(ecKey.get(), nullptr);
}

TEST(EcKeyTest, FromSmartPtr) {
  UniquePtr<EC_KEY> ecKey_ptr = MakeUnique<EC_KEY>();
  ASSERT_NE(ecKey_ptr.get(), nullptr);

  auto ecKey = EcKey(std::move(ecKey_ptr));
  ASSERT_NE(ecKey.get(), nullptr);
}

TEST(EcKeyTest, NewByCurveName) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);

  const EC_GROUP* group = ecKey.getGroup();
  ASSERT_NE(group, nullptr);
  EXPECT_EQ(EC_GROUP_get_curve_name(group), NID_X9_62_prime256v1);
}

TEST(EcKeyTest, GenerateKey) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);

  ASSERT_TRUE(ecKey.generateKey());

  // Verify keys are set
  const BIGNUM* priv_key = ecKey.getPrivateKey();
  const EC_POINT* pub_key = ecKey.getPublicKey();

  ASSERT_NE(priv_key, nullptr);
  ASSERT_NE(pub_key, nullptr);
}

TEST(EcKeyTest, CheckKey) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);
  ASSERT_TRUE(ecKey.generateKey());

  EXPECT_TRUE(ecKey.checkKey());
}

TEST(EcKeyTest, CanSign) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);
  ASSERT_TRUE(ecKey.generateKey());

  // Keys with private component can sign
  EXPECT_TRUE(ecKey.canSign());
}

TEST(EcKeyTest, UpRef) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);

  ASSERT_TRUE(ecKey.upRef());

  // Need to manually free the extra reference
  EC_KEY_free(ecKey.get());
}

TEST(EcKeyTest, SetAndGetGroup) {
  auto ecKey = EcKey();
  ASSERT_NE(ecKey.get(), nullptr);

  auto group_key = EcKey::newByCurveName(NID_secp384r1);
  const EC_GROUP* group = group_key.getGroup();
  ASSERT_NE(group, nullptr);

  ASSERT_TRUE(ecKey.setGroup(group));

  const EC_GROUP* retrieved_group = ecKey.getGroup();
  ASSERT_NE(retrieved_group, nullptr);
  EXPECT_EQ(
      EC_GROUP_get_curve_name(retrieved_group), EC_GROUP_get_curve_name(group));
}

TEST(EcKeyTest, Flags) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);

  // Set flags
  ecKey.setFlags(EC_FLAG_COFACTOR_ECDH);
  EXPECT_NE(ecKey.getFlags() & EC_FLAG_COFACTOR_ECDH, 0);

  // Clear flags
  ecKey.clearFlags(EC_FLAG_COFACTOR_ECDH);
  EXPECT_EQ(ecKey.getFlags() & EC_FLAG_COFACTOR_ECDH, 0);
}

TEST(EcKeyTest, EncFlags) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);

  unsigned int flags = EC_PKEY_NO_PUBKEY;
  ecKey.setEncFlags(flags);
  EXPECT_EQ(ecKey.getEncFlags(), flags);
}

TEST(EcKeyTest, ConvForm) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);

  ecKey.setConvForm(POINT_CONVERSION_UNCOMPRESSED);
  EXPECT_EQ(ecKey.getConvForm(), POINT_CONVERSION_UNCOMPRESSED);

  ecKey.setConvForm(POINT_CONVERSION_COMPRESSED);
  EXPECT_EQ(ecKey.getConvForm(), POINT_CONVERSION_COMPRESSED);
}

TEST(EcKeyTest, ExData) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);

  int test_data = 42;
  ASSERT_TRUE(ecKey.setExData(0, &test_data));

  void* retrieved_data = ecKey.getExData(0);
  ASSERT_NE(retrieved_data, nullptr);
  EXPECT_EQ(*static_cast<int*>(retrieved_data), 42);
}

TEST(EcKeyTest, EcdsaSignAndVerify) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);
  ASSERT_TRUE(ecKey.generateKey());

  // Sign a message
  std::string message = "Hello, World!";
  std::span<const uint8_t> dgst(
      reinterpret_cast<const uint8_t*>(message.data()), message.size());

  std::vector<uint8_t> signature(ecKey.ecdsaSize());
  uint32_t siglen = 0;

  int result = ecKey.ecdsaSign(0, dgst, signature, &siglen);
  ASSERT_EQ(result, 1);
  ASSERT_GT(siglen, 0u);
  ASSERT_LE(siglen, signature.size());

  // Verify the signature
  std::span<const uint8_t> sig_span(signature.data(), siglen);
  EXPECT_EQ(ecKey.ecdsaVerify(0, dgst, sig_span), 1);

  // Verify with wrong message should fail
  std::string wrong_message = "Goodbye, World!";
  std::span<const uint8_t> wrong_dgst(
      reinterpret_cast<const uint8_t*>(wrong_message.data()),
      wrong_message.size());
  EXPECT_NE(ecKey.ecdsaVerify(0, wrong_dgst, sig_span), 1);
}

TEST(EcKeyTest, EcdsaDoSignAndDoVerify) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);
  ASSERT_TRUE(ecKey.generateKey());

  // Sign a message using doSign
  std::string message = "Hello, World!";
  std::span<const uint8_t> dgst(
      reinterpret_cast<const uint8_t*>(message.data()), message.size());

  ECDSA_SIG* sig = ecKey.ecdsaDoSign(dgst);
  ASSERT_NE(sig, nullptr);

  // Verify the signature using doVerify
  EXPECT_TRUE(ecKey.ecdsaDoVerify(dgst, sig));

  // Verify with wrong message should fail
  std::string wrong_message = "Goodbye, World!";
  std::span<const uint8_t> wrong_dgst(
      reinterpret_cast<const uint8_t*>(wrong_message.data()),
      wrong_message.size());
  EXPECT_FALSE(ecKey.ecdsaDoVerify(wrong_dgst, sig));

  ECDSA_SIG_free(sig);
}

TEST(EcKeyTest, EcdsaSize) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);

  int sig_size = ecKey.ecdsaSize();
  EXPECT_GT(sig_size, 0);
  EXPECT_LE(sig_size, 256); // Reasonable upper bound for P-256
}

TEST(EcKeyTest, Dup) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);
  ASSERT_TRUE(ecKey.generateKey());

  auto dup_key = ecKey.dup();
  ASSERT_NE(dup_key.get(), nullptr);
  ASSERT_NE(dup_key.get(), ecKey.get());

  // Verify both have the same group
  const EC_GROUP* orig_group = ecKey.getGroup();
  const EC_GROUP* dup_group = dup_key.getGroup();
  EXPECT_EQ(
      EC_GROUP_get_curve_name(orig_group), EC_GROUP_get_curve_name(dup_group));

  // Verify both have the same private key
  const BIGNUM* orig_priv = ecKey.getPrivateKey();
  const BIGNUM* dup_priv = dup_key.getPrivateKey();
  EXPECT_EQ(BN_cmp(orig_priv, dup_priv), 0);
}

TEST(EcKeyTest, Copy) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);
  ASSERT_TRUE(ecKey.generateKey());

  auto dst_key = EcKey();
  ASSERT_TRUE(dst_key.copy(ecKey));

  // Verify both have the same group
  const EC_GROUP* orig_group = ecKey.getGroup();
  const EC_GROUP* dst_group = dst_key.getGroup();
  EXPECT_EQ(
      EC_GROUP_get_curve_name(orig_group), EC_GROUP_get_curve_name(dst_group));
}

TEST(EcKeyTest, CallMethod) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);

  // Use call method to invoke EC_KEY functions
  int result = ecKey.call(EC_KEY_generate_key);
  ASSERT_EQ(result, 1);

  // Verify key was generated
  ASSERT_NE(ecKey.getPrivateKey(), nullptr);
  ASSERT_NE(ecKey.getPublicKey(), nullptr);
}

TEST(EcKeyTest, ConversionFrom) {
  EcKey ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);

  std::unique_ptr<EC_KEY, decltype([](EC_KEY* ptr) { EC_KEY_free(ptr); })>
      ecKey_ptr = std::move(ecKey);
  ASSERT_NE(ecKey_ptr.get(), nullptr);
}

TEST(EcKeyTest, ConversionTo) {
  std::unique_ptr<EC_KEY, decltype([](EC_KEY* ptr) { EC_KEY_free(ptr); })>
      ecKey_ptr(EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
  EcKey ecKey(std::move(ecKey_ptr));
  ASSERT_NE(ecKey.get(), nullptr);
}

TEST(EcKeyTest, GetMethod) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  ASSERT_NE(ecKey.get(), nullptr);

  const EC_KEY_METHOD* method = ecKey.getMethod();
  ASSERT_NE(method, nullptr);
}

TEST(EcKeyTest, NullptrConversion) {
  EcKey ecKey = nullptr;
  EXPECT_EQ(ecKey, nullptr);
  EXPECT_FALSE(ecKey);

  auto ecKey2 = EcKey::newByCurveName(NID_X9_62_prime256v1);
  EXPECT_NE(ecKey2, nullptr);
  EXPECT_TRUE(ecKey2);
}

TEST(EcKeyTest, Swap) {
  auto ecKey1 = EcKey::newByCurveName(NID_X9_62_prime256v1);
  auto ecKey2 = EcKey::newByCurveName(NID_secp384r1);

  EC_KEY* ptr1 = ecKey1.get();
  EC_KEY* ptr2 = ecKey2.get();

  ecKey1.swap(ecKey2);

  EXPECT_EQ(ecKey1.get(), ptr2);
  EXPECT_EQ(ecKey2.get(), ptr1);
}

TEST(EcKeyTest, Release) {
  auto ecKey = EcKey::newByCurveName(NID_X9_62_prime256v1);
  EC_KEY* raw_ptr = ecKey.get();

  EC_KEY* released = ecKey.release();
  EXPECT_EQ(released, raw_ptr);
  EXPECT_EQ(ecKey.get(), nullptr);

  EC_KEY_free(released);
}

} // namespace
} // namespace meta_crypto::osslpp
