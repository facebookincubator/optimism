// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/bn.h>
#include <openssl/dh.h>
#include <openssl/ossl_typ.h>
#include <stdint.h>
#include <memory>
#include <vector>

#include "meta_crypto/osslpp/Dh.h"
#include "meta_crypto/osslpp/smartpointers/Dh.h"

namespace meta_crypto::osslpp {
namespace {

TEST(DhTest, MakeUnique) {
  auto dh = Dh();
  ASSERT_NE(dh.get(), nullptr);
}

TEST(DhTest, FromSmartPtr) {
  UniquePtr<DH> dh_ctx = MakeUnique<DH>();
  ASSERT_NE(dh_ctx.get(), nullptr);

  auto dh = Dh(std::move(dh_ctx));
  ASSERT_NE(dh.get(), nullptr);
}

TEST(DhTest, Make1024_160) {
  auto dh = Dh(DH_get_1024_160());
  ASSERT_NE(dh.get(), nullptr);
  ASSERT_GT(dh.bits(), 0);
  ASSERT_EQ(dh.bits(), 1024);
}

TEST(DhTest, Make2048_224) {
  auto dh = Dh(DH_get_2048_224());
  ASSERT_NE(dh.get(), nullptr);
  ASSERT_GT(dh.bits(), 0);
  ASSERT_EQ(dh.bits(), 2048);
}

TEST(DhTest, Make2048_256) {
  auto dh = Dh(DH_get_2048_256());
  ASSERT_NE(dh.get(), nullptr);
  ASSERT_GT(dh.bits(), 0);
  ASSERT_EQ(dh.bits(), 2048);
}

TEST(DhTest, GenerateParametersAndKey) {
  auto dh = Dh();

  // Generate parameters (512 bits for fast testing)
  ASSERT_TRUE(dh.generateParameters(512, 2, nullptr));

  // Verify parameters
  ASSERT_EQ(dh.bits(), 512);
  ASSERT_GT(dh.size(), 0);

  // Check parameters validity
  int ret = 0;
  ASSERT_TRUE(dh.checkParams(&ret));
  ASSERT_EQ(ret, 0);

  // Generate key pair
  ASSERT_TRUE(dh.generateKey());

  // Verify keys were generated
  const BIGNUM* pub_key = nullptr;
  const BIGNUM* priv_key = nullptr;
  dh.get0Key(&pub_key, &priv_key);
  ASSERT_NE(pub_key, nullptr);
  ASSERT_NE(priv_key, nullptr);
}

TEST(DhTest, ComputeSharedSecret) {
  // Create two DH objects with same parameters
  auto dh1 = Dh();
  auto dh2 = Dh();

  // Generate parameters for dh1
  ASSERT_TRUE(dh1.generateParameters(512, 2, nullptr));

  // Copy parameters to dh2
  const BIGNUM* p = nullptr;
  const BIGNUM* q = nullptr;
  const BIGNUM* g = nullptr;
  dh1.get0Pqg(&p, &q, &g);
  ASSERT_NE(p, nullptr);
  ASSERT_NE(g, nullptr);

  BIGNUM* p_copy = BN_dup(p);
  BIGNUM* g_copy = BN_dup(g);
  BIGNUM* q_copy = q ? BN_dup(q) : nullptr;
  ASSERT_TRUE(dh2.set0Pqg(p_copy, q_copy, g_copy));

  // Generate keys for both
  ASSERT_TRUE(dh1.generateKey());
  ASSERT_TRUE(dh2.generateKey());

  // Get public keys
  const BIGNUM* pub1 = dh1.get0PubKey();
  const BIGNUM* pub2 = dh2.get0PubKey();
  ASSERT_NE(pub1, nullptr);
  ASSERT_NE(pub2, nullptr);

  // Compute shared secrets
  std::vector<uint8_t> secret1(dh1.size());
  std::vector<uint8_t> secret2(dh2.size());
  int32_t secret1_size = 0;
  int32_t secret2_size = 0;

  ASSERT_TRUE(dh1.computeKey(secret1, pub2, &secret1_size));
  ASSERT_TRUE(dh2.computeKey(secret2, pub1, &secret2_size));

  ASSERT_GT(secret1_size, 0);
  ASSERT_GT(secret2_size, 0);

  // Secrets should match
  secret1.resize(secret1_size);
  secret2.resize(secret2_size);
  ASSERT_EQ(secret1, secret2);
}

TEST(DhTest, ComputeSharedSecretPadded) {
  auto dh1 = Dh();
  auto dh2 = Dh();

  ASSERT_TRUE(dh1.generateParameters(512, 2, nullptr));

  const BIGNUM* p = nullptr;
  const BIGNUM* q = nullptr;
  const BIGNUM* g = nullptr;
  dh1.get0Pqg(&p, &q, &g);

  BIGNUM* p_copy = BN_dup(p);
  BIGNUM* g_copy = BN_dup(g);
  BIGNUM* q_copy = q ? BN_dup(q) : nullptr;
  ASSERT_TRUE(dh2.set0Pqg(p_copy, q_copy, g_copy));

  ASSERT_TRUE(dh1.generateKey());
  ASSERT_TRUE(dh2.generateKey());

  const BIGNUM* pub1 = dh1.get0PubKey();
  const BIGNUM* pub2 = dh2.get0PubKey();

  std::vector<uint8_t> secret1(dh1.size());
  std::vector<uint8_t> secret2(dh2.size());
  int32_t secret1_size = 0;
  int32_t secret2_size = 0;

  ASSERT_TRUE(dh1.computeKeyPadded(secret1, pub2, &secret1_size));
  ASSERT_TRUE(dh2.computeKeyPadded(secret2, pub1, &secret2_size));

  ASSERT_EQ(secret1_size, dh1.size());
  ASSERT_EQ(secret2_size, dh2.size());

  secret1.resize(secret1_size);
  secret2.resize(secret2_size);
  ASSERT_EQ(secret1, secret2);
}

TEST(DhTest, CheckOperations) {
  auto dh = Dh(DH_get_2048_256());

  // Check parameters
  ASSERT_TRUE(dh.checkParamsEx());

  int codes = 0;
  ASSERT_TRUE(dh.checkParams(&codes));
  ASSERT_EQ(codes, 0);

  // Check DH structure
  ASSERT_TRUE(dh.checkEx());

  codes = 0;
  ASSERT_TRUE(dh.check(&codes));
  ASSERT_EQ(codes, 0);

  // Generate key and check public key
  ASSERT_TRUE(dh.generateKey());
  const BIGNUM* pub_key = dh.get0PubKey();
  ASSERT_NE(pub_key, nullptr);

  ASSERT_TRUE(dh.checkPubKeyEx(pub_key));

  codes = 0;
  ASSERT_TRUE(dh.checkPubKey(pub_key, &codes));
  ASSERT_EQ(codes, 0);
}

TEST(DhTest, GettersAndSetters) {
  auto dh = Dh(DH_get_2048_256());

  // Test parameter getters
  ASSERT_NE(dh.get0P(), nullptr);
  ASSERT_NE(dh.get0G(), nullptr);
  ASSERT_NE(dh.get0Q(), nullptr);

  const BIGNUM* p = nullptr;
  const BIGNUM* q = nullptr;
  const BIGNUM* g = nullptr;
  dh.get0Pqg(&p, &q, &g);
  ASSERT_NE(p, nullptr);
  ASSERT_NE(g, nullptr);

  // Test length operations
  long orig_length = dh.getLength();
  ASSERT_TRUE(dh.setLength(256));
  ASSERT_EQ(dh.getLength(), 256);
  ASSERT_TRUE(dh.setLength(orig_length));

  // Test size/bits/security_bits
  ASSERT_EQ(dh.bits(), 2048);
  ASSERT_GT(dh.size(), 0);
  ASSERT_GT(dh.securityBits(), 0);
}

TEST(DhTest, KeyGettersAndSetters) {
  auto dh = Dh(DH_get_2048_256());

  // Before key generation, keys should be null
  ASSERT_EQ(dh.get0PubKey(), nullptr);
  ASSERT_EQ(dh.get0PrivKey(), nullptr);

  // Generate keys
  ASSERT_TRUE(dh.generateKey());

  // After key generation, keys should exist
  ASSERT_NE(dh.get0PubKey(), nullptr);
  ASSERT_NE(dh.get0PrivKey(), nullptr);

  const BIGNUM* pub = nullptr;
  const BIGNUM* priv = nullptr;
  dh.get0Key(&pub, &priv);
  ASSERT_NE(pub, nullptr);
  ASSERT_NE(priv, nullptr);
}

TEST(DhTest, Dup) {
  auto dh1 = Dh(DH_get_2048_256());

  auto dh2 = dh1.dup();

  // Parameters should match
  ASSERT_EQ(dh1.bits(), dh2.bits());
  ASSERT_EQ(dh1.size(), dh2.size());

  // Generate key in dh1
  ASSERT_TRUE(dh1.generateKey());

  // dh2 should not have keys (it's a parameter copy only)
  ASSERT_EQ(dh2.get0PubKey(), nullptr);
  ASSERT_EQ(dh2.get0PrivKey(), nullptr);

  // But dh2 should be able to generate its own keys
  ASSERT_TRUE(dh2.generateKey());
  ASSERT_NE(dh2.get0PubKey(), nullptr);
  ASSERT_NE(dh2.get0PrivKey(), nullptr);
}

TEST(DhTest, DupFrom) {
  // Create a DH object and get its raw pointer
  DH* raw_dh = DH_get_2048_256();
  ASSERT_NE(raw_dh, nullptr);

  // Use dup_from to create a Dh wrapper that increments the reference count
  auto dh1 = Dh::dup_from(raw_dh);
  ASSERT_NE(dh1.get(), nullptr);
  ASSERT_EQ(dh1.get(), raw_dh);

  // Create another wrapper from the same raw pointer
  auto dh2 = Dh::dup_from(raw_dh);
  ASSERT_NE(dh2.get(), nullptr);
  ASSERT_EQ(dh2.get(), raw_dh);

  // Both should have the same bits
  ASSERT_EQ(dh1.bits(), 2048);
  ASSERT_EQ(dh2.bits(), 2048);

  // Free the original reference
  DH_free(raw_dh);

  // dh1 and dh2 should still be valid (they hold their own references)
  ASSERT_EQ(dh1.bits(), 2048);
  ASSERT_EQ(dh2.bits(), 2048);
}

TEST(DhTest, DupFromNullptr) {
  auto dh = Dh::dup_from(nullptr);
  ASSERT_EQ(dh.get(), nullptr);
  ASSERT_FALSE(dh);
}

TEST(DhTest, Release) {
  auto dh = Dh(DH_get_2048_256());
  ASSERT_NE(dh.get(), nullptr);
  ASSERT_EQ(dh.bits(), 2048);

  // Release ownership
  DH* raw_ptr = dh.release();
  ASSERT_NE(raw_ptr, nullptr);

  // After release, the Dh object should be null
  ASSERT_EQ(dh.get(), nullptr);

  // The raw pointer should still be valid
  ASSERT_EQ(DH_bits(raw_ptr), 2048);

  // Clean up the raw pointer
  DH_free(raw_ptr);
}

TEST(DhTest, ConversionFrom) {
  Dh dh;
  ASSERT_NE(dh.get(), nullptr);

  std::unique_ptr<DH, decltype([](DH* ptr) { DH_free(ptr); })> dh_ctx =
      std::move(dh);
  ASSERT_NE(dh_ctx.get(), nullptr);
}

TEST(DhTest, ConversionTo) {
  std::unique_ptr<DH, decltype([](DH* ptr) { DH_free(ptr); })> dh_ctx(DH_new());
  Dh dh(std::move(dh_ctx));
  ASSERT_NE(dh.get(), nullptr);
}

TEST(DhTest, CallMethod) {
  auto dh = Dh(DH_get_2048_256());

  // Use call() to directly invoke OpenSSL function
  int bits = dh.call(DH_bits);
  ASSERT_EQ(bits, 2048);

  int size = dh.call(DH_size);
  ASSERT_GT(size, 0);

  int sec_bits = dh.call(DH_security_bits);
  ASSERT_GT(sec_bits, 0);
}

TEST(DhTest, NullptrOperators) {
  // Test constructor from nullptr
  Dh null_dh = nullptr;
  ASSERT_EQ(null_dh, nullptr);
  ASSERT_FALSE(null_dh != nullptr);
  ASSERT_FALSE(null_dh);

  // Test non-null DH
  auto dh = Dh(DH_get_2048_256());
  ASSERT_NE(dh, nullptr);
  ASSERT_TRUE(dh != nullptr);
  ASSERT_TRUE(dh);
}

} // namespace
} // namespace meta_crypto::osslpp
