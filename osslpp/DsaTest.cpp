// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include <gtest/gtest.h>
#include <openssl/bn.h>
#include <openssl/dsa.h>
#include <openssl/ossl_typ.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "meta_crypto/osslpp/Dsa.h"
#include "meta_crypto/osslpp/smartpointers/Dsa.h"

namespace meta_crypto::osslpp {
namespace {

TEST(DsaTest, MakeUnique) {
  auto dsa = Dsa();
  ASSERT_NE(dsa.get(), nullptr);
}

TEST(DsaTest, FromSmartPtr) {
  UniquePtr<DSA> dsa_ptr = MakeUnique<DSA>();
  ASSERT_NE(dsa_ptr.get(), nullptr);

  auto dsa = Dsa(std::move(dsa_ptr));
  ASSERT_NE(dsa.get(), nullptr);
}

TEST(DsaTest, GenerateParameters) {
  auto dsa = Dsa();

  // Generate 1024-bit DSA parameters (minimum secure size for testing)
  std::vector<uint8_t> seed(20, 0x42);
  int counter = 0;
  unsigned long h = 0;

  ASSERT_TRUE(dsa.generateParametersEx(1024, seed, &counter, &h, nullptr));

  // Verify parameters are set
  const BIGNUM* p = dsa.getP();
  const BIGNUM* q = dsa.getQ();
  const BIGNUM* g = dsa.getG();

  ASSERT_NE(p, nullptr);
  ASSERT_NE(q, nullptr);
  ASSERT_NE(g, nullptr);

  // Verify parameter sizes
  EXPECT_EQ(dsa.bits(), 1024);
}

TEST(DsaTest, GenerateKey) {
  auto dsa = Dsa();

  // Generate parameters first
  std::vector<uint8_t> seed(20, 0x42);
  int counter = 0;
  unsigned long h = 0;
  ASSERT_TRUE(dsa.generateParametersEx(1024, seed, &counter, &h, nullptr));

  // Generate key pair
  ASSERT_TRUE(dsa.generateKey());

  // Verify keys are set
  const BIGNUM* pub_key = dsa.getPubKey();
  const BIGNUM* priv_key = dsa.getPrivKey();

  ASSERT_NE(pub_key, nullptr);
  ASSERT_NE(priv_key, nullptr);
}

TEST(DsaTest, SignAndVerify) {
  auto dsa = Dsa();

  // Generate parameters and keys
  std::vector<uint8_t> seed(20, 0x42);
  int counter = 0;
  unsigned long h = 0;
  ASSERT_TRUE(dsa.generateParametersEx(1024, seed, &counter, &h, nullptr));
  ASSERT_TRUE(dsa.generateKey());

  // Sign a message
  std::string message = "Hello, World!";
  std::span<const uint8_t> dgst(
      reinterpret_cast<const uint8_t*>(message.data()), message.size());

  std::vector<uint8_t> signature(dsa.size());
  uint32_t siglen = 0;

  ASSERT_TRUE(dsa.sign(0, dgst, signature, &siglen));
  ASSERT_GT(siglen, 0u);
  ASSERT_LE(siglen, signature.size());

  // Verify the signature
  std::span<const uint8_t> sig_span(signature.data(), siglen);
  ASSERT_TRUE(dsa.verify(0, dgst, sig_span));

  // Verify with corrupted message should fail
  std::string wrong_message = "Goodbye, World!";
  std::span<const uint8_t> wrong_dgst(
      reinterpret_cast<const uint8_t*>(wrong_message.data()),
      wrong_message.size());
  ASSERT_FALSE(dsa.verify(0, wrong_dgst, sig_span));
}

TEST(DsaTest, DoSignAndDoVerify) {
  auto dsa = Dsa();

  // Generate parameters and keys
  std::vector<uint8_t> seed(20, 0x42);
  int counter = 0;
  unsigned long h = 0;
  ASSERT_TRUE(dsa.generateParametersEx(1024, seed, &counter, &h, nullptr));
  ASSERT_TRUE(dsa.generateKey());

  // Sign a message using doSign
  std::string message = "Hello, World!";
  std::span<const uint8_t> dgst(
      reinterpret_cast<const uint8_t*>(message.data()), message.size());

  DSA_SIG* sig = dsa.doSign(dgst);
  ASSERT_NE(sig, nullptr);

  // Verify the signature using doVerify
  ASSERT_TRUE(dsa.doVerify(dgst, sig));

  // Verify with corrupted message should fail
  std::string wrong_message = "Goodbye, World!";
  std::span<const uint8_t> wrong_dgst(
      reinterpret_cast<const uint8_t*>(wrong_message.data()),
      wrong_message.size());
  ASSERT_FALSE(dsa.doVerify(wrong_dgst, sig));

  DSA_SIG_free(sig);
}

TEST(DsaTest, GettersAndSetters) {
  auto dsa = Dsa();

  // Generate parameters
  std::vector<uint8_t> seed(20, 0x42);
  int counter = 0;
  unsigned long h = 0;
  ASSERT_TRUE(dsa.generateParametersEx(1024, seed, &counter, &h, nullptr));

  // Test getPqg
  const BIGNUM* p = nullptr;
  const BIGNUM* q = nullptr;
  const BIGNUM* g = nullptr;
  dsa.getPqg(&p, &q, &g);

  ASSERT_NE(p, nullptr);
  ASSERT_NE(q, nullptr);
  ASSERT_NE(g, nullptr);

  // Verify individual getters match
  EXPECT_EQ(p, dsa.getP());
  EXPECT_EQ(q, dsa.getQ());
  EXPECT_EQ(g, dsa.getG());

  // Generate key
  ASSERT_TRUE(dsa.generateKey());

  // Test getKey
  const BIGNUM* pub_key = nullptr;
  const BIGNUM* priv_key = nullptr;
  dsa.getKey(&pub_key, &priv_key);

  ASSERT_NE(pub_key, nullptr);
  ASSERT_NE(priv_key, nullptr);

  // Verify individual getters match
  EXPECT_EQ(pub_key, dsa.getPubKey());
  EXPECT_EQ(priv_key, dsa.getPrivKey());
}

TEST(DsaTest, Size) {
  auto dsa = Dsa();

  // Generate parameters
  std::vector<uint8_t> seed(20, 0x42);
  int counter = 0;
  unsigned long h = 0;
  ASSERT_TRUE(dsa.generateParametersEx(1024, seed, &counter, &h, nullptr));

  // After parameters are set, size should be positive
  int sig_size = dsa.size();
  EXPECT_GT(sig_size, 0);
  EXPECT_LE(sig_size, 1024 / 8 + 8); // Signature is roughly 2 * q size
}

TEST(DsaTest, BitsAndSecurityBits) {
  auto dsa = Dsa();

  // Generate 1024-bit parameters
  std::vector<uint8_t> seed(20, 0x42);
  int counter = 0;
  unsigned long h = 0;
  ASSERT_TRUE(dsa.generateParametersEx(1024, seed, &counter, &h, nullptr));

  EXPECT_EQ(dsa.bits(), 1024);
  EXPECT_GT(dsa.securityBits(), 0);
  EXPECT_LE(dsa.securityBits(), 128);
}

TEST(DsaTest, UpRef) {
  auto dsa = Dsa();

  // upRef should increase reference count
  ASSERT_TRUE(dsa.upRef());

  // Need to manually free the extra reference
  DSA_free(dsa.get());
}

TEST(DsaTest, Flags) {
  auto dsa = Dsa();

  // Set a flag
  dsa.setFlags(DSA_FLAG_CACHE_MONT_P);

  // Test the flag
  EXPECT_NE(dsa.testFlags(DSA_FLAG_CACHE_MONT_P), 0);

  // Clear the flag
  dsa.clearFlags(DSA_FLAG_CACHE_MONT_P);

  // Verify flag is cleared
  EXPECT_EQ(dsa.testFlags(DSA_FLAG_CACHE_MONT_P), 0);
}

TEST(DsaTest, Copy) {
  auto dsa = Dsa();

  // Generate parameters
  std::vector<uint8_t> seed(20, 0x42);
  int counter = 0;
  unsigned long h = 0;
  ASSERT_TRUE(dsa.generateParametersEx(1024, seed, &counter, &h, nullptr));

  // Copy the DSA object
  auto dsa_copy = dsa.copy();
  ASSERT_NE(dsa_copy.get(), nullptr);
  ASSERT_NE(dsa_copy.get(), dsa.get());

  // Verify parameters match
  EXPECT_EQ(BN_cmp(dsa.getP(), dsa_copy.getP()), 0);
  EXPECT_EQ(BN_cmp(dsa.getQ(), dsa_copy.getQ()), 0);
  EXPECT_EQ(BN_cmp(dsa.getG(), dsa_copy.getG()), 0);
}

TEST(DsaTest, CallMethod) {
  auto dsa = Dsa();

  // Use call method to invoke DSA functions
  std::vector<uint8_t> seed(20, 0x42);
  int counter = 0;
  unsigned long h = 0;

  int result = dsa.call(
      DSA_generate_parameters_ex,
      1024,
      seed.data(),
      static_cast<int>(seed.size()),
      &counter,
      &h,
      nullptr);
  ASSERT_EQ(result, 1);

  // Verify parameters are set
  ASSERT_NE(dsa.getP(), nullptr);
  ASSERT_NE(dsa.getQ(), nullptr);
  ASSERT_NE(dsa.getG(), nullptr);
}

TEST(DsaTest, ConversionFrom) {
  Dsa dsa;
  ASSERT_NE(dsa.get(), nullptr);

  std::unique_ptr<DSA, decltype([](DSA* ptr) { DSA_free(ptr); })> dsa_ptr =
      std::move(dsa);
  ASSERT_NE(dsa_ptr.get(), nullptr);
}

TEST(DsaTest, ConversionTo) {
  std::unique_ptr<DSA, decltype([](DSA* ptr) { DSA_free(ptr); })> dsa_ptr(
      DSA_new());
  Dsa dsa(std::move(dsa_ptr));
  ASSERT_NE(dsa.get(), nullptr);
}

TEST(DsaTest, Method) {
  auto dsa = Dsa();

  // Get default method
  const DSA_METHOD* method = dsa.getMethod();
  ASSERT_NE(method, nullptr);

  // Set to OpenSSL method (should be the default)
  ASSERT_TRUE(dsa.setMethod(DSA_OpenSSL()));

  // Verify method is set
  EXPECT_EQ(dsa.getMethod(), DSA_OpenSSL());
}

TEST(DsaTest, ExData) {
  auto dsa = Dsa();

  // Set ex data (using index 0 for simplicity)
  int test_data = 42;
  ASSERT_TRUE(dsa.setExData(0, &test_data));

  // Get ex data
  void* retrieved_data = dsa.getExData(0);
  ASSERT_NE(retrieved_data, nullptr);
  EXPECT_EQ(*static_cast<int*>(retrieved_data), 42);
}

} // namespace
} // namespace meta_crypto::osslpp
