// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <openssl/bn.h>
#include <openssl/ossl_typ.h>
#include <stddef.h>
#include <stdint.h>
#include <memory>
#include <span>
#include <string>
#include <utility>

#include "meta_crypto/osslpp/smartpointers/Bignum.h"

namespace meta_crypto::osslpp {
class Bignum {
 public:
  // Ergonomic APIs
  //
  // Prefer to call these APIs when possible.
  Bignum() noexcept : bn_(MakeUnique<BIGNUM>()) {}

  // Value operations
  bool setWord(unsigned long w) noexcept;
  unsigned long getWord() const noexcept;
  bool isZero() const noexcept;
  bool isOne() const noexcept;
  bool isOdd() const noexcept;
  bool isNegative() const noexcept;
  void setNegative(int n) noexcept;

  // Bit operations
  int numBits() const noexcept;
  int numBytes() const noexcept;
  bool isBitSet(int n) const noexcept;
  bool setBit(int n) noexcept;
  bool clearBit(int n) noexcept;
  bool maskBits(int n) noexcept;

  // Flag operations
  void setFlags(int flags) noexcept;
  int getFlags(int flags) const noexcept;
  void clearFlags(int flags) noexcept;

  // Comparison
  int cmp(const Bignum& other) const noexcept;
  int ucmp(const Bignum& other) const noexcept;

  // Arithmetic operations (result stored in this)
  bool add(const Bignum& a, const Bignum& b) noexcept;
  bool sub(const Bignum& a, const Bignum& b) noexcept;
  bool mul(const Bignum& a, const Bignum& b, BN_CTX* ctx) noexcept;
  bool sqr(const Bignum& a, BN_CTX* ctx) noexcept;
  bool div(
      Bignum* rem,
      const Bignum& num,
      const Bignum& divisor,
      BN_CTX* ctx) noexcept;
  bool mod(const Bignum& a, const Bignum& m, BN_CTX* ctx) noexcept;
  bool nnmod(const Bignum& a, const Bignum& m, BN_CTX* ctx) noexcept;
  bool modAdd(
      const Bignum& a,
      const Bignum& b,
      const Bignum& m,
      BN_CTX* ctx) noexcept;
  bool modSub(
      const Bignum& a,
      const Bignum& b,
      const Bignum& m,
      BN_CTX* ctx) noexcept;
  bool modMul(
      const Bignum& a,
      const Bignum& b,
      const Bignum& m,
      BN_CTX* ctx) noexcept;
  bool modSqr(const Bignum& a, const Bignum& m, BN_CTX* ctx) noexcept;
  bool modExp(
      const Bignum& a,
      const Bignum& p,
      const Bignum& m,
      BN_CTX* ctx) noexcept;
  bool modInverse(const Bignum& a, const Bignum& n, BN_CTX* ctx) noexcept;
  bool gcd(const Bignum& a, const Bignum& b, BN_CTX* ctx) noexcept;

  // Word arithmetic
  bool addWord(unsigned long w) noexcept;
  bool subWord(unsigned long w) noexcept;
  bool mulWord(unsigned long w) noexcept;
  unsigned long divWord(unsigned long w) noexcept;
  unsigned long modWord(unsigned long w) const noexcept;

  // Shift operations
  bool lshift(const Bignum& a, int n) noexcept;
  bool lshift1(const Bignum& a) noexcept;
  bool rshift(const Bignum& a, int n) noexcept;
  bool rshift1(const Bignum& a) noexcept;

  // Random number generation
  bool rand(int bits, int top, int bottom) noexcept;
  bool randRange(const Bignum& range) noexcept;
  bool privRand(int bits, int top, int bottom) noexcept;
  bool privRandRange(const Bignum& range) noexcept;

  // Prime operations
  bool generatePrime(
      int bits,
      bool safe,
      const Bignum* add,
      const Bignum* rem,
      BN_GENCB* cb) noexcept;
  bool isPrime(int checks, BN_CTX* ctx, BN_GENCB* cb) const noexcept;

  // Binary conversion
  bool bin2bn(std::span<const uint8_t> s) noexcept;
  bool bin2bn(const uint8_t* s, size_t len) noexcept;
  int bn2bin(uint8_t* to) const noexcept;
  int bn2binpad(uint8_t* to, int tolen) const noexcept;

  // Little-endian binary conversion
  bool lebin2bn(std::span<const uint8_t> s) noexcept;
  bool lebin2bn(const uint8_t* s, size_t len) noexcept;
  int bn2lebinpad(uint8_t* to, int tolen) const noexcept;

  // Hex/decimal string conversion
  bool hex2bn(const char* str) noexcept;
  bool dec2bn(const char* str) noexcept;
  char* bn2hex() const noexcept;
  char* bn2dec() const noexcept;

  // Copy and clear
  bool copy(const Bignum& other) noexcept;
  Bignum dup() const noexcept;
  void clear() noexcept;

  // Migration APIs
  //
  // The call and get APIs can be used to directly use openssl APIs.
  // You might use these to call APIs that aren't worthy of having ergonomic
  // variants or as an intermediate stage of migration.
  //
  // Use these APIs as a last resort. Prefer, in order of preference:
  //  - Ergonomic APIs
  //  - call
  //  - get
  template <typename F, typename... Args>
  auto call(F f, Args... args) noexcept {
    return f(get_const_correct(), args...);
  }

  template <typename F, typename... Args>
  auto call(F f, Args... args) const noexcept {
    return f(get_const_correct(), args...);
  }

  BIGNUM* get() const noexcept {
    return bn_.get();
  }

  BIGNUM* get_const_correct() noexcept {
    return bn_.get();
  }

  const BIGNUM* get_const_correct() const noexcept {
    return bn_.get();
  }

  // Compatibility APIs
  //
  // These APIs can be used to convert to/from other openssl smart pointers.
  explicit Bignum(UniquePtr<BIGNUM> bn) noexcept : bn_(std::move(bn)) {}

  template <class Deleter>
  /* implicit */ Bignum(std::unique_ptr<BIGNUM, Deleter> bn) noexcept
      : bn_(UniquePtr<BIGNUM>(bn.release())) {}

  operator UniquePtr<BIGNUM>() && noexcept {
    return std::move(bn_);
  }

  template <class Deleter>
  operator std::unique_ptr<BIGNUM, Deleter>() && noexcept {
    return std::unique_ptr<BIGNUM, Deleter>(bn_.release());
  }

  /* implicit */ Bignum(std::nullptr_t) : bn_(nullptr) {}

  bool operator!=(std::nullptr_t) const {
    return bn_ != nullptr;
  }

  bool operator==(std::nullptr_t) const {
    return bn_ == nullptr;
  }

  operator bool() const {
    return bn_ != nullptr;
  }

  // Takes ownership
  explicit Bignum(BIGNUM* bn) noexcept : bn_(UniquePtr<BIGNUM>(bn)) {}

  void swap(Bignum& other) noexcept {
    bn_.swap(other.bn_);
  }

  BIGNUM* release() noexcept {
    return bn_.release();
  }

 private:
  UniquePtr<BIGNUM> bn_;
};
} // namespace meta_crypto::osslpp
