// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#include "meta_crypto/osslpp/Bignum.h"

#include <openssl/bn.h>

namespace meta_crypto::osslpp {

bool Bignum::setWord(unsigned long w) noexcept {
  return BN_set_word(bn_.get(), w) == 1;
}

unsigned long Bignum::getWord() const noexcept {
  return BN_get_word(bn_.get());
}

bool Bignum::isZero() const noexcept {
  return BN_is_zero(bn_.get()) == 1;
}

bool Bignum::isOne() const noexcept {
  return BN_is_one(bn_.get()) == 1;
}

bool Bignum::isOdd() const noexcept {
  return BN_is_odd(bn_.get()) == 1;
}

bool Bignum::isNegative() const noexcept {
  return BN_is_negative(bn_.get()) == 1;
}

void Bignum::setNegative(int n) noexcept {
  BN_set_negative(bn_.get(), n);
}

int Bignum::numBits() const noexcept {
  return BN_num_bits(bn_.get());
}

int Bignum::numBytes() const noexcept {
  return (BN_num_bits(bn_.get()) + 7) / 8;
}

bool Bignum::isBitSet(int n) const noexcept {
  return BN_is_bit_set(bn_.get(), n) == 1;
}

bool Bignum::setBit(int n) noexcept {
  return BN_set_bit(bn_.get(), n) == 1;
}

bool Bignum::clearBit(int n) noexcept {
  return BN_clear_bit(bn_.get(), n) == 1;
}

bool Bignum::maskBits(int n) noexcept {
  return BN_mask_bits(bn_.get(), n) == 1;
}

void Bignum::setFlags(int flags) noexcept {
  BN_set_flags(bn_.get(), flags);
}

int Bignum::getFlags(int flags) const noexcept {
  return BN_get_flags(bn_.get(), flags);
}

void Bignum::clearFlags(int flags) noexcept {
  BN_set_flags(bn_.get(), BN_get_flags(bn_.get(), ~flags) & ~flags);
}

int Bignum::cmp(const Bignum& other) const noexcept {
  return BN_cmp(bn_.get(), other.bn_.get());
}

int Bignum::ucmp(const Bignum& other) const noexcept {
  return BN_ucmp(bn_.get(), other.bn_.get());
}

bool Bignum::add(const Bignum& a, const Bignum& b) noexcept {
  return BN_add(bn_.get(), a.bn_.get(), b.bn_.get()) == 1;
}

bool Bignum::sub(const Bignum& a, const Bignum& b) noexcept {
  return BN_sub(bn_.get(), a.bn_.get(), b.bn_.get()) == 1;
}

bool Bignum::mul(const Bignum& a, const Bignum& b, BN_CTX* ctx) noexcept {
  return BN_mul(bn_.get(), a.bn_.get(), b.bn_.get(), ctx) == 1;
}

bool Bignum::sqr(const Bignum& a, BN_CTX* ctx) noexcept {
  return BN_sqr(bn_.get(), a.bn_.get(), ctx) == 1;
}

bool Bignum::div(
    Bignum* rem,
    const Bignum& num,
    const Bignum& divisor,
    BN_CTX* ctx) noexcept {
  return BN_div(
             bn_.get(),
             rem ? rem->bn_.get() : nullptr,
             num.bn_.get(),
             divisor.bn_.get(),
             ctx) == 1;
}

bool Bignum::mod(const Bignum& a, const Bignum& m, BN_CTX* ctx) noexcept {
  return BN_div(nullptr, bn_.get(), a.bn_.get(), m.bn_.get(), ctx) == 1;
}

bool Bignum::nnmod(const Bignum& a, const Bignum& m, BN_CTX* ctx) noexcept {
  return BN_nnmod(bn_.get(), a.bn_.get(), m.bn_.get(), ctx) == 1;
}

bool Bignum::modAdd(
    const Bignum& a,
    const Bignum& b,
    const Bignum& m,
    BN_CTX* ctx) noexcept {
  return BN_mod_add(bn_.get(), a.bn_.get(), b.bn_.get(), m.bn_.get(), ctx) == 1;
}

bool Bignum::modSub(
    const Bignum& a,
    const Bignum& b,
    const Bignum& m,
    BN_CTX* ctx) noexcept {
  return BN_mod_sub(bn_.get(), a.bn_.get(), b.bn_.get(), m.bn_.get(), ctx) == 1;
}

bool Bignum::modMul(
    const Bignum& a,
    const Bignum& b,
    const Bignum& m,
    BN_CTX* ctx) noexcept {
  return BN_mod_mul(bn_.get(), a.bn_.get(), b.bn_.get(), m.bn_.get(), ctx) == 1;
}

bool Bignum::modSqr(const Bignum& a, const Bignum& m, BN_CTX* ctx) noexcept {
  return BN_mod_sqr(bn_.get(), a.bn_.get(), m.bn_.get(), ctx) == 1;
}

bool Bignum::modExp(
    const Bignum& a,
    const Bignum& p,
    const Bignum& m,
    BN_CTX* ctx) noexcept {
  return BN_mod_exp(bn_.get(), a.bn_.get(), p.bn_.get(), m.bn_.get(), ctx) == 1;
}

bool Bignum::modInverse(
    const Bignum& a,
    const Bignum& n,
    BN_CTX* ctx) noexcept {
  return BN_mod_inverse(bn_.get(), a.bn_.get(), n.bn_.get(), ctx) != nullptr;
}

bool Bignum::gcd(const Bignum& a, const Bignum& b, BN_CTX* ctx) noexcept {
  return BN_gcd(bn_.get(), a.bn_.get(), b.bn_.get(), ctx) == 1;
}

bool Bignum::addWord(unsigned long w) noexcept {
  return BN_add_word(bn_.get(), w) == 1;
}

bool Bignum::subWord(unsigned long w) noexcept {
  return BN_sub_word(bn_.get(), w) == 1;
}

bool Bignum::mulWord(unsigned long w) noexcept {
  return BN_mul_word(bn_.get(), w) == 1;
}

unsigned long Bignum::divWord(unsigned long w) noexcept {
  return BN_div_word(bn_.get(), w);
}

unsigned long Bignum::modWord(unsigned long w) const noexcept {
  return BN_mod_word(bn_.get(), w);
}

bool Bignum::lshift(const Bignum& a, int n) noexcept {
  return BN_lshift(bn_.get(), a.bn_.get(), n) == 1;
}

bool Bignum::lshift1(const Bignum& a) noexcept {
  return BN_lshift1(bn_.get(), a.bn_.get()) == 1;
}

bool Bignum::rshift(const Bignum& a, int n) noexcept {
  return BN_rshift(bn_.get(), a.bn_.get(), n) == 1;
}

bool Bignum::rshift1(const Bignum& a) noexcept {
  return BN_rshift1(bn_.get(), a.bn_.get()) == 1;
}

bool Bignum::rand(int bits, int top, int bottom) noexcept {
  return BN_rand(bn_.get(), bits, top, bottom) == 1;
}

bool Bignum::randRange(const Bignum& range) noexcept {
  return BN_rand_range(bn_.get(), range.bn_.get()) == 1;
}

bool Bignum::privRand(int bits, int top, int bottom) noexcept {
  return BN_priv_rand(bn_.get(), bits, top, bottom) == 1;
}

bool Bignum::privRandRange(const Bignum& range) noexcept {
  return BN_priv_rand_range(bn_.get(), range.bn_.get()) == 1;
}

bool Bignum::generatePrime(
    int bits,
    bool safe,
    const Bignum* add,
    const Bignum* rem,
    BN_GENCB* cb) noexcept {
  return BN_generate_prime_ex(
             bn_.get(),
             bits,
             safe ? 1 : 0,
             add ? add->bn_.get() : nullptr,
             rem ? rem->bn_.get() : nullptr,
             cb) == 1;
}

bool Bignum::isPrime(int checks, BN_CTX* ctx, BN_GENCB* cb) const noexcept {
  return BN_is_prime_ex(bn_.get(), checks, ctx, cb) == 1;
}

bool Bignum::bin2bn(std::span<const uint8_t> s) noexcept {
  return bin2bn(s.data(), s.size());
}

bool Bignum::bin2bn(const uint8_t* s, size_t len) noexcept {
  BIGNUM* result = BN_bin2bn(s, static_cast<int>(len), bn_.get());
  return result != nullptr;
}

int Bignum::bn2bin(uint8_t* to) const noexcept {
  return BN_bn2bin(bn_.get(), to);
}

int Bignum::bn2binpad(uint8_t* to, int tolen) const noexcept {
  return BN_bn2binpad(bn_.get(), to, tolen);
}

bool Bignum::lebin2bn(std::span<const uint8_t> s) noexcept {
  return lebin2bn(s.data(), s.size());
}

bool Bignum::lebin2bn(const uint8_t* s, size_t len) noexcept {
  BIGNUM* result = BN_lebin2bn(s, static_cast<int>(len), bn_.get());
  return result != nullptr;
}

int Bignum::bn2lebinpad(uint8_t* to, int tolen) const noexcept {
  return BN_bn2lebinpad(bn_.get(), to, tolen);
}

bool Bignum::hex2bn(const char* str) noexcept {
  BIGNUM* ptr = bn_.get();
  int result = BN_hex2bn(&ptr, str);
  return result > 0;
}

bool Bignum::dec2bn(const char* str) noexcept {
  BIGNUM* ptr = bn_.get();
  int result = BN_dec2bn(&ptr, str);
  return result > 0;
}

char* Bignum::bn2hex() const noexcept {
  return BN_bn2hex(bn_.get());
}

char* Bignum::bn2dec() const noexcept {
  return BN_bn2dec(bn_.get());
}

bool Bignum::copy(const Bignum& other) noexcept {
  return BN_copy(bn_.get(), other.bn_.get()) != nullptr;
}

Bignum Bignum::dup() const noexcept {
  BIGNUM* new_bn = BN_dup(bn_.get());
  return Bignum(new_bn);
}

void Bignum::clear() noexcept {
  BN_clear(bn_.get());
}

} // namespace meta_crypto::osslpp
