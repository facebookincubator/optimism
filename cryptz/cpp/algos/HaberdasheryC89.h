// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

/**
 * Adapters for Haberdashery's C89 AEAD and MAC bindings. Algorithms use
 * these wrappers through the same makeImpl<T>() interface as other backends.
 *
 * Usage, after including the c89 header for the binding:
 *   using Skylakex = CRYPTZ_HABERDASHERY_C89_AEAD(aes256gcm_skylakex);
 *   using Skylakex = CRYPTZ_HABERDASHERY_C89_MAC(sivmac_skylakex);
 */
#define CRYPTZ_HABERDASHERY_C89_AEAD(name) \
  ::cryptz::algos::haberdashery_c89::Aead< \
      haberdashery_##name##_init,          \
      haberdashery_##name##_encrypt,       \
      haberdashery_##name##_decrypt,       \
      haberdashery_##name##_is_supported>

#define CRYPTZ_HABERDASHERY_C89_MAC(name) \
  ::cryptz::algos::haberdashery_c89::Mac< \
      haberdashery_##name##_init,         \
      haberdashery_##name##_sign,         \
      haberdashery_##name##_verify,       \
      haberdashery_##name##_is_supported>

namespace cryptz::algos::haberdashery_c89 {

namespace detail {

// Deduces the binding's state struct from its init function, so callers don't
// depend on the c89 typedef name.
template <class State>
State stateOf(int (*)(State*, const unsigned char*, std::size_t));

template <auto Init>
using State = decltype(stateOf(Init));

} // namespace detail

// The c89 state typedefs carry __attribute__((aligned(16))), which template
// argument deduction drops, so clang can't see that the alignas(16) state_
// members below satisfy it.
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Walign-mismatch"
#endif

template <auto Init, auto Encrypt, auto Decrypt, auto IsSupported>
class Aead {
 public:
  static bool isSupported() noexcept {
    return 0 != IsSupported();
  }

  bool init(std::span<const std::uint8_t> key) noexcept {
    return 0 != Init(&state_, key.data(), key.size());
  }

  bool encrypt(
      std::span<const std::uint8_t> nonce,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> plaintext,
      std::span<std::uint8_t> ciphertext,
      std::span<std::uint8_t> tag) const noexcept {
    return 0 !=
        Encrypt(
               &state_,
               nonce.data(),
               nonce.size(),
               aad.data(),
               aad.size(),
               plaintext.data(),
               plaintext.size(),
               ciphertext.data(),
               ciphertext.size(),
               tag.data(),
               tag.size());
  }

  bool decrypt(
      std::span<const std::uint8_t> nonce,
      std::span<const std::uint8_t> aad,
      std::span<const std::uint8_t> ciphertext,
      std::span<const std::uint8_t> tag,
      std::span<std::uint8_t> plaintext) const noexcept {
    return 0 !=
        Decrypt(
               &state_,
               nonce.data(),
               nonce.size(),
               aad.data(),
               aad.size(),
               ciphertext.data(),
               ciphertext.size(),
               tag.data(),
               tag.size(),
               plaintext.data(),
               plaintext.size());
  }

 private:
  // haberdashery's descriptors require 16-byte alignment for every binding.
  alignas(16) detail::State<Init> state_;
};

template <auto Init, auto Sign, auto Verify, auto IsSupported>
class Mac {
 public:
  static bool isSupported() noexcept {
    return 0 != IsSupported();
  }

  bool init(std::span<const std::uint8_t> key) noexcept {
    return 0 != Init(&state_, key.data(), key.size());
  }

  bool sign(std::span<const std::uint8_t> message, std::span<std::uint8_t> tag)
      const noexcept {
    return 0 !=
        Sign(&state_, message.data(), message.size(), tag.data(), tag.size());
  }

  bool verify(
      std::span<const std::uint8_t> message,
      std::span<const std::uint8_t> tag) const noexcept {
    return 0 !=
        Verify(&state_, message.data(), message.size(), tag.data(), tag.size());
  }

 private:
  // haberdashery's descriptors require 16-byte alignment for every binding.
  alignas(16) detail::State<Init> state_;
};

#if defined(__clang__)
#pragma clang diagnostic pop
#endif

} // namespace cryptz::algos::haberdashery_c89
