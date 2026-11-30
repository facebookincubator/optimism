// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

// From-source demonstration only. The generated key lives for one run;
// real applications must manage and persist their keysets securely.
use aeadconstants::AES_256_GCM;
use aeadcrypto::AeadCrypto;
use aeadcryptofactory::AeadCryptoFactory;
use structs::{Key, Keyset};
use zeroize::Zeroizing;

fn main() {
    let mut key = Zeroizing::new(vec![0u8; 32]);
    getrandom::fill(key.as_mut_slice()).expect("generate key with the OS RNG");

    let keyset = Keyset {
        keys: vec![Key {
            algorithm: AES_256_GCM.into(),
            key_bytes: key,
            prefix: vec![0x01],
        }],
        primary_index: 0,
    };

    let aead = AeadCryptoFactory::new()
        .make(&keyset)
        .expect("valid AES-256-GCM keyset");
    let aad = b"example context";
    let ciphertext = aead.encrypt(b"hello", aad).expect("encrypt");
    let plaintext = aead
        .decrypt(&ciphertext, aad)
        .expect("authenticate and decrypt");
    assert_eq!(plaintext, b"hello");
    println!("Authenticated round trip completed");
}
