// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory

#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

use quilt_attribution::Purpose;

pub trait CryptoPurpose: Purpose {
    fn algorithm(self) -> &'static str;
    fn operation(self) -> &'static str;
}

macro_rules! atom {
    ($name:ident, $algorithm:literal, $kind:literal, [$(($variant:ident, $operation:literal, $label:literal)),+ $(,)?]) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name {
            $($variant),+
        }

        impl Purpose for $name {
            fn kind(self) -> &'static str {
                $kind
            }

            fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label),+
                }
            }
        }

        impl CryptoPurpose for $name {
            fn algorithm(self) -> &'static str {
                $algorithm
            }

            fn operation(self) -> &'static str {
                match self {
                    $(Self::$variant => $operation),+
                }
            }
        }
    };
}

macro_rules! union {
    ($name:ident { $($variant:ident($atom:ident)),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name {
            $($variant($atom)),+
        }

        impl Purpose for $name {
            fn kind(self) -> &'static str {
                match self {
                    $(Self::$variant(p) => p.kind()),+
                }
            }

            fn label(self) -> &'static str {
                match self {
                    $(Self::$variant(p) => p.label()),+
                }
            }
        }

        impl CryptoPurpose for $name {
            fn algorithm(self) -> &'static str {
                match self {
                    $(Self::$variant(p) => p.algorithm()),+
                }
            }

            fn operation(self) -> &'static str {
                match self {
                    $(Self::$variant(p) => p.operation()),+
                }
            }
        }

        $(
            impl From<$atom> for $name {
                fn from(p: $atom) -> Self {
                    Self::$variant(p)
                }
            }
        )+
    };
}

atom!(
    Aes256GcmPurpose,
    "aes256gcm",
    "aead",
    [
        (Encrypt, "encrypt", "aes256gcm-encrypt"),
        (Decrypt, "decrypt", "aes256gcm-decrypt"),
    ]
);
atom!(
    Aes256GcmSivPurpose,
    "aes256gcm-siv",
    "aead",
    [
        (Encrypt, "encrypt", "aes256gcm-siv-encrypt"),
        (Decrypt, "decrypt", "aes256gcm-siv-decrypt"),
    ]
);
atom!(
    Aes128GcmPurpose,
    "aes128gcm",
    "aead",
    [
        (Encrypt, "encrypt", "aes128gcm-encrypt"),
        (Decrypt, "decrypt", "aes128gcm-decrypt"),
    ]
);
atom!(
    HmacSha256Purpose,
    "hmac-sha256",
    "mac",
    [
        (Mac, "mac", "hmac-sha256-mac"),
        (Verify, "isValidMac", "hmac-sha256-is-valid-mac"),
    ]
);
atom!(
    SivMacPurpose,
    "sivmac",
    "mac",
    [
        (Mac, "mac", "sivmac-mac"),
        (Verify, "isValidMac", "sivmac-is-valid-mac"),
    ]
);
atom!(
    HkdfSha256Purpose,
    "hkdf-sha256",
    "kdf",
    [(Derive, "deriveKdf", "hkdf-sha256-derive"),]
);
atom!(
    Ed25519PrivatePurpose,
    "ed25519-private",
    "sign",
    [(Sign, "sign", "ed25519-private-sign"),]
);
atom!(
    Ed25519PublicPurpose,
    "ed25519-public",
    "sign",
    [(Verify, "verify", "ed25519-public-verify"),]
);
atom!(
    MlDsa65PrivatePurpose,
    "mldsa65-private",
    "sign",
    [(Sign, "sign", "mldsa65-private-sign"),]
);
atom!(
    MlDsa65PublicPurpose,
    "mldsa65-public",
    "sign",
    [(Verify, "verify", "mldsa65-public-verify"),]
);
atom!(
    EcdsaP256Purpose,
    "ecdsa-p256",
    "sign",
    [
        (Sign, "sign", "ecdsa-p256-sign"),
        (Verify, "verify", "ecdsa-p256-verify"),
    ]
);
atom!(
    EcdsaP384Purpose,
    "ecdsa-p384",
    "sign",
    [
        (Sign, "sign", "ecdsa-p384-sign"),
        (Verify, "verify", "ecdsa-p384-verify"),
    ]
);
atom!(
    EcdsaP192Purpose,
    "ecdsa-p192",
    "sign",
    [
        (Sign, "sign", "ecdsa-p192-sign"),
        (Verify, "verify", "ecdsa-p192-verify"),
    ]
);
atom!(
    EcdsaP224Purpose,
    "ecdsa-p224",
    "sign",
    [
        (Sign, "sign", "ecdsa-p224-sign"),
        (Verify, "verify", "ecdsa-p224-verify"),
    ]
);
atom!(
    EcdsaP521Purpose,
    "ecdsa-p521",
    "sign",
    [
        (Sign, "sign", "ecdsa-p521-sign"),
        (Verify, "verify", "ecdsa-p521-verify"),
    ]
);
atom!(
    EcdsaSecp256k1Purpose,
    "ecdsa-secp256k1",
    "sign",
    [
        (Sign, "sign", "ecdsa-secp256k1-sign"),
        (Verify, "verify", "ecdsa-secp256k1-verify"),
    ]
);
atom!(
    EcdsaUnknownPurpose,
    "ecdsa-unknown",
    "sign",
    [
        (Sign, "sign", "ecdsa-unknown-sign"),
        (Verify, "verify", "ecdsa-unknown-verify"),
    ]
);

union!(AeadPurpose {
    Aes256Gcm(Aes256GcmPurpose),
    Aes256GcmSiv(Aes256GcmSivPurpose),
    Aes128Gcm(Aes128GcmPurpose),
});

union!(MacPurpose {
    HmacSha256(HmacSha256Purpose),
    SivMac(SivMacPurpose),
});

union!(KdfPurpose {
    HkdfSha256(HkdfSha256Purpose),
});

union!(SignPurpose {
    Ed25519Private(Ed25519PrivatePurpose),
    Ed25519Public(Ed25519PublicPurpose),
    MlDsa65Private(MlDsa65PrivatePurpose),
    MlDsa65Public(MlDsa65PublicPurpose),
    EcdsaP256(EcdsaP256Purpose),
    EcdsaP384(EcdsaP384Purpose),
    EcdsaP192(EcdsaP192Purpose),
    EcdsaP224(EcdsaP224Purpose),
    EcdsaP521(EcdsaP521Purpose),
    EcdsaSecp256k1(EcdsaSecp256k1Purpose),
    EcdsaUnknown(EcdsaUnknownPurpose),
});

union!(AnyCryptoPurpose {
    Aes256Gcm(Aes256GcmPurpose),
    Aes256GcmSiv(Aes256GcmSivPurpose),
    Aes128Gcm(Aes128GcmPurpose),
    HmacSha256(HmacSha256Purpose),
    SivMac(SivMacPurpose),
    HkdfSha256(HkdfSha256Purpose),
    Ed25519Private(Ed25519PrivatePurpose),
    Ed25519Public(Ed25519PublicPurpose),
    MlDsa65Private(MlDsa65PrivatePurpose),
    MlDsa65Public(MlDsa65PublicPurpose),
    EcdsaP256(EcdsaP256Purpose),
    EcdsaP384(EcdsaP384Purpose),
    EcdsaP192(EcdsaP192Purpose),
    EcdsaP224(EcdsaP224Purpose),
    EcdsaP521(EcdsaP521Purpose),
    EcdsaSecp256k1(EcdsaSecp256k1Purpose),
    EcdsaUnknown(EcdsaUnknownPurpose),
});

#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    bytes: Vec<u8>,
}

impl PublicKey {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("bytes", &self.bytes)
            .finish()
    }
}
