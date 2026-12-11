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

atom!(
    RsaPss1024Purpose,
    "rsa-pss-1024",
    "sign",
    [
        (Sign, "sign", "rsa-pss-1024-sign"),
        (Verify, "verify", "rsa-pss-1024-verify"),
    ]
);

atom!(
    RsaPss2048Purpose,
    "rsa-pss-2048",
    "sign",
    [
        (Sign, "sign", "rsa-pss-2048-sign"),
        (Verify, "verify", "rsa-pss-2048-verify"),
    ]
);

atom!(
    RsaPss3072Purpose,
    "rsa-pss-3072",
    "sign",
    [
        (Sign, "sign", "rsa-pss-3072-sign"),
        (Verify, "verify", "rsa-pss-3072-verify"),
    ]
);

atom!(
    RsaPss4096Purpose,
    "rsa-pss-4096",
    "sign",
    [
        (Sign, "sign", "rsa-pss-4096-sign"),
        (Verify, "verify", "rsa-pss-4096-verify"),
    ]
);

atom!(
    RsaPss8192Purpose,
    "rsa-pss-8192",
    "sign",
    [
        (Sign, "sign", "rsa-pss-8192-sign"),
        (Verify, "verify", "rsa-pss-8192-verify"),
    ]
);

atom!(
    RsaPssOtherPurpose,
    "rsa-pss-other",
    "sign",
    [
        (Sign, "sign", "rsa-pss-other-sign"),
        (Verify, "verify", "rsa-pss-other-verify"),
    ]
);

atom!(
    RsaPkcs1v151024Purpose,
    "rsa-pkcs1v15-1024",
    "sign",
    [
        (Sign, "sign", "rsa-pkcs1v15-1024-sign"),
        (Verify, "verify", "rsa-pkcs1v15-1024-verify"),
    ]
);

atom!(
    RsaPkcs1v152048Purpose,
    "rsa-pkcs1v15-2048",
    "sign",
    [
        (Sign, "sign", "rsa-pkcs1v15-2048-sign"),
        (Verify, "verify", "rsa-pkcs1v15-2048-verify"),
    ]
);

atom!(
    RsaPkcs1v153072Purpose,
    "rsa-pkcs1v15-3072",
    "sign",
    [
        (Sign, "sign", "rsa-pkcs1v15-3072-sign"),
        (Verify, "verify", "rsa-pkcs1v15-3072-verify"),
    ]
);

atom!(
    RsaPkcs1v154096Purpose,
    "rsa-pkcs1v15-4096",
    "sign",
    [
        (Sign, "sign", "rsa-pkcs1v15-4096-sign"),
        (Verify, "verify", "rsa-pkcs1v15-4096-verify"),
    ]
);

atom!(
    RsaPkcs1v158192Purpose,
    "rsa-pkcs1v15-8192",
    "sign",
    [
        (Sign, "sign", "rsa-pkcs1v15-8192-sign"),
        (Verify, "verify", "rsa-pkcs1v15-8192-verify"),
    ]
);

atom!(
    RsaPkcs1v15OtherPurpose,
    "rsa-pkcs1v15-other",
    "sign",
    [
        (Sign, "sign", "rsa-pkcs1v15-other-sign"),
        (Verify, "verify", "rsa-pkcs1v15-other-verify"),
    ]
);

atom!(
    RsaUnknownPurpose,
    "rsa-unknown",
    "sign",
    [
        (Sign, "sign", "rsa-unknown-sign"),
        (Verify, "verify", "rsa-unknown-verify"),
    ]
);

atom!(
    MlDsa44PrivatePurpose,
    "mldsa44-private",
    "sign",
    [(Sign, "sign", "mldsa44-private-sign"),]
);

atom!(
    MlDsa44PublicPurpose,
    "mldsa44-public",
    "sign",
    [(Verify, "verify", "mldsa44-public-verify"),]
);

atom!(
    MlDsa87PrivatePurpose,
    "mldsa87-private",
    "sign",
    [(Sign, "sign", "mldsa87-private-sign"),]
);

atom!(
    MlDsa87PublicPurpose,
    "mldsa87-public",
    "sign",
    [(Verify, "verify", "mldsa87-public-verify"),]
);

atom!(
    X25519Purpose,
    "x25519",
    "key-agreement",
    [(Derive, "deriveKey", "x25519-derive"),]
);

atom!(
    X448Purpose,
    "x448",
    "key-agreement",
    [(Derive, "deriveKey", "x448-derive"),]
);

atom!(
    Aes128CmacPurpose,
    "aes128-cmac",
    "mac",
    [
        (Mac, "mac", "aes128-cmac-mac"),
        (Verify, "isValidMac", "aes128-cmac-is-valid-mac"),
    ]
);

atom!(
    Aes256CmacPurpose,
    "aes256-cmac",
    "mac",
    [
        (Mac, "mac", "aes256-cmac-mac"),
        (Verify, "isValidMac", "aes256-cmac-is-valid-mac"),
    ]
);

atom!(
    RsaKemRawPurpose,
    "rsa-kem-raw",
    "kem",
    [
        (Encapsulate, "encapsulate", "rsa-kem-raw-encapsulate"),
        (Decapsulate, "decapsulate", "rsa-kem-raw-decapsulate"),
    ]
);

atom!(
    Aes128CtrPurpose,
    "aes128ctr",
    "cipher",
    [
        (Encrypt, "encrypt", "aes128ctr-encrypt"),
        (Decrypt, "decrypt", "aes128ctr-decrypt"),
    ]
);

atom!(
    EcdhP256Purpose,
    "ecdh-p256",
    "key-agreement",
    [(Derive, "deriveKey", "ecdh-p256-derive"),]
);

atom!(
    EcdhUnknownPurpose,
    "ecdh-unknown",
    "key-agreement",
    [(Derive, "deriveKey", "ecdh-unknown-derive"),]
);

atom!(
    Ed25519phPrivatePurpose,
    "ed25519ph-private",
    "sign",
    [(Sign, "sign", "ed25519ph-private-sign"),]
);

atom!(
    Ed25519phPublicPurpose,
    "ed25519ph-public",
    "sign",
    [(Verify, "verify", "ed25519ph-public-verify"),]
);

atom!(
    Edwards25519ScalarMultPurpose,
    "edwards25519",
    "scalar-multiplication",
    [
        (Multiply, "multiply", "edwards25519-multiply"),
        (
            MultiplyNoClamp,
            "multiplyNoClamp",
            "edwards25519-multiply-no-clamp"
        ),
        (MultiplyBase, "multiplyBase", "edwards25519-multiply-base"),
        (
            MultiplyBaseNoClamp,
            "multiplyBaseNoClamp",
            "edwards25519-multiply-base-no-clamp"
        ),
    ]
);

atom!(
    Ristretto255ScalarMultPurpose,
    "ristretto255",
    "scalar-multiplication",
    [
        (Multiply, "multiply", "ristretto255-multiply"),
        (MultiplyBase, "multiplyBase", "ristretto255-multiply-base"),
    ]
);

atom!(
    X25519Blake2bPurpose,
    "x25519-blake2b",
    "key-agreement",
    [
        (
            DeriveClientSessionKeys,
            "deriveClientSessionKeys",
            "x25519-blake2b-derive-client-session-keys"
        ),
        (
            DeriveServerSessionKeys,
            "deriveServerSessionKeys",
            "x25519-blake2b-derive-server-session-keys"
        ),
    ]
);

atom!(
    Curve25519XSalsa20Poly1305BoxPurpose,
    "curve25519-xsalsa20-poly1305-box",
    "box",
    [
        (
            Encrypt,
            "encrypt",
            "curve25519-xsalsa20-poly1305-box-encrypt"
        ),
        (
            Decrypt,
            "decrypt",
            "curve25519-xsalsa20-poly1305-box-decrypt"
        ),
        (Seal, "seal", "curve25519-xsalsa20-poly1305-box-seal"),
        (
            OpenSealed,
            "openSealed",
            "curve25519-xsalsa20-poly1305-box-open-sealed"
        ),
        (
            Precompute,
            "precompute",
            "curve25519-xsalsa20-poly1305-box-precompute"
        ),
    ]
);

atom!(
    Curve25519XChaCha20Poly1305BoxPurpose,
    "curve25519-xchacha20-poly1305-box",
    "box",
    [
        (
            Encrypt,
            "encrypt",
            "curve25519-xchacha20-poly1305-box-encrypt"
        ),
        (
            Decrypt,
            "decrypt",
            "curve25519-xchacha20-poly1305-box-decrypt"
        ),
        (Seal, "seal", "curve25519-xchacha20-poly1305-box-seal"),
        (
            OpenSealed,
            "openSealed",
            "curve25519-xchacha20-poly1305-box-open-sealed"
        ),
        (
            Precompute,
            "precompute",
            "curve25519-xchacha20-poly1305-box-precompute"
        ),
    ]
);

atom!(
    XSalsa20Poly1305SecretBoxPurpose,
    "xsalsa20-poly1305-secretbox",
    "secretbox",
    [
        (Encrypt, "encrypt", "xsalsa20-poly1305-secretbox-encrypt"),
        (Decrypt, "decrypt", "xsalsa20-poly1305-secretbox-decrypt"),
    ]
);

atom!(
    XChaCha20Poly1305SecretBoxPurpose,
    "xchacha20-poly1305-secretbox",
    "secretbox",
    [
        (Encrypt, "encrypt", "xchacha20-poly1305-secretbox-encrypt"),
        (Decrypt, "decrypt", "xchacha20-poly1305-secretbox-decrypt"),
    ]
);

atom!(
    ChaCha20Poly1305Purpose,
    "chacha20-poly1305",
    "aead",
    [
        (Encrypt, "encrypt", "chacha20-poly1305-encrypt"),
        (Decrypt, "decrypt", "chacha20-poly1305-decrypt"),
    ]
);

atom!(
    ChaCha20Poly1305IetfPurpose,
    "chacha20-poly1305-ietf",
    "aead",
    [
        (Encrypt, "encrypt", "chacha20-poly1305-ietf-encrypt"),
        (Decrypt, "decrypt", "chacha20-poly1305-ietf-decrypt"),
    ]
);

atom!(
    XChaCha20Poly1305IetfPurpose,
    "xchacha20-poly1305-ietf",
    "aead",
    [
        (Encrypt, "encrypt", "xchacha20-poly1305-ietf-encrypt"),
        (Decrypt, "decrypt", "xchacha20-poly1305-ietf-decrypt"),
    ]
);

atom!(
    HmacSha512256Purpose,
    "hmac-sha512-256",
    "mac",
    [
        (Mac, "mac", "hmac-sha512-256-mac"),
        (Verify, "isValidMac", "hmac-sha512-256-is-valid-mac"),
    ]
);

atom!(
    XChaCha20Poly1305SecretStreamPurpose,
    "xchacha20-poly1305-secretstream",
    "secretstream",
    [
        (Push, "push", "xchacha20-poly1305-secretstream-push"),
        (Pull, "pull", "xchacha20-poly1305-secretstream-pull"),
    ]
);

union!(AeadPurpose {
    Aes256Gcm(Aes256GcmPurpose),
    Aes256GcmSiv(Aes256GcmSivPurpose),
    Aes128Gcm(Aes128GcmPurpose),
    ChaCha20Poly1305(ChaCha20Poly1305Purpose),
    ChaCha20Poly1305Ietf(ChaCha20Poly1305IetfPurpose),
    XChaCha20Poly1305Ietf(XChaCha20Poly1305IetfPurpose),
});

union!(MacPurpose {
    HmacSha256(HmacSha256Purpose),
    SivMac(SivMacPurpose),
    Aes128Cmac(Aes128CmacPurpose),
    Aes256Cmac(Aes256CmacPurpose),
    HmacSha512256(HmacSha512256Purpose),
});

union!(KdfPurpose {
    HkdfSha256(HkdfSha256Purpose),
});

union!(KeyAgreementPurpose {
    X25519(X25519Purpose),
    X448(X448Purpose),
    EcdhP256(EcdhP256Purpose),
    EcdhUnknown(EcdhUnknownPurpose),
    X25519Blake2b(X25519Blake2bPurpose),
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
    RsaPss1024(RsaPss1024Purpose),
    RsaPss2048(RsaPss2048Purpose),
    RsaPss3072(RsaPss3072Purpose),
    RsaPss4096(RsaPss4096Purpose),
    RsaPss8192(RsaPss8192Purpose),
    RsaPssOther(RsaPssOtherPurpose),
    RsaPkcs1v151024(RsaPkcs1v151024Purpose),
    RsaPkcs1v152048(RsaPkcs1v152048Purpose),
    RsaPkcs1v153072(RsaPkcs1v153072Purpose),
    RsaPkcs1v154096(RsaPkcs1v154096Purpose),
    RsaPkcs1v158192(RsaPkcs1v158192Purpose),
    RsaPkcs1v15Other(RsaPkcs1v15OtherPurpose),
    RsaUnknown(RsaUnknownPurpose),
    MlDsa44Private(MlDsa44PrivatePurpose),
    MlDsa44Public(MlDsa44PublicPurpose),
    MlDsa87Private(MlDsa87PrivatePurpose),
    MlDsa87Public(MlDsa87PublicPurpose),
    Ed25519phPrivate(Ed25519phPrivatePurpose),
    Ed25519phPublic(Ed25519phPublicPurpose),
});

union!(CipherPurpose {
    Aes128Ctr(Aes128CtrPurpose),
});

union!(KemPurpose {
    RsaKemRaw(RsaKemRawPurpose),
});

union!(ScalarMultiplicationPurpose {
    Edwards25519ScalarMult(Edwards25519ScalarMultPurpose),
    Ristretto255ScalarMult(Ristretto255ScalarMultPurpose),
});

union!(BoxPurpose {
    Curve25519XSalsa20Poly1305Box(Curve25519XSalsa20Poly1305BoxPurpose),
    Curve25519XChaCha20Poly1305Box(Curve25519XChaCha20Poly1305BoxPurpose),
});

union!(SecretBoxPurpose {
    XSalsa20Poly1305SecretBox(XSalsa20Poly1305SecretBoxPurpose),
    XChaCha20Poly1305SecretBox(XChaCha20Poly1305SecretBoxPurpose),
});

union!(SecretStreamPurpose {
    XChaCha20Poly1305SecretStream(XChaCha20Poly1305SecretStreamPurpose),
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
    RsaPss1024(RsaPss1024Purpose),
    RsaPss2048(RsaPss2048Purpose),
    RsaPss3072(RsaPss3072Purpose),
    RsaPss4096(RsaPss4096Purpose),
    RsaPss8192(RsaPss8192Purpose),
    RsaPssOther(RsaPssOtherPurpose),
    RsaPkcs1v151024(RsaPkcs1v151024Purpose),
    RsaPkcs1v152048(RsaPkcs1v152048Purpose),
    RsaPkcs1v153072(RsaPkcs1v153072Purpose),
    RsaPkcs1v154096(RsaPkcs1v154096Purpose),
    RsaPkcs1v158192(RsaPkcs1v158192Purpose),
    RsaPkcs1v15Other(RsaPkcs1v15OtherPurpose),
    RsaUnknown(RsaUnknownPurpose),
    MlDsa44Private(MlDsa44PrivatePurpose),
    MlDsa44Public(MlDsa44PublicPurpose),
    MlDsa87Private(MlDsa87PrivatePurpose),
    MlDsa87Public(MlDsa87PublicPurpose),
    X25519(X25519Purpose),
    X448(X448Purpose),
    Aes128Cmac(Aes128CmacPurpose),
    Aes256Cmac(Aes256CmacPurpose),
    RsaKemRaw(RsaKemRawPurpose),
    Aes128Ctr(Aes128CtrPurpose),
    EcdhP256(EcdhP256Purpose),
    EcdhUnknown(EcdhUnknownPurpose),
    Ed25519phPrivate(Ed25519phPrivatePurpose),
    Ed25519phPublic(Ed25519phPublicPurpose),
    Edwards25519ScalarMult(Edwards25519ScalarMultPurpose),
    Ristretto255ScalarMult(Ristretto255ScalarMultPurpose),
    X25519Blake2b(X25519Blake2bPurpose),
    Curve25519XSalsa20Poly1305Box(Curve25519XSalsa20Poly1305BoxPurpose),
    Curve25519XChaCha20Poly1305Box(Curve25519XChaCha20Poly1305BoxPurpose),
    XSalsa20Poly1305SecretBox(XSalsa20Poly1305SecretBoxPurpose),
    XChaCha20Poly1305SecretBox(XChaCha20Poly1305SecretBoxPurpose),
    ChaCha20Poly1305(ChaCha20Poly1305Purpose),
    ChaCha20Poly1305Ietf(ChaCha20Poly1305IetfPurpose),
    XChaCha20Poly1305Ietf(XChaCha20Poly1305IetfPurpose),
    HmacSha512256(HmacSha512256Purpose),
    XChaCha20Poly1305SecretStream(XChaCha20Poly1305SecretStreamPurpose),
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
