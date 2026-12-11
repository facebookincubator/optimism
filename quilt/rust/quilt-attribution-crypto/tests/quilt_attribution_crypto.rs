// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory

use quilt_attribution::Purpose;
use quilt_attribution_crypto::*;

fn all_atom_labels() -> Vec<&'static str> {
    vec![
        Aes256GcmPurpose::Encrypt.label(),
        Aes256GcmPurpose::Decrypt.label(),
        Aes256GcmSivPurpose::Encrypt.label(),
        Aes256GcmSivPurpose::Decrypt.label(),
        Aes128GcmPurpose::Encrypt.label(),
        Aes128GcmPurpose::Decrypt.label(),
        HmacSha256Purpose::Mac.label(),
        HmacSha256Purpose::Verify.label(),
        SivMacPurpose::Mac.label(),
        SivMacPurpose::Verify.label(),
        HkdfSha256Purpose::Derive.label(),
        Ed25519PrivatePurpose::Sign.label(),
        Ed25519PublicPurpose::Verify.label(),
        MlDsa65PrivatePurpose::Sign.label(),
        MlDsa65PublicPurpose::Verify.label(),
        EcdsaP256Purpose::Sign.label(),
        EcdsaP256Purpose::Verify.label(),
        EcdsaP384Purpose::Sign.label(),
        EcdsaP384Purpose::Verify.label(),
        EcdsaP192Purpose::Sign.label(),
        EcdsaP192Purpose::Verify.label(),
        EcdsaP224Purpose::Sign.label(),
        EcdsaP224Purpose::Verify.label(),
        EcdsaP521Purpose::Sign.label(),
        EcdsaP521Purpose::Verify.label(),
        EcdsaSecp256k1Purpose::Sign.label(),
        EcdsaSecp256k1Purpose::Verify.label(),
        EcdsaUnknownPurpose::Sign.label(),
        EcdsaUnknownPurpose::Verify.label(),
        RsaPss1024Purpose::Sign.label(),
        RsaPss1024Purpose::Verify.label(),
        RsaPss2048Purpose::Sign.label(),
        RsaPss2048Purpose::Verify.label(),
        RsaPss3072Purpose::Sign.label(),
        RsaPss3072Purpose::Verify.label(),
        RsaPss4096Purpose::Sign.label(),
        RsaPss4096Purpose::Verify.label(),
        RsaPss8192Purpose::Sign.label(),
        RsaPss8192Purpose::Verify.label(),
        RsaPssOtherPurpose::Sign.label(),
        RsaPssOtherPurpose::Verify.label(),
        RsaPkcs1v151024Purpose::Sign.label(),
        RsaPkcs1v151024Purpose::Verify.label(),
        RsaPkcs1v152048Purpose::Sign.label(),
        RsaPkcs1v152048Purpose::Verify.label(),
        RsaPkcs1v153072Purpose::Sign.label(),
        RsaPkcs1v153072Purpose::Verify.label(),
        RsaPkcs1v154096Purpose::Sign.label(),
        RsaPkcs1v154096Purpose::Verify.label(),
        RsaPkcs1v158192Purpose::Sign.label(),
        RsaPkcs1v158192Purpose::Verify.label(),
        RsaPkcs1v15OtherPurpose::Sign.label(),
        RsaPkcs1v15OtherPurpose::Verify.label(),
        RsaUnknownPurpose::Sign.label(),
        RsaUnknownPurpose::Verify.label(),
        MlDsa44PrivatePurpose::Sign.label(),
        MlDsa44PublicPurpose::Verify.label(),
        MlDsa87PrivatePurpose::Sign.label(),
        MlDsa87PublicPurpose::Verify.label(),
        X25519Purpose::Derive.label(),
        X448Purpose::Derive.label(),
        Aes128CmacPurpose::Mac.label(),
        Aes128CmacPurpose::Verify.label(),
        Aes256CmacPurpose::Mac.label(),
        Aes256CmacPurpose::Verify.label(),
        RsaKemRawPurpose::Encapsulate.label(),
        RsaKemRawPurpose::Decapsulate.label(),
        Aes128CtrPurpose::Encrypt.label(),
        Aes128CtrPurpose::Decrypt.label(),
        EcdhP256Purpose::Derive.label(),
        EcdhUnknownPurpose::Derive.label(),
        Ed25519phPrivatePurpose::Sign.label(),
        Ed25519phPublicPurpose::Verify.label(),
        Edwards25519ScalarMultPurpose::Multiply.label(),
        Edwards25519ScalarMultPurpose::MultiplyNoClamp.label(),
        Edwards25519ScalarMultPurpose::MultiplyBase.label(),
        Edwards25519ScalarMultPurpose::MultiplyBaseNoClamp.label(),
        Ristretto255ScalarMultPurpose::Multiply.label(),
        Ristretto255ScalarMultPurpose::MultiplyBase.label(),
        X25519Blake2bPurpose::DeriveClientSessionKeys.label(),
        X25519Blake2bPurpose::DeriveServerSessionKeys.label(),
        Curve25519XSalsa20Poly1305BoxPurpose::Encrypt.label(),
        Curve25519XSalsa20Poly1305BoxPurpose::Decrypt.label(),
        Curve25519XSalsa20Poly1305BoxPurpose::Seal.label(),
        Curve25519XSalsa20Poly1305BoxPurpose::OpenSealed.label(),
        Curve25519XSalsa20Poly1305BoxPurpose::Precompute.label(),
        Curve25519XChaCha20Poly1305BoxPurpose::Encrypt.label(),
        Curve25519XChaCha20Poly1305BoxPurpose::Decrypt.label(),
        Curve25519XChaCha20Poly1305BoxPurpose::Seal.label(),
        Curve25519XChaCha20Poly1305BoxPurpose::OpenSealed.label(),
        Curve25519XChaCha20Poly1305BoxPurpose::Precompute.label(),
        XSalsa20Poly1305SecretBoxPurpose::Encrypt.label(),
        XSalsa20Poly1305SecretBoxPurpose::Decrypt.label(),
        XChaCha20Poly1305SecretBoxPurpose::Encrypt.label(),
        XChaCha20Poly1305SecretBoxPurpose::Decrypt.label(),
        ChaCha20Poly1305Purpose::Encrypt.label(),
        ChaCha20Poly1305Purpose::Decrypt.label(),
        ChaCha20Poly1305IetfPurpose::Encrypt.label(),
        ChaCha20Poly1305IetfPurpose::Decrypt.label(),
        XChaCha20Poly1305IetfPurpose::Encrypt.label(),
        XChaCha20Poly1305IetfPurpose::Decrypt.label(),
        HmacSha512256Purpose::Mac.label(),
        HmacSha512256Purpose::Verify.label(),
        XChaCha20Poly1305SecretStreamPurpose::Push.label(),
        XChaCha20Poly1305SecretStreamPurpose::Pull.label(),
    ]
}

#[test]
fn atom_labels_are_unique() {
    let mut labels = all_atom_labels();
    let total = labels.len();
    labels.sort_unstable();
    labels.dedup();
    assert_eq!(labels.len(), total);
    assert_eq!(total, 105);
}

#[test]
fn atom_metadata_matches_table() {
    assert_eq!(Aes256GcmPurpose::Encrypt.kind(), "aead");
    assert_eq!(Aes256GcmPurpose::Decrypt.algorithm(), "aes256gcm");
    assert_eq!(Aes256GcmPurpose::Decrypt.operation(), "decrypt");
    assert_eq!(HmacSha256Purpose::Verify.operation(), "isValidMac");
    assert_eq!(SivMacPurpose::Verify.operation(), "isValidMac");
    assert_eq!(HkdfSha256Purpose::Derive.operation(), "deriveKdf");
    assert_eq!(Ed25519PrivatePurpose::Sign.algorithm(), "ed25519-private");
    assert_eq!(Ed25519PublicPurpose::Verify.algorithm(), "ed25519-public");
    assert_eq!(MlDsa65PrivatePurpose::Sign.algorithm(), "mldsa65-private");
    assert_eq!(MlDsa65PublicPurpose::Verify.algorithm(), "mldsa65-public");
    assert_eq!(EcdsaP256Purpose::Sign.kind(), "sign");
    assert_eq!(EcdsaP384Purpose::Verify.operation(), "verify");
    assert_eq!(EcdsaUnknownPurpose::Sign.algorithm(), "ecdsa-unknown");
}

#[test]
fn unions_delegate_to_constituents() {
    assert_eq!(
        AeadPurpose::from(Aes256GcmSivPurpose::Decrypt).label(),
        "aes256gcm-siv-decrypt"
    );
    assert_eq!(
        MacPurpose::from(SivMacPurpose::Verify).operation(),
        "isValidMac"
    );
    assert_eq!(
        SignPurpose::from(EcdsaP384Purpose::Verify).algorithm(),
        "ecdsa-p384"
    );
    assert_eq!(KdfPurpose::from(HkdfSha256Purpose::Derive).kind(), "kdf");
}

#[test]
fn lifting_into_any_preserves_metadata() {
    let atom = Ed25519PublicPurpose::Verify;
    let any = AnyCryptoPurpose::from(atom);
    let sign = SignPurpose::from(atom);
    assert_eq!(any.label(), atom.label());
    assert_eq!(any.kind(), atom.kind());
    assert_eq!(any.algorithm(), atom.algorithm());
    assert_eq!(any.operation(), atom.operation());
    assert_eq!(sign.label(), atom.label());
}

#[test]
fn union_from_covers_every_atom_in_any() {
    let aes = AnyCryptoPurpose::from(Aes128GcmPurpose::Encrypt);
    assert_eq!(aes.label(), "aes128gcm-encrypt");
    assert_eq!(
        AnyCryptoPurpose::from(EcdsaP256Purpose::Sign).label(),
        "ecdsa-p256-sign"
    );
    assert_eq!(
        AnyCryptoPurpose::from(EcdsaP384Purpose::Sign).label(),
        "ecdsa-p384-sign"
    );
    assert_eq!(
        AnyCryptoPurpose::from(EcdsaUnknownPurpose::Sign).label(),
        "ecdsa-unknown-sign"
    );
}

#[test]
fn public_key_is_not_secret_and_shows_bytes() {
    let key = PublicKey::new(vec![1, 2, 3]);
    assert_eq!(key.as_slice(), &[1, 2, 3]);
    assert_eq!(key.clone(), key);
    assert!(format!("{key:?}").contains("1, 2, 3"));
}
