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
        EcdsaPurpose::Sign.label(),
        EcdsaPurpose::Verify.label(),
    ]
}

#[test]
fn atom_labels_are_unique() {
    let mut labels = all_atom_labels();
    let total = labels.len();
    labels.sort_unstable();
    labels.dedup();
    assert_eq!(labels.len(), total);
    assert_eq!(total, 17);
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
    assert_eq!(EcdsaPurpose::Sign.kind(), "sign");
    assert_eq!(EcdsaPurpose::Verify.operation(), "verify");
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
        SignPurpose::from(EcdsaPurpose::Verify).algorithm(),
        "ecdsa"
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
    let ecdsa = AnyCryptoPurpose::from(EcdsaPurpose::Sign);
    assert_eq!(ecdsa.label(), "ecdsa-sign");
}

#[test]
fn public_key_is_not_secret_and_shows_bytes() {
    let key = PublicKey::new(vec![1, 2, 3]);
    assert_eq!(key.as_slice(), &[1, 2, 3]);
    assert_eq!(key.clone(), key);
    assert!(format!("{key:?}").contains("1, 2, 3"));
}
