// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::io::Read;
use std::io::Write;

use framecrypt::FrameSize;
use framecrypt::StreamKey;
use framecrypt::StreamParams;
use framecrypt::WrappedDekKeyResolver;

use crate::*;

const CONTEXT: &[u8] = b"migration 1234";

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

fn seal(public_key: &PublicKey, plaintext: &[u8], frame_size: FrameSize) -> Vec<u8> {
    let mut writer = encrypt(Vec::new(), public_key, CONTEXT, frame_size).expect("starts");
    writer.write_all(plaintext).expect("writes");
    writer.finish().expect("finishes")
}

fn open(private_key: &PrivateKey, context: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
    let mut reader = decrypt(sealed, private_key, context)?;
    let mut plaintext = Vec::new();
    reader.read_to_end(&mut plaintext)?;
    Ok(plaintext)
}

fn tamper(sealed: &[u8], index: usize) -> Vec<u8> {
    let mut tampered = sealed.to_vec();
    tampered[index] ^= 1;
    tampered
}

#[test]
fn test_round_trip() {
    let (private_key, public_key) = generate_key_pair().expect("keys");
    for frame_size in [FrameSize::MIN, FrameSize::DEFAULT] {
        let frame = frame_size.get() as usize;
        for len in [0, 1, frame - 16 - HEADER_SIZE, frame, 3 * frame + 5] {
            let plaintext = pattern(len);
            let sealed = seal(&public_key, &plaintext, frame_size);
            assert_eq!(
                open(&private_key, CONTEXT, &sealed).expect("opens"),
                plaintext,
                "length {len}, frame size {frame}"
            );
        }
    }
}

#[test]
fn test_header_layout() {
    let (_, public_key) = generate_key_pair().expect("keys");
    let sealed = seal(&public_key, b"abc", FrameSize::MIN);
    assert_eq!(HEADER_SIZE, 1185);
    assert_eq!(sealed.len(), HEADER_SIZE + 3 + 16);
    assert_eq!(&sealed[..4], b"FCHP");
    assert_eq!(sealed[4], HEADER_VERSION);
    assert_eq!(&sealed[5..9], &FrameSize::MIN.get().to_be_bytes());
    assert_eq!(sealed[16], KEY_VERSION);

    let header = Header::from_bytes(&sealed[..HEADER_SIZE]).expect("parses");
    assert_eq!(header.params.frame_size(), FrameSize::MIN);
    assert_eq!(header.key_ref.len(), KEY_REF_SIZE);
    assert_eq!(header.to_bytes(), &sealed[..HEADER_SIZE]);
}

#[test]
fn test_wrong_private_key_fails() {
    let (_, public_key) = generate_key_pair().expect("keys");
    let (other_private_key, _) = generate_key_pair().expect("keys");
    let sealed = seal(&public_key, b"secret", FrameSize::MIN);
    assert!(matches!(
        open(&other_private_key, CONTEXT, &sealed),
        Err(Error::Unwrap)
    ));
}

#[test]
fn test_wrong_context_fails() {
    let (private_key, public_key) = generate_key_pair().expect("keys");
    let sealed = seal(&public_key, b"secret", FrameSize::MIN);
    assert!(matches!(
        open(&private_key, b"migration 9999", &sealed),
        Err(Error::Unwrap)
    ));
}

#[test]
fn test_tampered_header_fails() {
    let (private_key, public_key) = generate_key_pair().expect("keys");
    let sealed = seal(&public_key, &pattern(10_000), FrameSize::MIN);
    for index in [9, 15, 17, HEADER_SIZE - 49, HEADER_SIZE - 1] {
        assert!(
            open(&private_key, CONTEXT, &tamper(&sealed, index)).is_err(),
            "flipped header byte {index}"
        );
    }
}

#[test]
fn test_tampered_or_truncated_body_fails() {
    let (private_key, public_key) = generate_key_pair().expect("keys");
    let sealed = seal(&public_key, &pattern(10_000), FrameSize::MIN);
    assert!(open(&private_key, CONTEXT, &tamper(&sealed, HEADER_SIZE)).is_err());
    assert!(open(&private_key, CONTEXT, &tamper(&sealed, sealed.len() - 1)).is_err());
    assert!(open(&private_key, CONTEXT, &sealed[..sealed.len() - 1]).is_err());
    assert!(open(&private_key, CONTEXT, &sealed[..4096]).is_err());
    let appended = [sealed.as_slice(), b"x"].concat();
    assert!(open(&private_key, CONTEXT, &appended).is_err());
}

#[test]
fn test_rejects_unknown_formats() {
    let (private_key, public_key) = generate_key_pair().expect("keys");
    let sealed = seal(&public_key, b"abc", FrameSize::MIN);

    assert!(matches!(
        open(&private_key, CONTEXT, &tamper(&sealed, 0)),
        Err(Error::BadMagic)
    ));
    let mut bad = sealed.clone();
    bad[4] = 2;
    assert!(matches!(
        open(&private_key, CONTEXT, &bad),
        Err(Error::UnsupportedHeaderVersion(2))
    ));
    let mut bad = sealed.clone();
    bad[16] = 2;
    assert!(matches!(
        open(&private_key, CONTEXT, &bad),
        Err(Error::UnsupportedKeyVersion(2))
    ));
    for len in [0, 10, 16, HEADER_SIZE - 1] {
        assert!(
            matches!(
                open(&private_key, CONTEXT, &sealed[..len]),
                Err(Error::Io(_))
            ),
            "truncated to {len}"
        );
        assert!(
            matches!(
                Header::from_bytes(&sealed[..len]),
                Err(Error::MalformedHeader)
            ),
            "truncated to {len}"
        );
    }
    assert!(matches!(
        Header::from_bytes(&sealed[..HEADER_SIZE + 1]),
        Err(Error::MalformedHeader)
    ));
}

#[test]
fn test_wrapper_with_framecrypt_resolver() {
    let (private_key, public_key) = generate_key_pair().expect("keys");
    let sender = WrappedDekKeyResolver::new(HpkeDekWrapper::sender(&public_key, CONTEXT));
    let key = StreamKey::try_new(&sender).expect("new key");
    assert_eq!(key.key_ref().len(), KEY_REF_SIZE);

    let streams: Vec<(StreamParams, Vec<u8>, Vec<u8>)> = (0..3)
        .map(|i| {
            let plaintext = pattern(5000 + i);
            let params = StreamParams::generate(FrameSize::MIN).expect("params");
            let mut writer = framecrypt::Writer::try_new(Vec::new(), &key, params.clone(), b"aad")
                .expect("writer");
            writer.write_all(&plaintext).expect("writes");
            (params, plaintext, writer.finish().expect("finishes"))
        })
        .collect();

    let recipient = WrappedDekKeyResolver::new(HpkeDekWrapper::recipient(&private_key, CONTEXT));
    let key = StreamKey::try_resolve(&recipient, key.key_ref()).expect("resolves");
    for (params, plaintext, ciphertext) in streams {
        let mut reader =
            framecrypt::Reader::try_new(&ciphertext[..], &key, &params, b"aad").expect("reader");
        let mut decrypted = Vec::new();
        reader.read_to_end(&mut decrypted).expect("decrypts");
        assert_eq!(decrypted, plaintext);
    }
}

#[test]
fn test_wrapper_roles() {
    let (private_key, public_key) = generate_key_pair().expect("keys");
    let sender = HpkeDekWrapper::sender(&public_key, CONTEXT);
    let recipient = HpkeDekWrapper::recipient(&private_key, CONTEXT);
    let key_ref = sender.wrap(&[7u8; 32]).expect("wraps");

    assert_eq!(
        recipient.unwrap(&key_ref).expect("unwraps").as_slice(),
        &[7u8; 32]
    );
    assert!(matches!(sender.unwrap(&key_ref), Err(Error::NoPrivateKey)));
    assert!(matches!(
        recipient.wrap(&[7u8; 32]),
        Err(Error::NoPublicKey)
    ));
    assert!(matches!(
        sender.wrap(&[7u8; 16]),
        Err(Error::InvalidKeyLength {
            expected: 32,
            actual: 16,
            ..
        })
    ));
    assert!(matches!(recipient.unwrap(&[]), Err(Error::MalformedKeyRef)));
    assert!(matches!(
        recipient.unwrap(&key_ref[..KEY_REF_SIZE - 1]),
        Err(Error::MalformedKeyRef)
    ));
    assert!(matches!(
        recipient.unwrap(&tamper(&key_ref, KEY_REF_SIZE - 1)),
        Err(Error::Unwrap)
    ));
}

#[test]
fn test_key_serialization() {
    let (private_key, public_key) = generate_key_pair().expect("keys");
    let private_key = PrivateKey::from_bytes(private_key.as_bytes()).expect("private key");
    let public_key = PublicKey::from_bytes(public_key.as_bytes()).expect("public key");
    let sealed = seal(&public_key, b"abc", FrameSize::MIN);
    assert_eq!(open(&private_key, CONTEXT, &sealed).expect("opens"), b"abc");

    assert!(matches!(
        PublicKey::from_bytes(&[0u8; PUBLIC_KEY_SIZE - 1]),
        Err(Error::InvalidKeyLength { .. })
    ));
    assert!(matches!(
        PrivateKey::from_bytes(&[0u8; PRIVATE_KEY_SIZE + 1]),
        Err(Error::InvalidKeyLength { .. })
    ));
    assert_eq!(format!("{private_key:?}"), "PrivateKey(..)");
}
