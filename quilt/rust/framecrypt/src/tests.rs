// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::io::Read;
use std::io::Write;

use aes_gcm::Aes256Gcm;
use aes_gcm::KeyInit;
use aes_gcm::Nonce;
use aes_gcm::aead::Aead as _;
use aes_gcm::aead::Payload;
use zeroize::Zeroizing;

use crate::BoxError;
use crate::DekWrapper;
use crate::Error;
use crate::FrameLayout;
use crate::FrameSize;
use crate::Reader;
use crate::StreamKey;
use crate::StreamParams;
use crate::WrappedDekKeyResolver;
use crate::Writer;

const AAD: &[u8] = b"test context";
const FRAME_LEN: usize = 4096;
const FRAME: usize = FRAME_LEN - 16;
const LENGTHS: [usize; 7] = [0, 1, FRAME - 1, FRAME, FRAME + 1, 3 * FRAME, 3 * FRAME + 5];

struct TestDekWrapper;

impl DekWrapper for TestDekWrapper {
    fn wrap_dek(&self, dek: &[u8]) -> Result<Vec<u8>, BoxError> {
        Ok([b"wrapped:", dek].concat())
    }

    fn unwrap_dek(&self, wrapped_dek: &[u8]) -> Result<Zeroizing<Vec<u8>>, BoxError> {
        let dek = wrapped_dek
            .strip_prefix(b"wrapped:")
            .ok_or("missing wrapped: prefix")?;
        Ok(Zeroizing::new(dek.to_vec()))
    }
}

fn test_resolver() -> WrappedDekKeyResolver<TestDekWrapper> {
    WrappedDekKeyResolver::new(TestDekWrapper)
}

struct Encrypted {
    key: StreamKey,
    params: StreamParams,
    ciphertext: Vec<u8>,
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn new_key() -> StreamKey {
    StreamKey::try_new(&test_resolver()).expect("creates key")
}

fn random_params() -> StreamParams {
    StreamParams::generate(FrameSize::MIN).expect("random")
}

fn encrypt_under(key: &StreamKey, plaintext: &[u8], chunk: usize) -> (StreamParams, Vec<u8>) {
    let mut writer =
        Writer::try_new(Vec::new(), key, random_params(), AAD).expect("creates writer");
    plaintext
        .chunks(chunk)
        .try_for_each(|chunk| writer.write_all(chunk))
        .expect("writes");
    let params = writer.params().clone();
    (params, writer.finish().expect("finishes"))
}

fn encrypt_chunked(plaintext: &[u8], chunk: usize) -> Encrypted {
    let key = new_key();
    let (params, ciphertext) = encrypt_under(&key, plaintext, chunk);
    Encrypted {
        key,
        params,
        ciphertext,
    }
}

fn encrypt(plaintext: &[u8]) -> Encrypted {
    encrypt_chunked(plaintext, plaintext.len().max(1))
}

fn decrypt_with(
    key: &StreamKey,
    params: &StreamParams,
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut reader = Reader::try_new(ciphertext, key, params, aad)?;
    let mut plaintext = Vec::new();
    reader
        .read_to_end(&mut plaintext)
        .map_err(|err| *crate_error(err))?;
    Ok(plaintext)
}

fn decrypt(encrypted: &Encrypted, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    decrypt_with(&encrypted.key, &encrypted.params, ciphertext, AAD)
}

fn decrypt_with_len(
    encrypted: &Encrypted,
    ciphertext: &[u8],
    ciphertext_len: u64,
) -> Result<Vec<u8>, Error> {
    let mut reader = Reader::try_new(ciphertext, &encrypted.key, &encrypted.params, AAD)?
        .with_ciphertext_len(ciphertext_len)?;
    let mut plaintext = Vec::new();
    reader
        .read_to_end(&mut plaintext)
        .map_err(|err| *crate_error(err))?;
    Ok(plaintext)
}

fn len_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).expect("fits")
}

/// Fails any read past the bytes it holds, to catch a reader that reads more
/// than it needs.
struct NoReadsPastEnd<'a>(&'a [u8]);

impl Read for NoReadsPastEnd<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.0.is_empty() && !out.is_empty() {
            return Err(std::io::Error::other("read past the available bytes"));
        }
        self.0.read(out)
    }
}

fn crate_error(err: std::io::Error) -> Box<Error> {
    err.into_inner()
        .and_then(|inner| inner.downcast::<Error>().ok())
        .expect("should wrap a framecrypt::Error")
}

fn frame_start(index: usize) -> usize {
    index * FRAME_LEN
}

fn assert_authentication_fails(result: Result<Vec<u8>, Error>, what: &str) {
    assert!(
        matches!(result, Err(Error::Authentication)),
        "{what} should fail authentication, got {:?}",
        result.map(|plaintext| plaintext.len())
    );
}

fn seal_with_writer(key: &StreamKey, params: &StreamParams, plaintext: &[u8]) -> Vec<u8> {
    let mut writer = Writer::try_new(Vec::new(), key, params.clone(), AAD).expect("creates writer");
    writer.write_all(plaintext).expect("writes");
    writer.finish().expect("finishes")
}

/// `be32(index) || final` for each frame of `plaintext`, with its chunk.
fn frame_counters(plaintext: &[u8]) -> impl Iterator<Item = ([u8; 5], &[u8])> {
    let frames = plaintext.chunks(FRAME).count();
    plaintext.chunks(FRAME).enumerate().map(move |(i, chunk)| {
        let mut counter = [0u8; 5];
        counter[..4].copy_from_slice(&u32::try_from(i).expect("fits").to_be_bytes());
        counter[4] = u8::from(i == frames - 1);
        (counter, chunk)
    })
}

#[test]
fn test_roundtrip() {
    for len in LENGTHS {
        let plaintext = pattern(len);
        for chunk in [1, 1000, FRAME, 1 << 20] {
            let encrypted = encrypt_chunked(&plaintext, chunk);
            assert_eq!(
                decrypt(&encrypted, &encrypted.ciphertext).expect("decrypts"),
                plaintext,
                "length {len}, write size {chunk}"
            );
        }
    }
}

#[test]
fn test_roundtrip_with_small_reads() {
    let plaintext = pattern(3 * FRAME + 5);
    let encrypted = encrypt(&plaintext);
    let mut reader = Reader::try_new(
        &encrypted.ciphertext[..],
        &encrypted.key,
        &encrypted.params,
        AAD,
    )
    .expect("creates reader");

    let mut decrypted = Vec::new();
    let mut buf = [0u8; 7];
    loop {
        let len = reader.read(&mut buf).expect("reads");
        if len == 0 {
            break;
        }
        decrypted.extend_from_slice(&buf[..len]);
    }
    assert_eq!(decrypted, plaintext);
}

fn read_all_with(reader: &mut impl Read, read_len: usize) -> Vec<u8> {
    let mut decrypted = Vec::new();
    let mut buf = vec![0u8; read_len];
    loop {
        let len = reader.read(&mut buf).expect("reads");
        if len == 0 {
            break;
        }
        decrypted.extend_from_slice(&buf[..len]);
    }
    decrypted
}

#[test]
fn test_roundtrip_with_frame_sized_reads() {
    for len in LENGTHS {
        let plaintext = pattern(len);
        let encrypted = encrypt(&plaintext);
        for read_len in [FRAME - 1, FRAME, FRAME + 1, 4 * FRAME] {
            let decrypted = read_all_with(&mut reader_for(&encrypted), read_len);
            assert_eq!(decrypted, plaintext, "length {len}, read size {read_len}");
        }
    }
}

#[test]
fn test_failed_frame_sized_read_leaves_no_plaintext() {
    let plaintext = pattern(2 * FRAME + 5);
    let mut encrypted = encrypt(&plaintext);
    encrypted.ciphertext[frame_start(1)] ^= 1;
    let mut reader = reader_for(&encrypted);
    let mut buf = vec![0u8; FRAME];
    assert_eq!(reader.read(&mut buf).expect("frame 0 verifies"), FRAME);
    assert_eq!(buf, plaintext[..FRAME]);

    let err = reader.read(&mut buf).expect_err("frame 1 was modified");
    assert!(matches!(*crate_error(err), Error::Authentication));
    assert!(
        buf.iter().all(|&b| b == 0),
        "a failed read should not leave unauthenticated plaintext in the buffer"
    );
}

#[test]
fn test_write_sizes_do_not_change_ciphertext() {
    let key = StreamKey::from_key([0x42u8; 32]);
    let params = StreamParams::try_new(b"7 bytes", FrameSize::MIN).expect("valid prefix");
    let plaintext = pattern(3 * FRAME + 5);
    let seal = |chunks: &[usize]| {
        let mut writer =
            Writer::try_new(Vec::new(), &key, params.clone(), AAD).expect("creates writer");
        let mut rest = &plaintext[..];
        for &chunk in chunks {
            let (head, tail) = rest.split_at(chunk);
            writer.write_all(head).expect("writes");
            rest = tail;
        }
        writer.write_all(rest).expect("writes");
        writer.finish().expect("finishes")
    };
    let expected = seal_with_writer(&key, &params, &plaintext);
    for chunks in [
        &[1][..],
        &[FRAME],
        &[FRAME + 1],
        &[FRAME - 1, 2],
        &[5, FRAME, 2 * FRAME],
    ] {
        assert_eq!(seal(chunks), expected, "writes of {chunks:?} then the rest");
    }
}

#[test]
fn test_roundtrip_through_stored_key_and_params() {
    let plaintext = pattern(FRAME + 5);
    let encrypted = encrypt(&plaintext);

    let key = StreamKey::try_resolve(&test_resolver(), encrypted.key.key_ref()).expect("resolves");
    let params = StreamParams::try_from_bytes(&encrypted.params.to_bytes()).expect("parses params");
    assert_eq!(
        decrypt_with(&key, &params, &encrypted.ciphertext, AAD).expect("decrypts"),
        plaintext,
    );
}

#[test]
fn test_ciphertext_size() {
    for len in LENGTHS {
        // An exact multiple of the frame size must not get an extra empty
        // frame, and an empty stream still has one frame.
        let frames = len.div_ceil(FRAME).max(1);
        assert_eq!(
            encrypt(&pattern(len)).ciphertext.len(),
            len + frames * 16,
            "length {len}"
        );
    }
}

#[test]
fn test_key_reuse_across_streams() {
    let key = new_key();
    let plaintext = pattern(100);
    let (first_params, first) = encrypt_under(&key, &plaintext, 100);
    let (second_params, second) = encrypt_under(&key, &plaintext, 100);

    assert_ne!(
        first_params, second_params,
        "each stream should get its own random nonce prefix"
    );
    assert_ne!(
        first, second,
        "streams under one key should not share a keystream"
    );
    for (params, ciphertext) in [(&first_params, &first), (&second_params, &second)] {
        assert_eq!(
            decrypt_with(&key, params, ciphertext, AAD).expect("decrypts"),
            plaintext,
        );
    }
}

#[test]
fn test_fresh_key_per_new_key() {
    assert_ne!(
        new_key().key_ref(),
        new_key().key_ref(),
        "each key should get its own random DEK"
    );
}

#[test]
fn test_matches_spec_construction() {
    let dek = [0x42u8; 32];
    let key = StreamKey::from_key(dek);
    let nonce_prefix = *b"7 bytes";
    let params = StreamParams {
        nonce_prefix,
        frame_size: FrameSize::MIN,
    };
    let plaintext = pattern(2 * FRAME + 5);

    // Seal each frame with plain AES-256-GCM, using the nonce from FORMAT.md.
    let gcm = Aes256Gcm::new(&dek.into());
    let expected: Vec<u8> = frame_counters(&plaintext)
        .flat_map(|(counter, chunk)| {
            let nonce = [nonce_prefix.as_slice(), &counter].concat();
            gcm.encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: chunk,
                    aad: AAD,
                },
            )
            .expect("encrypts")
        })
        .collect();

    assert_eq!(seal_with_writer(&key, &params, &plaintext), expected);
}

#[test]
fn test_known_answer() {
    // The test vector from FORMAT.md: key 42*32, AAD "test context", plaintext
    // "abc" as a single final frame. Computed independently with OpenSSL.
    // nonce 00010203040506 || 00000000 || 01
    let key = StreamKey::from_key([0x42u8; 32]);
    let params = StreamParams {
        nonce_prefix: core::array::from_fn(|i| i as u8),
        frame_size: FrameSize::MIN,
    };
    let ciphertext = seal_with_writer(&key, &params, b"abc");

    assert_eq!(
        hex::encode(&ciphertext),
        concat!("2e3cc7", "0ff0679ee2c843ffae45f5fc55989922")
    );
    assert_eq!(
        decrypt_with(&key, &params, &ciphertext, AAD).expect("decrypts"),
        b"abc",
    );
}

#[test]
fn test_rejects_truncation_at_frame_boundary() {
    let encrypted = encrypt(&pattern(2 * FRAME + 5));
    assert_authentication_fails(
        decrypt(&encrypted, &encrypted.ciphertext[..frame_start(2)]),
        "dropping the final frame",
    );
}

#[test]
fn test_rejects_missing_final_full_frame() {
    let encrypted = encrypt(&pattern(2 * FRAME));
    assert_eq!(encrypted.ciphertext.len(), frame_start(2));
    assert_authentication_fails(
        decrypt(&encrypted, &encrypted.ciphertext[..frame_start(1)]),
        "dropping a full final frame",
    );
}

#[test]
fn test_rejects_truncation_mid_frame() {
    let encrypted = encrypt(&pattern(2 * FRAME + 5));
    let ciphertext = &encrypted.ciphertext;
    assert_authentication_fails(
        decrypt(&encrypted, &ciphertext[..ciphertext.len() - 1]),
        "cutting the last byte",
    );
    assert_authentication_fails(
        decrypt(&encrypted, &ciphertext[..frame_start(1) + 100]),
        "cutting inside a frame",
    );
}

#[test]
fn test_rejects_missing_body() {
    let encrypted = encrypt(b"");
    for len in [0, 15] {
        let result = decrypt(&encrypted, &encrypted.ciphertext[..len]);
        assert!(
            matches!(result, Err(Error::Truncated)),
            "length {len}: {result:?}"
        );
    }
}

#[test]
fn test_rejects_appended_bytes() {
    for len in [5, FRAME] {
        let encrypted = encrypt(&pattern(len));
        let appended = [encrypted.ciphertext.as_slice(), &[0]].concat();
        assert_authentication_fails(
            decrypt(&encrypted, &appended),
            "a byte after the final frame",
        );
    }
}

#[test]
fn test_rejects_reordered_frames() {
    let encrypted = encrypt(&pattern(3 * FRAME));
    let mut reordered = encrypted.ciphertext.clone();
    let (first, rest) = reordered.split_at_mut(FRAME_LEN);
    first.swap_with_slice(&mut rest[..FRAME_LEN]);
    assert_authentication_fails(decrypt(&encrypted, &reordered), "swapping frames 0 and 1");
}

#[test]
fn test_rejects_modified_frames() {
    let encrypted = encrypt(&pattern(2 * FRAME + 5));
    let len = encrypted.ciphertext.len();
    for offset in [frame_start(0), frame_start(1) + 7, len - 1] {
        let mut modified = encrypted.ciphertext.clone();
        modified[offset] ^= 1;
        assert_authentication_fails(
            decrypt(&encrypted, &modified),
            &format!("a flipped bit at offset {offset}"),
        );
    }
}

#[test]
fn test_rejects_wrong_frame_size() {
    let encrypted = encrypt(&pattern(2 * FRAME));
    let params = StreamParams {
        frame_size: FrameSize::try_new(8192).expect("valid frame size"),
        ..encrypted.params.clone()
    };
    assert_authentication_fails(
        decrypt_with(&encrypted.key, &params, &encrypted.ciphertext, AAD),
        "reading with a different frame size",
    );
}

#[test]
fn test_rejects_wrong_nonce_prefix() {
    let encrypted = encrypt(&pattern(10));
    let mut bytes = encrypted.params.to_bytes();
    // Bytes 0..4 are the frame size; the nonce prefix follows.
    bytes[4] ^= 1;
    let params = StreamParams::try_from_bytes(&bytes).expect("parses params");
    assert_authentication_fails(
        decrypt_with(&encrypted.key, &params, &encrypted.ciphertext, AAD),
        "reading with a different nonce prefix",
    );
}

#[test]
fn test_rejects_wrong_key() {
    let encrypted = encrypt(&pattern(10));
    assert_authentication_fails(
        decrypt_with(&new_key(), &encrypted.params, &encrypted.ciphertext, AAD),
        "reading with another key",
    );
}

#[test]
fn test_rejects_wrong_associated_data() {
    let encrypted = encrypt(&pattern(10));
    assert_authentication_fails(
        decrypt_with(
            &encrypted.key,
            &encrypted.params,
            &encrypted.ciphertext,
            b"other context",
        ),
        "different associated data",
    );
}

fn unfinished_stream(len: usize) -> Encrypted {
    let key = new_key();
    let mut ciphertext = Vec::new();
    let mut writer =
        Writer::try_new(&mut ciphertext, &key, random_params(), AAD).expect("creates writer");
    writer.write_all(&pattern(len)).expect("writes");
    let params = writer.params().clone();
    drop(writer);
    Encrypted {
        key,
        params,
        ciphertext,
    }
}

#[test]
fn test_unfinished_writer_fails_to_decrypt() {
    let empty = unfinished_stream(10);
    let result = decrypt(&empty, &empty.ciphertext);
    assert!(
        matches!(result, Err(Error::Truncated)),
        "a stream with no frames should be truncated: {result:?}"
    );

    let one_frame = unfinished_stream(FRAME + 10);
    assert_authentication_fails(
        decrypt(&one_frame, &one_frame.ciphertext),
        "a stream whose writer was dropped after one frame",
    );
}

#[test]
fn test_returns_verified_frames_before_error() {
    let plaintext = pattern(2 * FRAME + 5);
    let encrypted = encrypt(&plaintext);
    let mut reader = Reader::try_new(
        &encrypted.ciphertext[..frame_start(2)],
        &encrypted.key,
        &encrypted.params,
        AAD,
    )
    .expect("creates reader");

    let mut decrypted = vec![0u8; FRAME];
    reader.read_exact(&mut decrypted).expect("frame 0 verifies");
    assert_eq!(decrypted, plaintext[..FRAME]);

    let err = reader
        .read_to_end(&mut decrypted)
        .expect_err("frame 1 was sealed as non-final");
    assert!(matches!(*crate_error(err), Error::Authentication));

    let err = reader.read(&mut [0u8; 1]).expect_err("reader stays failed");
    assert!(matches!(*crate_error(err), Error::Poisoned));
}

#[test]
fn test_rejects_bad_resolved_key() {
    let short = [b"wrapped:".as_slice(), &[0u8; 16]].concat();
    let result = StreamKey::try_resolve(&test_resolver(), &short);
    assert!(
        matches!(result, Err(Error::InvalidKeyLength(16))),
        "{:?}",
        result.err()
    );

    let result = StreamKey::try_resolve(&test_resolver(), b"garbage");
    assert!(
        matches!(result, Err(Error::KeyResolver(_))),
        "{:?}",
        result.err()
    );
}

#[test]
fn test_known_length_roundtrip() {
    for len in LENGTHS {
        let plaintext = pattern(len);
        let encrypted = encrypt(&plaintext);
        let ciphertext_len = len_of(&encrypted.ciphertext);

        let layout =
            FrameLayout::for_ciphertext_len(FrameSize::MIN, ciphertext_len).expect("valid length");
        assert_eq!(layout.plaintext_len(), len_of(&plaintext), "length {len}");

        assert_eq!(
            decrypt_with_len(&encrypted, &encrypted.ciphertext, ciphertext_len).expect("decrypts"),
            plaintext,
            "length {len}"
        );
    }
}

#[test]
fn test_known_length_returns_frame_without_lookahead() {
    let plaintext = pattern(2 * FRAME + 5);
    let encrypted = encrypt(&plaintext);
    let first_frame = &encrypted.ciphertext[..frame_start(1)];
    let mut out = vec![0u8; FRAME];

    let mut with_len = Reader::try_new(
        NoReadsPastEnd(first_frame),
        &encrypted.key,
        &encrypted.params,
        AAD,
    )
    .expect("creates reader")
    .with_ciphertext_len(len_of(&encrypted.ciphertext))
    .expect("valid length");
    with_len
        .read_exact(&mut out)
        .expect("frame 0 should not need any byte of frame 1");
    assert_eq!(out, plaintext[..FRAME]);

    let mut without_len = Reader::try_new(
        NoReadsPastEnd(first_frame),
        &encrypted.key,
        &encrypted.params,
        AAD,
    )
    .expect("creates reader");
    assert!(
        without_len.read_exact(&mut out).is_err(),
        "without a length the reader needs a byte of frame 1"
    );
}

#[test]
fn test_known_length_does_not_read_past_end() {
    let plaintext = pattern(FRAME + 5);
    let encrypted = encrypt(&plaintext);
    let input = [encrypted.ciphertext.as_slice(), b"trailing"].concat();

    let mut reader = Reader::try_new(&input[..], &encrypted.key, &encrypted.params, AAD)
        .expect("creates reader")
        .with_ciphertext_len(len_of(&encrypted.ciphertext))
        .expect("valid length");
    let mut decrypted = Vec::new();
    reader.read_to_end(&mut decrypted).expect("decrypts");
    assert_eq!(decrypted, plaintext);
    assert_eq!(reader.into_inner(), b"trailing");
}

#[test]
fn test_known_length_too_short_fails_authentication() {
    let encrypted = encrypt(&pattern(2 * FRAME + 5));
    let actual = len_of(&encrypted.ciphertext);
    // A frame boundary, then two points inside the last frame.
    for believed in [
        len_of(&encrypted.ciphertext[..frame_start(2)]),
        actual - 1,
        actual - 5,
    ] {
        assert_authentication_fails(
            decrypt_with_len(&encrypted, &encrypted.ciphertext, believed),
            &format!("believing {believed} of {actual} bytes"),
        );
    }
}

#[test]
fn test_known_length_too_long_is_truncated() {
    let encrypted = encrypt(&pattern(2 * FRAME + 5));
    let actual = len_of(&encrypted.ciphertext);
    for believed in [actual + 1, actual + len_of(&[0u8; FRAME_LEN])] {
        let result = decrypt_with_len(&encrypted, &encrypted.ciphertext, believed);
        assert!(
            matches!(result, Err(Error::Truncated)),
            "believing {believed} of {actual} bytes: {result:?}"
        );
    }
}

#[test]
fn test_known_length_rejects_impossible_length() {
    let encrypted = encrypt(&pattern(10));
    let result = Reader::try_new(
        &encrypted.ciphertext[..],
        &encrypted.key,
        &encrypted.params,
        AAD,
    )
    .expect("creates reader")
    .with_ciphertext_len(15);
    assert!(
        matches!(result, Err(Error::InvalidCiphertextLength(15))),
        "{:?}",
        result.err()
    );
}

#[test]
fn test_known_length_must_be_set_before_reading() {
    let encrypted = encrypt(&pattern(10));
    let mut reader = Reader::try_new(
        &encrypted.ciphertext[..],
        &encrypted.key,
        &encrypted.params,
        AAD,
    )
    .expect("creates reader");
    reader.read_exact(&mut [0u8; 1]).expect("reads");
    let result = reader.with_ciphertext_len(len_of(&encrypted.ciphertext));
    assert!(
        matches!(result, Err(Error::OptionAfterStart)),
        "{:?}",
        result.err()
    );
}

fn encrypt_with_prefix(prefix: &[u8], plaintext: &[u8], chunk: usize) -> Encrypted {
    let key = new_key();
    let mut writer = Writer::try_new(Vec::new(), &key, random_params(), AAD)
        .expect("creates writer")
        .with_prefix(prefix)
        .expect("prefix fits");
    plaintext
        .chunks(chunk)
        .try_for_each(|chunk| writer.write_all(chunk))
        .expect("writes");
    let params = writer.params().clone();
    Encrypted {
        key,
        params,
        ciphertext: writer.finish().expect("finishes"),
    }
}

fn reader_for(encrypted: &Encrypted) -> Reader<&[u8]> {
    Reader::try_new(
        &encrypted.ciphertext[..],
        &encrypted.key,
        &encrypted.params,
        AAD,
    )
    .expect("creates reader")
}

/// Reads `input` as a stream that follows `prefix`, the way a caller would
/// after parsing the prefix off the front of an object itself.
fn decrypt_after_prefix(
    encrypted: &Encrypted,
    prefix: &[u8],
    input: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut reader =
        Reader::try_new(input, &encrypted.key, &encrypted.params, AAD)?.with_prefix(prefix)?;
    let mut plaintext = Vec::new();
    reader
        .read_to_end(&mut plaintext)
        .map_err(|err| *crate_error(err))?;
    Ok(plaintext)
}

const PREFIX_LENGTHS: [usize; 4] = [0, 1, 100, FRAME];

#[test]
fn test_prefix_roundtrip() {
    for prefix_len in PREFIX_LENGTHS {
        let prefix = vec![0xa5u8; prefix_len];
        for len in [0, 1, FRAME - prefix_len, FRAME, 3 * FRAME + 5] {
            let plaintext = pattern(len);
            for chunk in [1000, len.max(1)] {
                let encrypted = encrypt_with_prefix(&prefix, &plaintext, chunk);
                let what = format!("prefix {prefix_len}, length {len}, write size {chunk}");
                assert_eq!(
                    &encrypted.ciphertext[..prefix_len],
                    prefix.as_slice(),
                    "{what}"
                );
                assert_eq!(
                    decrypt_after_prefix(&encrypted, &prefix, &encrypted.ciphertext[prefix_len..])
                        .expect("decrypts"),
                    plaintext,
                    "{what}"
                );
                let mut reader = Reader::try_new(
                    &encrypted.ciphertext[prefix_len..],
                    &encrypted.key,
                    &encrypted.params,
                    AAD,
                )
                .expect("creates reader")
                .with_prefix(&prefix)
                .expect("prefix fits");
                assert_eq!(read_all_with(&mut reader, FRAME), plaintext, "{what}");
            }
        }
    }
}

#[test]
fn test_prefix_keeps_frame_boundaries() {
    for prefix_len in PREFIX_LENGTHS {
        for len in [0, FRAME - prefix_len, 2 * FRAME - prefix_len, 3 * FRAME + 5] {
            let encrypted = encrypt_with_prefix(&vec![1u8; prefix_len], &pattern(len), FRAME);
            // The prefix counts against frame 0, so the object is laid out
            // as if the prefix were more data.
            let payload = prefix_len + len;
            let frames = payload.div_ceil(FRAME).max(1);
            assert_eq!(
                encrypted.ciphertext.len(),
                payload + frames * 16,
                "prefix {prefix_len}, length {len}"
            );
        }
    }
}

#[test]
fn test_prefix_with_known_length() {
    let prefix = b"prefix";
    let plaintext = pattern(2 * FRAME + 5);
    let encrypted = encrypt_with_prefix(prefix, &plaintext, FRAME);
    let object_len = len_of(&encrypted.ciphertext);
    let layout = FrameLayout::for_ciphertext_len(FrameSize::MIN, object_len).expect("valid length");
    assert_eq!(layout.plaintext_len(), 6 + len_of(&plaintext));

    let rest = &encrypted.ciphertext[prefix.len()..];
    let new_reader =
        || Reader::try_new(rest, &encrypted.key, &encrypted.params, AAD).expect("creates reader");
    // The options can come in either order.
    let readers = [
        new_reader()
            .with_prefix(prefix)
            .and_then(|reader| reader.with_ciphertext_len(len_of(rest))),
        new_reader()
            .with_ciphertext_len(len_of(rest))
            .and_then(|reader| reader.with_prefix(prefix)),
    ];
    for reader in readers {
        let mut decrypted = Vec::new();
        reader
            .expect("valid options")
            .read_to_end(&mut decrypted)
            .expect("decrypts");
        assert_eq!(decrypted, plaintext);
    }
}

#[test]
fn test_prefix_rejects_impossible_known_length() {
    let encrypted = encrypt_with_prefix(&[0u8; 100], b"", 1);
    // Frame 0 needs at least a tag after the 100-byte prefix.
    let result = reader_for(&encrypted)
        .with_prefix(&[0u8; 100])
        .and_then(|reader| reader.with_ciphertext_len(15));
    assert!(
        matches!(result, Err(Error::InvalidCiphertextLength(15))),
        "{:?}",
        result.err()
    );
}

#[test]
fn test_rejects_modified_prefix() {
    let encrypted = encrypt_with_prefix(b"prefix", &pattern(10), 10);
    assert_authentication_fails(
        decrypt_after_prefix(&encrypted, b"prefiX", &encrypted.ciphertext[6..]),
        "a changed prefix",
    );
}

#[test]
fn test_rejects_wrong_prefix_boundary() {
    let encrypted = encrypt_with_prefix(b"prefix", &pattern(2 * FRAME), FRAME);
    for split in [5, 7] {
        assert_authentication_fails(
            decrypt_after_prefix(
                &encrypted,
                &encrypted.ciphertext[..split],
                &encrypted.ciphertext[split..],
            ),
            &format!("a prefix taken as {split} bytes instead of 6"),
        );
    }
}

#[test]
fn test_rejects_stripped_or_unexpected_prefix() {
    let with_prefix = encrypt_with_prefix(b"prefix", &pattern(10), 10);
    assert_authentication_fails(
        decrypt(&with_prefix, &with_prefix.ciphertext[6..]),
        "a prefix not declared to the reader",
    );

    let without = encrypt(&pattern(10));
    assert_authentication_fails(
        decrypt_after_prefix(&without, b"x", &without.ciphertext[1..]),
        "a prefix declared for a stream without one",
    );
}

#[test]
fn test_prefix_stream_rejects_truncation() {
    let encrypted = encrypt_with_prefix(b"prefix", &pattern(2 * FRAME), FRAME);
    assert_authentication_fails(
        decrypt_after_prefix(
            &encrypted,
            b"prefix",
            &encrypted.ciphertext[6..frame_start(2)],
        ),
        "dropping the final frame",
    );
}

#[test]
fn test_prefix_matches_spec_construction() {
    let dek = [0x42u8; 32];
    let prefix = b"\x0dsome metadata";
    let plaintext = pattern(2 * FRAME + 5);
    let frame0_aad = [AAD, prefix.as_slice()].concat();

    // Frame 0 holds frame_size - prefix.len() bytes of data, has flag bit 1,
    // and authenticates the prefix in its AAD.
    let frames = || {
        let first = FRAME - prefix.len();
        let chunks: Vec<&[u8]> = std::iter::once(&plaintext[..first])
            .chain(plaintext[first..].chunks(FRAME))
            .collect();
        let count = chunks.len();
        chunks.into_iter().enumerate().map(move |(i, chunk)| {
            let mut counter = [0u8; 5];
            counter[..4].copy_from_slice(&u32::try_from(i).expect("fits").to_be_bytes());
            counter[4] = u8::from(i == count - 1) | if i == 0 { 2 } else { 0 };
            (i, counter, chunk)
        })
    };
    let aad = |i: usize| {
        if i == 0 {
            frame0_aad.clone()
        } else {
            AAD.to_vec()
        }
    };

    let nonce_prefix = *b"7 bytes";
    let gcm = Aes256Gcm::new(&dek.into());
    let frames = frames().flat_map(|(i, counter, chunk)| {
        let nonce = [nonce_prefix.as_slice(), &counter].concat();
        gcm.encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: chunk,
                aad: &aad(i),
            },
        )
        .expect("encrypts")
    });
    let expected: Vec<u8> = prefix.iter().copied().chain(frames).collect();

    let key = StreamKey::from_key(dek);
    let params = StreamParams::try_new(&nonce_prefix, FrameSize::MIN).expect("valid prefix");
    let mut writer = Writer::try_new(Vec::new(), &key, params, AAD)
        .expect("creates writer")
        .with_prefix(prefix)
        .expect("prefix fits");
    writer.write_all(&plaintext).expect("writes");
    assert_eq!(writer.finish().expect("finishes"), expected);
}

#[test]
fn test_rejects_oversized_prefix() {
    let encrypted = encrypt(b"");
    let writer = Writer::try_new(Vec::new(), &encrypted.key, random_params(), AAD)
        .expect("creates writer")
        .with_prefix(&[0u8; FRAME + 1]);
    let reader = reader_for(&encrypted).with_prefix(&[0u8; FRAME + 1]);
    for result in [writer.err(), reader.err()] {
        assert!(
            matches!(
                result,
                Some(Error::PrefixTooLarge {
                    len: 4081,
                    max: 4080
                })
            ),
            "{result:?}"
        );
    }
}

#[test]
fn test_prefix_must_come_before_data() {
    let key = new_key();
    let mut writer =
        Writer::try_new(Vec::new(), &key, random_params(), AAD).expect("creates writer");
    writer.write_all(b"x").expect("writes");
    let result = writer.with_prefix(b"prefix");
    assert!(
        matches!(result, Err(Error::OptionAfterStart)),
        "{:?}",
        result.err()
    );
}

/// The low bytes of `counter`, big-endian, cut to the prefix length.
fn counter_prefix(counter: u64) -> Vec<u8> {
    counter.to_be_bytes()[8 - StreamParams::NONCE_PREFIX_LEN..].to_vec()
}

#[test]
fn test_caller_chosen_prefix_roundtrip() {
    let key = new_key();
    for counter in [0, 1, (1 << 56) - 1] {
        let prefix = counter_prefix(counter);
        let params = StreamParams::try_new(&prefix, FrameSize::MIN).expect("valid prefix");
        assert_eq!(params.nonce_prefix(), prefix.as_slice());

        let plaintext = pattern(FRAME + 5);
        let mut writer = Writer::try_new(Vec::new(), &key, params, AAD).expect("creates writer");
        writer.write_all(&plaintext).expect("writes");
        let ciphertext = writer.finish().expect("finishes");

        // The reader rebuilds the params from the parts the caller kept.
        let params = StreamParams::try_new(&prefix, FrameSize::MIN).expect("valid prefix");
        assert_eq!(
            decrypt_with(&key, &params, &ciphertext, AAD).expect("decrypts"),
            plaintext,
            "counter {counter}"
        );
    }
}

#[test]
fn test_same_key_and_prefix_repeat_the_keystream() {
    // This is why a prefix must never be reused under one key: the two
    // ciphertexts XOR to the XOR of the two plaintexts.
    let key = new_key();
    let params = StreamParams::try_new(&counter_prefix(7), FrameSize::MIN).expect("valid prefix");
    let seal = |plaintext: &[u8]| {
        let mut writer =
            Writer::try_new(Vec::new(), &key, params.clone(), AAD).expect("creates writer");
        writer.write_all(plaintext).expect("writes");
        writer.finish().expect("finishes")
    };
    let (first, second) = (seal(&[0u8; 32]), seal(&[0xffu8; 32]));
    let xor: Vec<u8> = first[..32]
        .iter()
        .zip(&second[..32])
        .map(|(a, b)| a ^ b)
        .collect();
    assert_eq!(xor, [0xffu8; 32]);
}

#[test]
fn test_rejects_wrong_prefix_length() {
    let expected = StreamParams::NONCE_PREFIX_LEN;
    for actual in [0, expected - 1, expected + 1] {
        let result = StreamParams::try_new(&vec![0u8; actual], FrameSize::MIN);
        assert!(
            matches!(
                result,
                Err(Error::InvalidNoncePrefix { expected: e, actual: l })
                    if e == expected && l == actual
            ),
            "{actual} bytes: {result:?}"
        );
    }
}

#[test]
fn test_empty_prefix_is_no_prefix() {
    let key = new_key();
    let params = random_params();
    let plaintext = pattern(FRAME + 5);
    let seal = |prefix: Option<&[u8]>| {
        let writer =
            Writer::try_new(Vec::new(), &key, params.clone(), AAD).expect("creates writer");
        let mut writer = match prefix {
            Some(prefix) => writer.with_prefix(prefix).expect("prefix fits"),
            None => writer,
        };
        writer.write_all(&plaintext).expect("writes");
        writer.finish().expect("finishes")
    };
    let declared = seal(Some(b""));
    assert_eq!(declared, seal(None));

    // Either side may leave an empty prefix undeclared.
    let mut reader = Reader::try_new(&declared[..], &key, &params, AAD).expect("creates reader");
    let mut decrypted = Vec::new();
    reader.read_to_end(&mut decrypted).expect("decrypts");
    assert_eq!(decrypted, plaintext);

    let mut reader = Reader::try_new(&declared[..], &key, &params, AAD)
        .and_then(|reader| reader.with_prefix(b""))
        .expect("creates reader");
    let mut decrypted = Vec::new();
    reader.read_to_end(&mut decrypted).expect("decrypts");
    assert_eq!(decrypted, plaintext);
}
