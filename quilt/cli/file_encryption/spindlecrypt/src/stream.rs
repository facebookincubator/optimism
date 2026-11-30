// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::io;
use std::io::Read;
use std::io::Write;

use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use framecrypt::BoxError;
use framecrypt::FrameSize;
use framecrypt::KeyResolver;
use framecrypt::NewKey;
use framecrypt::Reader;
use framecrypt::StreamKey;
use framecrypt::StreamParams;
use framecrypt::Writer;
use zeroize::Zeroizing;

use crate::plugin::Dek;

pub const VERSION: u8 = 1;

const PARAMS_SIZE: usize = 4 + StreamParams::NONCE_PREFIX_LEN;
const FIXED_HEADER_SIZE: usize = 1 + PARAMS_SIZE;
const ASSOCIATED_DATA: &[u8] = b"";

struct FixedKey<'a>(&'a Dek);

impl KeyResolver for FixedKey<'_> {
    fn new_key(&self) -> Result<NewKey, BoxError> {
        Ok(NewKey {
            key: Zeroizing::new(self.0.to_vec()),
            key_ref: Vec::new(),
        })
    }

    fn resolve_key(&self, _key_ref: &[u8]) -> Result<Zeroizing<Vec<u8>>, BoxError> {
        Ok(Zeroizing::new(self.0.to_vec()))
    }
}

fn stream_key(dek: &Dek) -> Result<StreamKey> {
    Ok(StreamKey::try_resolve(&FixedKey(dek), &[])?)
}

pub struct Header {
    params: StreamParams,
    pub context: Vec<u8>,
    pub wrapped_deks: Vec<Vec<u8>>,
    bytes: Vec<u8>,
}

impl Header {
    fn new(params: StreamParams, context: &[u8], wrapped_deks: &[Vec<u8>]) -> Result<Self> {
        let mut bytes = [[VERSION].as_slice(), &params.to_bytes()].concat();
        push_field(&mut bytes, context).context("context is too long")?;
        let count = u16::try_from(wrapped_deks.len()).context("too many recipients")?;
        bytes.extend_from_slice(&count.to_be_bytes());
        for wrapped in wrapped_deks {
            push_field(&mut bytes, wrapped).context("wrapped DEK is too long")?;
        }
        Ok(Self {
            params,
            context: context.to_vec(),
            wrapped_deks: wrapped_deks.to_vec(),
            bytes,
        })
    }

    pub fn read_from(input: &mut impl Read) -> Result<Self> {
        let mut bytes = vec![0u8; FIXED_HEADER_SIZE];
        input
            .read_exact(&mut bytes)
            .context("input is too short to be a spindlecrypt encrypted file")?;
        ensure!(
            bytes[0] == VERSION,
            "unsupported spindlecrypt file version {}",
            bytes[0]
        );
        let params = StreamParams::try_from_bytes(&bytes[1..])?;
        let mut reader = HeaderReader {
            input,
            bytes,
            max_len: params.frame_size().get() as usize - 16,
        };

        let context = reader.field()?;
        let count = reader.u16()?;
        let wrapped_deks = (0..count).map(|_| reader.field()).collect::<Result<_>>()?;
        Ok(Self {
            params,
            context,
            wrapped_deks,
            bytes: reader.bytes,
        })
    }
}

fn push_field(bytes: &mut Vec<u8>, field: &[u8]) -> Result<()> {
    let len = u16::try_from(field.len())?;
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(field);
    Ok(())
}

struct HeaderReader<'a, R> {
    input: &'a mut R,
    bytes: Vec<u8>,
    max_len: usize,
}

impl<R: Read> HeaderReader<'_, R> {
    fn take(&mut self, len: usize) -> Result<&[u8]> {
        ensure!(
            self.bytes.len() + len <= self.max_len,
            "header is larger than its first frame"
        );
        let start = self.bytes.len();
        self.bytes.resize(start + len, 0);
        self.input
            .read_exact(&mut self.bytes[start..])
            .context("truncated header")?;
        Ok(&self.bytes[start..])
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn field(&mut self) -> Result<Vec<u8>> {
        let len = self.u16()?;
        Ok(self.take(len.into())?.to_vec())
    }
}

pub fn encrypt<R: Read, W: Write>(
    mut input: R,
    output: W,
    dek: &Dek,
    context: &[u8],
    wrapped_deks: &[Vec<u8>],
) -> Result<W> {
    let header = Header::new(
        StreamParams::generate(FrameSize::DEFAULT)?,
        context,
        wrapped_deks,
    )?;
    let mut writer = Writer::try_new(output, &stream_key(dek)?, header.params, ASSOCIATED_DATA)?
        .with_prefix(&header.bytes)
        .context("header (context and recipients) is too large for one file")?;
    io::copy(&mut input, &mut writer).context("encryption failed")?;
    Ok(writer.finish()?)
}

pub fn decrypt_frames<R: Read, W: Write>(
    header: &Header,
    input: R,
    mut output: W,
    dek: &Dek,
) -> Result<W> {
    let mut reader = Reader::try_new(input, &stream_key(dek)?, &header.params, ASSOCIATED_DATA)?
        .with_prefix(&header.bytes)?;
    io::copy(&mut reader, &mut output).context(
        "decryption failed: wrong DEK, or the file is corrupted or truncated; \
             any output already written is authentic but incomplete",
    )?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::generate_dek;

    const CONTEXT: &[u8] = b"ctx\xff";

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + 7) as u8).collect()
    }

    fn wrapped() -> Vec<Vec<u8>> {
        vec![b"recipient one".to_vec(), b"two".to_vec()]
    }

    fn seal(dek: &Dek, plaintext: &[u8]) -> Vec<u8> {
        encrypt(plaintext, Vec::new(), dek, CONTEXT, &wrapped()).unwrap()
    }

    fn open(dek: &Dek, mut sealed: &[u8]) -> Result<Vec<u8>> {
        let header = Header::read_from(&mut sealed)?;
        decrypt_frames(&header, sealed, Vec::new(), dek)
    }

    #[test]
    fn test_round_trip() {
        let dek = generate_dek().unwrap();
        let frame = FrameSize::DEFAULT.get() as usize;
        let header_len = FIXED_HEADER_SIZE + 2 + 4 + 2 + 2 + 13 + 2 + 3;
        let first_frame = frame - 16 - header_len;
        for len in [0, 1, first_frame, first_frame + 1, 2 * frame + 5] {
            let plaintext = pattern(len);
            assert_eq!(
                open(&dek, &seal(&dek, &plaintext)).unwrap(),
                plaintext,
                "length {len}"
            );
        }
    }

    #[test]
    fn test_layout() {
        let dek = generate_dek().unwrap();
        let sealed = seal(&dek, b"abc");
        assert_eq!(FIXED_HEADER_SIZE, 12);
        assert_eq!(sealed[0], VERSION);
        assert_eq!(&sealed[1..5], &FrameSize::DEFAULT.get().to_be_bytes());
        assert_eq!(&sealed[12..18], b"\x00\x04ctx\xff");
        assert_eq!(&sealed[18..22], &[0, 2, 0, 13]);
        assert_eq!(&sealed[22..35], b"recipient one");
        assert_eq!(&sealed[35..40], b"\x00\x03two");
        assert_eq!(sealed.len(), 40 + 3 + 16);

        let header = Header::read_from(&mut &sealed[..]).unwrap();
        assert_eq!(header.context, CONTEXT);
        assert_eq!(header.wrapped_deks, wrapped());
        assert_eq!(header.bytes, &sealed[..40]);
    }

    #[test]
    fn test_empty_context_and_no_recipients() {
        let dek = generate_dek().unwrap();
        let sealed = encrypt(&b"abc"[..], Vec::new(), &dek, b"", &[]).unwrap();
        assert_eq!(&sealed[12..16], &[0, 0, 0, 0]);
        assert_eq!(sealed.len(), FIXED_HEADER_SIZE + 4 + 3 + 16);
        assert_eq!(open(&dek, &sealed).unwrap(), b"abc");
    }

    #[test]
    fn test_header_must_fit_first_frame() {
        let dek = generate_dek().unwrap();
        let too_many = vec![vec![0u8; 60_000]; 18];
        assert!(encrypt(&b""[..], Vec::new(), &dek, b"", &too_many).is_err());
        assert!(encrypt(&b""[..], Vec::new(), &dek, &[0u8; 70_000], &[]).is_err());

        let params = StreamParams::generate(FrameSize::MIN).unwrap();
        let mut forged = Header::new(params, b"", &[]).unwrap().bytes;
        forged.truncate(FIXED_HEADER_SIZE);
        forged.extend_from_slice(&5000u16.to_be_bytes());
        forged.extend_from_slice(&[0u8; 5000]);
        forged.extend_from_slice(&[0, 0]);
        assert!(Header::read_from(&mut &forged[..]).is_err());
    }

    #[test]
    fn test_rejects_wrong_dek() {
        let sealed = seal(&generate_dek().unwrap(), b"secret");
        assert!(open(&generate_dek().unwrap(), &sealed).is_err());
    }

    #[test]
    fn test_rejects_any_tampered_byte() {
        let dek = generate_dek().unwrap();
        let sealed = seal(&dek, b"secret");
        for index in 0..sealed.len() {
            let mut tampered = sealed.clone();
            tampered[index] ^= 1;
            assert!(open(&dek, &tampered).is_err(), "byte {index}");
        }
    }

    #[test]
    fn test_rejects_truncation_and_extension() {
        let dek = generate_dek().unwrap();
        let sealed = seal(&dek, &pattern(FrameSize::DEFAULT.get() as usize + 100));
        for len in [
            0,
            FIXED_HEADER_SIZE - 1,
            FIXED_HEADER_SIZE,
            15,
            20,
            sealed.len() - 1,
        ] {
            assert!(open(&dek, &sealed[..len]).is_err(), "length {len}");
        }
        let mut extended = sealed.clone();
        extended.push(0);
        assert!(open(&dek, &extended).is_err());
    }
}
