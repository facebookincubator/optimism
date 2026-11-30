// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::fmt;
use std::io;
use std::io::Read;
use std::io::Write;

use framecrypt::BoxError;
use framecrypt::DekWrapper;
use framecrypt::FrameSize;
use framecrypt::Reader;
use framecrypt::StreamKey;
use framecrypt::StreamParams;
use framecrypt::WrappedDekKeyResolver;
use framecrypt::Writer;
use hpke::Hpke;
use hpke::TAG_SIZE;
use hpke::XWING_ENCAPSULATED_SIZE;
use hpke::XWING_PRIVATE_KEY_SIZE;
use hpke::XWING_PUBLIC_KEY_SIZE;
use hpke::XWingHpke;
use kem::Kem;
use xwing::XWing;
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

pub const MAGIC: [u8; 4] = *b"FCHP";
pub const HEADER_VERSION: u8 = 1;
pub const KEY_VERSION: u8 = 1;
pub const KEY_REF_SIZE: usize = 1 + XWING_ENCAPSULATED_SIZE + DEK_SIZE + TAG_SIZE;
pub const HEADER_SIZE: usize = FIXED_HEADER_SIZE + KEY_REF_SIZE;
pub const PUBLIC_KEY_SIZE: usize = XWING_PUBLIC_KEY_SIZE;
pub const PRIVATE_KEY_SIZE: usize = XWING_PRIVATE_KEY_SIZE;

const DEK_SIZE: usize = 32;
const PARAMS_SIZE: usize = 4 + StreamParams::NONCE_PREFIX_LEN;
const FIXED_HEADER_SIZE: usize = MAGIC.len() + 1 + PARAMS_SIZE;
const INFO_LABEL: &[u8] = b"framecrypt-resolver-hpke/v1";

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("framecrypt: {0}")]
    Framecrypt(#[from] framecrypt::Error),
    #[error("key generation failed")]
    KeyGeneration,
    #[error("{kind} key must be {expected} bytes, got {actual}")]
    InvalidKeyLength {
        kind: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("input does not start with a framecrypt HPKE header")]
    BadMagic,
    #[error("unsupported header version {0}")]
    UnsupportedHeaderVersion(u8),
    #[error("unsupported key version {0}")]
    UnsupportedKeyVersion(u8),
    #[error("malformed header")]
    MalformedHeader,
    #[error("malformed key reference")]
    MalformedKeyRef,
    #[error("wrapping the stream key failed")]
    Wrap,
    #[error("unwrapping the stream key failed")]
    Unwrap,
    #[error("wrapping needs a public key")]
    NoPublicKey,
    #[error("unwrapping needs a private key")]
    NoPrivateKey,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        check_len("public", PUBLIC_KEY_SIZE, bytes.len())?;
        Ok(Self(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({} bytes)", self.0.len())
    }
}

pub struct PrivateKey(Zeroizing<Vec<u8>>);

impl PrivateKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        check_len("private", PRIVATE_KEY_SIZE, bytes.len())?;
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

pub fn generate_key_pair() -> Result<(PrivateKey, PublicKey), Error> {
    let mut private_key = Zeroizing::new(vec![0u8; PRIVATE_KEY_SIZE]);
    let mut public_key = vec![0u8; PUBLIC_KEY_SIZE];
    if !XWing.generate_key_pair(&mut private_key, &mut public_key) {
        return Err(Error::KeyGeneration);
    }
    Ok((PrivateKey(private_key), PublicKey(public_key)))
}

pub struct HpkeDekWrapper<'a> {
    public_key: Option<&'a PublicKey>,
    private_key: Option<&'a PrivateKey>,
    context: &'a [u8],
}

impl<'a> HpkeDekWrapper<'a> {
    pub fn sender(public_key: &'a PublicKey, context: &'a [u8]) -> Self {
        Self {
            public_key: Some(public_key),
            private_key: None,
            context,
        }
    }

    pub fn recipient(private_key: &'a PrivateKey, context: &'a [u8]) -> Self {
        Self {
            public_key: None,
            private_key: Some(private_key),
            context,
        }
    }

    pub fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>, Error> {
        let public_key = self.public_key.ok_or(Error::NoPublicKey)?;
        check_len("stream", DEK_SIZE, dek.len())?;
        let mut key_ref = vec![0u8; KEY_REF_SIZE];
        key_ref[0] = KEY_VERSION;
        let (enc, sealed) = key_ref[1..].split_at_mut(XWING_ENCAPSULATED_SIZE);
        if !suite().single_shot_seal_base(
            public_key.as_bytes(),
            &self.info(),
            &[KEY_VERSION],
            dek,
            enc,
            sealed,
        ) {
            return Err(Error::Wrap);
        }
        Ok(key_ref)
    }

    pub fn unwrap(&self, key_ref: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let private_key = self.private_key.ok_or(Error::NoPrivateKey)?;
        let (&version, rest) = key_ref.split_first().ok_or(Error::MalformedKeyRef)?;
        if version != KEY_VERSION {
            return Err(Error::UnsupportedKeyVersion(version));
        }
        if rest.len() != KEY_REF_SIZE - 1 {
            return Err(Error::MalformedKeyRef);
        }
        let (enc, sealed) = rest.split_at(XWING_ENCAPSULATED_SIZE);
        let mut dek = Zeroizing::new(vec![0u8; DEK_SIZE]);
        if !suite().single_shot_open_base(
            enc,
            private_key.as_bytes(),
            &self.info(),
            &[version],
            sealed,
            &mut dek,
        ) {
            return Err(Error::Unwrap);
        }
        Ok(dek)
    }

    fn info(&self) -> Vec<u8> {
        [INFO_LABEL, self.context].concat()
    }
}

impl DekWrapper for HpkeDekWrapper<'_> {
    fn wrap_dek(&self, dek: &[u8]) -> Result<Vec<u8>, BoxError> {
        Ok(self.wrap(dek)?)
    }

    fn unwrap_dek(&self, wrapped_dek: &[u8]) -> Result<Zeroizing<Vec<u8>>, BoxError> {
        Ok(self.unwrap(wrapped_dek)?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub params: StreamParams,
    pub key_ref: Vec<u8>,
}

impl Header {
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            MAGIC.as_slice(),
            &[HEADER_VERSION],
            &self.params.to_bytes(),
            &self.key_ref,
        ]
        .concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut input = bytes;
        let header = Self::read_from(&mut input).map_err(|err| match err {
            Error::Io(err) if err.kind() == io::ErrorKind::UnexpectedEof => Error::MalformedHeader,
            err => err,
        })?;
        if !input.is_empty() {
            return Err(Error::MalformedHeader);
        }
        Ok(header)
    }

    pub fn read_from<R: Read>(input: &mut R) -> Result<Self, Error> {
        let mut fixed = [0u8; FIXED_HEADER_SIZE];
        input.read_exact(&mut fixed)?;
        let (magic, rest) = fixed.split_at(MAGIC.len());
        if magic != MAGIC {
            return Err(Error::BadMagic);
        }
        let (&header_version, params) = rest.split_first().ok_or(Error::MalformedHeader)?;
        if header_version != HEADER_VERSION {
            return Err(Error::UnsupportedHeaderVersion(header_version));
        }
        let params = StreamParams::try_from_bytes(params)?;

        let mut key_ref = vec![0u8; KEY_REF_SIZE];
        input.read_exact(&mut key_ref[..1])?;
        if key_ref[0] != KEY_VERSION {
            return Err(Error::UnsupportedKeyVersion(key_ref[0]));
        }
        input.read_exact(&mut key_ref[1..])?;
        Ok(Self { params, key_ref })
    }

    pub fn stream_key(&self, private_key: &PrivateKey, context: &[u8]) -> Result<StreamKey, Error> {
        let resolver = WrappedDekKeyResolver::new(HpkeDekWrapper::recipient(private_key, context));
        StreamKey::try_resolve(&resolver, &self.key_ref).map_err(from_framecrypt)
    }
}

pub fn encrypt<W: Write>(
    inner: W,
    public_key: &PublicKey,
    context: &[u8],
    frame_size: FrameSize,
) -> Result<Writer<W>, Error> {
    let resolver = WrappedDekKeyResolver::new(HpkeDekWrapper::sender(public_key, context));
    let key = StreamKey::try_new(&resolver).map_err(from_framecrypt)?;
    let header = Header {
        params: StreamParams::generate(frame_size)?,
        key_ref: key.key_ref().to_vec(),
    };
    let prefix = header.to_bytes();
    Ok(Writer::try_new(inner, &key, header.params, context)?.with_prefix(&prefix)?)
}

pub fn decrypt<R: Read>(
    mut inner: R,
    private_key: &PrivateKey,
    context: &[u8],
) -> Result<Reader<R>, Error> {
    let header = Header::read_from(&mut inner)?;
    let key = header.stream_key(private_key, context)?;
    Ok(Reader::try_new(inner, &key, &header.params, context)?.with_prefix(&header.to_bytes())?)
}

fn suite() -> XWingHpke {
    XWingHpke::sha256_aes256gcm()
}

fn check_len(kind: &'static str, expected: usize, actual: usize) -> Result<(), Error> {
    if actual != expected {
        return Err(Error::InvalidKeyLength {
            kind,
            expected,
            actual,
        });
    }
    Ok(())
}

fn from_framecrypt(err: framecrypt::Error) -> Error {
    match err {
        framecrypt::Error::KeyResolver(inner) => match inner.downcast::<Error>() {
            Ok(err) => *err,
            Err(inner) => Error::Framecrypt(framecrypt::Error::KeyResolver(inner)),
        },
        err => Error::Framecrypt(err),
    }
}
