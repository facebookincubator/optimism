// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use aes_gcm::aead::AeadInOut;
use aes_gcm::Aes256Gcm;
use aes_gcm::KeyInit;
use aes_gcm::aead::Nonce;

use crate::Error;
use crate::params::NONCE_PREFIX_LEN;

pub(crate) const KEY_LEN: usize = 32;
pub(crate) const TAG_LEN: usize = 16;
const IV_LEN: usize = 12;

/// The last byte of a frame's nonce. The other six bits are reserved and zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Flags {
    pub(crate) is_final: bool,
    /// Set only on frame 0, when a non-empty stream prefix precedes it.
    pub(crate) has_prefix: bool,
}

impl Flags {
    fn byte(self) -> u8 {
        u8::from(self.is_final) | (u8::from(self.has_prefix) << 1)
    }
}

/// Seals and opens the frames of one stream.
pub(crate) struct FrameCipher {
    cipher: Aes256Gcm,
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    aad: Vec<u8>,
    /// `aad || stream prefix`, for frame 0 of a stream with a prefix.
    prefix_aad: Vec<u8>,
}

impl FrameCipher {
    pub(crate) fn new(
        key: &[u8; KEY_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
        aad: Vec<u8>,
    ) -> Self {
        Self {
            cipher: Aes256Gcm::new(&(*key).into()),
            nonce_prefix,
            aad,
            prefix_aad: Vec::new(),
        }
    }

    pub(crate) fn bind_prefix(&mut self, prefix: &[u8]) {
        self.prefix_aad = [self.aad.as_slice(), prefix].concat();
    }

    fn aad(&self, flags: Flags) -> &[u8] {
        if flags.has_prefix {
            &self.prefix_aad
        } else {
            &self.aad
        }
    }

    pub(crate) fn seal(&self, index: u32, flags: Flags, buf: &mut [u8]) -> [u8; TAG_LEN] {
        self.cipher
            .encrypt_inout_detached(&self.nonce(index, flags), self.aad(flags), buf.into())
            .expect("should succeed: FrameSize keeps frames far below the AES-GCM length limit")
            .into()
    }

    pub(crate) fn seal_into(&self, index: u32, flags: Flags, plaintext: &[u8], out: &mut [u8]) {
        let (ciphertext, tag) = out.split_at_mut(plaintext.len());
        ciphertext.copy_from_slice(plaintext);
        tag.copy_from_slice(&self.seal(index, flags, ciphertext));
    }

    pub(crate) fn open(
        &self,
        index: u32,
        flags: Flags,
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Error> {
        self.cipher
            .decrypt_inout_detached(
                &self.nonce(index, flags),
                self.aad(flags),
                buf.into(),
                &(*tag).into(),
            )
            .map_err(|_| Error::Authentication)
    }

    pub(crate) fn open_into(
        &self,
        index: u32,
        flags: Flags,
        ciphertext: &[u8],
        tag: &[u8; TAG_LEN],
        out: &mut [u8],
    ) -> Result<(), Error> {
        out.copy_from_slice(ciphertext);
        self.open(index, flags, out, tag)
            .inspect_err(|_| out.fill(0))
    }

    fn iv(&self, index: u32, flags: Flags) -> [u8; IV_LEN] {
        let mut iv = [0u8; IV_LEN];
        iv[..NONCE_PREFIX_LEN].copy_from_slice(&self.nonce_prefix);
        iv[NONCE_PREFIX_LEN..IV_LEN - 1].copy_from_slice(&index.to_be_bytes());
        iv[IV_LEN - 1] = flags.byte();
        iv
    }

    fn nonce(&self, index: u32, flags: Flags) -> Nonce<Aes256Gcm> {
        self.iv(index, flags).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAST: Flags = Flags {
        is_final: true,
        has_prefix: false,
    };
    const PREFIX: Flags = Flags {
        is_final: false,
        has_prefix: true,
    };

    fn cipher(nonce_prefix: [u8; NONCE_PREFIX_LEN]) -> FrameCipher {
        FrameCipher::new(&[7u8; KEY_LEN], nonce_prefix, b"aad".to_vec())
    }

    #[test]
    fn test_iv_layout() {
        let cipher = cipher([1, 2, 3, 4, 5, 6, 7]);
        // prefix | be32(index) | final
        assert_eq!(
            hex::encode(cipher.iv(0, Flags::default())),
            "010203040506070000000000"
        );
        assert_eq!(hex::encode(cipher.iv(0, LAST)), "010203040506070000000001");
        assert_eq!(
            hex::encode(cipher.iv(u32::MAX, LAST)),
            "01020304050607ffffffff01"
        );
        assert_eq!(
            hex::encode(cipher.iv(0, PREFIX)),
            "010203040506070000000002"
        );
        let both = Flags {
            is_final: true,
            has_prefix: true,
        };
        assert_eq!(hex::encode(cipher.iv(0, both)), "010203040506070000000003");
    }

    #[test]
    fn test_open_rejects_wrong_position() {
        let cipher = cipher([9u8; NONCE_PREFIX_LEN]);
        let mut buf = *b"frame";
        let tag = cipher.seal(3, Flags::default(), &mut buf);

        for (index, flags) in [
            (2, Flags::default()),
            (4, Flags::default()),
            (3, LAST),
            (3, PREFIX),
        ] {
            let mut copy = buf;
            assert!(
                matches!(
                    cipher.open(index, flags, &mut copy, &tag),
                    Err(Error::Authentication)
                ),
                "frame sealed at (3, no flags) should not open at ({index}, {flags:?})"
            );
        }

        cipher
            .open(3, Flags::default(), &mut buf, &tag)
            .expect("opens");
        assert_eq!(&buf, b"frame");
    }
}
