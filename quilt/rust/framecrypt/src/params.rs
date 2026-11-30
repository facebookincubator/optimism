// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use crate::Error;
use crate::FrameSize;

pub(crate) const NONCE_PREFIX_LEN: usize = 7;

/// What a reader needs, besides the [`crate::StreamKey`] and associated data,
/// to decrypt a stream. The stream does not carry these, so the caller must
/// store them, as [`StreamParams::to_bytes`] or as the parts it was built from.
///
/// The nonce prefix must be unique among all streams under one key. Two
/// streams with the same key and prefix reuse nonces, which exposes both
/// streams' plaintext and lets an attacker forge frames for every stream
/// under the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamParams {
    pub(crate) nonce_prefix: [u8; NONCE_PREFIX_LEN],
    pub(crate) frame_size: FrameSize,
}

impl StreamParams {
    /// Bytes in a nonce prefix.
    pub const NONCE_PREFIX_LEN: usize = NONCE_PREFIX_LEN;

    /// Params with a random nonce prefix. With random prefixes, keep a key to
    /// at most 2^12 streams; past that, a repeated prefix becomes likely
    /// enough to matter.
    pub fn generate(frame_size: FrameSize) -> Result<Self, Error> {
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        getrandom::fill(&mut nonce_prefix).map_err(Error::Random)?;
        Ok(Self {
            nonce_prefix,
            frame_size,
        })
    }

    /// Params with a caller-chosen nonce prefix of
    /// [`StreamParams::NONCE_PREFIX_LEN`] bytes, for example a per-key
    /// counter. The caller must never use the same prefix twice under one
    /// key. With unique prefixes, the limit is 2^52 bytes across all streams
    /// under the key.
    pub fn try_new(nonce_prefix: &[u8], frame_size: FrameSize) -> Result<Self, Error> {
        let nonce_prefix = nonce_prefix
            .try_into()
            .map_err(|_| Error::InvalidNoncePrefix {
                expected: NONCE_PREFIX_LEN,
                actual: nonce_prefix.len(),
            })?;
        Ok(Self {
            nonce_prefix,
            frame_size,
        })
    }

    pub fn nonce_prefix(&self) -> &[u8] {
        &self.nonce_prefix
    }

    pub fn frame_size(&self) -> FrameSize {
        self.frame_size
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.frame_size.get().to_be_bytes().as_slice(),
            &self.nonce_prefix,
        ]
        .concat()
    }

    /// Parses what [`StreamParams::to_bytes`] returned.
    pub fn try_from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let Some((frame_size, nonce_prefix)) = bytes.split_first_chunk() else {
            return Err(Error::MalformedStreamParams);
        };
        let frame_size = FrameSize::try_new(u32::from_be_bytes(*frame_size))?;
        let nonce_prefix = nonce_prefix
            .try_into()
            .map_err(|_| Error::MalformedStreamParams)?;
        Ok(Self {
            nonce_prefix,
            frame_size,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bytes_roundtrip() {
        let params = StreamParams::generate(FrameSize::MIN).expect("random");
        let decoded = StreamParams::try_from_bytes(&params.to_bytes()).expect("decodes");
        assert_eq!(decoded, params);
    }

    #[test]
    fn test_bytes_layout() {
        let params = StreamParams {
            nonce_prefix: *b"prefix!",
            frame_size: FrameSize::MIN,
        };
        // frame size 4096 | "prefix!"
        assert_eq!(hex::encode(params.to_bytes()), "0000100070726566697821");
    }

    #[test]
    fn test_rejects_malformed_bytes() {
        let valid = [0u8, 0, 0x10, 0, 1, 2, 3, 4, 5, 6, 7];
        for len in [0, 3, 4, 10, 12, 19, 20] {
            let bytes: Vec<u8> = valid.iter().copied().cycle().take(len).collect();
            let result = StreamParams::try_from_bytes(&bytes);
            assert!(
                matches!(result, Err(Error::MalformedStreamParams)),
                "length {len}: {result:?}"
            );
        }

        let mut bad_frame_size = valid;
        bad_frame_size[..4].copy_from_slice(&4095u32.to_be_bytes());
        let result = StreamParams::try_from_bytes(&bad_frame_size);
        assert!(
            matches!(result, Err(Error::InvalidFrameSize(4095))),
            "{result:?}"
        );
    }
}
