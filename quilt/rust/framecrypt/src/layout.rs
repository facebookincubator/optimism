// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use crate::Error;
use crate::FrameSize;
use crate::frame::TAG_LEN;

const MAX_FRAMES: u64 = 1 << 32;

/// Where the frames of a stream of known ciphertext length fall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameLayout {
    frame_size: FrameSize,
    frame_count: u64,
    last_frame_len: u64,
}

impl FrameLayout {
    /// Lays out a stream whose ciphertext is `ciphertext_len` bytes. Fails for
    /// lengths no writer can produce. A length that is possible but wrong is
    /// caught when the frames are decrypted.
    pub fn for_ciphertext_len(frame_size: FrameSize, ciphertext_len: u64) -> Result<Self, Error> {
        let frame_len = frame_len(frame_size);
        let frame_count = ciphertext_len.div_ceil(frame_len);
        let last_frame_len = ciphertext_len - frame_count.saturating_sub(1) * frame_len;
        if last_frame_len < TAG_LEN as u64 {
            return Err(Error::InvalidCiphertextLength(ciphertext_len));
        }
        if frame_count > MAX_FRAMES {
            return Err(Error::TooManyFrames);
        }
        Ok(Self {
            frame_size,
            frame_count,
            last_frame_len,
        })
    }

    pub fn frame_count(&self) -> u64 {
        self.frame_count
    }

    pub fn ciphertext_len(&self) -> u64 {
        (self.frame_count - 1) * frame_len(self.frame_size) + self.last_frame_len
    }

    /// Plaintext bytes in the stream. If it has a stream prefix, pass a length
    /// that includes the prefix, and this counts the prefix too.
    pub fn plaintext_len(&self) -> u64 {
        self.ciphertext_len() - self.frame_count * TAG_LEN as u64
    }

    /// Ciphertext bytes in frame `index`, tag included.
    pub(crate) fn frame_len(&self, index: u32) -> usize {
        let len = if u64::from(index) + 1 == self.frame_count {
            self.last_frame_len
        } else {
            frame_len(self.frame_size)
        };
        usize::try_from(len).expect("should fit: frames are at most FrameSize::MAX bytes")
    }

    pub(crate) fn is_final(&self, index: u32) -> bool {
        u64::from(index) + 1 == self.frame_count
    }
}

fn frame_len(frame_size: FrameSize) -> u64 {
    u64::from(frame_size.get())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME_LEN: u64 = 4096;

    fn layout(len: u64) -> Result<FrameLayout, Error> {
        FrameLayout::for_ciphertext_len(FrameSize::MIN, len)
    }

    #[test]
    fn test_valid_lengths() {
        // (ciphertext length, frames, plaintext length)
        let cases = [
            (16, 1, 0),
            (17, 1, 1),
            (FRAME_LEN, 1, 4080),
            (FRAME_LEN + 16, 2, 4080),
            (2 * FRAME_LEN, 2, 2 * 4080),
            (2 * FRAME_LEN + 21, 3, 2 * 4080 + 5),
        ];
        for (len, frames, plaintext_len) in cases {
            let layout = layout(len).expect("valid length");
            assert_eq!(layout.frame_count(), frames, "length {len}");
            assert_eq!(layout.plaintext_len(), plaintext_len, "length {len}");
            assert_eq!(layout.ciphertext_len(), len, "length {len}");
        }
    }

    #[test]
    fn test_final_frame_length() {
        let layout = layout(2 * FRAME_LEN + 21).expect("valid length");
        assert_eq!(layout.frame_len(0), 4096);
        assert_eq!(layout.frame_len(1), 4096);
        assert_eq!(layout.frame_len(2), 21);
        assert!(!layout.is_final(1));
        assert!(layout.is_final(2));
    }

    #[test]
    fn test_rejects_impossible_lengths() {
        // Every frame holds at least a tag, so a length that leaves fewer than
        // 16 bytes for the last frame cannot come from a writer.
        for len in [0, 15, FRAME_LEN + 1, FRAME_LEN + 15, 3 * FRAME_LEN + 8] {
            let result = layout(len);
            assert!(
                matches!(result, Err(Error::InvalidCiphertextLength(l)) if l == len),
                "length {len}: {result:?}"
            );
        }
    }

    #[test]
    fn test_rejects_too_many_frames() {
        let max = MAX_FRAMES * FRAME_LEN;
        assert_eq!(layout(max).expect("2^32 frames").frame_count(), MAX_FRAMES);
        assert!(matches!(layout(max + 16), Err(Error::TooManyFrames)));
    }
}
