// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::io;
use std::io::Write;

use crate::Error;
use crate::FrameSize;
use crate::StreamKey;
use crate::StreamParams;
use crate::frame::Flags;
use crate::frame::FrameCipher;
use crate::frame::TAG_LEN;

/// Encrypts a stream into an inner writer.
///
/// [`Writer::finish`] must be called to write the final frame. A stream whose
/// writer is dropped without it fails to decrypt. The stream cannot be
/// decrypted without [`Writer::params`], which the caller must store.
pub struct Writer<W> {
    inner: W,
    cipher: FrameCipher,
    params: StreamParams,
    buf: Vec<u8>,
    filled: usize,
    frame_index: u32,
    /// Bytes of stream prefix written before frame 0, if any.
    prefix_len: Option<usize>,
    poisoned: bool,
}

impl<W: Write> Writer<W> {
    /// Starts a stream under `key`. `params` must not have been used for
    /// another stream under `key`. The reader must supply the same `params`
    /// and `associated_data`.
    pub fn try_new(
        inner: W,
        key: &StreamKey,
        params: StreamParams,
        associated_data: &[u8],
    ) -> Result<Self, Error> {
        Ok(Self {
            inner,
            cipher: FrameCipher::new(key.key(), params.nonce_prefix, associated_data.to_vec()),
            buf: Vec::with_capacity(params.frame_size.bytes()),
            filled: 0,
            params,
            frame_index: 0,
            prefix_len: None,
            poisoned: false,
        })
    }

    /// Pass these to [`crate::Reader::try_new`] to decrypt the stream.
    pub fn params(&self) -> &StreamParams {
        &self.params
    }

    /// Writes `prefix` as-is, unencrypted, in front of frame 0. Frame 0 holds
    /// that many fewer bytes of data, so frame boundaries do not move. The
    /// caller chooses how the prefix is encoded and how a reader finds its
    /// length. Decrypting the stream authenticates it. An empty prefix is the
    /// same as none.
    pub fn with_prefix(mut self, prefix: &[u8]) -> Result<Self, Error> {
        if self.frame_index > 0 || self.filled > 0 || self.prefix_len.is_some() || self.poisoned {
            return Err(Error::OptionAfterStart);
        }
        check_prefix_len(prefix, self.params.frame_size)?;
        self.inner.write_all(prefix)?;
        self.cipher.bind_prefix(prefix);
        self.prefix_len = Some(prefix.len());
        Ok(self)
    }

    /// Writes the final frame, flushes, and returns the inner writer.
    pub fn finish(mut self) -> Result<W, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        self.seal_frame(true, None)?;
        self.inner.flush()?;
        Ok(self.inner)
    }

    /// Plaintext bytes the current frame holds; the stream prefix takes its
    /// share of frame 0.
    fn frame_capacity(&self) -> usize {
        let capacity = self.params.frame_size.plaintext_bytes();
        match self.prefix_len {
            Some(prefix_len) if self.frame_index == 0 => capacity - prefix_len,
            _ => capacity,
        }
    }

    fn seal_frame(&mut self, is_final: bool, plaintext: Option<&[u8]>) -> Result<(), Error> {
        let next_index = if is_final {
            self.frame_index
        } else {
            self.frame_index
                .checked_add(1)
                .ok_or(Error::TooManyFrames)?
        };

        let flags = Flags {
            is_final,
            has_prefix: self.prefix_len.is_some_and(|len| len > 0) && self.frame_index == 0,
        };
        let len = plaintext.map_or(self.filled, <[u8]>::len);
        grow(&mut self.buf, len + TAG_LEN);
        let frame = &mut self.buf[..len + TAG_LEN];
        match plaintext {
            Some(plaintext) => self
                .cipher
                .seal_into(self.frame_index, flags, plaintext, frame),
            None => {
                let (plaintext, tag) = frame.split_at_mut(len);
                tag.copy_from_slice(&self.cipher.seal(self.frame_index, flags, plaintext));
            }
        }
        self.inner.write_all(frame)?;
        self.filled = 0;
        self.frame_index = next_index;
        Ok(())
    }
}

fn grow(buf: &mut Vec<u8>, len: usize) {
    if buf.len() < len {
        buf.resize(len, 0);
    }
}

pub(crate) fn check_prefix_len(prefix: &[u8], frame_size: FrameSize) -> Result<(), Error> {
    let max = frame_size.plaintext_bytes();
    if prefix.len() > max {
        return Err(Error::PrefixTooLarge {
            len: prefix.len(),
            max,
        });
    }
    Ok(())
}

impl<W: Write> Write for Writer<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.poisoned {
            return Err(Error::Poisoned.into());
        }

        if data.is_empty() {
            return Ok(0);
        }

        if self.filled == self.frame_capacity()
            && let Err(err) = self.seal_frame(false, None)
        {
            self.poisoned = true;
            return Err(err.into());
        }

        let capacity = self.frame_capacity();
        if self.filled == 0 && data.len() > capacity {
            return match self.seal_frame(false, Some(&data[..capacity])) {
                Ok(()) => Ok(capacity),
                Err(err) => {
                    self.poisoned = true;
                    Err(err.into())
                }
            };
        }

        let len = data.len().min(capacity - self.filled);
        let end = self.filled + len;
        if self.buf.len() < end {
            self.buf.truncate(self.filled);
            self.buf.extend_from_slice(&data[..len]);
        } else {
            self.buf[self.filled..end].copy_from_slice(&data[..len]);
        }
        self.filled = end;
        Ok(len)
    }

    /// Flushes the inner writer. Buffered plaintext stays buffered until a
    /// frame fills or [`Writer::finish`] is called.
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_refuses_frame_index_overflow() {
        let key = StreamKey::from_key([0u8; 32]);
        let params = StreamParams::generate(FrameSize::MIN).expect("random");
        let mut writer = Writer::try_new(Vec::new(), &key, params, b"").expect("creates writer");
        writer.frame_index = u32::MAX;

        let data = vec![0u8; FrameSize::MIN.plaintext_bytes() + 1];
        let err = writer
            .write_all(&data)
            .expect_err("frame u32::MAX can only be the final frame");
        assert!(
            matches!(
                err.get_ref().and_then(|err| err.downcast_ref::<Error>()),
                Some(Error::TooManyFrames)
            ),
            "{err:?}"
        );

        let result = writer.finish();
        assert!(matches!(result, Err(Error::Poisoned)), "{:?}", result.err());
    }
}
