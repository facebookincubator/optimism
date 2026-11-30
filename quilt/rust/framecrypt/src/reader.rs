// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::io;
use std::io::Read;

use crate::Error;
use crate::FrameLayout;
use crate::FrameSize;
use crate::StreamKey;
use crate::StreamParams;
use crate::frame::Flags;
use crate::frame::FrameCipher;
use crate::frame::TAG_LEN;
use crate::writer::check_prefix_len;

/// Decrypts a stream from an inner reader.
///
/// Each frame is returned once it verifies. If a read fails, plaintext
/// returned earlier is authentic but may be incomplete, so callers must treat
/// any error as a failed decryption.
///
/// Without a known length, the reader finds the final frame by reading one
/// byte past each full frame, so it returns a frame only once a byte of the
/// next one arrives. [`Reader::with_ciphertext_len`] removes that wait.
pub struct Reader<R> {
    inner: R,
    cipher: FrameCipher,
    frame_size: FrameSize,
    /// Bytes this reader will read, if the caller knows.
    ciphertext_len: Option<u64>,
    layout: Option<FrameLayout>,
    buf: Vec<u8>,
    pos: usize,
    lookahead: Option<u8>,
    frame_index: u32,
    /// Bytes of stream prefix in front of frame 0, if any.
    prefix_len: Option<usize>,
    state: State,
}

#[derive(Clone, Copy)]
enum State {
    Reading,
    Done,
    Poisoned,
}

impl<R: Read> Reader<R> {
    /// `key`, `params`, and `associated_data` must match the writer's.
    pub fn try_new(
        inner: R,
        key: &StreamKey,
        params: &StreamParams,
        associated_data: &[u8],
    ) -> Result<Self, Error> {
        Ok(Self {
            inner,
            cipher: FrameCipher::new(key.key(), params.nonce_prefix, associated_data.to_vec()),
            frame_size: params.frame_size,
            ciphertext_len: None,
            layout: None,
            buf: Vec::with_capacity(params.frame_size.bytes() + 1),
            pos: 0,
            lookahead: None,
            frame_index: 0,
            prefix_len: None,
            state: State::Reading,
        })
    }

    /// Tells the reader it will read `ciphertext_len` bytes from `inner`, so it
    /// reads each frame exactly and returns it as soon as it verifies. With a
    /// stream prefix, `inner` starts after the prefix and `ciphertext_len`
    /// leaves it out. The reader reads no further than `ciphertext_len` bytes;
    /// if the stream should be the whole input, check that
    /// [`Reader::into_inner`] is at EOF.
    ///
    /// A wrong length never yields wrong plaintext: too short fails
    /// authentication at the frame it ends in, and too long fails with
    /// [`Error::Truncated`].
    pub fn with_ciphertext_len(mut self, ciphertext_len: u64) -> Result<Self, Error> {
        if self.started() {
            return Err(Error::OptionAfterStart);
        }
        self.ciphertext_len = Some(ciphertext_len);
        self.refresh_layout()?;
        Ok(self)
    }

    /// Tells the reader the writer put `prefix` in front of frame 0 with
    /// [`crate::Writer::with_prefix`]. The caller reads and parses the prefix
    /// itself, so `inner` must start right after it. Without this, the reader
    /// expects no prefix. Decrypting frame 0 authenticates the prefix. An empty
    /// prefix is the same as none, so it need not be declared.
    pub fn with_prefix(mut self, prefix: &[u8]) -> Result<Self, Error> {
        if self.started() || self.prefix_len.is_some() {
            return Err(Error::OptionAfterStart);
        }
        check_prefix_len(prefix, self.frame_size)?;
        self.cipher.bind_prefix(prefix);
        self.prefix_len = Some(prefix.len());
        self.refresh_layout()?;
        Ok(self)
    }

    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Lays out the whole stream, prefix included, once the length is known.
    fn refresh_layout(&mut self) -> Result<(), Error> {
        let Some(ciphertext_len) = self.ciphertext_len else {
            return Ok(());
        };
        let prefix_len = self.prefix_len.unwrap_or(0) as u64;
        let layout = FrameLayout::for_ciphertext_len(self.frame_size, ciphertext_len + prefix_len)?;
        if layout.frame_len(0) < self.prefix_len.unwrap_or(0) + TAG_LEN {
            return Err(Error::InvalidCiphertextLength(ciphertext_len));
        }
        self.layout = Some(layout);
        Ok(())
    }

    fn started(&self) -> bool {
        self.frame_index > 0 || !matches!(self.state, State::Reading)
    }

    fn advance(&mut self, out: &mut [u8]) -> Result<Option<usize>, Error> {
        self.next_frame(out).inspect_err(|_| {
            self.state = State::Poisoned;
            self.buf.clear();
        })
    }

    fn next_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, Error> {
        self.buf.clear();
        self.pos = 0;
        let is_final = match self.layout {
            Some(layout) => self.read_frame_of_known_len(layout)?,
            None => self.read_frame_with_lookahead()?,
        };

        let Some(ciphertext_len) = self.buf.len().checked_sub(TAG_LEN) else {
            return Err(Error::Truncated);
        };
        let (ciphertext, tag) = self.buf.split_at_mut(ciphertext_len);
        let tag = <[u8; TAG_LEN]>::try_from(&*tag).expect("should be exactly TAG_LEN bytes");
        let flags = Flags {
            is_final,
            has_prefix: self.prefix_len.is_some_and(|len| len > 0) && self.frame_index == 0,
        };
        let delivered = match out.get_mut(..ciphertext_len).filter(|out| !out.is_empty()) {
            Some(out) => {
                self.cipher
                    .open_into(self.frame_index, flags, ciphertext, &tag, out)?;
                self.buf.clear();
                Some(ciphertext_len)
            }
            None => {
                self.cipher
                    .open(self.frame_index, flags, ciphertext, &tag)?;
                self.buf.truncate(ciphertext_len);
                None
            }
        };

        if is_final {
            self.state = State::Done;
        } else {
            self.frame_index = self
                .frame_index
                .checked_add(1)
                .ok_or(Error::TooManyFrames)?;
        }
        Ok(delivered)
    }

    /// Bytes the stream prefix takes from the current frame.
    fn prefix_share(&self) -> usize {
        match self.prefix_len {
            Some(prefix_len) if self.frame_index == 0 => prefix_len,
            _ => 0,
        }
    }

    fn read_frame_of_known_len(&mut self, layout: FrameLayout) -> Result<bool, Error> {
        let frame_len = layout
            .frame_len(self.frame_index)
            .checked_sub(self.prefix_share())
            .ok_or(Error::Truncated)?;
        self.buf.resize(frame_len, 0);
        self.inner
            .read_exact(&mut self.buf)
            .map_err(|err| match err.kind() {
                io::ErrorKind::UnexpectedEof => Error::Truncated,
                _ => Error::Io(err),
            })?;
        Ok(layout.is_final(self.frame_index))
    }

    fn read_frame_with_lookahead(&mut self) -> Result<bool, Error> {
        let frame_len = self.frame_size.bytes() - self.prefix_share();
        self.buf.extend(self.lookahead.take());

        // Reading one byte past a full frame is how the reader tells whether
        // this frame is the final one.
        let limit = (frame_len + 1 - self.buf.len()) as u64;
        self.inner.by_ref().take(limit).read_to_end(&mut self.buf)?;
        let is_final = self.buf.len() <= frame_len;
        if !is_final {
            self.lookahead = self.buf.pop();
        }
        Ok(is_final)
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.state {
                State::Poisoned => return Err(Error::Poisoned.into()),
                _ if self.pos < self.buf.len() => {
                    let len = out.len().min(self.buf.len() - self.pos);
                    out[..len].copy_from_slice(&self.buf[self.pos..self.pos + len]);
                    self.pos += len;
                    return Ok(len);
                }
                State::Done => return Ok(0),
                State::Reading if out.is_empty() => return Ok(0),
                State::Reading => {
                    if let Some(len) = self.advance(out)? {
                        return Ok(len);
                    }
                }
            }
        }
    }
}
