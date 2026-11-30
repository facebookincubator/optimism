// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#![no_std]

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MacError {
    #[error("invalid key size")]
    InvalidKeySize,
    #[error("initialization failed")]
    InitFailed,
}

pub trait Mac: Send + Sync {
    #[must_use]
    fn mac(&self, message: &[u8], tag: &mut [u8]) -> bool;

    #[must_use]
    fn is_valid_mac(&self, message: &[u8], tag: &[u8]) -> bool;

    fn tag_size(&self) -> usize;
}
