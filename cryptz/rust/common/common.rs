// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#![no_std]

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("cryptz: {0}")]
    Failed(&'static str),

    #[error("cryptz: invalid input: {0}")]
    InvalidInput(&'static str),

    #[error("cryptz: missing key: {0}")]
    MissingKey(&'static str),

    #[error("cryptz: initialization: {0}")]
    Initialization(&'static str),
}
