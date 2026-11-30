// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#![no_std]

pub trait Kem: Send + Sync {
    #[must_use]
    fn generate_key_pair(&self, sk: &mut [u8], pk: &mut [u8]) -> bool;

    #[must_use]
    fn encapsulate(&self, pk: &[u8], ct: &mut [u8], ss: &mut [u8]) -> bool;

    #[must_use]
    fn decapsulate(&self, sk: &[u8], ct: &[u8], ss: &mut [u8]) -> bool;
}
