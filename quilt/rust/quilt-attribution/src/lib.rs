// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory

#![no_std]

extern crate alloc;

use alloc::string::String;
use core::fmt;

mod enforced;
mod tracked;

pub use enforced::Enforced;
pub use tracked::Tracked;

#[cfg(doctest)]
#[doc = include_str!("../doctests.md")]
mod doctests {}

pub trait Purpose: Copy + fmt::Debug + Send + Sync + 'static {
    fn kind(self) -> &'static str;
    fn label(self) -> &'static str;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    name: String,
}

impl Origin {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action<P> {
    Use(P),
    Copy,
    Derive,
    Declassify(&'static str),
}

pub struct Event<'a, P> {
    pub origin: &'a Origin,
    pub handle: usize,
    pub action: Action<P>,
}

pub trait Sink<P: Purpose>: Sync {
    fn bind(&'static self, _origin: &Origin) -> usize {
        0
    }

    fn record(&self, event: Event<'_, P>);
}

pub struct NullSink;

impl<P: Purpose> Sink<P> for NullSink {
    fn record(&self, _event: Event<'_, P>) {}
}
