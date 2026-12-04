// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory

use core::fmt;

use crate::Action;
use crate::Event;
use crate::Origin;
use crate::Purpose;
use crate::Sink;

pub struct Tracked<T, P: Purpose> {
    value: T,
    origin: Origin,
    sink: &'static dyn Sink<P>,
    handle: usize,
}

impl<T, P: Purpose> Tracked<T, P> {
    pub fn new(value: T, origin: Origin, sink: &'static dyn Sink<P>) -> Self {
        let handle = sink.bind(&origin);
        Self {
            value,
            origin,
            sink,
            handle,
        }
    }

    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    pub fn use_for(&self, purpose: P) -> &T {
        self.record(Action::Use(purpose));
        &self.value
    }

    pub fn raw(&self) -> &T {
        &self.value
    }

    pub fn derive<U>(&self, value: U) -> Tracked<U, P> {
        self.record(Action::Derive);
        Tracked {
            value,
            origin: self.origin.clone(),
            sink: self.sink,
            handle: self.handle,
        }
    }

    pub fn declassify(self, reason: &'static str) -> T {
        self.record(Action::Declassify(reason));
        self.value
    }

    fn record(&self, action: Action<P>) {
        self.sink.record(Event {
            origin: &self.origin,
            handle: self.handle,
            action,
        });
    }
}

impl<T: Clone, P: Purpose> Clone for Tracked<T, P> {
    fn clone(&self) -> Self {
        self.record(Action::Copy);
        Self {
            value: self.value.clone(),
            origin: self.origin.clone(),
            sink: self.sink,
            handle: self.handle,
        }
    }
}

impl<T, P: Purpose> fmt::Debug for Tracked<T, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tracked")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}
