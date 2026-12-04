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

pub struct Enforced<T, P: Purpose> {
    value: T,
    origin: Origin,
    sink: &'static dyn Sink<P>,
    handle: usize,
}

impl<T, P: Purpose> Enforced<T, P> {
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

    pub fn with<R>(&self, purpose: P, f: impl FnOnce(&T) -> R) -> R {
        self.record(Action::Use(purpose));
        f(&self.value)
    }

    pub fn derive<U>(&self, purpose: P, f: impl FnOnce(&T) -> U) -> Enforced<U, P> {
        self.record(Action::Use(purpose));
        Enforced {
            value: f(&self.value),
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

impl<T: Clone, P: Purpose> Clone for Enforced<T, P> {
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

impl<T, P: Purpose> fmt::Debug for Enforced<T, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Enforced")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}
