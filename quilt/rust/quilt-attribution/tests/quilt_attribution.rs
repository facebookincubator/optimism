// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory

use std::sync::Mutex;

use quilt_attribution::Action;
use quilt_attribution::Enforced;
use quilt_attribution::Event;
use quilt_attribution::NullSink;
use quilt_attribution::Origin;
use quilt_attribution::Purpose;
use quilt_attribution::Sink;
use quilt_attribution::Tracked;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum P {
    Read,
    Write,
}

impl Purpose for P {
    fn kind(self) -> &'static str {
        "data"
    }

    fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Rec {
    handle: usize,
    origin: String,
    action: Action<P>,
}

struct RecordingSink {
    events: Mutex<Vec<Rec>>,
    binds: Mutex<Vec<String>>,
}

impl RecordingSink {
    const fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            binds: Mutex::new(Vec::new()),
        }
    }

    fn take(&self) -> Vec<Rec> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }
}

impl Sink<P> for RecordingSink {
    fn bind(&'static self, origin: &Origin) -> usize {
        let mut binds = self.binds.lock().unwrap();
        binds.push(origin.name().to_owned());
        binds.len() * 100
    }

    fn record(&self, event: Event<'_, P>) {
        self.events.lock().unwrap().push(Rec {
            handle: event.handle,
            origin: event.origin.name().to_owned(),
            action: event.action,
        });
    }
}

#[test]
fn origin_compares_by_name() {
    assert_eq!(Origin::new("a"), Origin::new(String::from("a")));
    assert_ne!(Origin::new("a"), Origin::new("b"));
}

#[test]
fn null_sink_accepts_everything() {
    let t: Tracked<u8, P> = Tracked::new(7, Origin::new("o"), &NullSink);
    assert_eq!(*t.use_for(P::Read), 7);
    assert_eq!(t.declassify("test"), 7);

    let e: Enforced<u8, P> = Enforced::new(8, Origin::new("o"), &NullSink);
    assert_eq!(e.with(P::Write, |v| *v + 1), 9);
}

#[test]
fn tracked_use_records_and_raw_does_not() {
    static S: RecordingSink = RecordingSink::new();
    let t: Tracked<u8, P> = Tracked::new(1, Origin::new("t"), &S);
    assert_eq!(*t.raw(), 1);
    assert!(S.take().is_empty());
    assert_eq!(*t.use_for(P::Read), 1);
    let events = S.take();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, Action::Use(P::Read));
    assert_eq!(events[0].origin, "t");
}

#[test]
fn tracked_clone_derive_and_declassify_record() {
    static S: RecordingSink = RecordingSink::new();
    let t: Tracked<u8, P> = Tracked::new(2, Origin::new("c"), &S);
    let c = t.clone();
    let d = t.derive(3u16);
    assert_eq!(*c.raw(), 2);
    assert_eq!(*d.raw(), 3);
    assert_eq!(c.declassify("hand off"), 2);
    let actions: Vec<_> = S.take().into_iter().map(|r| r.action).collect();
    assert_eq!(
        actions,
        vec![
            Action::Copy,
            Action::Derive,
            Action::Declassify("hand off")
        ]
    );
}

#[test]
fn binding_is_per_origin_and_shared_by_derivation() {
    static S: RecordingSink = RecordingSink::new();
    let t: Tracked<u8, P> = Tracked::new(1, Origin::new("bound"), &S);
    let d = t.derive(2u8);
    t.use_for(P::Read);
    d.use_for(P::Write);
    let events = S.take();
    assert_eq!(events[0].handle, events[1].handle);
    assert_eq!(S.binds.lock().unwrap().as_slice(), &["bound"]);
}

#[test]
fn enforced_with_records_and_returns_closure_result() {
    static S: RecordingSink = RecordingSink::new();
    let e: Enforced<String, P> = Enforced::new("abc".to_owned(), Origin::new("e"), &S);
    let len = e.with(P::Read, |s| s.len());
    assert_eq!(len, 3);
    let events = S.take();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, Action::Use(P::Read));
}

#[test]
fn enforced_derive_records_use_and_child_shares_origin() {
    static S: RecordingSink = RecordingSink::new();
    let e: Enforced<String, P> = Enforced::new("abcd".to_owned(), Origin::new("parent"), &S);
    let child: Enforced<usize, P> = e.derive(P::Write, |s| s.len());
    assert_eq!(child.origin().name(), "parent");
    assert_eq!(child.with(P::Read, |n| *n), 4);
    let events = S.take();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].action, Action::Use(P::Write));
    assert_eq!(events[1].action, Action::Use(P::Read));
    assert_eq!(events[0].handle, events[1].handle);
    assert_eq!(events[1].origin, "parent");
}

#[test]
fn enforced_clone_and_declassify_record() {
    static S: RecordingSink = RecordingSink::new();
    let e: Enforced<u8, P> = Enforced::new(5, Origin::new("x"), &S);
    let c = e.clone();
    assert_eq!(c.declassify("export"), 5);
    let actions: Vec<_> = S.take().into_iter().map(|r| r.action).collect();
    assert_eq!(actions, vec![Action::Copy, Action::Declassify("export")]);
}

#[test]
fn debug_hides_values() {
    let t: Tracked<&str, P> = Tracked::new("hunter2", Origin::new("dbg"), &NullSink);
    let e: Enforced<&str, P> = Enforced::new("hunter2", Origin::new("dbg"), &NullSink);
    for s in [format!("{t:?}"), format!("{e:?}")] {
        assert!(s.contains("dbg"));
        assert!(!s.contains("hunter2"));
    }
}
