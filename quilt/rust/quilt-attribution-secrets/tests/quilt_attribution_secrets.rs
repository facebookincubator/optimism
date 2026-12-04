// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory

use quilt_attribution_secrets::SecretBytes;

#[test]
fn accessors_and_length() {
    let s = SecretBytes::from_slice(&[17, 23, 42]);
    assert_eq!(s.as_slice(), &[17, 23, 42]);
    assert_eq!(s.len(), 3);
    assert!(!s.is_empty());
    assert!(SecretBytes::new(Vec::new()).is_empty());
}

#[test]
fn debug_shows_only_length() {
    let s = SecretBytes::from_slice(&[17, 23, 42]);
    assert_eq!(format!("{s:?}"), "SecretBytes { len: 3 }");
}

#[test]
fn from_slice_zeroizing_clears_the_source() {
    let mut src = [9u8, 8, 7, 6];
    let s = SecretBytes::from_slice_zeroizing(&mut src);
    assert_eq!(s.as_slice(), &[9, 8, 7, 6]);
    assert_eq!(src, [0, 0, 0, 0]);
}
