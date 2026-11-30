// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::io::BufReader;
use std::io::BufWriter;
use std::io::IsTerminal;
use std::io::Read;
use std::io::Write;
use std::path::Path;

use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;

fn file_path(path: Option<&Path>) -> Option<&Path> {
    path.filter(|path| *path != Path::new("-"))
}

pub fn input(path: Option<&Path>) -> Result<Box<dyn Read>> {
    Ok(match file_path(path) {
        Some(path) => Box::new(BufReader::new(
            File::open(path).with_context(|| format!("failed to open {}", path.display()))?,
        )),
        None => Box::new(io::stdin().lock()),
    })
}

pub fn output(path: Option<&Path>, allow_terminal: bool) -> Result<Box<dyn Write>> {
    Ok(match file_path(path) {
        Some(path) => {
            Box::new(BufWriter::new(File::create(path).with_context(|| {
                format!("failed to create {}", path.display())
            })?))
        }
        None => {
            let stdout = io::stdout();
            ensure!(
                allow_terminal || !stdout.is_terminal(),
                "refusing to write binary output to a terminal; redirect it or pass --output"
            );
            Box::new(BufWriter::new(stdout.lock()))
        }
    })
}

pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write {}", path.display()))
}

pub fn display_bytes(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.chars().any(char::is_control) => text.to_owned(),
        _ => format!(
            "0x{}",
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_display_bytes() {
        assert_eq!(display_bytes(b"backup/db1"), "backup/db1");
        assert_eq!(display_bytes(b""), "");
        assert_eq!(display_bytes(&[0xff, 0x00]), "0xff00");
        assert_eq!(display_bytes(b"tab\there"), "0x7461620968657265");
        assert_eq!(display_bytes(b"\x1b[31m"), "0x1b5b33316d");
    }
}
