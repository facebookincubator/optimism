// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use clap::Args;
use zeroize::Zeroizing;

use crate::cli_io;
use crate::keys;
use crate::stream;
use crate::stream::Header;

#[derive(Args)]
pub struct DecryptArgs {
    #[arg(long, help = "Private keyset to unwrap the DEK with")]
    key: PathBuf,

    #[arg(long, help = "Encrypted input file; stdin if omitted or -")]
    input: Option<PathBuf>,

    #[arg(long, help = "Output path for decrypted file; stdout if omitted or -")]
    output: Option<PathBuf>,

    #[arg(long, help = "Fail unless the file's context is exactly this")]
    expect_context: Option<String>,
}

pub fn run(args: DecryptArgs) -> Result<()> {
    let bytes = Zeroizing::new(fs::read(&args.key).context("failed to read private keyset")?);
    let private_keyset = keys::read_keyset(&bytes).context("failed to parse private keyset")?;

    let mut input = cli_io::input(args.input.as_deref())?;
    let header = Header::read_from(&mut input)?;
    if let Some(expected) = &args.expect_context {
        ensure!(
            header.context == expected.as_bytes(),
            "the file's context {:?} does not match the expected context",
            cli_io::display_bytes(&header.context)
        );
    }

    let dek = keys::unwrap(&private_keyset, &header.wrapped_deks)?;
    let output = cli_io::output(args.output.as_deref(), true)?;
    stream::decrypt_frames(&header, input, output, &dek)?
        .flush()
        .context("failed to write decrypted output")
}
