// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::io::Write;
use std::path::PathBuf;

use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use clap::Args;

use crate::cli_io;
use crate::plugin::generate_dek;
use crate::recipients;
use crate::stream;

#[derive(Args)]
pub struct EncryptArgs {
    #[arg(long, help = "Recipients file (see `spindlecrypt recipients`)")]
    recipients: PathBuf,

    #[arg(long, help = "File to encrypt; stdin if omitted or -")]
    input: Option<PathBuf>,

    #[arg(long, help = "Output path for encrypted file; stdout if omitted or -")]
    output: Option<PathBuf>,

    #[arg(long, help = "Context to bind to the file and store in its header")]
    context: Option<String>,
}

pub fn run(args: EncryptArgs) -> Result<()> {
    let recipients = recipients::load(&args.recipients)?;
    ensure!(
        !recipients.keysets.is_empty(),
        "no recipients in {}",
        args.recipients.display()
    );

    let context = args.context.map(String::into_bytes).unwrap_or_default();
    let dek = generate_dek()?;
    let wrapped_deks = recipients::wrap_dek(&recipients, &dek)?;

    let input = cli_io::input(args.input.as_deref())?;
    let output = cli_io::output(args.output.as_deref(), false)?;
    stream::encrypt(input, output, &dek, &context, &wrapped_deks)?
        .flush()
        .context("failed to write encrypted output")
}
