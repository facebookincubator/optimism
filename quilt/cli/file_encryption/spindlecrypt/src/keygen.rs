// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::fs;
use std::path::PathBuf;

use anyhow::Context;
use anyhow::Result;
use clap::Args;

use crate::cli_io;
use crate::keys;
use crate::plugin::DEFAULT_ALGORITHM;

#[derive(Args)]
pub struct KeygenArgs {
    #[arg(long, help = "Output path for the private keyset")]
    private_key: PathBuf,

    #[arg(long, help = "Output path for the public keyset")]
    public_key: PathBuf,

    #[arg(long, default_value = DEFAULT_ALGORITHM, help = "Key algorithm (see `spindlecrypt plugins`)")]
    algorithm: String,
}

pub fn run(args: KeygenArgs) -> Result<()> {
    let (private_keyset, public_keyset) = keys::generate(&args.algorithm)?;

    cli_io::write_private(&args.private_key, &keys::serialize(&private_keyset)?)?;

    fs::write(&args.public_key, keys::serialize(&public_keyset)?)
        .context("failed to write public key")?;
    Ok(())
}
