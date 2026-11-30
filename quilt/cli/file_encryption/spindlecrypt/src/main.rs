// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

mod cli_io;
mod decrypt;
mod encrypt;
mod keygen;
mod keys;
mod plugin;
mod recipients;
mod sign;
mod stream;

use clap::Parser;
use clap::Subcommand;

#[derive(Parser)]
#[command(
    name = "spindlecrypt",
    about = "File encryption with pluggable key wrapping and framecrypt streaming AES-256-GCM"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    #[command(about = "Encrypt a file for every recipient in a recipients file")]
    Encrypt(encrypt::EncryptArgs),
    #[command(about = "Decrypt a file with a private keyset")]
    Decrypt(decrypt::DecryptArgs),
    #[command(about = "Generate a private and public keyset")]
    Keygen(keygen::KeygenArgs),
    #[command(about = "Sign a file, writing a detached signature")]
    Sign(sign::SignArgs),
    #[command(about = "Verify a file against a detached signature")]
    Verify(sign::VerifyArgs),
    #[command(about = "Manage a recipients file")]
    Recipients(recipients::RecipientsArgs),
    #[command(about = "List the key algorithms compiled in")]
    Plugins,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Encrypt(args) => encrypt::run(args),
        Commands::Decrypt(args) => decrypt::run(args),
        Commands::Keygen(args) => keygen::run(args),
        Commands::Sign(args) => sign::sign(args),
        Commands::Verify(args) => sign::verify(args),
        Commands::Recipients(args) => recipients::run(args),
        Commands::Plugins => {
            for algorithm in plugin::ALGORITHMS {
                println!("{algorithm}");
            }
            Ok(())
        }
    }
}
