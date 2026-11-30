// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::fs;
use std::io;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;

use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use clap::Args;
use clap::Subcommand;
use structs::MultiKeyset;
use structs::NamedKeyset;

use crate::cli_io;
use crate::keys;
use crate::plugin::Dek;
use crate::plugin::generate_dek;

#[derive(Args)]
pub struct RecipientsArgs {
    #[command(subcommand)]
    command: RecipientsCommand,
}

#[derive(Subcommand)]
enum RecipientsCommand {
    #[command(about = "Add a recipient's public keyset")]
    Add(AddArgs),
    #[command(about = "Remove a recipient")]
    Remove(RemoveArgs),
    #[command(about = "List recipients with their algorithm and key prefix")]
    List(ListArgs),
}

#[derive(Args)]
struct AddArgs {
    #[arg(long, help = "Recipients file to update; created if missing")]
    file: PathBuf,

    #[arg(long, help = "Name for the recipient")]
    name: String,

    #[arg(long, help = "Public keyset of the recipient")]
    keyset: PathBuf,
}

#[derive(Args)]
struct RemoveArgs {
    #[arg(long, help = "Recipients file to update")]
    file: PathBuf,

    #[arg(long, help = "Name of the recipient to remove")]
    name: String,
}

#[derive(Args)]
struct ListArgs {
    #[arg(long, help = "Recipients file to list")]
    file: PathBuf,
}

pub fn run(args: RecipientsArgs) -> Result<()> {
    match args.command {
        RecipientsCommand::Add(args) => add(args),
        RecipientsCommand::Remove(args) => remove(args),
        RecipientsCommand::List(args) => list(args),
    }
}

pub fn load(path: &Path) -> Result<MultiKeyset> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    MultiKeyset::deserialize(&bytes).with_context(|| format!("failed to parse {}", path.display()))
}

pub fn wrap_dek(recipients: &MultiKeyset, dek: &Dek) -> Result<Vec<Vec<u8>>> {
    recipients
        .keysets
        .iter()
        .map(|named| {
            keys::wrap(&named.keyset, dek).with_context(|| {
                format!(
                    "failed to wrap the DEK for recipient {}",
                    cli_io::display_bytes(&named.name)
                )
            })
        })
        .collect()
}

fn save(path: &Path, recipients: &MultiKeyset) -> Result<()> {
    fs::write(path, recipients.serialize()?)
        .with_context(|| format!("failed to write {}", path.display()))
}

fn add(args: AddArgs) -> Result<()> {
    let mut recipients = match fs::metadata(&args.file) {
        Ok(_) => load(&args.file)?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => MultiKeyset {
            keysets: Vec::new(),
        },
        Err(err) => return Err(err).context(format!("failed to read {}", args.file.display())),
    };
    if recipients
        .keysets
        .iter()
        .any(|named| named.name == args.name.as_bytes())
    {
        bail!(
            "recipient {:?} already exists; remove it first to replace it",
            args.name
        );
    }

    let bytes = fs::read(&args.keyset).context("failed to read recipient keyset")?;
    let keyset = keys::read_keyset(&bytes).context("failed to parse recipient keyset")?;
    keys::wrap(&keyset, &generate_dek()?).context("not a usable public keyset for encryption")?;

    recipients.keysets.push(NamedKeyset {
        name: args.name.into_bytes(),
        keyset,
    });
    save(&args.file, &recipients)
}

fn remove(args: RemoveArgs) -> Result<()> {
    let mut recipients = load(&args.file)?;
    let Some(index) = recipients
        .keysets
        .iter()
        .position(|named| named.name == args.name.as_bytes())
    else {
        bail!("no recipient named {:?}", args.name);
    };
    recipients.keysets.remove(index);
    save(&args.file, &recipients)
}

fn list(args: ListArgs) -> Result<()> {
    let mut stdout = io::stdout().lock();
    for named in load(&args.file)?.keysets {
        let primary = usize::try_from(named.keyset.primary_index)
            .ok()
            .and_then(|index| named.keyset.keys.get(index));
        match primary {
            Some(key) => {
                let prefix: String = key.prefix.iter().map(|b| format!("{b:02x}")).collect();
                writeln!(
                    stdout,
                    "{}\t{}\t{prefix}",
                    cli_io::display_bytes(&named.name),
                    key.algorithm
                )?;
            }
            None => writeln!(
                stdout,
                "{}\t<no primary key>",
                cli_io::display_bytes(&named.name)
            )?,
        }
    }
    Ok(())
}
