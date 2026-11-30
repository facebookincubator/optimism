// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::fs;
use std::io;
use std::io::Read;
use std::io::Write;
use std::path::PathBuf;

use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use clap::Args;
use sha2::Digest;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::cli_io;
use crate::keys;

const VERSION: u8 = 1;
const SIGNATURE_LABEL: &[u8] = b"spindlecrypt signature v1";

#[derive(Args)]
pub struct SignArgs {
    #[arg(long, help = "Private signing keyset")]
    key: PathBuf,

    #[arg(long, help = "File to sign; stdin if omitted or -")]
    input: Option<PathBuf>,

    #[arg(long, help = "Output path for the signature; stdout if omitted or -")]
    output: Option<PathBuf>,
}

#[derive(Args)]
pub struct VerifyArgs {
    #[arg(long, help = "Public signing keyset of the expected signer")]
    key: PathBuf,

    #[arg(long, help = "Signature file")]
    signature: PathBuf,

    #[arg(long, help = "File to verify; stdin if omitted or -")]
    input: Option<PathBuf>,
}

pub fn sign(args: SignArgs) -> Result<()> {
    let bytes = Zeroizing::new(fs::read(&args.key).context("failed to read signing keyset")?);
    let private_keyset = keys::read_keyset(&bytes).context("failed to parse signing keyset")?;
    let msg = signed_message(cli_io::input(args.input.as_deref())?)?;
    let (key_prefix, sig) = keys::sign(&private_keyset, &msg)?;

    let mut output = cli_io::output(args.output.as_deref(), false)?;
    output.write_all(&encode(key_prefix, &sig)?)?;
    output.flush().context("failed to write signature")
}

pub fn verify(args: VerifyArgs) -> Result<()> {
    let bytes = fs::read(&args.key).context("failed to read verifying keyset")?;
    let public_keyset = keys::read_keyset(&bytes).context("failed to parse verifying keyset")?;
    let signature = fs::read(&args.signature).context("failed to read signature")?;
    let (key_prefix, sig) = decode(&signature)?;
    let msg = signed_message(cli_io::input(args.input.as_deref())?)?;
    keys::verify(&public_keyset, key_prefix, &msg, sig)?;
    eprintln!("signature verified");
    Ok(())
}

fn signed_message(mut input: impl Read) -> Result<Vec<u8>> {
    let mut hasher = Sha256::new();
    io::copy(&mut input, &mut hasher).context("failed to read input")?;
    Ok([SIGNATURE_LABEL, hasher.finalize().as_slice()].concat())
}

fn encode(key_prefix: &[u8], sig: &[u8]) -> Result<Vec<u8>> {
    let prefix_len = u8::try_from(key_prefix.len()).context("key prefix is too long")?;
    Ok([&[VERSION, prefix_len], key_prefix, sig].concat())
}

fn decode(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    let [version, prefix_len, rest @ ..] = bytes else {
        anyhow::bail!("signature file is too short");
    };
    ensure!(
        *version == VERSION,
        "unsupported signature file version {version}"
    );
    rest.split_at_checked(usize::from(*prefix_len))
        .context("signature file is too short")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_file_round_trip() {
        let encoded = encode(&[1, 2, 3, 4], &[9; 64]).unwrap();
        assert_eq!(encoded.len(), 2 + 4 + 64);
        assert_eq!(&encoded[..6], &[1, 4, 1, 2, 3, 4]);
        assert_eq!(
            decode(&encoded).unwrap(),
            (&[1u8, 2, 3, 4][..], &[9u8; 64][..])
        );
    }

    #[test]
    fn test_decode_rejects_malformed() {
        assert!(decode(&[]).is_err());
        assert!(decode(&[1]).is_err());
        assert!(decode(&[2, 0]).is_err());
        assert!(decode(&[1, 4, 1, 2]).is_err());
    }

    #[test]
    fn test_signed_message_is_labelled_digest() {
        let msg = signed_message(&b"abc"[..]).unwrap();
        assert_eq!(&msg[..SIGNATURE_LABEL.len()], SIGNATURE_LABEL);
        assert_eq!(
            &msg[SIGNATURE_LABEL.len()..],
            Sha256::digest(b"abc").as_slice()
        );
    }
}
