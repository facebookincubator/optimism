// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::process::Output;
use std::process::Stdio;
use std::thread;

use tempfile::TempDir;

const ALGORITHM: &str = "hpke-xwing-hkdf-sha256-aes-256-gcm";

fn spindlecrypt(dir: &Path, args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_spindlecrypt"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("runs spindlecrypt");
    let mut pipe = child.stdin.take().expect("piped stdin");
    let data = stdin.to_vec();
    let writer = thread::spawn(move || {
        let _ = pipe.write_all(&data);
    });
    let output = child.wait_with_output().expect("waits for spindlecrypt");
    writer.join().expect("stdin writer");
    output
}

fn ok(dir: &Path, args: &[&str]) -> Output {
    let output = spindlecrypt(dir, args, b"");
    assert!(
        output.status.success(),
        "spindlecrypt {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn fails(dir: &Path, args: &[&str]) -> Output {
    let output = spindlecrypt(dir, args, b"");
    assert!(!output.status.success(), "spindlecrypt {args:?} succeeded");
    output
}

fn keygen(dir: &Path, name: &str) {
    let private = format!("{name}.keyset");
    let public = format!("{name}.pub.keyset");
    ok(
        dir,
        &["keygen", "--private-key", &private, "--public-key", &public],
    );
}

fn signing_keygen(dir: &Path, name: &str) {
    let private = format!("{name}.sign.keyset");
    let public = format!("{name}.verify.keyset");
    ok(
        dir,
        &[
            "keygen",
            "--algorithm",
            "ed25519",
            "--private-key",
            &private,
            "--public-key",
            &public,
        ],
    );
}

fn add_recipient(dir: &Path, name: &str, keyset: &str) -> Output {
    spindlecrypt(
        dir,
        &[
            "recipients",
            "add",
            "--file",
            "team.recipients",
            "--name",
            name,
            "--keyset",
            keyset,
        ],
        b"",
    )
}

fn setup(plaintext: &[u8], recipients: &[&str]) -> TempDir {
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    fs::write(dir.join("plain"), plaintext).unwrap();
    for name in recipients {
        keygen(dir, name);
        let output = add_recipient(dir, name, &format!("{name}.pub.keyset"));
        assert!(output.status.success());
    }
    tmp
}

fn encrypt(dir: &Path, extra: &[&str]) -> Output {
    let mut args = vec![
        "encrypt",
        "--recipients",
        "team.recipients",
        "--input",
        "plain",
        "--output",
        "enc",
    ];
    args.extend_from_slice(extra);
    spindlecrypt(dir, &args, b"")
}

fn decrypt(dir: &Path, name: &str, extra: &[&str]) -> Output {
    let key = format!("{name}.keyset");
    let mut args = vec![
        "decrypt", "--key", &key, "--input", "enc", "--output", "dec",
    ];
    args.extend_from_slice(extra);
    spindlecrypt(dir, &args, b"")
}

fn pattern(len: usize, mul: usize) -> Vec<u8> {
    (0..len).map(|i| (i * mul + 7) as u8).collect()
}

fn corrupt_last_byte(dir: &Path) {
    let mut sealed = fs::read(dir.join("enc")).unwrap();
    *sealed.last_mut().unwrap() ^= 1;
    fs::write(dir.join("enc"), sealed).unwrap();
}

fn round_trip(plaintext: &[u8]) {
    let tmp = setup(plaintext, &["alice"]);
    let dir = tmp.path();
    assert!(encrypt(dir, &[]).status.success());
    assert!(decrypt(dir, "alice", &[]).status.success());
    assert_eq!(fs::read(dir.join("dec")).unwrap(), plaintext);
}

#[test]
fn test_round_trip_text() {
    round_trip(b"hello spindlecrypt\n");
}

#[test]
fn test_round_trip_multi_frame_binary() {
    round_trip(&pattern(3 * 1024 * 1024 + 17, 31));
}

#[test]
fn test_round_trip_empty() {
    round_trip(b"");
}

#[test]
fn test_multi_recipient() {
    let tmp = setup(b"for everyone", &["r1", "r2", "r3"]);
    let dir = tmp.path();
    keygen(dir, "outsider");
    assert!(encrypt(dir, &[]).status.success());
    for name in ["r1", "r2", "r3"] {
        assert!(decrypt(dir, name, &[]).status.success(), "{name}");
        assert_eq!(fs::read(dir.join("dec")).unwrap(), b"for everyone");
        fs::remove_file(dir.join("dec")).unwrap();
    }
    assert!(!decrypt(dir, "outsider", &[]).status.success());
    assert!(!dir.join("dec").exists());
}

#[test]
fn test_removed_recipient_cannot_decrypt_new_files() {
    let tmp = setup(b"secret", &["alice", "bob"]);
    let dir = tmp.path();
    ok(
        dir,
        &[
            "recipients",
            "remove",
            "--file",
            "team.recipients",
            "--name",
            "bob",
        ],
    );
    assert!(encrypt(dir, &[]).status.success());
    assert!(decrypt(dir, "alice", &[]).status.success());
    assert!(!decrypt(dir, "bob", &[]).status.success());
}

#[test]
fn test_tampered_frame_releases_nothing_from_it() {
    let tmp = setup(b"do not release", &["alice"]);
    let dir = tmp.path();
    assert!(encrypt(dir, &[]).status.success());
    corrupt_last_byte(dir);
    assert!(!decrypt(dir, "alice", &[]).status.success());
    assert_eq!(fs::read(dir.join("dec")).unwrap(), b"");
}

#[test]
fn test_late_failure_leaves_authentic_prefix() {
    let plaintext = pattern(3 * 1024 * 1024, 31);
    let tmp = setup(&plaintext, &["alice"]);
    let dir = tmp.path();
    assert!(encrypt(dir, &[]).status.success());
    corrupt_last_byte(dir);

    let output = decrypt(dir, "alice", &[]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("incomplete"));
    let released = fs::read(dir.join("dec")).unwrap();
    assert!(!released.is_empty() && released.len() < plaintext.len());
    assert_eq!(released, &plaintext[..released.len()]);
}

#[test]
fn test_streams_through_stdin_and_stdout() {
    let plaintext = pattern(2 * 1024 * 1024 + 9, 7);
    let tmp = setup(b"", &["alice", "bob"]);
    let dir = tmp.path();
    keygen(dir, "outsider");

    let encrypted = spindlecrypt(
        dir,
        &["encrypt", "--recipients", "team.recipients"],
        &plaintext,
    );
    assert!(encrypted.status.success());

    for name in ["alice", "bob"] {
        let key = format!("{name}.keyset");
        let decrypted = spindlecrypt(dir, &["decrypt", "--key", &key], &encrypted.stdout);
        assert!(decrypted.status.success(), "{name}");
        assert_eq!(decrypted.stdout, plaintext, "{name}");
    }

    let rejected = spindlecrypt(
        dir,
        &["decrypt", "--key", "outsider.keyset"],
        &encrypted.stdout,
    );
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
}

#[test]
fn test_decrypt_requires_key() {
    let tmp = setup(b"", &["alice"]);
    let output = fails(tmp.path(), &["decrypt", "--input", "enc"]);
    assert_eq!(output.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn test_private_keyset_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = setup(b"", &["alice"]);
    let mode = fs::metadata(tmp.path().join("alice.keyset"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn test_context_round_trip_and_mismatch() {
    let tmp = setup(b"bound", &["alice"]);
    let dir = tmp.path();
    assert!(encrypt(dir, &["--context", "backup/db1"]).status.success());

    let output = decrypt(dir, "alice", &["--expect-context", "backup/db1"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(fs::read(dir.join("dec")).unwrap(), b"bound");
    fs::remove_file(dir.join("dec")).unwrap();

    let output = decrypt(dir, "alice", &[]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    fs::remove_file(dir.join("dec")).unwrap();

    for expected in ["backup/db2", ""] {
        let output = decrypt(dir, "alice", &["--expect-context", expected]);
        assert!(!output.status.success(), "{expected:?}");
        assert!(!dir.join("dec").exists());
    }
}

#[test]
fn test_recipients_list() {
    let tmp = setup(b"", &["alice", "bob"]);
    let output = ok(
        tmp.path(),
        &["recipients", "list", "--file", "team.recipients"],
    );
    let listing = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<Vec<&str>> = listing.lines().map(|l| l.split('\t').collect()).collect();
    assert_eq!(lines.len(), 2);
    for (line, name) in lines.iter().zip(["alice", "bob"]) {
        assert_eq!(line[0], name);
        assert_eq!(line[1], ALGORITHM);
        assert_eq!(line[2].len(), 8);
    }
}

#[test]
fn test_recipients_add_rejects_bad_input() {
    let tmp = setup(b"", &["alice"]);
    let dir = tmp.path();
    signing_keygen(dir, "carol");
    assert!(
        !add_recipient(dir, "alice", "alice.pub.keyset")
            .status
            .success()
    );
    assert!(
        !add_recipient(dir, "private", "alice.keyset")
            .status
            .success()
    );
    assert!(
        !add_recipient(dir, "carol", "carol.verify.keyset")
            .status
            .success()
    );

    let output = ok(dir, &["recipients", "list", "--file", "team.recipients"]);
    assert_eq!(String::from_utf8_lossy(&output.stdout).lines().count(), 1);
}

#[test]
fn test_remove_unknown_recipient_fails() {
    let tmp = setup(b"", &["alice"]);
    fails(
        tmp.path(),
        &[
            "recipients",
            "remove",
            "--file",
            "team.recipients",
            "--name",
            "bob",
        ],
    );
}

#[test]
fn test_encrypt_with_no_recipients_fails() {
    let tmp = setup(b"data", &["alice"]);
    let dir = tmp.path();
    ok(
        dir,
        &[
            "recipients",
            "remove",
            "--file",
            "team.recipients",
            "--name",
            "alice",
        ],
    );
    assert!(!encrypt(dir, &[]).status.success());
    assert!(!dir.join("enc").exists());
}

#[test]
fn test_unknown_algorithm_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let output = fails(
        tmp.path(),
        &[
            "keygen",
            "--private-key",
            "priv.keyset",
            "--public-key",
            "pub.keyset",
            "--algorithm",
            "rsa-oaep",
        ],
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains(ALGORITHM));
}

#[test]
fn test_lists_plugins() {
    let output = ok(Path::new("."), &["plugins"]);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{ALGORITHM}\ned25519\n")
    );
}

#[test]
fn test_sign_and_verify_encrypted_file() {
    let tmp = setup(b"signed and sealed", &["bob"]);
    let dir = tmp.path();
    signing_keygen(dir, "alice");
    signing_keygen(dir, "eve");
    assert!(encrypt(dir, &[]).status.success());
    ok(
        dir,
        &[
            "sign",
            "--key",
            "alice.sign.keyset",
            "--input",
            "enc",
            "--output",
            "enc.sig",
        ],
    );
    assert_eq!(fs::metadata(dir.join("enc.sig")).unwrap().len(), 70);

    let verify = |signer: &str| {
        let key = format!("{signer}.verify.keyset");
        spindlecrypt(
            dir,
            &[
                "verify",
                "--key",
                &key,
                "--signature",
                "enc.sig",
                "--input",
                "enc",
            ],
            b"",
        )
    };
    let output = verify("alice");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("verified"));
    assert!(!verify("eve").status.success());

    let mut sealed = fs::read(dir.join("enc")).unwrap();
    sealed[20] ^= 1;
    fs::write(dir.join("enc"), sealed).unwrap();
    assert!(!verify("alice").status.success());
}

#[test]
fn test_sign_and_verify_through_pipes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    signing_keygen(dir, "alice");
    let data = pattern(3 * 1024 * 1024, 11);

    let signed = spindlecrypt(dir, &["sign", "--key", "alice.sign.keyset"], &data);
    assert!(signed.status.success());
    fs::write(dir.join("data.sig"), &signed.stdout).unwrap();

    let verify_args = [
        "verify",
        "--key",
        "alice.verify.keyset",
        "--signature",
        "data.sig",
    ];
    assert!(spindlecrypt(dir, &verify_args, &data).status.success());

    let mut changed = data.clone();
    changed[1_500_000] ^= 1;
    assert!(!spindlecrypt(dir, &verify_args, &changed).status.success());
}

#[test]
fn test_encryption_keyset_cannot_sign() {
    let tmp = setup(b"data", &["bob"]);
    fails(
        tmp.path(),
        &[
            "sign",
            "--key",
            "bob.keyset",
            "--input",
            "plain",
            "--output",
            "plain.sig",
        ],
    );
}
