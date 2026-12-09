// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use quilt_attribution::{Action, Enforced, Event, NullSink, Origin, Purpose, Sink, Tracked};
use quilt_attribution_crypto::*;

type Bytes = Vec<u8>;

enum Slot {
    Tracked(Tracked<Bytes, AnyCryptoPurpose>),
    Enforced(Enforced<Bytes, AnyCryptoPurpose>),
}

struct Recorder {
    log: Arc<Mutex<Vec<String>>>,
    next: AtomicUsize,
}

impl Sink<AnyCryptoPurpose> for Recorder {
    fn bind(&'static self, origin: &Origin) -> usize {
        let handle = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        self.log
            .lock()
            .unwrap()
            .push(format!("bind {} {}", origin.name(), handle));
        handle
    }

    fn record(&self, event: Event<'_, AnyCryptoPurpose>) {
        let head = format!("event {} {}", event.handle, event.origin.name());
        let line = match event.action {
            Action::Use(p) => format!("{head} use {}", p.label()),
            Action::Copy => format!("{head} copy"),
            Action::Derive => format!("{head} derive"),
            Action::Declassify(reason) => format!("{head} declassify {reason}"),
        };
        self.log.lock().unwrap().push(line);
    }
}

fn purpose_from_label(label: &str) -> AnyCryptoPurpose {
    match label {
        "aes256gcm-encrypt" => Aes256GcmPurpose::Encrypt.into(),
        "aes256gcm-decrypt" => Aes256GcmPurpose::Decrypt.into(),
        "aes256gcm-siv-encrypt" => Aes256GcmSivPurpose::Encrypt.into(),
        "aes256gcm-siv-decrypt" => Aes256GcmSivPurpose::Decrypt.into(),
        "aes128gcm-encrypt" => Aes128GcmPurpose::Encrypt.into(),
        "aes128gcm-decrypt" => Aes128GcmPurpose::Decrypt.into(),
        "hmac-sha256-mac" => HmacSha256Purpose::Mac.into(),
        "hmac-sha256-is-valid-mac" => HmacSha256Purpose::Verify.into(),
        "sivmac-mac" => SivMacPurpose::Mac.into(),
        "sivmac-is-valid-mac" => SivMacPurpose::Verify.into(),
        "hkdf-sha256-derive" => HkdfSha256Purpose::Derive.into(),
        "ed25519-private-sign" => Ed25519PrivatePurpose::Sign.into(),
        "ed25519-public-verify" => Ed25519PublicPurpose::Verify.into(),
        "mldsa65-private-sign" => MlDsa65PrivatePurpose::Sign.into(),
        "mldsa65-public-verify" => MlDsa65PublicPurpose::Verify.into(),
        "ecdsa-p256-sign" => EcdsaP256Purpose::Sign.into(),
        "ecdsa-p256-verify" => EcdsaP256Purpose::Verify.into(),
        "ecdsa-p384-sign" => EcdsaP384Purpose::Sign.into(),
        "ecdsa-p384-verify" => EcdsaP384Purpose::Verify.into(),
        "ecdsa-p192-sign" => EcdsaP192Purpose::Sign.into(),
        "ecdsa-p192-verify" => EcdsaP192Purpose::Verify.into(),
        "ecdsa-p224-sign" => EcdsaP224Purpose::Sign.into(),
        "ecdsa-p224-verify" => EcdsaP224Purpose::Verify.into(),
        "ecdsa-p521-sign" => EcdsaP521Purpose::Sign.into(),
        "ecdsa-p521-verify" => EcdsaP521Purpose::Verify.into(),
        "ecdsa-secp256k1-sign" => EcdsaSecp256k1Purpose::Sign.into(),
        "ecdsa-secp256k1-verify" => EcdsaSecp256k1Purpose::Verify.into(),
        "ecdsa-unknown-sign" => EcdsaUnknownPurpose::Sign.into(),
        "ecdsa-unknown-verify" => EcdsaUnknownPurpose::Verify.into(),
        "rsa-pss-1024-sign" => RsaPss1024Purpose::Sign.into(),
        "rsa-pss-1024-verify" => RsaPss1024Purpose::Verify.into(),
        "rsa-pss-2048-sign" => RsaPss2048Purpose::Sign.into(),
        "rsa-pss-2048-verify" => RsaPss2048Purpose::Verify.into(),
        "rsa-pss-3072-sign" => RsaPss3072Purpose::Sign.into(),
        "rsa-pss-3072-verify" => RsaPss3072Purpose::Verify.into(),
        "rsa-pss-4096-sign" => RsaPss4096Purpose::Sign.into(),
        "rsa-pss-4096-verify" => RsaPss4096Purpose::Verify.into(),
        "rsa-pss-8192-sign" => RsaPss8192Purpose::Sign.into(),
        "rsa-pss-8192-verify" => RsaPss8192Purpose::Verify.into(),
        "rsa-pss-other-sign" => RsaPssOtherPurpose::Sign.into(),
        "rsa-pss-other-verify" => RsaPssOtherPurpose::Verify.into(),
        "rsa-pkcs1v15-1024-sign" => RsaPkcs1v151024Purpose::Sign.into(),
        "rsa-pkcs1v15-1024-verify" => RsaPkcs1v151024Purpose::Verify.into(),
        "rsa-pkcs1v15-2048-sign" => RsaPkcs1v152048Purpose::Sign.into(),
        "rsa-pkcs1v15-2048-verify" => RsaPkcs1v152048Purpose::Verify.into(),
        "rsa-pkcs1v15-3072-sign" => RsaPkcs1v153072Purpose::Sign.into(),
        "rsa-pkcs1v15-3072-verify" => RsaPkcs1v153072Purpose::Verify.into(),
        "rsa-pkcs1v15-4096-sign" => RsaPkcs1v154096Purpose::Sign.into(),
        "rsa-pkcs1v15-4096-verify" => RsaPkcs1v154096Purpose::Verify.into(),
        "rsa-pkcs1v15-8192-sign" => RsaPkcs1v158192Purpose::Sign.into(),
        "rsa-pkcs1v15-8192-verify" => RsaPkcs1v158192Purpose::Verify.into(),
        "rsa-pkcs1v15-other-sign" => RsaPkcs1v15OtherPurpose::Sign.into(),
        "rsa-pkcs1v15-other-verify" => RsaPkcs1v15OtherPurpose::Verify.into(),
        "rsa-unknown-sign" => RsaUnknownPurpose::Sign.into(),
        "rsa-unknown-verify" => RsaUnknownPurpose::Verify.into(),
        "mldsa44-private-sign" => MlDsa44PrivatePurpose::Sign.into(),
        "mldsa44-public-verify" => MlDsa44PublicPurpose::Verify.into(),
        "mldsa87-private-sign" => MlDsa87PrivatePurpose::Sign.into(),
        "mldsa87-public-verify" => MlDsa87PublicPurpose::Verify.into(),
        "x25519-derive" => X25519Purpose::Derive.into(),
        "x448-derive" => X448Purpose::Derive.into(),
        other => panic!("unknown purpose label {other:?}"),
    }
}

fn from_hex(hex: &str) -> Bytes {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex byte"))
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn run(commands: &[String]) -> Vec<String> {
    let log = Arc::new(Mutex::new(Vec::new()));
    let recorder: &'static Recorder = Box::leak(Box::new(Recorder {
        log: log.clone(),
        next: AtomicUsize::new(0),
    }));
    let null: &'static NullSink = &NullSink;
    let mut sink: Option<&'static dyn Sink<AnyCryptoPurpose>> = None;
    let mut vars: BTreeMap<String, Slot> = BTreeMap::new();

    for cmd in commands {
        let tokens: Vec<&str> = cmd.split_whitespace().collect();
        match tokens.as_slice() {
            ["sink", "recording"] => sink = Some(recorder),
            ["sink", "null"] => sink = Some(null),
            ["tracked", name, origin, hex] => {
                let value = Tracked::new(from_hex(hex), Origin::new(*origin), sink.expect("sink set"));
                vars.insert(name.to_string(), Slot::Tracked(value));
            }
            ["enforced", name, origin, hex] => {
                let value = Enforced::new(from_hex(hex), Origin::new(*origin), sink.expect("sink set"));
                vars.insert(name.to_string(), Slot::Enforced(value));
            }
            ["use", name, label] => {
                let p = purpose_from_label(label);
                match vars.get(*name).expect("variable") {
                    Slot::Tracked(t) => {
                        t.use_for(p);
                    }
                    Slot::Enforced(e) => e.with(p, |_| ()),
                }
            }
            ["raw", name] => match vars.get(*name).expect("variable") {
                Slot::Tracked(t) => {
                    t.raw();
                }
                Slot::Enforced(_) => panic!("raw is not available on enforced values"),
            },
            ["derive", name, new] => {
                let derived = match vars.get(*name).expect("variable") {
                    Slot::Tracked(t) => Slot::Tracked(t.derive(t.raw().clone())),
                    Slot::Enforced(_) => panic!("enforced derive needs a purpose label"),
                };
                vars.insert(new.to_string(), derived);
            }
            ["derive", name, new, label] => {
                let p = purpose_from_label(label);
                let derived = match vars.get(*name).expect("variable") {
                    Slot::Enforced(e) => Slot::Enforced(e.derive(p, |v| v.clone())),
                    Slot::Tracked(_) => panic!("tracked derive takes no purpose label"),
                };
                vars.insert(new.to_string(), derived);
            }
            ["clone", name, new] => {
                let copy = match vars.get(*name).expect("variable") {
                    Slot::Tracked(t) => Slot::Tracked(t.clone()),
                    Slot::Enforced(e) => Slot::Enforced(e.clone()),
                };
                vars.insert(new.to_string(), copy);
            }
            ["declassify", name, reason] => {
                let reason: &'static str = Box::leak(reason.to_string().into_boxed_str());
                let value = match vars.remove(*name).expect("variable") {
                    Slot::Tracked(t) => t.declassify(reason),
                    Slot::Enforced(e) => e.declassify(reason),
                };
                log.lock().unwrap().push(format!("value {}", to_hex(&value)));
            }
            other => panic!("unknown command {other:?}"),
        }
    }

    log.lock().unwrap().clone()
}

struct Scenario {
    name: String,
    commands: Vec<String>,
    expected: Vec<String>,
}

fn parse(text: &str) -> Vec<Scenario> {
    let mut out: Vec<Scenario> = Vec::new();
    let mut open = false;
    let mut in_expect = false;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix("scenario ") {
            out.push(Scenario {
                name: name.to_string(),
                commands: Vec::new(),
                expected: Vec::new(),
            });
            open = true;
            in_expect = false;
        } else if line == "expect" {
            in_expect = true;
        } else if line == "end" {
            open = false;
            in_expect = false;
        } else {
            assert!(open, "line outside scenario: {line}");
            let sc = out.last_mut().expect("open scenario");
            if in_expect {
                sc.expected.push(line.to_string());
            } else {
                sc.commands.push(line.to_string());
            }
        }
    }
    out
}

#[test]
fn scenarios_match_expected_output() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../interop/scenarios");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("scenarios directory")
        .map(|entry| entry.expect("directory entry").path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("scn"))
        .collect();
    files.sort();

    let mut total = 0;
    let mut failures = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).expect("scenario file");
        for sc in parse(&text) {
            total += 1;
            let actual = run(&sc.commands);
            if actual != sc.expected {
                failures.push(format!(
                    "{} :: {}\n--- expected\n{}\n--- actual\n{}",
                    file.display(),
                    sc.name,
                    sc.expected.join("\n"),
                    actual.join("\n")
                ));
            }
        }
    }
    assert!(total > 0, "no scenarios found in {}", dir.display());
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
