// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use std::io;
use std::io::Read;
use std::io::Write;

use criterion::BenchmarkId;
use criterion::Criterion;
use criterion::Throughput;
use criterion::criterion_group;
use criterion::criterion_main;
use framecrypt::BoxError;
use framecrypt::DekWrapper;
use framecrypt::FrameSize;
use framecrypt::Reader;
use framecrypt::StreamKey;
use framecrypt::StreamParams;
use framecrypt::WrappedDekKeyResolver;
use framecrypt::Writer;
use zeroize::Zeroizing;

const AAD: &[u8] = b"bench context";
const SIZES: [usize; 4] = [1 << 10, 1 << 16, 1 << 20, 1 << 24];

struct PlainDekWrapper;

impl DekWrapper for PlainDekWrapper {
    fn wrap_dek(&self, dek: &[u8]) -> Result<Vec<u8>, BoxError> {
        Ok(dek.to_vec())
    }

    fn unwrap_dek(&self, wrapped_dek: &[u8]) -> Result<Zeroizing<Vec<u8>>, BoxError> {
        Ok(Zeroizing::new(wrapped_dek.to_vec()))
    }
}

struct Config {
    name: &'static str,
    frame_size: FrameSize,
}

fn configs() -> [Config; 2] {
    [
        Config {
            name: "4KB",
            frame_size: FrameSize::MIN,
        },
        Config {
            name: "1MB",
            frame_size: FrameSize::MAX,
        },
    ]
}

fn framecrypt_key() -> StreamKey {
    StreamKey::try_new(&WrappedDekKeyResolver::new(PlainDekWrapper)).expect("creates key")
}

fn framecrypt_encrypt<W: Write>(
    key: &StreamKey,
    frame_size: FrameSize,
    out: W,
    plaintext: &[u8],
) -> (StreamParams, W) {
    let params = StreamParams::generate(frame_size).expect("random");
    let mut writer = Writer::try_new(out, key, params.clone(), AAD).expect("creates writer");
    writer.write_all(plaintext).expect("writes");
    (params, writer.finish().expect("finishes"))
}

fn bench_encrypt(c: &mut Criterion) {
    for config in configs() {
        let mut group = c.benchmark_group(format!("encrypt/{}", config.name));
        let key = framecrypt_key();
        for size in SIZES {
            let plaintext = vec![0x5au8; size];
            group.throughput(Throughput::Bytes(size as u64));
            group.bench_with_input(BenchmarkId::new("framecrypt", size), &plaintext, |b, pt| {
                b.iter(|| framecrypt_encrypt(&key, config.frame_size, io::sink(), pt))
            });
        }
        group.finish();
    }
}

fn bench_decrypt(c: &mut Criterion) {
    for config in configs() {
        let mut group = c.benchmark_group(format!("decrypt/{}", config.name));
        let key = framecrypt_key();
        for size in SIZES {
            let plaintext = vec![0x5au8; size];
            group.throughput(Throughput::Bytes(size as u64));

            let (params, ciphertext) =
                framecrypt_encrypt(&key, config.frame_size, Vec::new(), &plaintext);
            group.bench_function(BenchmarkId::new("framecrypt", size), |b| {
                b.iter(|| {
                    let mut reader = Reader::try_new(&ciphertext[..], &key, &params, AAD)
                        .expect("creates reader");
                    io::copy(&mut reader, &mut io::sink()).expect("decrypts")
                })
            });
        }
        group.finish();
    }
}

fn verify_roundtrips() {
    for config in configs() {
        let plaintext: Vec<u8> = (0..3 * (1 << 20) + 5).map(|i| i as u8).collect();

        let key = framecrypt_key();
        let (params, ciphertext) =
            framecrypt_encrypt(&key, config.frame_size, Vec::new(), &plaintext);
        let mut decrypted = Vec::new();
        Reader::try_new(&ciphertext[..], &key, &params, AAD)
            .expect("creates reader")
            .read_to_end(&mut decrypted)
            .expect("framecrypt decrypts");
        assert_eq!(decrypted, plaintext, "framecrypt {}", config.name);
    }
}

fn benches(c: &mut Criterion) {
    verify_roundtrips();
    bench_encrypt(c);
    bench_decrypt(c);
}

criterion_group! {
    name = framecrypt;
    config = Criterion::default()
        .sample_size(20)
        .warm_up_time(std::time::Duration::from_secs(1))
        .measurement_time(std::time::Duration::from_secs(3));
    targets = benches
}
criterion_main!(framecrypt);
