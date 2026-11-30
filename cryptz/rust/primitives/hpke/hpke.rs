// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#![cfg_attr(not(test), no_std)]

use aead::Aead;
use aes128gcm::Aes128Gcm;
use aes256gcm::Aes256Gcm;
use hkdf::Hkdf;
use hkdf::HkdfExtract;
use kem::Kem;
use sha2::Sha256;
use xwing::XWing;
use zeroize::Zeroizing;

pub const TAG_SIZE: usize = 16;
pub const XWING_PUBLIC_KEY_SIZE: usize = xwing::PUBLIC_KEY_SIZE;
pub const XWING_PRIVATE_KEY_SIZE: usize = xwing::PRIVATE_KEY_SIZE;
pub const XWING_ENCAPSULATED_SIZE: usize = xwing::CIPHERTEXT_SIZE;

const HASH_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const MAX_KEY_SIZE: usize = 32;
const SUITE_ID_SIZE: usize = 10;
const HPKE_V1: &[u8] = b"HPKE-v1";
const KDF_HKDF_SHA256: u16 = 0x0001;
const KEM_XWING: u16 = 0x647a;

pub trait Hpke: Send + Sync {
    #[must_use]
    fn single_shot_seal_base(
        &self,
        receiver_public_key: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        encapsulated: &mut [u8],
        ciphertext: &mut [u8],
    ) -> bool;

    #[must_use]
    fn single_shot_open_base(
        &self,
        encapsulated: &[u8],
        receiver_private_key: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AeadAlgorithm {
    Aes128Gcm,
    Aes256Gcm,
}

impl AeadAlgorithm {
    fn id(self) -> u16 {
        match self {
            Self::Aes128Gcm => 0x0001,
            Self::Aes256Gcm => 0x0002,
        }
    }

    fn key_size(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm => 32,
        }
    }

    fn seal(
        self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> bool {
        let (ct, tag) = ciphertext.split_at_mut(plaintext.len());
        match self {
            Self::Aes128Gcm => {
                Aes128Gcm::new(key).is_ok_and(|c| c.encrypt(nonce, aad, plaintext, ct, tag))
            }
            Self::Aes256Gcm => {
                Aes256Gcm::new(key).is_ok_and(|c| c.encrypt(nonce, aad, plaintext, ct, tag))
            }
        }
    }

    fn open(
        self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> bool {
        let (ct, tag) = ciphertext.split_at(ciphertext.len() - TAG_SIZE);
        let opened = match self {
            Self::Aes128Gcm => {
                Aes128Gcm::new(key).is_ok_and(|c| c.decrypt(nonce, aad, ct, tag, plaintext))
            }
            Self::Aes256Gcm => {
                Aes256Gcm::new(key).is_ok_and(|c| c.decrypt(nonce, aad, ct, tag, plaintext))
            }
        };
        if !opened {
            plaintext.fill(0);
        }
        opened
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Suite {
    kem_id: u16,
    aead: AeadAlgorithm,
}

impl Suite {
    fn id(self) -> [u8; SUITE_ID_SIZE] {
        let mut id = [0u8; SUITE_ID_SIZE];
        id[..4].copy_from_slice(b"HPKE");
        id[4..6].copy_from_slice(&self.kem_id.to_be_bytes());
        id[6..8].copy_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        id[8..].copy_from_slice(&self.aead.id().to_be_bytes());
        id
    }
}

struct Context {
    key: Zeroizing<[u8; MAX_KEY_SIZE]>,
    key_size: usize,
    base_nonce: Zeroizing<[u8; NONCE_SIZE]>,
}

impl Context {
    fn key(&self) -> &[u8] {
        &self.key[..self.key_size]
    }
}

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Hkdf<Sha256> {
    let mut extract = HkdfExtract::<Sha256>::new(Some(salt));
    for part in [HPKE_V1, suite_id, label, ikm] {
        extract.input_ikm(part);
    }
    extract.finalize().1
}

fn labeled_expand(
    prk: &Hkdf<Sha256>,
    suite_id: &[u8],
    label: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> bool {
    let Ok(len) = u16::try_from(okm.len()) else {
        return false;
    };
    prk.expand_multi_info(&[&len.to_be_bytes(), HPKE_V1, suite_id, label, info], okm)
        .is_ok()
}

fn labeled_extract_bytes(suite_id: &[u8], label: &[u8], ikm: &[u8]) -> [u8; HASH_SIZE] {
    let mut extract = HkdfExtract::<Sha256>::new(None);
    for part in [HPKE_V1, suite_id, label, ikm] {
        extract.input_ikm(part);
    }
    extract.finalize().0.into()
}

fn key_schedule(suite: Suite, shared_secret: &[u8], info: &[u8]) -> Option<Context> {
    let suite_id = suite.id();
    let mut key_schedule_context = [0u8; 1 + 2 * HASH_SIZE];
    key_schedule_context[1..1 + HASH_SIZE].copy_from_slice(&labeled_extract_bytes(
        &suite_id,
        b"psk_id_hash",
        b"",
    ));
    key_schedule_context[1 + HASH_SIZE..].copy_from_slice(&labeled_extract_bytes(
        &suite_id,
        b"info_hash",
        info,
    ));

    let secret = labeled_extract(&suite_id, shared_secret, b"secret", b"");
    let mut context = Context {
        key: Zeroizing::new([0u8; MAX_KEY_SIZE]),
        key_size: suite.aead.key_size(),
        base_nonce: Zeroizing::new([0u8; NONCE_SIZE]),
    };
    let key_size = context.key_size;
    let ok = labeled_expand(
        &secret,
        &suite_id,
        b"key",
        &key_schedule_context,
        &mut context.key[..key_size],
    ) && labeled_expand(
        &secret,
        &suite_id,
        b"base_nonce",
        &key_schedule_context,
        context.base_nonce.as_mut(),
    );
    ok.then_some(context)
}

fn seal_with_shared_secret(
    suite: Suite,
    shared_secret: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> bool {
    if ciphertext.len() != plaintext.len() + TAG_SIZE {
        return false;
    }
    key_schedule(suite, shared_secret, info).is_some_and(|context| {
        suite.aead.seal(
            context.key(),
            context.base_nonce.as_ref(),
            aad,
            plaintext,
            ciphertext,
        )
    })
}

fn open_with_shared_secret(
    suite: Suite,
    shared_secret: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    plaintext: &mut [u8],
) -> bool {
    if ciphertext.len() < TAG_SIZE || plaintext.len() != ciphertext.len() - TAG_SIZE {
        plaintext.fill(0);
        return false;
    }
    let opened = key_schedule(suite, shared_secret, info).is_some_and(|context| {
        suite.aead.open(
            context.key(),
            context.base_nonce.as_ref(),
            aad,
            ciphertext,
            plaintext,
        )
    });
    if !opened {
        plaintext.fill(0);
    }
    opened
}

pub struct XWingHpke {
    suite: Suite,
}

impl XWingHpke {
    pub fn sha256_aes128gcm() -> Self {
        Self {
            suite: Suite {
                kem_id: KEM_XWING,
                aead: AeadAlgorithm::Aes128Gcm,
            },
        }
    }

    pub fn sha256_aes256gcm() -> Self {
        Self {
            suite: Suite {
                kem_id: KEM_XWING,
                aead: AeadAlgorithm::Aes256Gcm,
            },
        }
    }
}

impl Hpke for XWingHpke {
    fn single_shot_seal_base(
        &self,
        receiver_public_key: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        encapsulated: &mut [u8],
        ciphertext: &mut [u8],
    ) -> bool {
        if receiver_public_key.len() != XWING_PUBLIC_KEY_SIZE
            || encapsulated.len() != XWING_ENCAPSULATED_SIZE
            || ciphertext.len() != plaintext.len() + TAG_SIZE
        {
            return false;
        }
        let mut shared_secret = Zeroizing::new([0u8; HASH_SIZE]);
        XWing.encapsulate(receiver_public_key, encapsulated, shared_secret.as_mut())
            && seal_with_shared_secret(
                self.suite,
                shared_secret.as_ref(),
                info,
                aad,
                plaintext,
                ciphertext,
            )
    }

    fn single_shot_open_base(
        &self,
        encapsulated: &[u8],
        receiver_private_key: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        plaintext: &mut [u8],
    ) -> bool {
        if encapsulated.len() != XWING_ENCAPSULATED_SIZE
            || receiver_private_key.len() != XWING_PRIVATE_KEY_SIZE
        {
            plaintext.fill(0);
            return false;
        }
        let mut shared_secret = Zeroizing::new([0u8; HASH_SIZE]);
        if !XWing.decapsulate(receiver_private_key, encapsulated, shared_secret.as_mut()) {
            plaintext.fill(0);
            return false;
        }
        open_with_shared_secret(
            self.suite,
            shared_secret.as_ref(),
            info,
            aad,
            ciphertext,
            plaintext,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x25519_dalek::PublicKey;
    use x25519_dalek::StaticSecret;

    fn key_pair() -> (Vec<u8>, Vec<u8>) {
        let mut sk = vec![0u8; XWING_PRIVATE_KEY_SIZE];
        let mut pk = vec![0u8; XWING_PUBLIC_KEY_SIZE];
        assert!(XWing.generate_key_pair(&mut sk, &mut pk));
        (sk, pk)
    }

    fn seal(
        hpke: &XWingHpke,
        pk: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let mut enc = vec![0u8; XWING_ENCAPSULATED_SIZE];
        let mut ct = vec![0u8; plaintext.len() + TAG_SIZE];
        assert!(hpke.single_shot_seal_base(pk, info, aad, plaintext, &mut enc, &mut ct));
        (enc, ct)
    }

    fn open(
        hpke: &XWingHpke,
        enc: &[u8],
        sk: &[u8],
        info: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Option<Vec<u8>> {
        let mut pt = vec![0xaa; ct.len().saturating_sub(TAG_SIZE)];
        let opened = hpke.single_shot_open_base(enc, sk, info, aad, ct, &mut pt);
        if !opened {
            assert!(
                pt.iter().all(|&b| b == 0),
                "plaintext must be zeroed on failure"
            );
        }
        opened.then_some(pt)
    }

    fn suites() -> [XWingHpke; 2] {
        [XWingHpke::sha256_aes128gcm(), XWingHpke::sha256_aes256gcm()]
    }

    #[test]
    fn test_suite_ids() {
        assert_eq!(
            hex::encode(XWingHpke::sha256_aes128gcm().suite.id()),
            "48504b45647a00010001"
        );
        assert_eq!(
            hex::encode(XWingHpke::sha256_aes256gcm().suite.id()),
            "48504b45647a00010002"
        );
    }

    #[test]
    fn test_round_trip() {
        let (sk, pk) = key_pair();
        for hpke in suites() {
            for len in [0, 1, 15, 16, 17, 1000, 100_000] {
                let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let (enc, ct) = seal(&hpke, &pk, b"info", b"aad", &pt);
                assert_eq!(open(&hpke, &enc, &sk, b"info", b"aad", &ct), Some(pt));
            }
        }
    }

    #[test]
    fn test_seals_differ() {
        let (_, pk) = key_pair();
        for hpke in suites() {
            let first = seal(&hpke, &pk, b"", b"", b"msg");
            let second = seal(&hpke, &pk, b"", b"", b"msg");
            assert_ne!(first.0, second.0);
            assert_ne!(first.1, second.1);
        }
    }

    #[test]
    fn test_tampering_fails() {
        let (sk, pk) = key_pair();
        let (other_sk, _) = key_pair();
        for hpke in suites() {
            let (enc, ct) = seal(&hpke, &pk, b"info", b"aad", b"hello world");
            for index in [0, ct.len() - 1] {
                let mut bad = ct.clone();
                bad[index] ^= 1;
                assert_eq!(open(&hpke, &enc, &sk, b"info", b"aad", &bad), None);
            }
            for index in [0, enc.len() - 1] {
                let mut bad = enc.clone();
                bad[index] ^= 1;
                assert_eq!(open(&hpke, &bad, &sk, b"info", b"aad", &ct), None);
            }
            assert_eq!(open(&hpke, &enc, &other_sk, b"info", b"aad", &ct), None);
            assert_eq!(open(&hpke, &enc, &sk, b"other", b"aad", &ct), None);
            assert_eq!(open(&hpke, &enc, &sk, b"info", b"other", &ct), None);
        }
    }

    #[test]
    fn test_suites_are_separated() {
        let (sk, pk) = key_pair();
        let [aes128, aes256] = suites();
        let (enc, ct) = seal(&aes128, &pk, b"", b"", b"msg");
        assert_eq!(open(&aes256, &enc, &sk, b"", b"", &ct), None);
        let (enc, ct) = seal(&aes256, &pk, b"", b"", b"msg");
        assert_eq!(open(&aes128, &enc, &sk, b"", b"", &ct), None);
    }

    #[test]
    fn test_wrong_sizes_rejected() {
        let (sk, pk) = key_pair();
        let hpke = XWingHpke::sha256_aes256gcm();
        let (enc, ct) = seal(&hpke, &pk, b"", b"", b"msg");
        let mut enc_out = vec![0u8; XWING_ENCAPSULATED_SIZE];
        let mut ct_out = vec![0u8; 3 + TAG_SIZE];
        let mut pt_out = vec![0u8; 3];

        assert!(!hpke.single_shot_seal_base(&pk[1..], b"", b"", b"msg", &mut enc_out, &mut ct_out));
        assert!(!hpke.single_shot_seal_base(&pk, b"", b"", b"msg", &mut enc_out[1..], &mut ct_out));
        assert!(!hpke.single_shot_seal_base(&pk, b"", b"", b"msg", &mut enc_out, &mut ct_out[1..]));
        assert!(!hpke.single_shot_open_base(&enc[1..], &sk, b"", b"", &ct, &mut pt_out));
        assert!(!hpke.single_shot_open_base(&enc, &sk[1..], b"", b"", &ct, &mut pt_out));
        assert!(!hpke.single_shot_open_base(&enc, &sk, b"", b"", &ct[1..], &mut pt_out));
        assert!(!hpke.single_shot_open_base(&enc, &sk, b"", b"", &ct[..TAG_SIZE - 1], &mut []));
    }

    #[test]
    fn test_rfc9180_a1_key_schedule() {
        let sk_r = hex::decode("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8")
            .unwrap();
        let pk_r = hex::decode("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d")
            .unwrap();
        let enc = hex::decode("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
            .unwrap();
        let info = hex::decode("4f6465206f6e2061204772656369616e2055726e").unwrap();
        let aad = hex::decode("436f756e742d30").unwrap();
        let pt = hex::decode("4265617574792069732074727574682c20747275746820626561757479").unwrap();
        let ct = hex::decode(
            "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
        )
        .unwrap();

        let secret = StaticSecret::from(<[u8; 32]>::try_from(sk_r.as_slice()).unwrap());
        let enc_key = PublicKey::from(<[u8; 32]>::try_from(enc.as_slice()).unwrap());
        assert_eq!(
            PublicKey::from(&secret).as_bytes().as_slice(),
            pk_r.as_slice()
        );
        let dh = secret.diffie_hellman(&enc_key);

        let kem_suite_id = b"KEM\x00\x20";
        let eae_prk = labeled_extract(kem_suite_id, b"", b"eae_prk", dh.as_bytes());
        let kem_context = [enc.as_slice(), pk_r.as_slice()].concat();
        let mut shared_secret = [0u8; HASH_SIZE];
        assert!(labeled_expand(
            &eae_prk,
            kem_suite_id,
            b"shared_secret",
            &kem_context,
            &mut shared_secret
        ));
        assert_eq!(
            hex::encode(shared_secret),
            "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc"
        );

        let suite = Suite {
            kem_id: 0x0020,
            aead: AeadAlgorithm::Aes128Gcm,
        };
        let mut opened = vec![0u8; pt.len()];
        assert!(open_with_shared_secret(
            suite,
            &shared_secret,
            &info,
            &aad,
            &ct,
            &mut opened
        ));
        assert_eq!(opened, pt);

        let mut sealed = vec![0u8; ct.len()];
        assert!(seal_with_shared_secret(
            suite,
            &shared_secret,
            &info,
            &aad,
            &pt,
            &mut sealed
        ));
        assert_eq!(sealed, ct);
    }
}
