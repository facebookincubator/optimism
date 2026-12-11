// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#![cfg_attr(not(test), no_std)]

use kem::Kem;
use ml_kem::B32;
use ml_kem::Decapsulate;
#[expect(deprecated, reason = "the 2432-byte X-Wing secret key embeds the expanded ML-KEM-768 key")]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::Key;
use ml_kem::KeyExport;
use ml_kem::Seed;
use ml_kem::ml_kem_768::Ciphertext;
use ml_kem::ml_kem_768::DecapsulationKey;
use ml_kem::ml_kem_768::EncapsulationKey;
#[expect(deprecated, reason = "the 2432-byte X-Wing secret key embeds the expanded ML-KEM-768 key")]
use ml_kem::ml_kem_768::ExpandedDecapsulationKey;
use sha3::Digest;
use sha3::Sha3_256;
use x25519_dalek::PublicKey;
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

pub const PUBLIC_KEY_SIZE: usize = 1216;
pub const PRIVATE_KEY_SIZE: usize = 2432;
pub const CIPHERTEXT_SIZE: usize = 1120;
pub const SHARED_SECRET_SIZE: usize = 32;
pub const KEY_PAIR_SEED_SIZE: usize = 96;
pub const ENCAPS_SEED_SIZE: usize = 64;

const ML_KEM_PK_SIZE: usize = 1184;
const ML_KEM_SK_SIZE: usize = 2400;
const ML_KEM_CT_SIZE: usize = 1088;
const ML_KEM_SEED_SIZE: usize = 64;
const ML_KEM_ENCAPS_SEED_SIZE: usize = 32;
const X25519_KEY_SIZE: usize = 32;
const LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

pub struct XWing;

impl Kem for XWing {
    fn generate_key_pair(&self, sk: &mut [u8], pk: &mut [u8]) -> bool {
        let mut seed = Zeroizing::new([0u8; KEY_PAIR_SEED_SIZE]);
        getrandom::fill(seed.as_mut()).is_ok() && generate_key_pair_from_seed(seed.as_ref(), sk, pk)
    }

    fn encapsulate(&self, pk: &[u8], ct: &mut [u8], ss: &mut [u8]) -> bool {
        let mut seed = Zeroizing::new([0u8; ENCAPS_SEED_SIZE]);
        getrandom::fill(seed.as_mut()).is_ok() && encapsulate_from_seed(pk, seed.as_ref(), ct, ss)
    }

    fn decapsulate(&self, sk: &[u8], ct: &[u8], ss: &mut [u8]) -> bool {
        if sk.len() != PRIVATE_KEY_SIZE
            || ct.len() != CIPHERTEXT_SIZE
            || ss.len() != SHARED_SECRET_SIZE
        {
            return false;
        }
        let (ml_sk, x_sk) = sk.split_at(ML_KEM_SK_SIZE);
        let (ml_ct, x_ct) = ct.split_at(ML_KEM_CT_SIZE);

        #[expect(deprecated, reason = "the 2432-byte X-Wing secret key embeds the expanded ML-KEM-768 key")]
        let Ok(ml_sk) = ExpandedDecapsulationKey::try_from(ml_sk) else {
            return false;
        };
        let Ok(ml_ct) = Ciphertext::try_from(ml_ct) else {
            return false;
        };
        #[expect(deprecated, reason = "the 2432-byte X-Wing secret key embeds the expanded ML-KEM-768 key")]
        let Ok(dk) = DecapsulationKey::from_expanded_bytes(&ml_sk) else {
            return false;
        };
        let ml_ss = dk.decapsulate(&ml_ct);

        let x_sk = StaticSecret::from(*key32(x_sk));
        let x_pk = PublicKey::from(&x_sk);
        let x_ss = x_sk.diffie_hellman(&PublicKey::from(*key32(x_ct)));

        combine(&ml_ss, x_ss.as_bytes(), x_ct, x_pk.as_bytes(), ss);
        true
    }
}

#[must_use]
pub fn generate_key_pair_from_seed(seed: &[u8], sk: &mut [u8], pk: &mut [u8]) -> bool {
    if seed.len() != KEY_PAIR_SEED_SIZE
        || sk.len() != PRIVATE_KEY_SIZE
        || pk.len() != PUBLIC_KEY_SIZE
    {
        return false;
    }
    let (ml_seed, x_seed) = seed.split_at(ML_KEM_SEED_SIZE);
    let Ok(ml_seed) = Seed::try_from(ml_seed) else {
        return false;
    };
    let dk = DecapsulationKey::from_seed(ml_seed);
    let ek = dk.encapsulation_key();

    let (ml_sk, x_sk) = sk.split_at_mut(ML_KEM_SK_SIZE);
    let (ml_pk, x_pk) = pk.split_at_mut(ML_KEM_PK_SIZE);
    #[expect(deprecated, reason = "the 2432-byte X-Wing secret key embeds the expanded ML-KEM-768 key")]
    ml_sk.copy_from_slice(&dk.to_expanded_bytes());
    ml_pk.copy_from_slice(&ek.to_bytes());
    x_sk.copy_from_slice(x_seed);
    x_pk.copy_from_slice(PublicKey::from(&StaticSecret::from(*key32(x_seed))).as_bytes());
    true
}

#[must_use]
pub fn encapsulate_from_seed(pk: &[u8], seed: &[u8], ct: &mut [u8], ss: &mut [u8]) -> bool {
    if pk.len() != PUBLIC_KEY_SIZE
        || seed.len() != ENCAPS_SEED_SIZE
        || ct.len() != CIPHERTEXT_SIZE
        || ss.len() != SHARED_SECRET_SIZE
    {
        return false;
    }
    let (m, x_eph) = seed.split_at(ML_KEM_ENCAPS_SEED_SIZE);
    let (ml_pk, x_pk) = pk.split_at(ML_KEM_PK_SIZE);
    let (ml_ct, x_ct) = ct.split_at_mut(ML_KEM_CT_SIZE);

    let (Ok(ml_pk), Ok(m)) = (Key::<EncapsulationKey>::try_from(ml_pk), B32::try_from(m)) else {
        return false;
    };
    let Ok(ek) = EncapsulationKey::new(&ml_pk) else {
        return false;
    };
    let (ml_ct_out, ml_ss) = ek.encapsulate_deterministic(&m);
    ml_ct.copy_from_slice(&ml_ct_out);

    let eph = StaticSecret::from(*key32(x_eph));
    x_ct.copy_from_slice(PublicKey::from(&eph).as_bytes());
    let x_ss = eph.diffie_hellman(&PublicKey::from(*key32(x_pk)));

    combine(&ml_ss, x_ss.as_bytes(), x_ct, x_pk, ss);
    true
}

fn combine(ml_ss: &[u8], x_ss: &[u8], x_ct: &[u8], x_pk: &[u8], out: &mut [u8]) {
    let digest = Sha3_256::new()
        .chain_update(ml_ss)
        .chain_update(x_ss)
        .chain_update(x_ct)
        .chain_update(x_pk)
        .chain_update(LABEL)
        .finalize();
    out.copy_from_slice(&digest);
}

fn key32(bytes: &[u8]) -> Zeroizing<[u8; X25519_KEY_SIZE]> {
    Zeroizing::new(
        bytes
            .try_into()
            .expect("callers split off exactly 32 bytes"),
    )
}

#[cfg(test)]
mod test_vectors;

#[cfg(test)]
mod tests {
    use super::*;
    use shake::Shake256;
    use shake::ExtendableOutput;
    use shake::Update;
    use shake::XofReader;

    fn key_pair() -> (Vec<u8>, Vec<u8>) {
        let mut sk = vec![0u8; PRIVATE_KEY_SIZE];
        let mut pk = vec![0u8; PUBLIC_KEY_SIZE];
        assert!(XWing.generate_key_pair(&mut sk, &mut pk));
        (sk, pk)
    }

    fn encapsulate(pk: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut ct = vec![0u8; CIPHERTEXT_SIZE];
        let mut ss = vec![0u8; SHARED_SECRET_SIZE];
        assert!(XWing.encapsulate(pk, &mut ct, &mut ss));
        (ct, ss)
    }

    fn decapsulate(sk: &[u8], ct: &[u8]) -> Vec<u8> {
        let mut ss = vec![0u8; SHARED_SECRET_SIZE];
        assert!(XWing.decapsulate(sk, ct, &mut ss));
        ss
    }

    fn seq(len: usize, step: usize) -> Vec<u8> {
        (0..len).map(|i| (i * step) as u8).collect()
    }

    #[test]
    fn test_round_trip() {
        let (sk, pk) = key_pair();
        let (ct, ss) = encapsulate(&pk);
        assert_eq!(decapsulate(&sk, &ct), ss);
    }

    #[test]
    fn test_encapsulations_differ() {
        let (_, pk) = key_pair();
        let (ct1, ss1) = encapsulate(&pk);
        let (ct2, ss2) = encapsulate(&pk);
        assert_ne!(ct1, ct2);
        assert_ne!(ss1, ss2);
    }

    #[test]
    fn test_wrong_private_key_gives_different_secret() {
        let (_, pk) = key_pair();
        let (other_sk, _) = key_pair();
        let (ct, ss) = encapsulate(&pk);
        assert_ne!(decapsulate(&other_sk, &ct), ss);
    }

    #[test]
    fn test_corrupted_ciphertext_gives_different_secret() {
        let (sk, pk) = key_pair();
        let (ct, ss) = encapsulate(&pk);
        for index in [0, ML_KEM_CT_SIZE - 1, ML_KEM_CT_SIZE, CIPHERTEXT_SIZE - 1] {
            let mut corrupted = ct.clone();
            corrupted[index] ^= 1;
            assert_ne!(decapsulate(&sk, &corrupted), ss, "flipped byte {index}");
        }
    }

    #[test]
    fn test_low_order_x25519_ciphertext_is_implicitly_rejected() {
        let (sk, pk) = key_pair();
        let (mut ct, ss) = encapsulate(&pk);
        ct[ML_KEM_CT_SIZE..].fill(0);
        assert_ne!(decapsulate(&sk, &ct), ss);
    }

    #[test]
    fn test_wrong_sizes_rejected() {
        let (sk, pk) = key_pair();
        let (ct, _) = encapsulate(&pk);
        let mut out = vec![0u8; SHARED_SECRET_SIZE];
        let mut short_out = vec![0u8; SHARED_SECRET_SIZE - 1];
        let mut ct_out = vec![0u8; CIPHERTEXT_SIZE];
        let mut short_ct_out = vec![0u8; CIPHERTEXT_SIZE - 1];
        let mut sk_out = vec![0u8; PRIVATE_KEY_SIZE];
        let mut pk_out = vec![0u8; PUBLIC_KEY_SIZE];

        assert!(!XWing.generate_key_pair(&mut sk_out[1..], &mut pk_out));
        assert!(!XWing.generate_key_pair(&mut sk_out, &mut pk_out[1..]));
        assert!(!XWing.encapsulate(&pk[1..], &mut ct_out, &mut out));
        assert!(!XWing.encapsulate(&pk, &mut short_ct_out, &mut out));
        assert!(!XWing.encapsulate(&pk, &mut ct_out, &mut short_out));
        assert!(!XWing.decapsulate(&sk[1..], &ct, &mut out));
        assert!(!XWing.decapsulate(&sk, &ct[1..], &mut out));
        assert!(!XWing.decapsulate(&sk, &ct, &mut short_out));
        assert!(!generate_key_pair_from_seed(
            &seq(KEY_PAIR_SEED_SIZE - 1, 1),
            &mut sk_out,
            &mut pk_out
        ));
        assert!(!encapsulate_from_seed(
            &pk,
            &seq(ENCAPS_SEED_SIZE + 1, 1),
            &mut ct_out,
            &mut out
        ));
    }

    #[test]
    fn test_seeded_functions_are_deterministic() {
        let seed = seq(KEY_PAIR_SEED_SIZE, 1);
        let eseed = seq(ENCAPS_SEED_SIZE, 7);
        let run = || {
            let mut sk = vec![0u8; PRIVATE_KEY_SIZE];
            let mut pk = vec![0u8; PUBLIC_KEY_SIZE];
            assert!(generate_key_pair_from_seed(&seed, &mut sk, &mut pk));
            let mut ct = vec![0u8; CIPHERTEXT_SIZE];
            let mut ss = vec![0u8; SHARED_SECRET_SIZE];
            assert!(encapsulate_from_seed(&pk, &eseed, &mut ct, &mut ss));
            (sk, pk, ct, ss)
        };
        let first = run();
        assert_eq!(first, run());
        let (sk, _, ct, ss) = first;
        assert_eq!(decapsulate(&sk, &ct), ss);
    }

    #[test]
    fn test_ietf_vectors() {
        for (i, tv) in test_vectors::TEST_VECTORS.iter().enumerate() {
            let mut seed = [0u8; KEY_PAIR_SEED_SIZE];
            let mut shake = Shake256::default();
            shake.update(&hex::decode(tv.seed).unwrap());
            shake.finalize_xof().read(&mut seed);

            let mut sk = vec![0u8; PRIVATE_KEY_SIZE];
            let mut pk = vec![0u8; PUBLIC_KEY_SIZE];
            assert!(generate_key_pair_from_seed(&seed, &mut sk, &mut pk));
            assert_eq!(hex::encode(&pk), tv.pk, "vector {i} pk");

            let mut ct = vec![0u8; CIPHERTEXT_SIZE];
            let mut ss = vec![0u8; SHARED_SECRET_SIZE];
            assert!(encapsulate_from_seed(
                &pk,
                &hex::decode(tv.eseed).unwrap(),
                &mut ct,
                &mut ss
            ));
            assert_eq!(hex::encode(&ct), tv.ct, "vector {i} ct");
            assert_eq!(hex::encode(&ss), tv.ss, "vector {i} ss");
            assert_eq!(
                hex::encode(decapsulate(&sk, &ct)),
                tv.ss,
                "vector {i} decap"
            );
        }
    }
}
