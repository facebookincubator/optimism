// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use anyhow::bail;
use structs::Key;
use structs::Keyset;
use zeroize::Zeroizing;

use crate::plugin;
use crate::plugin::Dek;

pub const PREFIX_SIZE: usize = 4;

const WRAP_CONTEXT: &[u8] = b"spindlecrypt dek";

pub fn generate(algorithm: &str) -> Result<(Keyset, Keyset)> {
    let pair = plugin::generate(algorithm)?;
    let mut prefix = vec![0u8; PREFIX_SIZE];
    getrandom::fill(&mut prefix)
        .map_err(|err| anyhow!("random number generation failed: {err}"))?;
    let keyset = |key_bytes| Keyset {
        keys: vec![Key {
            algorithm: algorithm.to_owned(),
            key_bytes,
            prefix: prefix.clone(),
        }],
        primary_index: 0,
    };
    Ok((
        keyset(pair.private_key),
        keyset(Zeroizing::new(pair.public_key)),
    ))
}

pub fn read_keyset(bytes: &[u8]) -> Result<Keyset> {
    Ok(Keyset::deserialize(bytes)?)
}

fn primary(keyset: &Keyset) -> Result<&Key> {
    usize::try_from(keyset.primary_index)
        .ok()
        .and_then(|index| keyset.keys.get(index))
        .context("keyset has no primary key")
}

pub fn wrap(public: &Keyset, dek: &Dek) -> Result<Vec<u8>> {
    let key = primary(public)?;
    let wrapped = plugin::key_wrap(&key.algorithm)?.wrap(&key.key_bytes, WRAP_CONTEXT, dek)?;
    Ok([key.prefix.as_slice(), &wrapped].concat())
}

pub fn unwrap(private: &Keyset, wrapped_deks: &[Vec<u8>]) -> Result<Dek> {
    let plugins = private
        .keys
        .iter()
        .map(|key| plugin::key_wrap(&key.algorithm))
        .collect::<Result<Vec<_>>>()?;

    let mut last_err = None;
    for wrapped in wrapped_deks {
        for (key, plugin) in private.keys.iter().zip(&plugins) {
            let Some(payload) = wrapped.strip_prefix(key.prefix.as_slice()) else {
                continue;
            };
            match plugin.unwrap(&key.key_bytes, WRAP_CONTEXT, payload) {
                Ok(dek) => return Ok(dek),
                Err(err) => last_err = Some(err),
            }
        }
    }
    match last_err {
        Some(err) => Err(err.context("no key in the keyset could unwrap a wrapped DEK")),
        None => bail!("the file has no wrapped DEK for any key in the keyset"),
    }
}

pub fn sign<'a>(private: &'a Keyset, msg: &[u8]) -> Result<(&'a [u8], Vec<u8>)> {
    let key = primary(private)?;
    let sig = plugin::signer(&key.algorithm)?.sign(&key.key_bytes, msg)?;
    Ok((&key.prefix, sig))
}

pub fn verify(public: &Keyset, key_prefix: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let plugins = public
        .keys
        .iter()
        .map(|key| plugin::signer(&key.algorithm))
        .collect::<Result<Vec<_>>>()?;

    let mut last_err = None;
    for (key, plugin) in public.keys.iter().zip(plugins) {
        if key.prefix != key_prefix {
            continue;
        }
        match plugin.verify(&key.key_bytes, msg, sig) {
            Ok(()) => return Ok(()),
            Err(err) => last_err = Some(err),
        }
    }
    match last_err {
        Some(err) => Err(err),
        None => bail!("the signature was made by a key that is not in the keyset"),
    }
}

pub fn serialize(keyset: &Keyset) -> Result<Zeroizing<Vec<u8>>> {
    Ok(keyset.serialize()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin::DEFAULT_ALGORITHM;
    use crate::plugin::SIGNING_ALGORITHM;
    use crate::plugin::generate_dek;

    fn keys() -> (Keyset, Keyset) {
        generate(DEFAULT_ALGORITHM).unwrap()
    }

    fn reparse(keyset: &Keyset) -> Keyset {
        read_keyset(&serialize(keyset).unwrap()).unwrap()
    }

    #[test]
    fn test_generated_keysets() {
        let (private, public) = keys();
        for keyset in [&private, &public] {
            assert_eq!(keyset.primary_index, 0);
            assert_eq!(keyset.keys.len(), 1);
            assert_eq!(keyset.keys[0].algorithm, DEFAULT_ALGORITHM);
            assert_eq!(keyset.keys[0].prefix.len(), PREFIX_SIZE);
        }
        assert_eq!(private.keys[0].prefix, public.keys[0].prefix);
        assert_ne!(*private.keys[0].key_bytes, *public.keys[0].key_bytes);
    }

    #[test]
    fn test_round_trip_through_serialized_keysets() {
        let (private, public) = keys();
        let (private, public) = (reparse(&private), reparse(&public));
        let dek = generate_dek().unwrap();
        let wrapped = wrap(&public, &dek).unwrap();
        assert_eq!(&wrapped[..PREFIX_SIZE], public.keys[0].prefix.as_slice());
        assert_eq!(
            *unwrap(&private, std::slice::from_ref(&wrapped)).unwrap(),
            *dek
        );
    }

    #[test]
    fn test_unwrap_tries_every_matching_key() {
        let (mut private, public) = keys();
        let (other_private, _) = keys();
        let mut decoy = other_private.keys.into_iter().next().unwrap();
        decoy.prefix = public.keys[0].prefix.clone();
        private.keys.insert(0, decoy);
        private.primary_index = 1;

        let dek = generate_dek().unwrap();
        let wrapped = wrap(&public, &dek).unwrap();
        assert_eq!(
            *unwrap(&private, std::slice::from_ref(&wrapped)).unwrap(),
            *dek
        );
    }

    #[test]
    fn test_unwrap_failures() {
        let (private, public) = keys();
        let (other_private, _) = keys();
        let dek = generate_dek().unwrap();
        let wrapped = wrap(&public, &dek).unwrap();

        let mut bad_prefix = wrapped.clone();
        bad_prefix[0] ^= 1;
        assert!(unwrap(&private, &[bad_prefix]).is_err());

        let mut wrong_key = other_private;
        wrong_key.keys[0].prefix = public.keys[0].prefix.clone();
        assert!(unwrap(&wrong_key, std::slice::from_ref(&wrapped)).is_err());

        assert!(unwrap(&public, std::slice::from_ref(&wrapped)).is_err());
    }

    #[test]
    fn test_unknown_algorithm_and_missing_primary() {
        let (mut private, mut public) = keys();
        let dek = generate_dek().unwrap();

        public.primary_index = 1;
        assert!(wrap(&public, &dek).is_err());

        public.primary_index = 0;
        let wrapped = wrap(&public, &dek).unwrap();
        public.keys[0].algorithm = "unknown".to_owned();
        assert!(wrap(&public, &dek).is_err());
        private.keys[0].algorithm = "unknown".to_owned();
        assert!(unwrap(&private, std::slice::from_ref(&wrapped)).is_err());
    }

    #[test]
    fn test_unwrap_finds_own_entry_among_many() {
        let (alice_private, alice_public) = keys();
        let (bob_private, bob_public) = keys();
        let (carol_private, _) = keys();
        let dek = generate_dek().unwrap();
        let wrapped = vec![
            wrap(&alice_public, &dek).unwrap(),
            wrap(&bob_public, &dek).unwrap(),
        ];
        for private in [&alice_private, &bob_private] {
            assert_eq!(*unwrap(private, &wrapped).unwrap(), *dek);
        }
        assert!(unwrap(&carol_private, &wrapped).is_err());
        assert!(unwrap(&alice_private, &[]).is_err());
    }

    #[test]
    fn test_sign_and_verify_with_keysets() {
        let (private, public) = generate(SIGNING_ALGORITHM).unwrap();
        let (_, other_public) = generate(SIGNING_ALGORITHM).unwrap();
        let (private, public) = (reparse(&private), reparse(&public));

        let (prefix, sig) = sign(&private, b"msg").unwrap();
        assert_eq!(prefix, public.keys[0].prefix.as_slice());
        verify(&public, prefix, b"msg", &sig).unwrap();
        assert!(verify(&public, prefix, b"msh", &sig).is_err());
        assert!(verify(&public, &[0; 4], b"msg", &sig).is_err());

        let mut impostor = other_public;
        impostor.keys[0].prefix = prefix.to_vec();
        assert!(verify(&impostor, prefix, b"msg", &sig).is_err());
    }

    #[test]
    fn test_keyset_kinds_are_not_interchangeable() {
        let (wrap_private, wrap_public) = generate(DEFAULT_ALGORITHM).unwrap();
        let (sign_private, sign_public) = generate(SIGNING_ALGORITHM).unwrap();
        assert!(sign(&wrap_private, b"msg").is_err());
        assert!(verify(&wrap_public, &wrap_public.keys[0].prefix, b"msg", &[0; 64]).is_err());
        assert!(wrap(&sign_public, &generate_dek().unwrap()).is_err());
        assert!(unwrap(&sign_private, &[vec![0; 8]]).is_err());
    }
}
