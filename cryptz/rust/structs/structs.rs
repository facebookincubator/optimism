// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use common::CryptoError;
use zeroize::Zeroizing;

pub const KEYSET_PROTOCOL_VERSION: u8 = 0x01;
pub const MULTI_KEYSET_PROTOCOL_VERSION: u8 = 0x01;
pub const MAX_KEYS: u32 = 1024;
pub const MAX_KEYSETS: u32 = 1024;

const LEN_SIZE: usize = 4;
const KEYSET_HEADER_SIZE: usize = 1 + 2 * LEN_SIZE;
const KEY_MIN_SIZE: usize = 3 * LEN_SIZE;
const MULTI_KEYSET_HEADER_SIZE: usize = 1 + LEN_SIZE;
const NAMED_KEYSET_MIN_SIZE: usize = 2 * LEN_SIZE;

pub struct Key {
    pub algorithm: String,
    pub key_bytes: Zeroizing<Vec<u8>>,
    pub prefix: Vec<u8>,
}

pub struct Keyset {
    pub keys: Vec<Key>,
    pub primary_index: u32,
}

pub struct NamedKeyset {
    pub name: Vec<u8>,
    pub keyset: Keyset,
}

pub struct MultiKeyset {
    pub keysets: Vec<NamedKeyset>,
}

impl Keyset {
    pub fn serialize(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let num_keys = u32::try_from(self.keys.len())
            .ok()
            .filter(|&n| n <= MAX_KEYS)
            .ok_or(CryptoError::InvalidInput(
                "keyset key count exceeds maximum",
            ))?;
        let size = self.keys.iter().fold(KEYSET_HEADER_SIZE, |size, key| {
            size + KEY_MIN_SIZE + key.key_bytes.len() + key.prefix.len() + key.algorithm.len()
        });

        let mut out = Zeroizing::new(Vec::with_capacity(size));
        out.push(KEYSET_PROTOCOL_VERSION);
        out.extend_from_slice(&self.primary_index.to_le_bytes());
        out.extend_from_slice(&num_keys.to_le_bytes());
        for key in &self.keys {
            write_field(&mut out, &key.key_bytes)?;
            write_field(&mut out, &key.prefix)?;
            write_field(&mut out, key.algorithm.as_bytes())?;
        }
        Ok(out)
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader(bytes);
        if reader.take(1)? != [KEYSET_PROTOCOL_VERSION] {
            return Err(CryptoError::InvalidInput("invalid protocol version"));
        }
        let primary_index = reader.read_u32()?;
        let num_keys = reader.read_u32()?;
        if num_keys > MAX_KEYS {
            return Err(CryptoError::InvalidInput(
                "keyset key count exceeds maximum",
            ));
        }
        if num_keys as usize * KEY_MIN_SIZE > reader.0.len() {
            return Err(CryptoError::InvalidInput(
                "keyset key count exceeds remaining buffer",
            ));
        }

        let mut keys = Vec::with_capacity(num_keys as usize);
        for _ in 0..num_keys {
            let key_bytes = Zeroizing::new(reader.read_field()?.to_vec());
            let prefix = reader.read_field()?.to_vec();
            let algorithm = String::from_utf8(reader.read_field()?.to_vec())
                .map_err(|_| CryptoError::InvalidInput("keyset algorithm is not UTF-8"))?;
            keys.push(Key {
                algorithm,
                key_bytes,
                prefix,
            });
        }
        Ok(Self {
            keys,
            primary_index,
        })
    }
}

impl MultiKeyset {
    pub fn serialize(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let num_keysets = u32::try_from(self.keysets.len())
            .ok()
            .filter(|&n| n <= MAX_KEYSETS)
            .ok_or(CryptoError::InvalidInput(
                "multi-keyset keyset count exceeds maximum",
            ))?;
        check_names(&self.keysets)?;
        let keysets = self
            .keysets
            .iter()
            .map(|named| named.keyset.serialize())
            .collect::<Result<Vec<_>, _>>()?;
        let size = self
            .keysets
            .iter()
            .zip(&keysets)
            .fold(MULTI_KEYSET_HEADER_SIZE, |size, (named, keyset)| {
                size + NAMED_KEYSET_MIN_SIZE + named.name.len() + keyset.len()
            });

        let mut out = Zeroizing::new(Vec::with_capacity(size));
        out.push(MULTI_KEYSET_PROTOCOL_VERSION);
        out.extend_from_slice(&num_keysets.to_le_bytes());
        for (named, keyset) in self.keysets.iter().zip(&keysets) {
            write_field(&mut out, &named.name)?;
            write_field(&mut out, keyset)?;
        }
        Ok(out)
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader(bytes);
        if reader.take(1)? != [MULTI_KEYSET_PROTOCOL_VERSION] {
            return Err(CryptoError::InvalidInput("invalid protocol version"));
        }
        let num_keysets = reader.read_u32()?;
        if num_keysets > MAX_KEYSETS {
            return Err(CryptoError::InvalidInput(
                "multi-keyset keyset count exceeds maximum",
            ));
        }
        if num_keysets as usize * NAMED_KEYSET_MIN_SIZE > reader.0.len() {
            return Err(CryptoError::InvalidInput(
                "multi-keyset keyset count exceeds remaining buffer",
            ));
        }

        let mut keysets = Vec::with_capacity(num_keysets as usize);
        for _ in 0..num_keysets {
            let name = reader.read_field()?.to_vec();
            let keyset = Keyset::deserialize(reader.read_field()?)?;
            keysets.push(NamedKeyset { name, keyset });
        }
        check_names(&keysets)?;
        Ok(Self { keysets })
    }
}

fn check_names(keysets: &[NamedKeyset]) -> Result<(), CryptoError> {
    for (i, named) in keysets.iter().enumerate() {
        if named.name.is_empty() {
            return Err(CryptoError::InvalidInput("keyset name is empty"));
        }
        if keysets[..i].iter().any(|other| other.name == named.name) {
            return Err(CryptoError::InvalidInput("duplicate keyset name"));
        }
    }
    Ok(())
}

fn write_field(out: &mut Vec<u8>, field: &[u8]) -> Result<(), CryptoError> {
    let len = u32::try_from(field.len())
        .map_err(|_| CryptoError::InvalidInput("keyset field is too long"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(field);
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], CryptoError> {
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(CryptoError::InvalidInput("truncated keyset"))?;
        self.0 = rest;
        Ok(head)
    }

    fn read_u32(&mut self) -> Result<u32, CryptoError> {
        let bytes = self.take(LEN_SIZE)?;
        Ok(u32::from_le_bytes(
            bytes.try_into().expect("took exactly LEN_SIZE bytes"),
        ))
    }

    fn read_field(&mut self) -> Result<&'a [u8], CryptoError> {
        let len = self.read_u32()?;
        self.take(len as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_HEX: &str = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
    const KEY_ENTRY_HEX: &str = concat!(
        "20000000",
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "04000000deadbeef",
        "0b0000006165732d3235362d67636d",
    );

    fn single_key_hex(primary: &str) -> String {
        format!("01{primary}01000000{KEY_ENTRY_HEX}")
    }

    fn deserialize_hex(hex: &str) -> Result<Keyset, CryptoError> {
        Keyset::deserialize(&hex::decode(hex).unwrap())
    }

    fn assert_test_key(key: &Key) {
        assert_eq!(key.algorithm, "aes-256-gcm");
        assert_eq!(hex::encode(&*key.key_bytes), KEY_HEX);
        assert_eq!(key.prefix, hex::decode("deadbeef").unwrap());
    }

    #[test]
    fn test_deserialize_single_key() {
        let keyset = deserialize_hex(&single_key_hex("00000000")).unwrap();
        assert_eq!(keyset.primary_index, 0);
        assert_eq!(keyset.keys.len(), 1);
        assert_test_key(&keyset.keys[0]);
    }

    #[test]
    fn test_deserialize_multiple_keys() {
        let keyset =
            deserialize_hex(&format!("010000000002000000{KEY_ENTRY_HEX}{KEY_ENTRY_HEX}")).unwrap();
        assert_eq!(keyset.primary_index, 0);
        assert_eq!(keyset.keys.len(), 2);
        keyset.keys.iter().for_each(assert_test_key);
    }

    #[test]
    fn test_deserialize_non_zero_primary_index() {
        let keyset = deserialize_hex(&single_key_hex("01000000")).unwrap();
        assert_eq!(keyset.primary_index, 1);
        assert_eq!(keyset.keys.len(), 1);
    }

    #[test]
    fn test_deserialize_zero_keys() {
        let keyset = deserialize_hex("010000000000000000").unwrap();
        assert_eq!(keyset.primary_index, 0);
        assert!(keyset.keys.is_empty());
    }

    #[test]
    fn test_serialize_matches_wire_format() {
        let hex = single_key_hex("01000000");
        let keyset = deserialize_hex(&hex).unwrap();
        assert_eq!(hex::encode(&*keyset.serialize().unwrap()), hex);
    }

    #[test]
    fn test_round_trip() {
        let keyset = Keyset {
            keys: (0..3u8)
                .map(|i| Key {
                    algorithm: alloc::format!("algo-{i}"),
                    key_bytes: Zeroizing::new(alloc::vec![i; 10 + usize::from(i)]),
                    prefix: alloc::vec![0xa0 + i; usize::from(i)],
                })
                .collect(),
            primary_index: 2,
        };
        let decoded = Keyset::deserialize(&keyset.serialize().unwrap()).unwrap();
        assert_eq!(decoded.primary_index, 2);
        for (a, b) in decoded.keys.iter().zip(&keyset.keys) {
            assert_eq!(a.algorithm, b.algorithm);
            assert_eq!(*a.key_bytes, *b.key_bytes);
            assert_eq!(a.prefix, b.prefix);
        }
    }

    #[test]
    fn test_deserialize_rejects_malformed_input() {
        for (name, hex) in [
            ("empty", ""),
            ("bad version", "020000000000000000"),
            ("truncated header", "0100"),
            ("huge key count", "0100000000ffffffff"),
            ("key count past buffer", "010000000064000000"),
            ("truncated key", &single_key_hex("00000000")[..60]),
            (
                "non-UTF-8 algorithm",
                "01000000000100000000000000000000000100000080",
            ),
        ] {
            assert!(deserialize_hex(hex).is_err(), "{name}");
        }
    }

    #[test]
    fn test_serialize_rejects_too_many_keys() {
        let keyset = Keyset {
            keys: (0..=MAX_KEYS)
                .map(|_| Key {
                    algorithm: String::new(),
                    key_bytes: Zeroizing::new(Vec::new()),
                    prefix: Vec::new(),
                })
                .collect(),
            primary_index: 0,
        };
        assert!(keyset.serialize().is_err());
    }

    fn named(name: &[u8], seed: u8) -> NamedKeyset {
        NamedKeyset {
            name: name.to_vec(),
            keyset: Keyset {
                keys: alloc::vec![Key {
                    algorithm: "algo".into(),
                    key_bytes: Zeroizing::new(alloc::vec![seed; 3]),
                    prefix: alloc::vec![seed],
                }],
                primary_index: 0,
            },
        }
    }

    #[test]
    fn test_multi_keyset_wire_format() {
        let multi = MultiKeyset {
            keysets: alloc::vec![named(b"a", 0x11)],
        };
        let expected = concat!(
            "01", "01000000", "01000000", "61", "1d000000", "01", "00000000", "01000000",
            "03000000", "111111", "01000000", "11", "04000000", "616c676f",
        );
        assert_eq!(hex::encode(&*multi.serialize().unwrap()), expected);
    }

    #[test]
    fn test_multi_keyset_round_trip() {
        let multi = MultiKeyset {
            keysets: alloc::vec![
                named(b"alice", 1),
                named(b"bob", 2),
                named(&[0xff, 0x00, 0x80], 3)
            ],
        };
        let decoded = MultiKeyset::deserialize(&multi.serialize().unwrap()).unwrap();
        assert_eq!(decoded.keysets.len(), 3);
        for (a, b) in decoded.keysets.iter().zip(&multi.keysets) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.keyset.primary_index, b.keyset.primary_index);
            assert_eq!(*a.keyset.keys[0].key_bytes, *b.keyset.keys[0].key_bytes);
            assert_eq!(a.keyset.keys[0].prefix, b.keyset.keys[0].prefix);
        }

        let empty = MultiKeyset {
            keysets: Vec::new(),
        };
        assert_eq!(hex::encode(&*empty.serialize().unwrap()), "0100000000");
        assert!(
            MultiKeyset::deserialize(&hex::decode("0100000000").unwrap())
                .unwrap()
                .keysets
                .is_empty()
        );
    }

    #[test]
    fn test_multi_keyset_rejects_bad_names() {
        for keysets in [
            alloc::vec![named(b"", 1)],
            alloc::vec![named(b"bob", 1), named(b"bob", 2)],
        ] {
            let multi = MultiKeyset { keysets };
            assert!(multi.serialize().is_err());
        }

        let one = MultiKeyset {
            keysets: alloc::vec![named(b"bob", 1)],
        }
        .serialize()
        .unwrap();
        let entry = &one[5..];
        let duplicated = [&[1u8, 2, 0, 0, 0][..], entry, entry].concat();
        assert!(MultiKeyset::deserialize(&duplicated).is_err());
    }

    #[test]
    fn test_multi_keyset_rejects_malformed_input() {
        let valid = MultiKeyset {
            keysets: alloc::vec![named(b"bob", 1)],
        }
        .serialize()
        .unwrap();
        for (name, bytes) in [
            ("empty", Vec::new()),
            ("bad version", [&[2u8][..], &valid[1..]].concat()),
            ("truncated", valid[..valid.len() - 1].to_vec()),
            ("huge count", hex::decode("01ffffffff").unwrap()),
            ("count past buffer", hex::decode("0164000000").unwrap()),
            (
                "name without keyset",
                hex::decode("01010000000100000080").unwrap(),
            ),
        ] {
            assert!(MultiKeyset::deserialize(&bytes).is_err(), "{name}");
        }
    }
}
