use crate::delegation::{Delegation, Endorsement, Ledger};
use crate::ed25519::{Ed25519Private, Ed25519Public, Key};
use crate::{http_validator, uri_friendly};

fn key(byte: u8) -> Ed25519Private {
    Ed25519Private::try_from(Key {
        key: vec![byte; 32],
        prefix: vec![],
        algorithm: "ed25519-private".into(),
    })
    .unwrap()
}

fn grant(
    root: &Ed25519Private,
    delegate: &Ed25519Private,
    identity: &str,
    restrictions: &[&str],
) -> Delegation {
    let ledger = Ledger::new(restrictions, identity, &delegate.to_public_key().unwrap()).unwrap();
    Delegation::sign(&ledger, root).unwrap()
}

#[test]
fn signatures_tokens_and_original_json_bytes_roundtrip() {
    let root = key(1);
    let delegate = key(2);
    let d = grant(&root, &delegate, "example", &["scope:read", "scope:read"]);
    let e = Endorsement::sign(&d, b"statement\0\xff", &delegate).unwrap();
    let wire = uri_friendly::to_uri_friendly_endorsement(&e).unwrap();
    let parsed = uri_friendly::from_uri_friendly_endorsement(&wire).unwrap();
    let claims = parsed.verify(&root.to_public_key().unwrap()).unwrap();
    assert_eq!(claims.identity, "example");
    assert_eq!(claims.restrictions, ["scope:read", "scope:read"]);
    assert_eq!(claims.payload, b"statement\0\xff");
    let json = e.serialize_to_json().unwrap();
    let json_e = Endorsement::deserialize_from_json(&json).unwrap();
    assert_eq!(json_e.delegation.ledger, d.ledger);
    assert_eq!(
        uri_friendly::to_uri_friendly_endorsement(&json_e).unwrap(),
        wire
    );
    let mut pretty = d.clone();
    pretty.ledger = format!(" \n{}\n", d.ledger);
    pretty.signature = root.sign(pretty.ledger.as_bytes()).unwrap();
    pretty.verify(&root.to_public_key().unwrap()).unwrap();
    pretty.ledger = d.ledger;
    assert!(pretty.verify(&root.to_public_key().unwrap()).is_err());
}

#[test]
fn mutations_and_wrong_roots_fail() {
    let root = key(1);
    let delegate = key(2);
    let e = Endorsement::sign(
        &grant(&root, &delegate, "example", &[]),
        b"payload",
        &delegate,
    )
    .unwrap();
    for case in 0..4 {
        let mut altered = e.clone();
        match case {
            0 => altered.payload[0] ^= 1,
            1 => altered.signature[0] ^= 1,
            2 => altered.delegation.signature[0] ^= 1,
            _ => altered.delegation.ledger.push(' '),
        }
        assert!(altered.verify(&root.to_public_key().unwrap()).is_err());
    }
    assert!(e.verify(&key(9).to_public_key().unwrap()).is_err());
}

#[test]
fn fresh_delegate_keys_keep_grants_separate() {
    let root = key(1);
    let delegate_a = key(2);
    let delegate_b = key(3);
    let a = grant(&root, &delegate_a, "alice", &["timeout:101"]);
    let b = grant(&root, &delegate_b, "bob", &["timeout:201"]);
    let mut e = Endorsement::sign(&a, b"statement", &delegate_a).unwrap();
    e.delegation = b;
    assert!(e.verify(&root.to_public_key().unwrap()).is_err());
}

#[test]
fn same_key_grant_rebinding_is_an_explicit_v1_limitation() {
    let root = key(1);
    let delegate = key(2);
    let a = grant(
        &root,
        &delegate,
        "alice",
        &["timeout:101", "hostname:a.test"],
    );
    let b = grant(&root, &delegate, "bob", &["timeout:201", "hostname:b.test"]);
    let mut e = Endorsement::sign(&a, b"same statement", &delegate).unwrap();
    let original = uri_friendly::to_uri_friendly_endorsement(&e).unwrap();
    let public = root.to_public_key().unwrap();
    assert!(
        http_validator::verify()
            .root_public_key(&public)
            .endorsement_token(&original)
            .hostname("a.test")
            .now(150)
            .call()
            .is_err()
    );
    let leaf_signature = e.signature.clone();
    e.delegation = b;
    let token = uri_friendly::to_uri_friendly_endorsement(&e).unwrap();
    let result = http_validator::verify()
        .root_public_key(&public)
        .endorsement_token(&token)
        .identity("bob")
        .hostname("b.test")
        .now(150)
        .call()
        .unwrap();
    assert_eq!(result.identity, "bob");
    assert_eq!(e.signature, leaf_signature);
    assert!(
        http_validator::verify()
            .root_public_key(&public)
            .endorsement_token(&token)
            .hostname("b.test")
            .now(201)
            .call()
            .is_err()
    );
}

#[test]
fn ordinary_signature_checks_are_not_anti_replay() {
    let root = key(1);
    let delegate = key(2);
    let e = Endorsement::sign(
        &grant(&root, &delegate, "example", &[]),
        b"statement",
        &delegate,
    )
    .unwrap();
    for _ in 0..2 {
        e.verify(&root.to_public_key().unwrap()).unwrap();
    }
}

#[test]
fn expected_context_does_not_require_missing_restrictions() {
    let root = key(1);
    let delegate = key(2);
    let e = Endorsement::sign(
        &grant(&root, &delegate, "example", &[]),
        b"statement",
        &delegate,
    )
    .unwrap();
    let token = uri_friendly::to_uri_friendly_endorsement(&e).unwrap();
    http_validator::verify()
        .root_public_key(&root.to_public_key().unwrap())
        .endorsement_token(&token)
        .identity("example")
        .hostname("example.test")
        .uri_handle("/api")
        .now(99999)
        .call()
        .unwrap();
}

#[test]
fn weak_root_and_nested_delegate_points_are_rejected() {
    let root = key(1);
    let weak: Ed25519Public = serde_json::from_value(serde_json::json!({
        "key": "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "prefix": "", "algorithm": "ed25519-public"
    })).unwrap();
    let mut forged = vec![0; 64];
    forged[0] = 1;
    assert!(!weak.verify(b"any statement", &forged).unwrap());
    let ledger = Ledger::new(&[], "example", &weak).unwrap();
    let d = Delegation::sign(&ledger, &root).unwrap();
    let e = Endorsement {
        delegation: d,
        payload: b"arbitrary".to_vec(),
        signature: forged,
    };
    assert!(e.verify(&root.to_public_key().unwrap()).is_err());
}

#[test]
fn nested_serde_cannot_bypass_operation_algorithm_validation() {
    let public = key(1).to_public_key().unwrap();
    let mut value = serde_json::to_value(public).unwrap();
    value["algorithm"] = "not-ed25519".into();
    let parsed: Ed25519Public = serde_json::from_value(value).unwrap();
    assert!(parsed.verify(b"message", &[0; 64]).is_err());
}

#[test]
fn signature_scalar_must_be_canonical_for_root_and_leaf() {
    let root = key(1);
    let delegate = key(2);
    let e = Endorsement::sign(
        &grant(&root, &delegate, "example", &[]),
        b"payload",
        &delegate,
    )
    .unwrap();
    let order: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    for root_signature in [true, false] {
        let mut altered = e.clone();
        let signature = if root_signature {
            &mut altered.delegation.signature
        } else {
            &mut altered.signature
        };
        let mut carry = 0u16;
        for (s, l) in signature[32..].iter_mut().zip(order) {
            let sum = u16::from(*s) + u16::from(l) + carry;
            *s = sum as u8;
            carry = sum >> 8;
        }
        assert!(altered.verify(&root.to_public_key().unwrap()).is_err());
    }
}

#[test]
fn oversized_and_malformed_inputs_fail_without_large_decodes() {
    assert!(uri_friendly::from_uri_friendly_endorsement(&".".repeat(16385)).is_err());
    assert!(uri_friendly::from_uri_friendly_delegation(&".".repeat(16385)).is_err());
    assert!(Endorsement::deserialize_from_json(&" ".repeat(65537)).is_err());
    assert!(Ed25519Public::deserialize_from_json(&" ".repeat(65537)).is_err());
    for token in [
        "endorsement.v2.a.b.c.d",
        "endorsement.v1.AB.AA.AA.AA",
        "endorsement.v1.a.b.c.d.e",
    ] {
        assert!(uri_friendly::from_uri_friendly_endorsement(token).is_err());
    }
}

#[test]
fn independent_v1_vectors_keep_the_same_wire_and_claims() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../fixtures/v1-vectors.json")).unwrap();
    for vector in vectors.as_array().unwrap() {
        let public: Ed25519Public =
            serde_json::from_value(vector["root_key_json"].clone()).unwrap();
        let token = vector["token"].as_str().unwrap();
        let e = uri_friendly::from_uri_friendly_endorsement(token).unwrap();
        let claims = e.verify(&public).unwrap();
        assert_eq!(claims.identity, vector["identity"].as_str().unwrap());
        assert_eq!(
            serde_json::to_value(&claims.restrictions).unwrap(),
            vector["restrictions"]
        );
        assert_eq!(
            uri_friendly::to_uri_friendly_endorsement(&e).unwrap(),
            token
        );
        let json = e.serialize_to_json().unwrap();
        Endorsement::deserialize_from_json(&json)
            .unwrap()
            .verify(&public)
            .unwrap();
    }
}
