use super::*;

fn token(prefix: &str) -> (Ed25519Public, String) {
    let root = Ed25519Private::new().unwrap();
    let delegate = Ed25519Private::new().unwrap();
    let d = super::delegate()
        .root_private_key(&root)
        .identity("example")
        .public_key(&delegate.to_public_key().unwrap())
        .timeout("2000")
        .hostname("example.test")
        .uri_handle_prefix(prefix)
        .call()
        .unwrap();
    let e = endorse(&delegate, &d, b"statement").unwrap();
    (root.to_public_key().unwrap(), e)
}

#[test]
fn path_boundaries_and_expiry_are_preserved() {
    let (root, e) = token("/api/item");
    for path in ["/api/item", "/api/item/child", "/api/item?x=1"] {
        verify()
            .root_public_key(&root)
            .endorsement_token(&e)
            .identity("example")
            .hostname("example.test")
            .uri_handle(path)
            .now(1999)
            .call()
            .unwrap();
    }
    for path in ["/api/items", "/api/item-other"] {
        assert!(
            verify()
                .root_public_key(&root)
                .endorsement_token(&e)
                .hostname("example.test")
                .uri_handle(path)
                .now(1999)
                .call()
                .is_err()
        );
    }
    assert!(
        verify()
            .root_public_key(&root)
            .endorsement_token(&e)
            .now(2000)
            .call()
            .is_err()
    );
}

#[test]
fn duplicate_timeouts_remain_conjunctive() {
    let root = Ed25519Private::new().unwrap();
    let leaf = Ed25519Private::new().unwrap();
    let ledger = Ledger::new(
        &["timeout:100", "timeout:200"],
        "example",
        &leaf.to_public_key().unwrap(),
    )
    .unwrap();
    let d = Delegation::sign(&ledger, &root).unwrap();
    let e = Endorsement::sign(&d, b"statement", &leaf).unwrap();
    let token = to_uri_friendly_endorsement(&e).unwrap();
    assert!(
        verify()
            .root_public_key(&root.to_public_key().unwrap())
            .endorsement_token(&token)
            .now(150)
            .call()
            .is_err()
    );
}
