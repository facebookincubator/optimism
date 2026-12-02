use notary::ed25519::Ed25519Private;
use notary::http_validator;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Experimental Notary v1 example — not for production");
    let root = Ed25519Private::new()?;
    // Never reuse this delegate key for another grant or signing purpose.
    let delegate = Ed25519Private::new()?;
    let root_public = root.to_public_key()?;
    let delegation = http_validator::delegate()
        .root_private_key(&root)
        .identity("example-subject")
        .public_key(&delegate.to_public_key()?)
        .timeout("2000")
        .hostname("example.test")
        .uri_handle_prefix("/api")
        .call()?;
    let token = http_validator::endorse(&delegate, &delegation, b"synthetic statement")?;
    let verified = http_validator::verify()
        .root_public_key(&root_public)
        .endorsement_token(&token)
        .identity("example-subject")
        .hostname("example.test")
        .uri_handle("/api/item")
        // Fixed time only for this synthetic expiry-boundary demonstration.
        .now(1999)
        .call()?;
    assert_eq!(verified.payload, b"synthetic statement");
    println!("Synthetic statement verified; authorization and replay policy are separate");
    Ok(())
}
