.PHONY: test fmt clippy example test-backend-features

test:
	cargo test --locked --manifest-path rust/Cargo.toml

fmt:
	cargo fmt --manifest-path rust/Cargo.toml -- --check

clippy:
	cargo clippy --locked --all-targets --manifest-path rust/Cargo.toml -- -D warnings

example:
	cargo run --locked --manifest-path rust/Cargo.toml --example roundtrip

test-backend-features:
	cargo test --locked --manifest-path rust/Cargo.toml --features ed25519-dalek/legacy_compatibility
