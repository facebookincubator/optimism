# quilt-attribution-secrets

Zeroizing byte storage for secret material. It has no dependency on `quilt-attribution`, so it can be used on its own, and `quilt_attribution::Tracked` or `quilt_attribution::Enforced` can wrap it when recording is needed.

## Behavior

- Zeroized on drop.
- `Debug` prints only the length.
- Not `Clone`. Copies of key material should go through a recorded path, such as `Enforced::clone`.
- No `PartialEq`, `Deref`, `AsRef`, or `Display`.
- `as_slice` returns the bytes with no event. If you wrap a `SecretBytes` in `quilt-attribution`, reads of the wrapper are recorded; a `SecretBytes` used directly is not.
- `from_slice` copies and leaves the source slice intact. `from_slice_zeroizing` copies and then zeroizes the source.
- `new` takes ownership of a `Vec<u8>`. Earlier reallocations of that vector, made by the caller, are not zeroized.

Public keys do not belong here. Use `quilt_attribution_crypto::PublicKey`.
