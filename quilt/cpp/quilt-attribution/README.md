# quilt-attribution (C++)

A C++17 implementation of the Rust `quilt-attribution`, `quilt-attribution-secrets`, and `quilt-attribution-crypto` crates. It has no dependencies outside the standard library. Behavior is checked against the Rust implementation with the shared scenarios in `../../interop/`.

## Layout

- `include/quilt_attribution/core.hpp`: `Origin`, `Event`, `Sink`, `NullSink`, `Tracked`, `Enforced`.
- `include/quilt_attribution/secrets.hpp`: `SecretBytes`.
- `include/quilt_attribution/crypto.hpp`: crypto purpose enums, `std::variant` unions, and `purpose_from_label`.
- `tests/secrets_test.cpp`: unit tests for `SecretBytes`.
- `tests/interop.cpp`: runs the shared scenarios.

## Build and test

```
make test
```

Requires a C++17 compiler (tested with g++ 11). There is no CMake file.

## Differences from the Rust crates

These are places where the C++ port does not give the same guarantee as the Rust version.

- **`Enforced::with` cannot stop a reference escaping.** The Rust signature stops the closure from returning a borrow of the value. C++ has no equivalent, so a closure can return a reference into the value. Treat `with` as recording, not as a barrier.
- **Pointers held in `T` are not tracked.** The same limit as the Rust crate applies.
- **Sinks are passed as raw pointers.** The sink must outlive every value that refers to it. Rust enforces this with `'static`.
- **Purposes are not a trait.** Any copyable type can be a purpose. The `kind`, `algorithm`, `operation`, and `label` functions are overloaded free functions in `quilt_attribution::crypto`.
- **Copy events are recorded after the copy.** Rust records before cloning. The order only differs if the copy throws.
- **Moved-from values are not inert.** Moved-from `Tracked` and `Enforced` objects can still be used in C++ without a compile error. Don't use them.
- **`SecretBytes` zeroes only its current size.** The vector's spare capacity is not zeroed, because C++ does not allow reading it. The Rust `zeroize` crate does clear capacity.
- **`SecretBytes::from_slice` and `from_slice_zeroizing` take a pointer and a size.** Rust takes a slice.
