# quilt-attribution design

## Purpose

`quilt-attribution` records how labelled values are used. A value carries an origin label. Each operation on the value that the design covers produces an event, and the event goes to a pluggable sink. The sink decides what to do with it: log, count, or discard.

The framework supports audit and telemetry. Its guarantees cover recording: each section below states which accesses produce events and which do not. Where a guarantee depends on a convention or on safe Rust, this document says so.

## Layers

- **`quilt-attribution`** has no dependencies. It contains the labels, purposes, events, sink trait, and the two value wrappers.
- **`quilt-attribution-secrets`** contains `SecretBytes`, a zeroizing byte buffer. It does not depend on `quilt-attribution`. Callers wrap it with `quilt-attribution` when they want recording.
- **`quilt-attribution-crypto`** contains the algorithm purposes and `PublicKey`. It depends only on `quilt-attribution`. It performs no cryptography.

Public keys are stored as `PublicKey`, a plain byte type. Secret-specific behavior (zeroizing, redacted `Debug`, no `Clone`) applies only to `SecretBytes`.

## Concepts

- **Origin.** A name identifying where a value came from. Derived values carry the parent's origin.
- **Purpose.** A value of a caller-chosen type `P: Purpose`. A purpose has a `kind` (a family, such as `aead`) and a `label` (a specific reason, such as `aes256gcm-encrypt`). Purposes are data passed by the caller. The framework does not check that a purpose is appropriate for the operation.
- **Action.** One of `Use(P)`, `Copy`, `Derive`, or `Declassify(reason)`.
- **Event.** A borrowed record of one action: the origin, the value's handle, and the action.
- **Handle.** A `usize` returned by `Sink::bind` once per value created with `new`. Values derived from it share the handle. The sink uses the handle to group events without repeating the origin string.
- **Sink.** A trait with `bind` and `record`. `bind` runs once per value creation and defaults to returning `0`. `record` receives each event. `NullSink` discards events and is the explicit way to opt out.

## Two implementations

Both implementations take a `&'static dyn Sink<P>` at construction. Neither offers an unrecorded constructor.

### `Tracked<T, P>`: bypassable

- `use_for(p) -> &T` records `Use(p)` and returns a reference. The reference can be kept and read later with no further events.
- `raw() -> &T` returns the value and records nothing. This is the bypass.
- `derive(value)` records `Derive` and returns a new `Tracked` sharing the handle.
- `clone()` (when `T: Clone`) records `Copy`.
- `declassify(self, reason)` records `Declassify(reason)` and returns `T`.

Use `Tracked` where bypasses are acceptable and should be visible in review, such as code that is migrating to the recorded API.

### `Enforced<T, P>`: coverage

- The value field is private, and there is no unrecorded accessor.
- `with(p, f)` records `Use(p)`, then calls `f(&T)`. The closure's signature stops it from returning a borrow of `T`, so each read is one event at the point of access.
- `derive(p, f)` records `Use(p)`, then produces a new `Enforced<U, P>` from `f(&T)` that shares the handle.
- `clone()` (when `T: Clone`) records `Copy`.
- `declassify(self, reason)` records `Declassify(reason)` and returns `T`.

Use `Enforced` where every access to the value should appear in the log.

## What is recorded

| Operation | `Tracked` | `Enforced` |
|---|---|---|
| Read | `use_for` yes; `raw` no | `with` yes |
| Derive | `derive` records `Derive` | `derive` records `Use(p)` |
| Copy | `clone` records `Copy` | `clone` records `Copy` |
| Declassify | yes | yes |
| Construct | `new` calls `bind`, no event | `new` calls `bind`, no event |
| Drop | no | no |
| Metadata such as `len` on `SecretBytes` | no | no |

Dropping a value records no event. Metadata that does not expose contents, such as the length of a `SecretBytes`, is not recorded.

## Guarantees

For values wrapped in `Enforced`, in safe Rust:

- Every access to `T`'s own storage goes through `with`, `derive`, `clone`, or `declassify`. Each of these records an event before the access happens.
- A reference obtained inside `with` cannot outlive the call.
- The sink is required at construction. A value cannot be created without one.

For values wrapped in `Tracked`:

- `use_for`, `clone`, `derive`, and `declassify` record events.
- `raw` does not record. Code using it is outside the recording guarantee.

## Known limits

- **Pointers held in `T` are not tracked.** If `T` is or contains a shared reference, an `Rc`, an `Arc`, or other shared handle, a copy of that pointer can be returned from `with`. Reads through the copy produce no events. This is confirmed by a probe that read through a `&'static [u8]` and mutated through an `Rc<Cell<u8>>` without recording. The crate does not prevent this. Options that were considered and not adopted: a sealed `Owned` bound on `T`, and `#![forbid(unsafe_code)]`. Recording covers the value's own storage. Shared state reachable through `T` is outside the guarantee.
- **Purposes are asserted, not checked.** Any holder of a wrapped value can call `with` with any purpose. The log is accurate only to the extent that callers choose purposes honestly.
- **Unsafe code is not excluded.** The crate has no `unsafe`, but nothing stops code that uses `unsafe` from reading the value's storage. The guarantees above hold for safe code only.
- **`declassify` is not authorization.** `Declassify::because` is replaced by a plain reason string, which any code can supply. The reason is recorded for audit. It does not grant permission.
- **Sinks see events, not values.** A sink receives the origin, handle, and action. It never receives the value. A sink that stores the origin string may outlive the value it describes.
- **Derived values share one handle.** A sink that wants to distinguish a parent from its derivations must use the origin or its own bookkeeping.

## Non-goals

- Access control, or deciding whether a use is allowed.
- Preventing a value from being copied through means outside the wrapper (for example, reading it through `unsafe`, or reading pointers held in `T`).
- Information flow between sinks, or across process boundaries.
- Timing and side-channel behavior. The recording path does a sink call on each event but is not designed to be constant-time.
