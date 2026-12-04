# quilt-attribution

A low-cost information-flow framework. It labels values with an origin, records how they are used through a pluggable `Sink`, and tracks copies and derivations. It is a recording layer, not an access-control boundary.

The design, guarantees, and known limits are in [DESIGN.md](DESIGN.md).

## Pieces

- `Purpose`: a typed vocabulary of reasons for use.
- `Sink<P>`: receives borrowed `Event`s. Implement it for a logger, a metrics counter, or a test recorder. `NullSink` discards everything.
- `Origin`: the label carried by a value.

## Two implementations

| | `Tracked` | `Enforced` |
|---|---|---|
| Read a value | `use_for(p)` returns `&T` and records | `with(p, f)` passes `&T` to a closure and records |
| Unrecorded read | `raw()` | none |
| Copy | `Clone` records | `Clone` records |
| Derive | `derive(value)` records | `derive(p, f)` records as a use |
| Declassify | `declassify(self, reason)` records | `declassify(self, reason)` records |
| Reference escapes a read | yes, the `&T` outlives the event | no, the closure cannot return a borrow of `T` |

`Tracked` is for logging where bypass is acceptable and visible in review. `Enforced` is for code where every access must go through the sink: the value field is private, there is no unrecorded accessor, and a read produces exactly one event at the point of access.

Both require a sink at construction. Use `&NullSink` to disable recording explicitly.

## Costs

Each value stores one `&'static dyn Sink<P>` and one `usize` handle. `Sink::bind` runs once in `new` and returns the handle. Derived values reuse the handle without calling `bind` again. `record` performs no lookup. The event borrows its origin, so the core never allocates on the recording path.

## Crate boundaries

`quilt-attribution` depends on nothing. `quilt-attribution-secrets` and `quilt-attribution-crypto` depend on it and do not depend on each other.
