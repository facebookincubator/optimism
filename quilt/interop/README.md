# quilt-attribution interop

Conformance scenarios shared by the Rust and C++ implementations of quilt-attribution. Each implementation runs every scenario and must produce exactly the expected event log. Passing both runners shows that the two implementations record the same events for the same operations.

## Running

- Rust: `cd quilt/rust && cargo test -p quilt-interop`
- C++: `cd quilt/cpp/quilt-attribution && make test`

## Scenario format

A `.scn` file holds one or more scenarios:

```
scenario <name>
<command lines>
expect
<expected output lines>
end
```

Blank lines are ignored. Output lines are compared exactly, in order.

Commands:

| Command | Effect |
|---|---|
| `sink recording` / `sink null` | Selects the sink for values created after it. `null` is `NullSink`. |
| `tracked <var> <origin> <hex>` | Creates a `Tracked` value holding the bytes. |
| `enforced <var> <origin> <hex>` | Creates an `Enforced` value. |
| `use <var> <label>` | Records a use with the purpose named by `label`. |
| `raw <var>` | Reads a `Tracked` value without recording. Not valid on `Enforced`. |
| `derive <var> <new>` | `Tracked` only. Records `derive` on the parent. |
| `derive <var> <new> <label>` | `Enforced` only. Records a use with `label`. |
| `clone <var> <new>` | Copies the value. Records `copy` on the source. |
| `declassify <var> <reason>` | Consumes the value. Records `declassify` and prints `value <hex>`. |

Output lines:

| Line | Meaning |
|---|---|
| `bind <origin> <handle>` | A value was created with this origin. Handles are numbered from 1 in creation order. |
| `event <handle> <origin> use <label>` | A use. |
| `event <handle> <origin> copy` | A copy. |
| `event <handle> <origin> derive` | A `Tracked` derivation. |
| `event <handle> <origin> declassify <reason>` | A declassification. |
| `value <hex>` | The bytes returned by a declassification. |

Labels are the crypto purpose labels, for example `aes256gcm-encrypt`, and must match exactly.

## Coverage

The scenarios exercise the `Tracked` and `Enforced` wrappers, the recording sink and the null sink, handle sharing across derivation, cloning, declassification, and all 17 crypto purpose labels.

Not covered: `SecretBytes` and `PublicKey`. `SecretBytes` is not `Clone` in Rust, and the harness uses `clone`, so it cannot hold secret values. Each crate's own tests cover them.
