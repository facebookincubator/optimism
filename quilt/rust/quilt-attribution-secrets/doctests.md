`SecretBytes` is not `Clone`:

```compile_fail
use quilt_attribution_secrets::SecretBytes;

fn requires_clone<T: Clone>(_: &T) {}

let s = SecretBytes::from_slice(&[1, 2, 3]);
requires_clone(&s);
```

`SecretBytes` does not dereference to its bytes:

```compile_fail
use quilt_attribution_secrets::SecretBytes;

let s = SecretBytes::from_slice(&[1, 2, 3]);
let _: &[u8] = &*s;
```
