`Enforced` has no unrecorded accessor:

```compile_fail
use quilt_attribution::{Enforced, NullSink, Origin, Purpose};

#[derive(Clone, Copy, Debug)]
enum P { A }
impl Purpose for P {
    fn kind(self) -> &'static str { "k" }
    fn label(self) -> &'static str { "a" }
}

let e: Enforced<u8, P> = Enforced::new(1, Origin::new("o"), &NullSink);
let _ = e.raw();
```

`Enforced` does not expose its value field:

```compile_fail
use quilt_attribution::{Enforced, NullSink, Origin, Purpose};

#[derive(Clone, Copy, Debug)]
enum P { A }
impl Purpose for P {
    fn kind(self) -> &'static str { "k" }
    fn label(self) -> &'static str { "a" }
}

let e: Enforced<u8, P> = Enforced::new(1, Origin::new("o"), &NullSink);
let _ = e.value;
```

A reference obtained from `Enforced::with` cannot escape the closure:

```compile_fail
use quilt_attribution::{Enforced, NullSink, Origin, Purpose};

#[derive(Clone, Copy, Debug)]
enum P { A }
impl Purpose for P {
    fn kind(self) -> &'static str { "k" }
    fn label(self) -> &'static str { "a" }
}

let e: Enforced<u8, P> = Enforced::new(1, Origin::new("o"), &NullSink);
let escaped: &u8 = e.with(P::A, |v| v);
let _ = escaped;
```
