# Axis Lab

Axis Lab hosts independently runnable cryptography experiments. **Not for
production.** Each experiment documents its construction, assumptions, known
limitations, dependencies, tests, and support status. APIs and wire formats are
experimental. Passing tests is not a security audit or an adoption decision.

- [Notary](notary/): Ed25519 delegation and endorsement primitives with a v1
  wire-format experiment. Status: experimental, unaudited.

Follow the repository contribution guide. Use only public tooling and synthetic
inputs; keep service adapters, operational keys, production traffic and private
build systems out. Each experiment needs a named maintainer confirmed in review
before merge. The Axis Lab directory owner must also be confirmed; repository
owners do not implicitly maintain every experiment. Archive or remove an
experiment that loses its maintainer.

Experiments use the root MIT OR Apache-2.0 licenses. Production-oriented sibling
libraries must not depend on Axis Lab. Adoption and supported interfaces require
a separate review and maintenance decision.
