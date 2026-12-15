# Rust branch strategy

## Branch roles

- `main` remains the production Go implementation and its release path.
- `experiment/rust-isolated` is the isolated development line for the Rust implementation.
- `experiment/rust-core` is retained as a historical backup during the isolation transition.

## Scope of the Rust branch

Keep Rust implementation changes, Rust-specific CI, build and test tooling, Rust audits, and Rust migration/parity documentation here. Do not change Go implementation files, Go tests, or Go CI as part of routine Rust development.

Shared contracts may be documented here when needed to explain Rust parity, but any change to the normative cross-language contract must be reviewed and agreed separately before changing the Go implementation.

## Validation

Run the Rust workflow on this branch for Rust changes. Keep `main` unchanged; do not merge this branch into `main` until a separate migration/release decision is made.
