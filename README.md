# ECO Transport Audit Registry

A small append-only Rust registry for tamper-evident transport operations records. Each entry is SHA-256 hashed with a canonical, length-prefixed encoding and the preceding entry's hash.

## Features

- Appends records with monotonically increasing sequence numbers.
- Links each entry to its predecessor; the first entry references a fixed genesis hash.
- Rejects blank required fields and duplicate record IDs.
- Exposes entries read-only and verifies sequence, links, and content hashes.
- Uses SHA-256 via the RustCrypto `sha2` crate.

The registry is an in-memory library, not a durable database or signature/identity system. Persist and independently anchor chain heads if records must remain tamper-evident against an operator who can rewrite the entire storage.

## Run

```powershell
cargo run
```

## Validate

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --all-targets
```

## Library example

Create an `AuditRecord`, append it, then check the chain:

```rust
let entry = registry.append(record)?;
assert!(registry.verify());
```

See [`docs/architecture.md`](docs/architecture.md) and the [project page](https://simoouahbighalinoa.github.io/eco-transport-audit-registry/).
