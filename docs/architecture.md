# Architecture

The crate provides an append-only, in-memory audit log for transport events. `AuditRegistry` owns its entries and exposes only an immutable slice, so callers cannot edit an entry through the public API.

## Record and chain

An `AuditRecord` carries a unique ID, timestamp, actor, action, subject, and payload. On append, the registry assigns a one-based sequence and records the previous entry's digest (or a fixed all-zero genesis digest for the first entry).

The digest is SHA-256 over a versioned domain marker, sequence, timestamp, previous digest, and all record fields. Variable-length fields are prefixed with their byte lengths to prevent ambiguous concatenation. The resulting lowercase hexadecimal digest is stored with the immutable entry.

## Verification

`verify()` starts from the genesis digest and checks each sequence, previous-hash link, required field, and recomputed digest in order. Any record, link, sequence, or hash modification breaks verification. The registry rejects blank IDs/actors/actions/subjects and duplicate record IDs during append; payload is allowed to be empty.

## Security and durability boundary

Hash chaining detects accidental edits and partial rewriting but does not authenticate authors or prevent a privileged operator from rewriting the entire chain. For durable audit evidence, persist entries using append-only storage and publish or sign chain heads using a separately controlled key/service. The timestamp is caller-supplied and is not independently trusted.

## Validation

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --all-targets
```
