# eco-legal-audit-registry

A file-backed, append-only legal audit log with SHA-256 hash chaining and full-chain verification.

## Features

- Appends typed events with opaque matter and actor references, timestamp, action, and a SHA-256 digest of associated evidence.
- Hashes a versioned domain separator, sequence, prior hash, and length-prefixed event fields.
- Writes a compact binary record format and verifies sequence continuity, previous-hash links, event validity, and record digests when reopening.
- Refuses to append to a file whose existing history is malformed or has been modified.
- Exposes immutable record views; there is no update/delete API. External file edits are detectable during verification.

Do not store client names, privileged text, or evidence contents in this log. Use opaque IDs and the digest of evidence stored in an appropriately protected system. This library does not establish identity, trusted timestamps, access controls, or non-repudiation; production deployments should provide those controls and protect/replicate the audit file. File appends require a single writer or external serialization.

## Run

```powershell
cargo run
```

The Rust API supports `AuditRegistry::append`, `append_file`, `open`, and `verify`. `append_file` adds one record to an existing verified binary log.

## Validate

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --all-targets
```

## Documentation

- [Architecture](docs/architecture.md)
- [Project site](https://simoouahbighalinoa.github.io/eco-legal-audit-registry/)