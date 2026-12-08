# eco-legal-audit-registry

A tamper-evident audit registry that links records with cryptographic digest chains.

## Domain

This repository implements legal operations behavior around matters and filing records.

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

## Architecture

- Typed Rust domain model
- Explicit error types
- Deterministic selection or integrity logic
- Unit tests
- GitHub Actions CI
