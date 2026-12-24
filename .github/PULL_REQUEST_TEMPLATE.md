## Summary
<!-- Describe what this PR changes and why. -->

## Related Issue
<!-- Closes #... -->

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Detection rule / heuristic update
- [ ] OS optimization / platform adapter
- [ ] Localization (`en` / `ru` / `es` / `zh-CN`)
- [ ] Documentation / CI

## Checklist
- [ ] Follows [ARCHITECTURE.md](ARCHITECTURE.md) (Local-First, Explainable Scoring, Privilege Separation)
- [ ] `cargo fmt --all -- --check` passes (if Rust code changed)
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes (if Rust code changed)
- [ ] `cargo test --workspace` passes (if Rust code changed)
- [ ] No live malware binaries committed (synthetic test fixtures only)
- [ ] Updated localized strings / docs where applicable
