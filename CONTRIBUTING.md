# Contributing

Contributions are welcome when they preserve the safety posture of the project.

Preferred contributions:

- Parser hardening with tests.
- Synthetic fixtures.
- Report clarity improvements.
- Documentation of limitations.
- Reproducible public demo improvements.

Do not contribute real customer captures, private lab captures, secrets, appliance-local configuration or undisclosed vulnerability material.

Before opening a pull request:

```bash
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```
