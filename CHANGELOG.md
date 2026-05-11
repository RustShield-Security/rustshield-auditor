# Changelog

## 0.1.0-lab-preview

Prepared documentation for a controlled lab technical preview.

Scope:

- passive offline PCAP/PCAPNG analysis for Modbus TCP and MAVLink traffic;
- Modbus TCP MBAP/PDU parsing, write detection and policy candidate generation;
- MAVLink v1/v2 framing, critical command observation and signing presence reporting;
- reproducible evidence-pack generation with SHA-256 artifact hashes;
- synthetic public lab fixture validation with expected-risk comparison;
- listen-only local capture command guarded by explicit operator confirmation;
- explicit public scope, claims, limitations and responsible-use documentation.

Checks and public evidence:

- Rust checks: `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test`;
- supply-chain checks: `cargo audit`, `cargo deny check`;
- public lab demo: `scripts/run-public-demo.sh`;
- public limitations: `docs/limitations.md`;
- allowed and not-allowed claims: `docs/claims.md`.

Not claimed:

- inline traffic protection;
- certification or formal assurance approval;
- complete OT or UAV protocol coverage;
- MAVLink signing cryptographic validation;
- physical process semantics without operator-provided context;
- production or operational deployment readiness.

## 0.1.0

- Initial public showcase.
- Passive offline PCAP/PCAPNG analysis.
- Modbus TCP and MAVLink MVP profiles.
- Reproducible evidence-pack generation.
- Synthetic public lab fixture validation.
- Explicit public scope, claims, limitations and responsible-use documentation.
