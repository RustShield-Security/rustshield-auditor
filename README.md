# RustShield Auditor

Public showcase for RustShield Field Auditor.

RustShield Auditor is a passive, local-first field evidence tool for early assessment of industrial and robotic networks. It analyzes offline PCAP/PCAPNG captures and sanitized lab fixtures to produce reproducible evidence packs with observed assets, protocol activity, risk findings, limitations and candidate RustShield gateway policies.

This public repository is intentionally scoped. It demonstrates the auditor workflow without publishing private project definition notes, internal implementation memory, real customer captures, appliance secrets or field evidence.

## What It Does

- Reads offline PCAP/PCAPNG files.
- Profiles Modbus TCP traffic at a conservative protocol level.
- Profiles MAVLink traffic at a conservative protocol level.
- Generates Markdown and JSON evidence reports.
- Generates reproducible evidence packs with artifact hashes.
- Provides synthetic lab fixtures for public validation.
- Includes a listen-only capture command guarded by explicit operator confirmation.

## Safety Posture

Default mode is passive and offline.

The auditor does not protect traffic inline. It observes, classifies, preserves evidence and proposes candidate policies for RustShield gateways.

It does not claim certification, complete security coverage, MAVLink authentication, or physical process understanding from traffic alone.

## Quick Start

```bash
cargo test
cargo run -- validate-fixtures --out target/public-demo
```

The public demo generates sanitized Modbus TCP and MAVLink fixtures, analyzes them offline and writes evidence packs under `target/public-demo`.

To analyze your own offline capture:

```bash
cargo run -- analyze-pcap sample.pcap --out target/evidence-pack
```

Do not publish real PCAPs or evidence packs unless they have been reviewed and sanitized.

## Commands

```text
rustshield-auditor analyze-pcap <pcap-path> --out <output-dir>
rustshield-auditor validate-fixtures --out <output-dir>
rustshield-auditor capture-passive --interface <iface> --duration-seconds <n> --out <output-dir> --i-understand-passive-capture
```

`capture-passive` is documented for controlled local use only. It requires explicit confirmation and is not used by the public demo.

## Public Evidence

The repository includes public documentation under `docs/`. The canonical reproducible demo is:

```bash
scripts/run-public-demo.sh
```

Generated output is written to `target/public-demo` and is ignored by Git.

## Public Scope

Included:

- Rust CLI source code.
- Synthetic fixture generation.
- Offline report and evidence-pack generation.
- Public documentation, claims and limitations.
- Responsible-use and security policy.

Excluded:

- Internal definition documents.
- Implementation memory and phase notes.
- Real field captures.
- Customer or lab network identifiers.
- Private evidence archives.
- Operational secrets, environment files and appliance-specific local state.

## License

Licensed under either of:

- Apache License, Version 2.0
- MIT License

at your option.
