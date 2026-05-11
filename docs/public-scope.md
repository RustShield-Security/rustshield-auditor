# Public Scope

This repository is a sanitized public showcase of RustShield Field Auditor.

## Included

- Passive offline PCAP/PCAPNG analysis.
- Modbus TCP profile for observed function codes, reads, writes and policy candidates.
- MAVLink profile for observed message families, critical commands, mode indicators and signing presence.
- Reproducible evidence-pack layout.
- Synthetic lab fixtures suitable for public CI and demos.

## Excluded

- Real customer or field PCAPs.
- Private implementation memory.
- Internal phase planning.
- Appliance-local secrets or environment files.
- Full TCP stream reassembly claims.
- MAVLink signing authentication claims.
- Physical process safety certification.
