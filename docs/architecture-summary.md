# Architecture Summary

RustShield Auditor is a CLI-first Rust tool.

Core flow:

1. Read an offline capture or generate synthetic fixtures.
2. Extract conservative network-flow observations.
3. Apply protocol profiles for Modbus TCP and MAVLink.
4. Build an evidence model.
5. Render Markdown, JSON and manifest artifacts.

The auditor is not on the critical path of live control traffic. It prepares evidence and candidate policies for RustShield gateway projects.
