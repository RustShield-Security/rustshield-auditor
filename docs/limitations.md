# Limitations

- Offline parsing does not replace domain review by an authorized operator.
- Modbus register and coil semantics cannot be inferred safely from traffic alone.
- MAVLink mode classification is intentionally narrow.
- MAVLink signing presence is not proof of authenticated traffic in this MVP.
- PCAP analysis can miss behavior hidden by incomplete captures, packet loss, tunnels or unsupported link types.
- Listen-only capture requires local privileges and explicit operator authorization.
