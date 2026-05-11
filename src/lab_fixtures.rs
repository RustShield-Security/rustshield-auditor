use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::capture;
use crate::evidence_pack;

pub fn validate_lab_fixtures(output_root: &Path) -> Result<LabValidationSummary, LabFixtureError> {
    let fixtures_dir = output_root.join("fixtures");
    let evidence_dir = output_root.join("evidence-packs");
    fs::create_dir_all(&fixtures_dir).map_err(|err| LabFixtureError::Write {
        path: fixtures_dir.clone(),
        source: err,
    })?;
    fs::create_dir_all(&evidence_dir).map_err(|err| LabFixtureError::Write {
        path: evidence_dir.clone(),
        source: err,
    })?;

    let mut cases = Vec::new();
    for fixture in lab_fixtures() {
        let fixture_path = fixtures_dir.join(fixture.file_name);
        fs::write(&fixture_path, fixture.bytes).map_err(|err| LabFixtureError::Write {
            path: fixture_path.clone(),
            source: err,
        })?;

        let report = capture::analyze_offline_pcap(&fixture_path).map_err(|err| {
            LabFixtureError::Analysis {
                fixture: fixture.id.to_owned(),
                source: err,
            }
        })?;
        let observed_risks = report
            .risk_findings
            .iter()
            .map(|risk| risk.risk_id.clone())
            .collect::<Vec<_>>();
        let missing_risks = fixture
            .expected_risks
            .iter()
            .filter(|expected| !observed_risks.iter().any(|risk| risk == *expected))
            .map(|risk| (*risk).to_owned())
            .collect::<Vec<_>>();
        let passed = missing_risks.is_empty();

        let case_output_dir = evidence_dir.join(fixture.id);
        let command_line = vec![
            "rustshield-auditor".to_owned(),
            "analyze-pcap".to_owned(),
            fixture_path.display().to_string(),
            "--out".to_owned(),
            case_output_dir.display().to_string(),
        ];
        let pack = evidence_pack::render_evidence_pack(&report, &fixture_path, command_line)
            .map_err(|err| LabFixtureError::EvidencePack {
                fixture: fixture.id.to_owned(),
                source: err,
            })?;
        evidence_pack::write_evidence_pack(&case_output_dir, &pack).map_err(|err| {
            LabFixtureError::EvidencePack {
                fixture: fixture.id.to_owned(),
                source: err,
            }
        })?;

        cases.push(LabValidationCase {
            id: fixture.id.to_owned(),
            description: fixture.description.to_owned(),
            fixture_path,
            evidence_dir: case_output_dir,
            expected_risks: fixture
                .expected_risks
                .iter()
                .map(|risk| (*risk).to_owned())
                .collect(),
            observed_risks,
            missing_risks,
            passed,
        });
    }

    let summary = LabValidationSummary { cases };
    if !summary.passed() {
        return Err(LabFixtureError::ValidationFailed(summary));
    }

    write_summary(output_root, &summary)?;
    Ok(summary)
}

fn write_summary(
    output_root: &Path,
    summary: &LabValidationSummary,
) -> Result<(), LabFixtureError> {
    let markdown_path = output_root.join("validation-summary.md");
    fs::write(&markdown_path, summary.render_markdown()).map_err(|err| LabFixtureError::Write {
        path: markdown_path,
        source: err,
    })?;
    let json_path = output_root.join("validation-summary.json");
    fs::write(&json_path, summary.render_json()).map_err(|err| LabFixtureError::Write {
        path: json_path,
        source: err,
    })?;
    Ok(())
}

fn lab_fixtures() -> Vec<LabFixture> {
    vec![
        LabFixture {
            id: "modbus-read-write-invalid",
            file_name: "modbus-read-write-invalid.pcap",
            description: "Synthetic Modbus TCP fixture with read, write and malformed Modbus-like payload.",
            bytes: pcap_with_packets(&[
                ethernet_ipv4_tcp_packet_with_payload(
                    40000,
                    502,
                    &modbus_read_holding_registers(0x1000),
                ),
                ethernet_ipv4_tcp_packet_with_payload(
                    40000,
                    502,
                    &modbus_write_single_coil(0x1001),
                ),
                ethernet_ipv4_tcp_packet_with_payload(40000, 502, &[0, 1, 0, 0, 0, 6, 1]),
            ]),
            expected_risks: &[
                "RISK-MODBUS-WRITE-001",
                "RISK-MODBUS-DIRECT-PLC-001",
                "RISK-OT-INVENTORY-GAP-001",
            ],
        },
        LabFixture {
            id: "mavlink-heartbeat-arm-signed-invalid",
            file_name: "mavlink-heartbeat-arm-signed-invalid.pcap",
            description: "Synthetic MAVLink UDP fixture with signed HEARTBEAT, unsigned arming COMMAND_LONG and malformed MAVLink-like payload.",
            bytes: pcap_with_packets(&[
                ethernet_ipv4_udp_packet_with_payload(
                    14550,
                    14551,
                    &mavlink_v2_frame(0, 1, 1, &mavlink_heartbeat_payload(3, 2, 3), true),
                ),
                ethernet_ipv4_udp_packet_with_payload(
                    14550,
                    14551,
                    &mavlink_v2_frame(
                        76,
                        255,
                        190,
                        &mavlink_command_long_payload(400, 1.0, 21196.0),
                        false,
                    ),
                ),
                ethernet_ipv4_udp_packet_with_payload(14550, 14551, &[0xFD, 33, 0]),
            ]),
            expected_risks: &["RISK-MAVLINK-UNSIGNED-001", "RISK-MAVLINK-ARMING-001"],
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabValidationSummary {
    pub cases: Vec<LabValidationCase>,
}

impl LabValidationSummary {
    pub fn passed(&self) -> bool {
        self.cases.iter().all(|case| case.passed)
    }

    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# Lab Fixture Validation\n\n");
        out.push_str(&format!(
            "- Overall status: {}\n",
            if self.passed() { "PASS" } else { "FAIL" }
        ));
        out.push_str("- Mode: offline-pcap\n");
        out.push_str("- Live capture: disabled\n");
        out.push_str("- Active protocol traffic: not generated\n\n");

        for case in &self.cases {
            out.push_str("## ");
            out.push_str(&case.id);
            out.push_str("\n\n");
            out.push_str(&format!(
                "- Status: {}\n",
                if case.passed { "PASS" } else { "FAIL" }
            ));
            out.push_str(&format!("- Description: {}\n", case.description));
            out.push_str(&format!("- Fixture: `{}`\n", case.fixture_path.display()));
            out.push_str(&format!(
                "- Evidence pack: `{}`\n",
                case.evidence_dir.display()
            ));
            out.push_str(&format!(
                "- Expected risks: {}\n",
                case.expected_risks.join(", ")
            ));
            out.push_str(&format!(
                "- Observed risks: {}\n",
                if case.observed_risks.is_empty() {
                    "None".to_owned()
                } else {
                    case.observed_risks.join(", ")
                }
            ));
            if !case.missing_risks.is_empty() {
                out.push_str(&format!(
                    "- Missing risks: {}\n",
                    case.missing_risks.join(", ")
                ));
            }
            out.push('\n');
        }
        out
    }

    pub fn render_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"passed\": {},\n", self.passed()));
        out.push_str("  \"cases\": [\n");
        for (index, case) in self.cases.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"id\": \"{}\",\n", escape_json(&case.id)));
            out.push_str(&format!("      \"passed\": {},\n", case.passed));
            out.push_str(&format!(
                "      \"fixture_path\": \"{}\",\n",
                escape_json(&case.fixture_path.display().to_string())
            ));
            out.push_str(&format!(
                "      \"evidence_dir\": \"{}\",\n",
                escape_json(&case.evidence_dir.display().to_string())
            ));
            out.push_str(&format!(
                "      \"expected_risks\": {},\n",
                json_string_array(&case.expected_risks)
            ));
            out.push_str(&format!(
                "      \"observed_risks\": {},\n",
                json_string_array(&case.observed_risks)
            ));
            out.push_str(&format!(
                "      \"missing_risks\": {}\n",
                json_string_array(&case.missing_risks)
            ));
            out.push_str("    }");
            if index + 1 != self.cases.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n");
        out.push_str("}\n");
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabValidationCase {
    pub id: String,
    pub description: String,
    pub fixture_path: PathBuf,
    pub evidence_dir: PathBuf,
    pub expected_risks: Vec<String>,
    pub observed_risks: Vec<String>,
    pub missing_risks: Vec<String>,
    pub passed: bool,
}

#[derive(Debug)]
pub enum LabFixtureError {
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
    Analysis {
        fixture: String,
        source: crate::capture::CaptureError,
    },
    EvidencePack {
        fixture: String,
        source: crate::evidence_pack::EvidencePackError,
    },
    ValidationFailed(LabValidationSummary),
}

impl std::fmt::Display for LabFixtureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Write { path, source } => {
                write!(
                    f,
                    "could not write lab fixture artifact {}: {source}",
                    path.display()
                )
            }
            Self::Analysis { fixture, source } => {
                write!(f, "fixture `{fixture}` analysis failed: {source}")
            }
            Self::EvidencePack { fixture, source } => {
                write!(f, "fixture `{fixture}` evidence pack failed: {source}")
            }
            Self::ValidationFailed(summary) => {
                write!(
                    f,
                    "lab fixture validation failed for {} case(s)",
                    summary.cases.len()
                )
            }
        }
    }
}

impl std::error::Error for LabFixtureError {}

struct LabFixture {
    id: &'static str,
    file_name: &'static str,
    description: &'static str,
    bytes: Vec<u8>,
    expected_risks: &'static [&'static str],
}

fn pcap_with_packets(packets: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0xa1b2c3d4_u32.to_le_bytes());
    bytes.extend_from_slice(&2_u16.to_le_bytes());
    bytes.extend_from_slice(&4_u16.to_le_bytes());
    bytes.extend_from_slice(&0_i32.to_le_bytes());
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.extend_from_slice(&65_535_u32.to_le_bytes());
    bytes.extend_from_slice(&1_u32.to_le_bytes());
    for (index, packet) in packets.iter().enumerate() {
        bytes.extend_from_slice(&(index as u32 + 1).to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        bytes.extend_from_slice(packet);
    }
    bytes
}

fn ethernet_ipv4_tcp_packet_with_payload(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    ethernet_ipv4_packet_with_payload(6, src_port, dst_port, 20, payload)
}

fn ethernet_ipv4_udp_packet_with_payload(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    ethernet_ipv4_packet_with_payload(17, src_port, dst_port, 8, payload)
}

fn ethernet_ipv4_packet_with_payload(
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    transport_header_len: usize,
    payload: &[u8],
) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0, 1, 2, 3, 4, 5]);
    bytes.extend_from_slice(&[6, 7, 8, 9, 10, 11]);
    bytes.extend_from_slice(&0x0800_u16.to_be_bytes());
    let total_len = 20 + transport_header_len + payload.len();
    bytes.extend_from_slice(&[
        0x45,
        0x00,
        (total_len >> 8) as u8,
        total_len as u8,
        0x00,
        0x00,
        0x00,
        0x00,
        64,
        protocol,
        0x00,
        0x00,
        192,
        0,
        2,
        20,
        192,
        0,
        2,
        10,
    ]);
    bytes.extend_from_slice(&src_port.to_be_bytes());
    bytes.extend_from_slice(&dst_port.to_be_bytes());
    if protocol == 6 {
        bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0x00, 0, 0, 0, 0]);
    } else {
        bytes.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        bytes.extend_from_slice(&0_u16.to_be_bytes());
    }
    bytes.extend_from_slice(payload);
    bytes
}

fn modbus_read_holding_registers(transaction_id: u16) -> Vec<u8> {
    let mut adu = Vec::new();
    adu.extend_from_slice(&transaction_id.to_be_bytes());
    adu.extend_from_slice(&0_u16.to_be_bytes());
    adu.extend_from_slice(&6_u16.to_be_bytes());
    adu.push(1);
    adu.push(0x03);
    adu.extend_from_slice(&0x0010_u16.to_be_bytes());
    adu.extend_from_slice(&2_u16.to_be_bytes());
    adu
}

fn modbus_write_single_coil(transaction_id: u16) -> Vec<u8> {
    let mut adu = Vec::new();
    adu.extend_from_slice(&transaction_id.to_be_bytes());
    adu.extend_from_slice(&0_u16.to_be_bytes());
    adu.extend_from_slice(&6_u16.to_be_bytes());
    adu.push(1);
    adu.push(0x05);
    adu.extend_from_slice(&0x0001_u16.to_be_bytes());
    adu.extend_from_slice(&0xFF00_u16.to_be_bytes());
    adu
}

fn mavlink_heartbeat_payload(custom_mode: u32, vehicle_type: u8, autopilot: u8) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&custom_mode.to_le_bytes());
    payload.push(vehicle_type);
    payload.push(autopilot);
    payload.push(0);
    payload.push(4);
    payload.push(3);
    payload
}

fn mavlink_command_long_payload(command: u16, param1: f32, param2: f32) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&param1.to_le_bytes());
    payload.extend_from_slice(&param2.to_le_bytes());
    for _ in 0..5 {
        payload.extend_from_slice(&0.0_f32.to_le_bytes());
    }
    payload.extend_from_slice(&command.to_le_bytes());
    payload.push(1);
    payload.push(1);
    payload.push(0);
    payload
}

fn mavlink_v2_frame(
    message_id: u32,
    system_id: u8,
    component_id: u8,
    payload: &[u8],
    signed: bool,
) -> Vec<u8> {
    let mut frame = vec![
        0xFD,
        payload.len() as u8,
        if signed { 0x01 } else { 0 },
        0,
        7,
        system_id,
        component_id,
        message_id as u8,
        (message_id >> 8) as u8,
        (message_id >> 16) as u8,
    ];
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&[0, 0]);
    if signed {
        frame.extend_from_slice(&[0; 13]);
    }
    frame
}

fn json_string_array(values: &[String]) -> String {
    let mut out = String::from("[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        out.push('"');
        out.push_str(&escape_json(value));
        out.push('"');
    }
    out.push(']');
    out
}

fn escape_json(value: &str) -> String {
    let escapes = BTreeMap::from([('\\', "\\\\"), ('"', "\\\""), ('\n', "\\n"), ('\r', "\\r")]);
    let mut out = String::new();
    for ch in value.chars() {
        if let Some(escaped) = escapes.get(&ch) {
            out.push_str(escaped);
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_lab_fixtures_and_writes_outputs() {
        let out_dir =
            std::env::temp_dir().join(format!("rustshield-lab-fixtures-{}", std::process::id()));
        fs::remove_dir_all(&out_dir).ok();

        let summary = validate_lab_fixtures(&out_dir).unwrap();

        assert!(summary.passed());
        assert_eq!(summary.cases.len(), 2);
        assert!(out_dir.join("validation-summary.md").is_file());
        assert!(out_dir.join("validation-summary.json").is_file());
        for case in &summary.cases {
            assert!(case.fixture_path.is_file());
            assert!(case.evidence_dir.join("manifest.json").is_file());
            assert!(case.evidence_dir.join("report.json").is_file());
            assert!(case.evidence_dir.join("report.md").is_file());
        }

        fs::remove_dir_all(out_dir).ok();
    }
}
