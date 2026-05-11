use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use pcap_parser::{create_reader, Block, PcapBlockOwned, PcapError};

use crate::cli::CliError;
use crate::core::{
    Asset, Confidence, EvidenceReport, Flow, Observation, PolicyCandidate, Reference, ReportScope,
    ReportSummary, RiskFinding, Severity,
};
use crate::protocols::mavlink::{self, Criticality, FlightModeClassification, MavlinkFrame};
use crate::protocols::modbus::{self, AccessKind, ModbusFrame};

const LINKTYPE_ETHERNET: i32 = 1;

pub fn validate_offline_input(path: &Path) -> Result<(), CliError> {
    if !path.exists() {
        return Err(CliError::InputNotFound(PathBuf::from(path)));
    }

    if !path.is_file() {
        return Err(CliError::InputNotFile(PathBuf::from(path)));
    }

    Ok(())
}

pub fn analyze_offline_pcap(path: &Path) -> Result<EvidenceReport, CaptureError> {
    let file = File::open(path).map_err(CaptureError::Io)?;
    let mut reader = create_reader(65_536, file)
        .map_err(|err| CaptureError::Format(format!("could not create PCAP reader: {err}")))?;

    let mut accumulator = FlowAccumulator::default();
    let mut legacy_linktype: Option<i32> = None;
    let mut pcapng_interfaces: Vec<i32> = Vec::new();
    let mut packet_count = 0_u64;
    let mut unsupported_linktypes = BTreeSet::new();
    let mut parse_errors = 0_u64;

    loop {
        match reader.next() {
            Ok((offset, block)) => {
                match block {
                    PcapBlockOwned::LegacyHeader(header) => {
                        legacy_linktype = Some(header.network.0);
                    }
                    PcapBlockOwned::Legacy(packet) => {
                        packet_count += 1;
                        match legacy_linktype {
                            Some(LINKTYPE_ETHERNET) => {
                                if let Some(parsed) = parse_ethernet_packet(packet.data) {
                                    accumulator.observe(parsed, packet.data.len() as u64);
                                } else {
                                    parse_errors += 1;
                                }
                            }
                            Some(linktype) => {
                                unsupported_linktypes.insert(linktype);
                            }
                            None => {
                                parse_errors += 1;
                            }
                        }
                    }
                    PcapBlockOwned::NG(Block::InterfaceDescription(idb)) => {
                        pcapng_interfaces.push(idb.linktype.0);
                    }
                    PcapBlockOwned::NG(Block::EnhancedPacket(packet)) => {
                        packet_count += 1;
                        let linktype = pcapng_interfaces
                            .get(packet.if_id as usize)
                            .copied()
                            .unwrap_or_default();

                        if linktype == LINKTYPE_ETHERNET {
                            let caplen = packet.caplen as usize;
                            let data = packet.data.get(..caplen).unwrap_or(packet.data);
                            if let Some(parsed) = parse_ethernet_packet(data) {
                                accumulator.observe(parsed, data.len() as u64);
                            } else {
                                parse_errors += 1;
                            }
                        } else {
                            unsupported_linktypes.insert(linktype);
                        }
                    }
                    PcapBlockOwned::NG(_) => {}
                }
                reader.consume_noshift(offset);
            }
            Err(PcapError::Eof) => break,
            Err(PcapError::Incomplete(_)) => {
                reader.refill().map_err(|err| {
                    CaptureError::Format(format!("could not refill reader: {err}"))
                })?;
            }
            Err(err) => {
                return Err(CaptureError::Format(format!("pcap parse error: {err}")));
            }
        }
    }

    if packet_count == 0 {
        return Err(CaptureError::NoPackets);
    }

    Ok(accumulator.into_report(
        path,
        packet_count,
        parse_errors,
        unsupported_linktypes.into_iter().collect(),
    ))
}

#[derive(Debug)]
pub enum CaptureError {
    Io(std::io::Error),
    Format(String),
    NoPackets,
}

impl std::fmt::Display for CaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "capture I/O error: {err}"),
            Self::Format(err) => write!(f, "{err}"),
            Self::NoPackets => write!(f, "capture contains no packets"),
        }
    }
}

impl std::error::Error for CaptureError {}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    transport: &'static str,
    src: String,
    dst: String,
    src_addr: String,
    dst_addr: String,
    src_port: u16,
    dst_port: u16,
}

#[derive(Default)]
struct FlowAccumulator {
    flows: BTreeMap<FlowKey, FlowStats>,
    addresses: BTreeSet<String>,
    modbus_clients: BTreeSet<String>,
    modbus_servers: BTreeSet<String>,
    observations: Vec<Observation>,
    modbus_write_observations: Vec<String>,
    modbus_server_observations: Vec<String>,
    modbus_function_codes: BTreeSet<String>,
    modbus_parse_errors: u64,
    mavlink_endpoints: BTreeSet<String>,
    mavlink_message_ids: BTreeSet<String>,
    mavlink_heartbeat_observations: Vec<String>,
    mavlink_critical_observations: Vec<String>,
    mavlink_arm_observations: Vec<String>,
    mavlink_mode_observations: Vec<String>,
    mavlink_mission_observations: Vec<String>,
    mavlink_param_observations: Vec<String>,
    mavlink_rc_observations: Vec<String>,
    mavlink_signed_frames: u64,
    mavlink_unsigned_frames: u64,
    mavlink_parse_errors: u64,
    mavlink_last_mode_by_system: BTreeMap<u8, FlightModeClassification>,
}

impl FlowAccumulator {
    fn observe(&mut self, packet: ParsedPacket, bytes: u64) {
        self.addresses.insert(packet.src_addr.clone());
        self.addresses.insert(packet.dst_addr.clone());

        let key = FlowKey {
            transport: packet.transport,
            src: format!(
                "{}://{}:{}",
                packet.transport, packet.src_addr, packet.src_port
            ),
            dst: format!(
                "{}://{}:{}",
                packet.transport, packet.dst_addr, packet.dst_port
            ),
            src_addr: packet.src_addr.clone(),
            dst_addr: packet.dst_addr.clone(),
            src_port: packet.src_port,
            dst_port: packet.dst_port,
        };

        let flow_id = self
            .flows
            .get(&key)
            .and_then(|stats| stats.id.clone())
            .unwrap_or_else(|| format!("flow-{:04}", self.flows.len()));

        let mut new_observations = Vec::new();
        if packet.transport == "tcp" {
            new_observations = self.observe_modbus(&packet, &flow_id);
        } else if packet.transport == "udp" {
            new_observations = self.observe_mavlink(&packet, &flow_id);
        }

        let stats = self.flows.entry(key).or_default();
        stats.id = Some(flow_id);
        stats.packets += 1;
        stats.bytes += bytes;
        if !new_observations.is_empty() {
            let protocol_hint = if packet.transport == "udp" {
                "mavlink"
            } else {
                "modbus-tcp"
            };
            stats.protocol_hint = Some(protocol_hint.to_owned());
            stats.observations.extend(new_observations);
        }
    }

    fn observe_modbus(&mut self, packet: &ParsedPacket, flow_id: &str) -> Vec<String> {
        let port_hint = packet.src_port == modbus::MODBUS_TCP_PORT
            || packet.dst_port == modbus::MODBUS_TCP_PORT;
        if !port_hint && !modbus::looks_like_modbus_tcp(&packet.payload) {
            return Vec::new();
        }

        let frames = match modbus::parse_complete_adus(&packet.payload) {
            Ok(frames) => frames,
            Err(_) => {
                if port_hint {
                    self.modbus_parse_errors += 1;
                }
                return Vec::new();
            }
        };

        let mut observation_ids = Vec::new();
        for frame in frames {
            let is_request_to_server = packet.dst_port == modbus::MODBUS_TCP_PORT;
            let server_addr = if is_request_to_server {
                packet.dst_addr.clone()
            } else if packet.src_port == modbus::MODBUS_TCP_PORT {
                packet.src_addr.clone()
            } else {
                packet.dst_addr.clone()
            };
            let client_addr = if is_request_to_server {
                packet.src_addr.clone()
            } else {
                packet.dst_addr.clone()
            };

            self.modbus_clients.insert(client_addr);
            self.modbus_servers.insert(server_addr);
            self.modbus_function_codes.insert(frame.function_code_hex());

            let observation_id = format!("obs-modbus-{:04}", self.observations.len());
            if is_request_to_server {
                self.modbus_server_observations.push(observation_id.clone());
            }
            if frame.access_kind() == AccessKind::Write {
                self.modbus_write_observations.push(observation_id.clone());
            }

            let observation = modbus_observation(
                observation_id.clone(),
                flow_id.to_owned(),
                packet,
                &frame,
                is_request_to_server,
            );
            self.observations.push(observation);
            observation_ids.push(observation_id);
        }

        observation_ids
    }

    fn observe_mavlink(&mut self, packet: &ParsedPacket, flow_id: &str) -> Vec<String> {
        if !mavlink::looks_like_mavlink(&packet.payload) {
            return Vec::new();
        }

        let frames = match mavlink::parse_frames(&packet.payload) {
            Ok(frames) => frames,
            Err(_) => {
                self.mavlink_parse_errors += 1;
                return Vec::new();
            }
        };

        self.mavlink_endpoints.insert(packet.src_addr.clone());
        self.mavlink_endpoints.insert(packet.dst_addr.clone());

        let mut observation_ids = Vec::new();
        for frame in frames {
            if frame.signed {
                self.mavlink_signed_frames += 1;
            } else {
                self.mavlink_unsigned_frames += 1;
            }
            self.mavlink_message_ids.insert(format!(
                "{}({})",
                frame.message_name(),
                frame.message_id
            ));

            let observed_mode = frame.heartbeat().map(|heartbeat| {
                let classification = heartbeat.mode_classification();
                self.mavlink_last_mode_by_system
                    .insert(frame.system_id, classification);
                classification
            });
            let command = frame.command();
            let target_mode = command
                .as_ref()
                .and_then(|cmd| {
                    self.mavlink_last_mode_by_system
                        .get(&cmd.target_system)
                        .copied()
                })
                .unwrap_or(FlightModeClassification::Unknown);

            let observation_id = format!("obs-mavlink-{:04}", self.observations.len());
            if frame.message_id == mavlink::MSG_HEARTBEAT {
                self.mavlink_heartbeat_observations
                    .push(observation_id.clone());
            }
            if mavlink_frame_is_critical(&frame) {
                self.mavlink_critical_observations
                    .push(observation_id.clone());
            }
            if command.as_ref().is_some_and(|cmd| cmd.is_arm_attempt()) {
                self.mavlink_arm_observations.push(observation_id.clone());
            }
            if frame.message_id == mavlink::MSG_SET_MODE
                || command
                    .as_ref()
                    .is_some_and(|cmd| cmd.command_id == mavlink::MAV_CMD_DO_SET_MODE)
            {
                self.mavlink_mode_observations.push(observation_id.clone());
            }
            if matches!(
                frame.message_id,
                mavlink::MSG_MISSION_COUNT | mavlink::MSG_MISSION_ITEM_INT
            ) || command
                .as_ref()
                .is_some_and(|cmd| cmd.command_id == mavlink::MAV_CMD_MISSION_START)
            {
                self.mavlink_mission_observations
                    .push(observation_id.clone());
            }
            if frame.message_id == mavlink::MSG_PARAM_SET {
                self.mavlink_param_observations.push(observation_id.clone());
            }
            if matches!(
                frame.message_id,
                mavlink::MSG_MANUAL_CONTROL | mavlink::MSG_RC_CHANNELS_OVERRIDE
            ) {
                self.mavlink_rc_observations.push(observation_id.clone());
            }

            let observation = mavlink_observation(
                observation_id.clone(),
                flow_id.to_owned(),
                packet,
                &frame,
                observed_mode,
                target_mode,
            );
            self.observations.push(observation);
            observation_ids.push(observation_id);
        }

        observation_ids
    }

    fn into_report(
        self,
        path: &Path,
        packet_count: u64,
        parse_errors: u64,
        unsupported_linktypes: Vec<i32>,
    ) -> EvidenceReport {
        let mut protocols = BTreeSet::new();
        let mut flows = Vec::new();

        for (index, (key, stats)) in self.flows.into_iter().enumerate() {
            protocols.insert(key.transport.to_owned());
            if stats.protocol_hint.as_deref() == Some("modbus-tcp") {
                protocols.insert("modbus-tcp".to_owned());
            }
            if stats.protocol_hint.as_deref() == Some("mavlink") {
                protocols.insert("mavlink".to_owned());
            }
            flows.push(Flow {
                id: stats.id.unwrap_or_else(|| format!("flow-{index:04}")),
                src: key.src,
                dst: key.dst,
                transport: key.transport.to_owned(),
                protocol_hint: stats
                    .protocol_hint
                    .or_else(|| Some(key.transport.to_owned())),
                first_seen: None,
                last_seen: None,
                counters: BTreeMap::from([
                    ("packets".to_owned(), stats.packets),
                    ("bytes".to_owned(), stats.bytes),
                ]),
                observations: stats.observations,
            });
        }

        let mut address_to_asset_id = BTreeMap::new();
        let inventory = self
            .addresses
            .into_iter()
            .enumerate()
            .map(|(index, address)| {
                let asset_id = format!("asset-{index:04}");
                address_to_asset_id.insert(address.clone(), asset_id.clone());
                let is_modbus_client = self.modbus_clients.contains(&address);
                let is_modbus_server = self.modbus_servers.contains(&address);
                let is_mavlink_endpoint = self.mavlink_endpoints.contains(&address);
                let inferred_role = match (is_modbus_client, is_modbus_server, is_mavlink_endpoint)
                {
                    (true, true, true) => Some("modbus-client-server-mavlink-endpoint".to_owned()),
                    (true, false, true) => Some("modbus-client-mavlink-endpoint".to_owned()),
                    (false, true, true) => Some("modbus-server-mavlink-endpoint".to_owned()),
                    (true, true, false) => Some("modbus-client-server".to_owned()),
                    (true, false, false) => Some("modbus-client".to_owned()),
                    (false, true, false) => Some("modbus-server".to_owned()),
                    (false, false, true) => Some("mavlink-endpoint".to_owned()),
                    (false, false, false) => None,
                };
                let mut asset_protocols = Vec::new();
                if is_modbus_client || is_modbus_server {
                    asset_protocols.push("modbus-tcp".to_owned());
                }
                if is_mavlink_endpoint {
                    asset_protocols.push("mavlink".to_owned());
                }
                if asset_protocols.is_empty() {
                    asset_protocols = protocols.iter().cloned().collect();
                }
                let notes = match (is_modbus_client || is_modbus_server, is_mavlink_endpoint) {
                    (true, true) => vec![
                        "Roles inferred from offline Modbus TCP and MAVLink traffic; confirm against OT/robotics inventory.".to_owned(),
                    ],
                    (true, false) => vec![
                        "Role inferred from offline Modbus TCP traffic; confirm against OT inventory."
                            .to_owned(),
                    ],
                    (false, true) => vec![
                        "Role inferred from offline MAVLink UDP traffic; confirm endpoint role before policy enforcement."
                            .to_owned(),
                    ],
                    (false, false) => vec![
                        "Address observed in offline capture; role not inferred by protocol profile."
                            .to_owned(),
                    ],
                };

                Asset {
                    id: asset_id,
                    observed_addresses: vec![address],
                    protocols: asset_protocols,
                    inferred_role,
                    confidence: if is_modbus_client || is_modbus_server || is_mavlink_endpoint {
                        Confidence::Medium
                    } else {
                        Confidence::Low
                    },
                    first_seen: None,
                    last_seen: None,
                    notes,
                }
            })
            .collect();

        let mut main_risks = Vec::new();
        let mut immediate_recommendations = vec![
            "Review observed flows before enabling protocol-specific policy candidates.".to_owned(),
        ];
        let mut risk_findings = Vec::new();
        let mut policy_candidates = Vec::new();

        if !self.modbus_write_observations.is_empty() {
            main_risks.push("RISK-MODBUS-WRITE-001".to_owned());
            immediate_recommendations.push(
                "Identify physical meaning and safe process state for observed Modbus writes."
                    .to_owned(),
            );
            risk_findings.push(RiskFinding {
                risk_id: "RISK-MODBUS-WRITE-001".to_owned(),
                title: "Modbus write function observed".to_owned(),
                severity: Severity::Medium,
                confidence: Confidence::High,
                evidence_refs: self.modbus_write_observations.clone(),
                affected_assets: self
                    .modbus_servers
                    .iter()
                    .filter_map(|address| address_to_asset_id.get(address).cloned())
                    .collect(),
                recommendation: "Identify the physical meaning of the referenced coil/register and the safe process state before creating an enforceable RustShield policy.".to_owned(),
                limitations: vec![
                    "Modbus function code indicates mutation, but physical process semantics are unknown from traffic alone.".to_owned(),
                    "No active verification or PLC query was performed.".to_owned(),
                ],
            });
            policy_candidates.push(modbus_write_policy_candidate(
                &self.modbus_function_codes,
                &self.modbus_write_observations,
            ));
        }

        if !self.modbus_server_observations.is_empty() {
            main_risks.push("RISK-MODBUS-DIRECT-PLC-001".to_owned());
            risk_findings.push(RiskFinding {
                risk_id: "RISK-MODBUS-DIRECT-PLC-001".to_owned(),
                title: "Probable Modbus server observed directly in capture".to_owned(),
                severity: Severity::Low,
                confidence: Confidence::Medium,
                evidence_refs: self.modbus_server_observations.clone(),
                affected_assets: self
                    .modbus_servers
                    .iter()
                    .filter_map(|address| address_to_asset_id.get(address).cloned())
                    .collect(),
                recommendation:
                    "Confirm whether observed Modbus servers are PLCs or gateways and document allowed clients."
                        .to_owned(),
                limitations: vec![
                    "Server role is inferred from Modbus TCP traffic and port usage, not from authenticated inventory.".to_owned(),
                ],
            });
        }

        if !self.modbus_function_codes.is_empty() {
            main_risks.push("RISK-OT-INVENTORY-GAP-001".to_owned());
            risk_findings.push(RiskFinding {
                risk_id: "RISK-OT-INVENTORY-GAP-001".to_owned(),
                title: "Observed OT protocol activity requires inventory context".to_owned(),
                severity: Severity::Info,
                confidence: Confidence::Medium,
                evidence_refs: self
                    .observations
                    .iter()
                    .map(|observation| observation.id.clone())
                    .collect(),
                affected_assets: address_to_asset_id.values().cloned().collect(),
                recommendation:
                    "Map observed Modbus clients, servers, unit IDs and function codes to the approved OT inventory."
                        .to_owned(),
                limitations: vec![
                    "Offline capture can only report traffic present during the capture window.".to_owned(),
                    "The auditor does not infer physical process meaning without operator context.".to_owned(),
                ],
            });
        }

        if self.mavlink_unsigned_frames > 0 {
            main_risks.push("RISK-MAVLINK-UNSIGNED-001".to_owned());
            risk_findings.push(RiskFinding {
                risk_id: "RISK-MAVLINK-UNSIGNED-001".to_owned(),
                title: "Unsigned MAVLink frames observed".to_owned(),
                severity: Severity::Medium,
                confidence: Confidence::High,
                evidence_refs: self
                    .observations
                    .iter()
                    .filter(|observation| {
                        observation.protocol == "mavlink"
                            && observation.fields.get("signed") == Some(&"false".to_owned())
                    })
                    .map(|observation| observation.id.clone())
                    .collect(),
                affected_assets: self
                    .mavlink_endpoints
                    .iter()
                    .filter_map(|address| address_to_asset_id.get(address).cloned())
                    .collect(),
                recommendation:
                    "Treat signing as observed metadata only and validate cryptographic policy in the gateway before relying on authentication."
                        .to_owned(),
                limitations: vec![
                    "The auditor observes the MAVLink signing flag but does not validate signatures or keys.".to_owned(),
                    "Unsigned frames may be expected in lab captures or legacy deployments.".to_owned(),
                ],
            });
        }

        if !self.mavlink_arm_observations.is_empty() {
            main_risks.push("RISK-MAVLINK-ARMING-001".to_owned());
            immediate_recommendations.push(
                "Review observed MAVLink arming commands against vehicle mode and certified source policy."
                    .to_owned(),
            );
            risk_findings.push(RiskFinding {
                risk_id: "RISK-MAVLINK-ARMING-001".to_owned(),
                title: "MAVLink arming command observed".to_owned(),
                severity: Severity::Critical,
                confidence: Confidence::High,
                evidence_refs: self.mavlink_arm_observations.clone(),
                affected_assets: self
                    .mavlink_endpoints
                    .iter()
                    .filter_map(|address| address_to_asset_id.get(address).cloned())
                    .collect(),
                recommendation:
                    "Validate ARM-AUTO-001 and CRITICAL-UNKNOWN-001 policy candidates in SITL before field use."
                        .to_owned(),
                limitations: vec![
                    "Offline observation does not prove whether the command was accepted by the vehicle.".to_owned(),
                    "Source identity is inferred from capture metadata and is not authentication.".to_owned(),
                ],
            });
            policy_candidates.push(mavlink_arm_auto_policy_candidate(
                &self.mavlink_arm_observations,
            ));
        }

        if !self.mavlink_mode_observations.is_empty() {
            main_risks.push("RISK-MAVLINK-MODE-CHANGE-001".to_owned());
            risk_findings.push(mavlink_risk(
                "RISK-MAVLINK-MODE-CHANGE-001",
                "MAVLink mode change message observed",
                Severity::High,
                self.mavlink_mode_observations.clone(),
                &self.mavlink_endpoints,
                &address_to_asset_id,
                "Review allowed mode changes and require explicit gateway policy before enforcement.",
            ));
        }

        if !self.mavlink_mission_observations.is_empty() {
            main_risks.push("RISK-MAVLINK-MISSION-001".to_owned());
            risk_findings.push(mavlink_risk(
                "RISK-MAVLINK-MISSION-001",
                "MAVLink mission mutation message observed",
                Severity::High,
                self.mavlink_mission_observations.clone(),
                &self.mavlink_endpoints,
                &address_to_asset_id,
                "Review mission upload/start activity and define approved mission workflows.",
            ));
        }

        if !self.mavlink_param_observations.is_empty() {
            risk_findings.push(mavlink_risk(
                "RISK-MAVLINK-PARAM-SET-001",
                "MAVLink parameter mutation message observed",
                Severity::High,
                self.mavlink_param_observations.clone(),
                &self.mavlink_endpoints,
                &address_to_asset_id,
                "Review PARAM_SET activity and require explicit authorization for parameter mutation.",
            ));
        }

        if !self.mavlink_rc_observations.is_empty() {
            main_risks.push("RISK-MAVLINK-RC-OVERRIDE-001".to_owned());
            risk_findings.push(mavlink_risk(
                "RISK-MAVLINK-RC-OVERRIDE-001",
                "MAVLink manual control or RC override observed",
                Severity::Critical,
                self.mavlink_rc_observations.clone(),
                &self.mavlink_endpoints,
                &address_to_asset_id,
                "Review direct-control messages and block or condition them in gateway policy.",
            ));
        }

        if !self.mavlink_critical_observations.is_empty()
            && self.mavlink_last_mode_by_system.is_empty()
        {
            main_risks.push("RISK-MAVLINK-CRITICAL-UNKNOWN-001".to_owned());
            risk_findings.push(mavlink_risk(
                "RISK-MAVLINK-CRITICAL-UNKNOWN-001",
                "Critical MAVLink command observed without known vehicle mode",
                Severity::High,
                self.mavlink_critical_observations.clone(),
                &self.mavlink_endpoints,
                &address_to_asset_id,
                "Apply conservative unknown-state policy in the gateway until HEARTBEAT state is validated.",
            ));
        }

        let mut limitations = vec![
            "Offline analysis only; no live capture or active probing was performed.".to_owned(),
            "Only Ethernet linktype with IPv4/IPv6 TCP/UDP is decoded in MVP 0.1.".to_owned(),
            "Modbus TCP parsing is per observed TCP payload; full production TCP reassembly is not implemented.".to_owned(),
        ];
        if !self.modbus_function_codes.is_empty() {
            limitations.push(format!(
                "Observed Modbus function code(s): {}.",
                self.modbus_function_codes
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if self.modbus_parse_errors > 0 {
            limitations.push(format!(
                "{} Modbus-like TCP payload(s) could not be parsed as complete MBAP/PDU frames.",
                self.modbus_parse_errors
            ));
        }
        if !self.mavlink_message_ids.is_empty() {
            limitations.push(format!(
                "Observed MAVLink message(s): {}.",
                self.mavlink_message_ids
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            limitations.push(format!(
                "MAVLink signing observed: signed_frames={}, unsigned_frames={}; signatures are not cryptographically validated.",
                self.mavlink_signed_frames, self.mavlink_unsigned_frames
            ));
        }
        if self.mavlink_parse_errors > 0 {
            limitations.push(format!(
                "{} MAVLink-like UDP payload(s) could not be parsed as complete MAVLink frames.",
                self.mavlink_parse_errors
            ));
        }
        if parse_errors > 0 {
            limitations.push(format!("{parse_errors} packet(s) could not be decoded."));
        }
        if !unsupported_linktypes.is_empty() {
            limitations.push(format!(
                "Unsupported linktype(s) observed: {:?}.",
                unsupported_linktypes
            ));
        }

        let protocols_detected: Vec<String> = protocols.into_iter().collect();
        EvidenceReport {
            summary: ReportSummary {
                title: "RustShield Field Auditor Evidence Report".to_owned(),
                environment: "offline capture".to_owned(),
                operation_mode: "offline-pcap".to_owned(),
                duration: None,
                protocols_detected,
                main_risks,
                immediate_recommendations,
            },
            scope: ReportScope {
                source: path.display().to_string(),
                started_at: None,
                ended_at: None,
                notes: vec![format!("{packet_count} packet block(s) read from capture.")],
            },
            inventory,
            flows,
            observations: self.observations,
            risk_findings,
            policy_candidates,
            limitations,
            references: vec![
                Reference {
                    title: "pcap-parser crate".to_owned(),
                    url: Some("https://docs.rs/pcap-parser".to_owned()),
                },
                Reference {
                    title: "MODBUS Application Protocol Specification V1.1b3".to_owned(),
                    url: Some(
                        "https://www.modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf"
                            .to_owned(),
                    ),
                },
                Reference {
                    title: "MODBUS Messaging on TCP/IP Implementation Guide V1.0b".to_owned(),
                    url: Some(
                        "https://www.modbus.org/docs/Modbus_Messaging_Implementation_Guide_V1_0b.pdf"
                            .to_owned(),
                    ),
                },
                Reference {
                    title: "MAVLink message signing".to_owned(),
                    url: Some("https://mavlink.io/en/guide/message_signing.html".to_owned()),
                },
                Reference {
                    title: "MAVLink common messages".to_owned(),
                    url: Some("https://mavlink.io/en/messages/common.html".to_owned()),
                },
            ],
        }
    }
}

#[derive(Default)]
struct FlowStats {
    id: Option<String>,
    packets: u64,
    bytes: u64,
    protocol_hint: Option<String>,
    observations: Vec<String>,
}

struct ParsedPacket {
    transport: &'static str,
    src_addr: String,
    dst_addr: String,
    src_port: u16,
    dst_port: u16,
    payload: Vec<u8>,
}

fn parse_ethernet_packet(data: &[u8]) -> Option<ParsedPacket> {
    if data.len() < 14 {
        return None;
    }

    let ether_type = u16::from_be_bytes([data[12], data[13]]);
    match ether_type {
        0x0800 => parse_ipv4_packet(&data[14..]),
        0x86dd => parse_ipv6_packet(&data[14..]),
        _ => None,
    }
}

fn parse_ipv4_packet(data: &[u8]) -> Option<ParsedPacket> {
    if data.len() < 20 {
        return None;
    }

    let version = data[0] >> 4;
    let ihl = usize::from(data[0] & 0x0f) * 4;
    if version != 4 || ihl < 20 || data.len() < ihl {
        return None;
    }

    let total_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
    if total_len < ihl || data.len() < total_len {
        return None;
    }

    let protocol = data[9];
    let src_addr = Ipv4Addr::new(data[12], data[13], data[14], data[15]).to_string();
    let dst_addr = Ipv4Addr::new(data[16], data[17], data[18], data[19]).to_string();
    parse_transport(protocol, src_addr, dst_addr, &data[ihl..total_len])
}

fn parse_ipv6_packet(data: &[u8]) -> Option<ParsedPacket> {
    if data.len() < 40 {
        return None;
    }

    let version = data[0] >> 4;
    if version != 6 {
        return None;
    }

    let payload_len = usize::from(u16::from_be_bytes([data[4], data[5]]));
    if data.len() < 40 + payload_len {
        return None;
    }

    let next_header = data[6];
    let src_addr = Ipv6Addr::from(<[u8; 16]>::try_from(&data[8..24]).ok()?).to_string();
    let dst_addr = Ipv6Addr::from(<[u8; 16]>::try_from(&data[24..40]).ok()?).to_string();
    parse_transport(next_header, src_addr, dst_addr, &data[40..40 + payload_len])
}

fn parse_transport(
    protocol: u8,
    src_addr: String,
    dst_addr: String,
    data: &[u8],
) -> Option<ParsedPacket> {
    if data.len() < 4 {
        return None;
    }

    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let (transport, payload) = match protocol {
        6 => {
            if data.len() < 20 {
                return None;
            }
            let data_offset = usize::from(data[12] >> 4) * 4;
            if data_offset < 20 || data.len() < data_offset {
                return None;
            }
            ("tcp", data[data_offset..].to_vec())
        }
        17 => {
            if data.len() < 8 {
                return None;
            }
            let udp_len = usize::from(u16::from_be_bytes([data[4], data[5]]));
            if udp_len < 8 || data.len() < udp_len {
                return None;
            }
            ("udp", data[8..udp_len].to_vec())
        }
        _ => return None,
    };

    Some(ParsedPacket {
        transport,
        src_addr,
        dst_addr,
        src_port,
        dst_port,
        payload,
    })
}

fn modbus_observation(
    id: String,
    flow_id: String,
    packet: &ParsedPacket,
    frame: &ModbusFrame,
    is_request_to_server: bool,
) -> Observation {
    let mut fields = BTreeMap::from([
        (
            "direction".to_owned(),
            if is_request_to_server {
                "request"
            } else {
                "response"
            }
            .to_owned(),
        ),
        (
            "src".to_owned(),
            format!("tcp://{}:{}", packet.src_addr, packet.src_port),
        ),
        (
            "dst".to_owned(),
            format!("tcp://{}:{}", packet.dst_addr, packet.dst_port),
        ),
        (
            "transaction_id".to_owned(),
            format!("0x{:04X}", frame.transaction_id),
        ),
        ("unit_id".to_owned(), frame.unit_id.to_string()),
        ("function_code".to_owned(), frame.function_code_hex()),
        ("function_name".to_owned(), frame.function_name().to_owned()),
        (
            "access_kind".to_owned(),
            frame.access_kind().as_str().to_owned(),
        ),
    ]);
    if let Some(address) = frame.logical_address {
        fields.insert("logical_address".to_owned(), format!("0x{address:04X}"));
    }
    if let Some(value) = frame.quantity_or_value {
        fields.insert("quantity_or_value".to_owned(), format!("0x{value:04X}"));
    }
    if let Some(target) = frame.target() {
        fields.insert("target".to_owned(), target);
    }

    Observation {
        id,
        protocol: "modbus-tcp".to_owned(),
        timestamp: None,
        kind: frame.function_name().to_owned(),
        fields,
        safety_classification: Some(match frame.access_kind() {
            AccessKind::Write => "mutation",
            AccessKind::Read => "read-only",
            AccessKind::Exception => "protocol-exception",
            AccessKind::Other => "unknown",
        }.to_owned()),
        evidence_ref: Some(flow_id),
        confidence: Confidence::High,
        limitations: vec![
            "Observed from offline PCAP only; no active verification was performed.".to_owned(),
            "Modbus logical addresses do not reveal physical process meaning without operator context.".to_owned(),
        ],
    }
}

fn modbus_write_policy_candidate(
    function_codes: &BTreeSet<String>,
    write_observations: &[String],
) -> PolicyCandidate {
    let writes = function_codes
        .iter()
        .filter(|code| matches!(code.as_str(), "0x05" | "0x06" | "0x0F" | "0x10"))
        .cloned()
        .collect::<Vec<_>>()
        .join(",");

    PolicyCandidate {
        id: "CANDIDATE-MODBUS-WRITES-001".to_owned(),
        gateway_family: "rustshield-modbus".to_owned(),
        basis: format!(
            "Observed Modbus write function code(s) {writes} in offline capture; evidence refs: {}.",
            write_observations.join(",")
        ),
        trigger: format!("function_code in [{writes}]"),
        required_state: Some("Unknown".to_owned()),
        recommended_policy:
            "Block or condition Modbus writes until approved clients, logical addresses and safe process states are known."
                .to_owned(),
        validation_needed: vec![
            "Confirm approved Modbus clients and servers.".to_owned(),
            "Map observed coils/registers to physical process meaning.".to_owned(),
            "Define safe-state requirements before enforcing an inline gateway policy.".to_owned(),
        ],
        limitations: vec![
            "Candidate is not an enforceable policy without OT inventory and process context.".to_owned(),
            "Generated from observed traffic only; absence of other writes in the PCAP is not proof of absence.".to_owned(),
        ],
    }
}

fn mavlink_observation(
    id: String,
    flow_id: String,
    packet: &ParsedPacket,
    frame: &MavlinkFrame,
    observed_mode: Option<FlightModeClassification>,
    target_mode: FlightModeClassification,
) -> Observation {
    let mut fields = BTreeMap::from([
        (
            "src".to_owned(),
            format!("udp://{}:{}", packet.src_addr, packet.src_port),
        ),
        (
            "dst".to_owned(),
            format!("udp://{}:{}", packet.dst_addr, packet.dst_port),
        ),
        ("version".to_owned(), frame.version.as_str().to_owned()),
        ("sequence".to_owned(), frame.sequence.to_string()),
        ("system_id".to_owned(), frame.system_id.to_string()),
        ("component_id".to_owned(), frame.component_id.to_string()),
        ("message_id".to_owned(), frame.message_id.to_string()),
        ("message_name".to_owned(), frame.message_name().to_owned()),
        ("signed".to_owned(), frame.signed.to_string()),
    ]);

    if let Some(heartbeat) = frame.heartbeat() {
        fields.insert(
            "vehicle_type".to_owned(),
            heartbeat.vehicle_type.to_string(),
        );
        fields.insert("autopilot".to_owned(), heartbeat.autopilot.to_string());
        fields.insert("base_mode".to_owned(), heartbeat.base_mode.to_string());
        fields.insert("custom_mode".to_owned(), heartbeat.custom_mode.to_string());
        fields.insert(
            "system_status".to_owned(),
            heartbeat.system_status.to_string(),
        );
        fields.insert(
            "mode_classification".to_owned(),
            observed_mode
                .unwrap_or(FlightModeClassification::Unknown)
                .as_str()
                .to_owned(),
        );
    }

    if let Some(command) = frame.command() {
        fields.insert("carrier".to_owned(), command.carrier.to_owned());
        fields.insert("command".to_owned(), command.command_id.to_string());
        fields.insert("command_name".to_owned(), command.command_name().to_owned());
        fields.insert(
            "target_system".to_owned(),
            command.target_system.to_string(),
        );
        fields.insert(
            "target_component".to_owned(),
            command.target_component.to_string(),
        );
        fields.insert("param1".to_owned(), format_float(command.param1));
        fields.insert("param2".to_owned(), format_float(command.param2));
        fields.insert(
            "arm_attempt".to_owned(),
            command.is_arm_attempt().to_string(),
        );
        fields.insert("force_arm".to_owned(), command.is_force_arm().to_string());
        fields.insert(
            "target_mode_classification".to_owned(),
            target_mode.as_str().to_owned(),
        );
        if let Some(criticality) = command.criticality() {
            fields.insert("criticality".to_owned(), criticality.as_str().to_owned());
        }
    } else if let Some(criticality) = mavlink::message_criticality(frame.message_id) {
        fields.insert("criticality".to_owned(), criticality.as_str().to_owned());
    }

    Observation {
        id,
        protocol: "mavlink".to_owned(),
        timestamp: None,
        kind: frame.message_name().to_owned(),
        fields,
        safety_classification: Some(mavlink_safety_classification(frame).to_owned()),
        evidence_ref: Some(flow_id),
        confidence: Confidence::High,
        limitations: vec![
            "Observed from offline PCAP only; no command was sent or replayed.".to_owned(),
            "MAVLink CRC, dialect-specific semantics and signatures are not cryptographically validated by this auditor.".to_owned(),
        ],
    }
}

fn mavlink_frame_is_critical(frame: &MavlinkFrame) -> bool {
    frame
        .command()
        .and_then(|command| command.criticality())
        .is_some_and(|criticality| matches!(criticality, Criticality::Critical | Criticality::High))
        || mavlink::message_criticality(frame.message_id).is_some_and(|criticality| {
            matches!(criticality, Criticality::Critical | Criticality::High)
        })
}

fn mavlink_safety_classification(frame: &MavlinkFrame) -> &'static str {
    if frame.message_id == mavlink::MSG_HEARTBEAT {
        return "state-observation";
    }
    if frame.message_id == mavlink::MSG_SETUP_SIGNING {
        return "sensitive-signing-setup";
    }
    if frame
        .command()
        .and_then(|command| command.criticality())
        .is_some()
        || mavlink::message_criticality(frame.message_id).is_some_and(|criticality| {
            matches!(criticality, Criticality::Critical | Criticality::High)
        })
    {
        return "critical-command";
    }
    "telemetry-or-unknown"
}

fn mavlink_risk(
    risk_id: &str,
    title: &str,
    severity: Severity,
    evidence_refs: Vec<String>,
    endpoints: &BTreeSet<String>,
    address_to_asset_id: &BTreeMap<String, String>,
    recommendation: &str,
) -> RiskFinding {
    RiskFinding {
        risk_id: risk_id.to_owned(),
        title: title.to_owned(),
        severity,
        confidence: Confidence::High,
        evidence_refs,
        affected_assets: endpoints
            .iter()
            .filter_map(|address| address_to_asset_id.get(address).cloned())
            .collect(),
        recommendation: recommendation.to_owned(),
        limitations: vec![
            "Offline capture can identify the MAVLink message, not prove vehicle acceptance or operator intent.".to_owned(),
            "Source identity comes from packet metadata and is not strong authentication.".to_owned(),
        ],
    }
}

fn mavlink_arm_auto_policy_candidate(arm_observations: &[String]) -> PolicyCandidate {
    PolicyCandidate {
        id: "CANDIDATE-MAVLINK-ARM-AUTO-001".to_owned(),
        gateway_family: "rustshield-mavlink".to_owned(),
        basis: format!(
            "Observed MAVLink arming attempt(s) in offline capture; evidence refs: {}.",
            arm_observations.join(",")
        ),
        trigger:
            "message in [COMMAND_LONG,COMMAND_INT] and command=MAV_CMD_COMPONENT_ARM_DISARM and param1=1"
                .to_owned(),
        required_state: Some("Automatic | Unknown".to_owned()),
        recommended_policy:
            "Block non-certified arming attempts when ArduPilot Copter HEARTBEAT indicates Automatic mode; apply conservative handling when mode is Unknown."
                .to_owned(),
        validation_needed: vec![
            "Validate ArduPilot Copter HEARTBEAT custom_mode classification in SITL.".to_owned(),
            "Define certified source identity policy for GCS-to-vehicle traffic.".to_owned(),
            "Confirm signing enforcement separately; observed signing flags are not authentication.".to_owned(),
        ],
        limitations: vec![
            "Candidate is derived from offline observation and is not an enforceable gateway policy by itself.".to_owned(),
            "Only ArduPilot Copter custom_mode == 3 is classified as Automatic for MVP 0.1.".to_owned(),
        ],
    }
}

fn format_float(value: f32) -> String {
    if value.fract().abs() < 0.001 {
        format!("{value:.0}")
    } else {
        format!("{value:.3}")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn rejects_missing_input() {
        let missing = Path::new("__missing_capture_for_test__.pcap");
        let err = validate_offline_input(missing).unwrap_err();
        assert_eq!(err, CliError::InputNotFound(missing.to_path_buf()));
    }

    #[test]
    fn analyzes_minimal_legacy_pcap() {
        let path = write_temp_capture("minimal.pcap", &minimal_pcap());
        let report = analyze_offline_pcap(&path).unwrap();
        fs::remove_file(&path).ok();

        assert_eq!(report.summary.operation_mode, "offline-pcap");
        assert_eq!(report.flows.len(), 1);
        assert_eq!(report.flows[0].src, "tcp://192.0.2.20:40000");
        assert_eq!(report.flows[0].dst, "tcp://192.0.2.10:502");
        assert!(!report.limitations.is_empty());
    }

    #[test]
    fn analyzes_minimal_pcapng() {
        let path = write_temp_capture("minimal.pcapng", &minimal_pcapng());
        let report = analyze_offline_pcap(&path).unwrap();
        fs::remove_file(&path).ok();

        assert_eq!(report.flows.len(), 1);
        assert_eq!(report.flows[0].src, "tcp://192.0.2.20:40000");
        assert_eq!(report.flows[0].dst, "tcp://192.0.2.10:502");
    }

    #[test]
    fn classifies_modbus_read_and_write_from_pcap() {
        let packets = vec![
            ethernet_ipv4_tcp_packet_with_payload(
                40000,
                502,
                &modbus_read_holding_registers(0x1000),
            ),
            ethernet_ipv4_tcp_packet_with_payload(40000, 502, &modbus_write_single_coil(0x1001)),
        ];
        let path = write_temp_capture("modbus-read-write.pcap", &pcap_with_packets(&packets));

        let report = analyze_offline_pcap(&path).unwrap();
        fs::remove_file(&path).ok();

        assert!(report
            .summary
            .protocols_detected
            .contains(&"modbus-tcp".to_owned()));
        assert!(report
            .summary
            .main_risks
            .contains(&"RISK-MODBUS-WRITE-001".to_owned()));
        assert_eq!(report.observations.len(), 2);
        assert!(report
            .observations
            .iter()
            .any(|obs| obs.fields.get("function_code") == Some(&"0x03".to_owned())));
        assert!(report
            .observations
            .iter()
            .any(|obs| obs.fields.get("target") == Some(&"coil:0x0001".to_owned())));
        assert!(report
            .risk_findings
            .iter()
            .any(|risk| risk.risk_id == "RISK-MODBUS-DIRECT-PLC-001"));
        assert_eq!(report.policy_candidates.len(), 1);
    }

    #[test]
    fn tolerates_modbus_like_malformed_payload_without_panic() {
        let packet = ethernet_ipv4_tcp_packet_with_payload(40000, 502, &[0, 1, 0, 0, 0, 6, 1]);
        let path = write_temp_capture("modbus-malformed.pcap", &pcap_with_packets(&[packet]));

        let report = analyze_offline_pcap(&path).unwrap();
        fs::remove_file(&path).ok();

        assert!(report.observations.is_empty());
        assert!(report
            .limitations
            .iter()
            .any(|limitation| limitation.contains("Modbus-like TCP payload")));
    }

    #[test]
    fn classifies_mavlink_heartbeat_and_arm_command_from_pcap() {
        let packets = vec![
            ethernet_ipv4_udp_packet_with_payload(
                14550,
                14551,
                &mavlink_v2_frame(0, 1, 1, &mavlink_heartbeat_payload(3, 2, 3), false),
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
        ];
        let path = write_temp_capture("mavlink-heartbeat-arm.pcap", &pcap_with_packets(&packets));

        let report = analyze_offline_pcap(&path).unwrap();
        fs::remove_file(&path).ok();

        assert!(report
            .summary
            .protocols_detected
            .contains(&"mavlink".to_owned()));
        assert!(report
            .summary
            .main_risks
            .contains(&"RISK-MAVLINK-ARMING-001".to_owned()));
        assert!(report
            .summary
            .main_risks
            .contains(&"RISK-MAVLINK-UNSIGNED-001".to_owned()));
        assert!(report.observations.iter().any(|obs| obs.kind == "HEARTBEAT"
            && obs.fields.get("mode_classification") == Some(&"Automatic".to_owned())));
        assert!(report
            .observations
            .iter()
            .any(|obs| obs.fields.get("command_name")
                == Some(&"MAV_CMD_COMPONENT_ARM_DISARM".to_owned())));
        assert!(report
            .policy_candidates
            .iter()
            .any(|candidate| candidate.id == "CANDIDATE-MAVLINK-ARM-AUTO-001"));
    }

    #[test]
    fn observes_mavlink_signed_flag_without_claiming_authentication() {
        let packet = ethernet_ipv4_udp_packet_with_payload(
            14550,
            14551,
            &mavlink_v2_frame(0, 1, 1, &mavlink_heartbeat_payload(0, 2, 3), true),
        );
        let path = write_temp_capture("mavlink-signed.pcap", &pcap_with_packets(&[packet]));

        let report = analyze_offline_pcap(&path).unwrap();
        fs::remove_file(&path).ok();

        assert!(report
            .observations
            .iter()
            .any(|obs| obs.fields.get("signed") == Some(&"true".to_owned())));
        assert!(report
            .limitations
            .iter()
            .any(|limitation| limitation.contains("not cryptographically validated")));
    }

    #[test]
    fn tolerates_mavlink_like_malformed_udp_payload_without_panic() {
        let packet = ethernet_ipv4_udp_packet_with_payload(14550, 14551, &[0xFD, 33, 0]);
        let path = write_temp_capture("mavlink-malformed.pcap", &pcap_with_packets(&[packet]));

        let report = analyze_offline_pcap(&path).unwrap();
        fs::remove_file(&path).ok();

        assert!(report.observations.is_empty());
        assert!(report
            .limitations
            .iter()
            .any(|limitation| limitation.contains("MAVLink-like UDP payload")));
    }

    #[test]
    fn rejects_corrupt_capture_without_panic() {
        let path = write_temp_capture("corrupt.pcap", &[0, 1, 2, 3]);
        let err = analyze_offline_pcap(&path).unwrap_err();
        fs::remove_file(&path).ok();

        assert!(matches!(err, CaptureError::Format(_)));
    }

    pub(crate) fn write_temp_capture(name: &str, bytes: &[u8]) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("rustshield-{nonce}-{name}"));
        fs::write(&path, bytes).unwrap();
        path
    }

    pub(crate) fn minimal_pcap() -> Vec<u8> {
        let packet = ethernet_ipv4_tcp_packet();
        pcap_with_packets(&[packet])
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

    pub(crate) fn minimal_pcapng() -> Vec<u8> {
        let packet = ethernet_ipv4_tcp_packet();
        let padded_len = packet.len().div_ceil(4) * 4;
        let epb_len = 32 + padded_len;
        let mut bytes = Vec::new();

        bytes.extend_from_slice(&0x0a0d0d0a_u32.to_le_bytes());
        bytes.extend_from_slice(&28_u32.to_le_bytes());
        bytes.extend_from_slice(&0x1a2b3c4d_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&(-1_i64).to_le_bytes());
        bytes.extend_from_slice(&28_u32.to_le_bytes());

        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&20_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&65_535_u32.to_le_bytes());
        bytes.extend_from_slice(&20_u32.to_le_bytes());

        bytes.extend_from_slice(&6_u32.to_le_bytes());
        bytes.extend_from_slice(&(epb_len as u32).to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&packet);
        bytes.resize(bytes.len() + (padded_len - packet.len()), 0);
        bytes.extend_from_slice(&(epb_len as u32).to_le_bytes());

        bytes
    }

    fn ethernet_ipv4_tcp_packet() -> Vec<u8> {
        ethernet_ipv4_tcp_packet_with_payload(40000, 502, &[])
    }

    fn ethernet_ipv4_tcp_packet_with_payload(
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0, 1, 2, 3, 4, 5]);
        bytes.extend_from_slice(&[6, 7, 8, 9, 10, 11]);
        bytes.extend_from_slice(&0x0800_u16.to_be_bytes());
        let total_len = 20 + 20 + payload.len();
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
            6,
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
        bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0x00, 0, 0, 0, 0]);
        bytes.extend_from_slice(payload);
        bytes
    }

    fn ethernet_ipv4_udp_packet_with_payload(
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0, 1, 2, 3, 4, 5]);
        bytes.extend_from_slice(&[6, 7, 8, 9, 10, 11]);
        bytes.extend_from_slice(&0x0800_u16.to_be_bytes());
        let total_len = 20 + 8 + payload.len();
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
            17,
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
        bytes.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        bytes.extend_from_slice(&0_u16.to_be_bytes());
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
}
