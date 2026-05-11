use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct EvidenceManifest {
    pub schema_version: String,
    pub tool_name: String,
    pub tool_version: String,
    pub generated_at: String,
    pub operation_mode: String,
    pub input_refs: Vec<ArtifactRef>,
    pub output_artifacts: Vec<ArtifactRef>,
    pub command_line: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub limitations: Vec<String>,
    pub hashes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct ArtifactRef {
    pub id: String,
    pub path: String,
    pub sha256: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceReport {
    pub summary: ReportSummary,
    pub scope: ReportScope,
    pub inventory: Vec<Asset>,
    pub flows: Vec<Flow>,
    pub observations: Vec<Observation>,
    pub risk_findings: Vec<RiskFinding>,
    pub policy_candidates: Vec<PolicyCandidate>,
    pub limitations: Vec<String>,
    pub references: Vec<Reference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    pub title: String,
    pub environment: String,
    pub operation_mode: String,
    pub duration: Option<String>,
    pub protocols_detected: Vec<String>,
    pub main_risks: Vec<String>,
    pub immediate_recommendations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportScope {
    pub source: String,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub id: String,
    pub observed_addresses: Vec<String>,
    pub protocols: Vec<String>,
    pub inferred_role: Option<String>,
    pub confidence: Confidence,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    pub id: String,
    pub src: String,
    pub dst: String,
    pub transport: String,
    pub protocol_hint: Option<String>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub counters: BTreeMap<String, u64>,
    pub observations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub id: String,
    pub protocol: String,
    pub timestamp: Option<String>,
    pub kind: String,
    pub fields: BTreeMap<String, String>,
    pub safety_classification: Option<String>,
    pub evidence_ref: Option<String>,
    pub confidence: Confidence,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskFinding {
    pub risk_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub evidence_refs: Vec<String>,
    pub affected_assets: Vec<String>,
    pub recommendation: String,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCandidate {
    pub id: String,
    pub gateway_family: String,
    pub basis: String,
    pub trigger: String,
    pub required_state: Option<String>,
    pub recommended_policy: String,
    pub validation_needed: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reference {
    pub title: String,
    pub url: Option<String>,
}

impl EvidenceReport {
    pub fn validate_for_export(&self) -> Result<(), EvidenceModelError> {
        if self.limitations.is_empty() {
            return Err(EvidenceModelError::MissingLimitations);
        }

        for finding in &self.risk_findings {
            if finding.evidence_refs.is_empty() {
                return Err(EvidenceModelError::RiskWithoutEvidence(
                    finding.risk_id.clone(),
                ));
            }
            if finding.limitations.is_empty() {
                return Err(EvidenceModelError::RiskWithoutLimitations(
                    finding.risk_id.clone(),
                ));
            }
        }

        for candidate in &self.policy_candidates {
            if candidate.limitations.is_empty() {
                return Err(EvidenceModelError::PolicyCandidateWithoutLimitations(
                    candidate.id.clone(),
                ));
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceModelError {
    MissingLimitations,
    RiskWithoutEvidence(String),
    RiskWithoutLimitations(String),
    PolicyCandidateWithoutLimitations(String),
}

impl std::fmt::Display for EvidenceModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingLimitations => write!(f, "evidence report must include limitations"),
            Self::RiskWithoutEvidence(id) => write!(f, "risk finding `{id}` has no evidence refs"),
            Self::RiskWithoutLimitations(id) => {
                write!(f, "risk finding `{id}` has no limitations")
            }
            Self::PolicyCandidateWithoutLimitations(id) => {
                write!(f, "policy candidate `{id}` has no limitations")
            }
        }
    }
}

impl std::error::Error for EvidenceModelError {}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn report_requires_limitations() {
        let mut report = sample_report();
        report.limitations.clear();

        assert_eq!(
            report.validate_for_export().unwrap_err(),
            EvidenceModelError::MissingLimitations
        );
    }

    pub fn sample_report() -> EvidenceReport {
        let mut fields = BTreeMap::new();
        fields.insert("function_code".to_owned(), "0x05".to_owned());
        fields.insert("target".to_owned(), "coil:0x0001".to_owned());

        EvidenceReport {
            summary: ReportSummary {
                title: "RustShield Field Auditor Evidence Report".to_owned(),
                environment: "lab fixture".to_owned(),
                operation_mode: "offline-pcap".to_owned(),
                duration: None,
                protocols_detected: vec!["modbus-tcp".to_owned()],
                main_risks: vec!["RISK-MODBUS-WRITE-001".to_owned()],
                immediate_recommendations: vec![
                    "Identify the physical meaning of observed Modbus writes.".to_owned(),
                ],
            },
            scope: ReportScope {
                source: "fixture.pcap".to_owned(),
                started_at: None,
                ended_at: None,
                notes: vec!["Synthetic fixture; not field evidence.".to_owned()],
            },
            inventory: vec![Asset {
                id: "asset-001".to_owned(),
                observed_addresses: vec!["tcp://192.0.2.10:502".to_owned()],
                protocols: vec!["modbus-tcp".to_owned()],
                inferred_role: Some("modbus-server".to_owned()),
                confidence: Confidence::Medium,
                first_seen: None,
                last_seen: None,
                notes: vec!["Role inferred from TCP port and function codes.".to_owned()],
            }],
            flows: vec![Flow {
                id: "flow-001".to_owned(),
                src: "tcp://192.0.2.20:40000".to_owned(),
                dst: "tcp://192.0.2.10:502".to_owned(),
                transport: "tcp".to_owned(),
                protocol_hint: Some("modbus-tcp".to_owned()),
                first_seen: None,
                last_seen: None,
                counters: BTreeMap::from([("packets".to_owned(), 1)]),
                observations: vec!["obs-001".to_owned()],
            }],
            observations: vec![Observation {
                id: "obs-001".to_owned(),
                protocol: "modbus-tcp".to_owned(),
                timestamp: None,
                kind: "write-single-coil".to_owned(),
                fields,
                safety_classification: Some("mutation".to_owned()),
                evidence_ref: Some("flow-001".to_owned()),
                confidence: Confidence::High,
                limitations: vec![
                    "Physical meaning of the coil is unknown from Modbus alone.".to_owned()
                ],
            }],
            risk_findings: vec![RiskFinding {
                risk_id: "RISK-MODBUS-WRITE-001".to_owned(),
                title: "Modbus write observed".to_owned(),
                severity: Severity::Medium,
                confidence: Confidence::High,
                evidence_refs: vec!["obs-001".to_owned()],
                affected_assets: vec!["asset-001".to_owned()],
                recommendation: "Identify physical meaning before creating an enforceable policy."
                    .to_owned(),
                limitations: vec!["No process context was available.".to_owned()],
            }],
            policy_candidates: vec![PolicyCandidate {
                id: "CANDIDATE-MODBUS-WRITE-COIL-001".to_owned(),
                gateway_family: "rustshield-modbus".to_owned(),
                basis: "Observed Write Single Coil to address 0x0001.".to_owned(),
                trigger: "function_code=0x05,target=coil:0x0001".to_owned(),
                required_state: Some("Unknown".to_owned()),
                recommended_policy:
                    "Block or condition writes after process meaning and safe state are known."
                        .to_owned(),
                validation_needed: vec![
                    "Identify the physical meaning of coil 0x0001.".to_owned(),
                    "Define safe process state variable.".to_owned(),
                ],
                limitations: vec![
                    "Candidate is not an enforceable policy without process context.".to_owned(),
                ],
            }],
            limitations: vec![
                "Offline fixture only; not representative of a complete field audit.".to_owned(),
            ],
            references: vec![Reference {
                title: "MODBUS Application Protocol Specification V1.1b3".to_owned(),
                url: Some(
                    "https://www.modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf".to_owned(),
                ),
            }],
        }
    }
}
