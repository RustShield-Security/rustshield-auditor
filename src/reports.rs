use crate::core::{EvidenceReport, Severity};

pub fn render_json(report: &EvidenceReport) -> Result<String, ReportRenderError> {
    report.validate_for_export()?;
    serde_json::to_string_pretty(report).map_err(ReportRenderError::Json)
}

pub fn render_markdown(report: &EvidenceReport) -> Result<String, ReportRenderError> {
    report.validate_for_export()?;

    let mut out = String::new();
    out.push_str("# ");
    out.push_str(&report.summary.title);
    out.push_str("\n\n");

    out.push_str("## Resumen ejecutivo\n\n");
    push_field(&mut out, "Entorno", &report.summary.environment);
    push_field(
        &mut out,
        "Modo de operacion",
        &report.summary.operation_mode,
    );
    if let Some(duration) = &report.summary.duration {
        push_field(&mut out, "Duracion", duration);
    }
    push_list(
        &mut out,
        "Protocolos detectados",
        &report.summary.protocols_detected,
    );
    push_list(&mut out, "Riesgos principales", &report.summary.main_risks);
    push_list(
        &mut out,
        "Recomendaciones inmediatas",
        &report.summary.immediate_recommendations,
    );

    out.push_str("## Alcance y modo de operacion\n\n");
    push_field(&mut out, "Fuente", &report.scope.source);
    push_list(&mut out, "Notas", &report.scope.notes);

    out.push_str("## Inventario observado\n\n");
    if report.inventory.is_empty() {
        out.push_str("- No assets observed.\n\n");
    } else {
        for asset in &report.inventory {
            out.push_str("- `");
            out.push_str(&asset.id);
            out.push_str("`: ");
            out.push_str(asset.inferred_role.as_deref().unwrap_or("role unknown"));
            out.push_str(" (confidence: ");
            out.push_str(&format!("{:?}", asset.confidence).to_lowercase());
            out.push_str(")\n");
        }
        out.push('\n');
    }

    out.push_str("## Actividad por protocolo\n\n");
    for observation in &report.observations {
        out.push_str("- `");
        out.push_str(&observation.id);
        out.push_str("` ");
        out.push_str(&observation.protocol);
        out.push_str(" / ");
        out.push_str(&observation.kind);
        out.push('\n');
    }
    out.push('\n');

    out.push_str("## Riesgos iniciales\n\n");
    for risk in &report.risk_findings {
        out.push_str("- `");
        out.push_str(&risk.risk_id);
        out.push_str("` ");
        out.push_str(&risk.title);
        out.push_str(" (severity: ");
        out.push_str(severity_label(risk.severity));
        out.push_str(")\n");
    }
    out.push('\n');

    out.push_str("## Policy candidates\n\n");
    for candidate in &report.policy_candidates {
        out.push_str("- `");
        out.push_str(&candidate.id);
        out.push_str("` for `");
        out.push_str(&candidate.gateway_family);
        out.push_str("`: ");
        out.push_str(&candidate.basis);
        out.push('\n');
    }
    out.push('\n');

    out.push_str("## Limitaciones\n\n");
    for limitation in &report.limitations {
        out.push_str("- ");
        out.push_str(limitation);
        out.push('\n');
    }
    out.push('\n');

    out.push_str("## Artefactos y hashes\n\n");
    out.push_str("- See `manifest.json` for artifact references and hashes.\n\n");

    out.push_str("## Referencias\n\n");
    for reference in &report.references {
        out.push_str("- ");
        out.push_str(&reference.title);
        if let Some(url) = &reference.url {
            out.push_str(": ");
            out.push_str(url);
        }
        out.push('\n');
    }

    Ok(out)
}

fn push_field(out: &mut String, label: &str, value: &str) {
    out.push_str("- ");
    out.push_str(label);
    out.push_str(": ");
    out.push_str(value);
    out.push('\n');
}

fn push_list(out: &mut String, title: &str, items: &[String]) {
    out.push_str("- ");
    out.push_str(title);
    out.push_str(":\n");
    if items.is_empty() {
        out.push_str("  - None\n");
    } else {
        for item in items {
            out.push_str("  - ");
            out.push_str(item);
            out.push('\n');
        }
    }
    out.push('\n');
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

#[derive(Debug)]
pub enum ReportRenderError {
    Model(crate::core::EvidenceModelError),
    Json(serde_json::Error),
}

impl From<crate::core::EvidenceModelError> for ReportRenderError {
    fn from(value: crate::core::EvidenceModelError) -> Self {
        Self::Model(value)
    }
}

impl std::fmt::Display for ReportRenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Model(err) => write!(f, "{err}"),
            Self::Json(err) => write!(f, "failed to render JSON report: {err}"),
        }
    }
}

impl std::error::Error for ReportRenderError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::tests::sample_report;

    #[test]
    fn renders_stable_json_report() {
        let json = render_json(&sample_report()).unwrap();

        assert!(json.contains("\"operation_mode\": \"offline-pcap\""));
        assert!(json.contains("\"risk_id\": \"RISK-MODBUS-WRITE-001\""));
        assert!(json.contains("\"id\": \"CANDIDATE-MODBUS-WRITE-COIL-001\""));
    }

    #[test]
    fn renders_markdown_report_from_model() {
        let markdown = render_markdown(&sample_report()).unwrap();

        assert!(markdown.starts_with("# RustShield Field Auditor Evidence Report"));
        assert!(markdown.contains("## Riesgos iniciales"));
        assert!(markdown.contains("`RISK-MODBUS-WRITE-001`"));
        assert!(markdown.contains("## Limitaciones"));
    }
}
