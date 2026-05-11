use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use crate::capture;
use crate::config::{OperationMode, RuntimeConfig};
use crate::evidence_pack;
use crate::lab_fixtures;
use crate::logging;
use crate::passive_capture::{self, PassiveCaptureConfig};

const HELP: &str = "\
RustShield Field Auditor

Usage:
  rustshield-auditor --help
  rustshield-auditor analyze-pcap <pcap-path> --out <output-dir>
  rustshield-auditor validate-fixtures --out <output-dir>
  rustshield-auditor capture-passive --interface <iface> --duration-seconds <n> --out <output-dir> --i-understand-passive-capture

Defaults:
  mode: offline-pcap unless capture-passive is explicitly requested
  network transmit: disabled
  live capture: disabled unless capture-passive is explicitly requested

Commands:
  analyze-pcap    Analyze an offline capture and write a reproducible evidence pack.
  validate-fixtures
                  Generate sanitized lab fixtures, analyze them and compare expected risks.
  capture-passive
                  Listen on a local interface, write a PCAP and analyze it. Requires explicit confirmation.
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    AnalyzePcap(AnalyzePcapArgs),
    ValidateFixtures(ValidateFixturesArgs),
    CapturePassive(CapturePassiveArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzePcapArgs {
    pub input: PathBuf,
    pub out_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateFixturesArgs {
    pub out_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturePassiveArgs {
    pub interface: String,
    pub duration_seconds: u64,
    pub out_dir: PathBuf,
    pub max_bytes: u64,
    pub max_packets: u64,
    pub confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    MissingCommand,
    UnknownCommand(String),
    MissingInput,
    MissingInterface,
    MissingDuration,
    MissingOutDir,
    MissingCaptureConfirmation,
    InvalidNumericArgument(String),
    UnexpectedArgument(String),
    InputNotFound(PathBuf),
    InputNotFile(PathBuf),
    UnsupportedMode(OperationMode),
    UnsafeRuntimeConfig,
    AnalysisFailed(String),
    EvidencePackFailed(String),
    FixtureValidationFailed(String),
    PassiveCaptureFailed(String),
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingCommand => write!(f, "missing command. Use --help for usage."),
            Self::UnknownCommand(cmd) => {
                write!(f, "unknown command `{cmd}`. Use --help for usage.")
            }
            Self::MissingInput => write!(f, "missing PCAP path for analyze-pcap."),
            Self::MissingInterface => write!(f, "missing --interface <iface> for capture-passive."),
            Self::MissingDuration => {
                write!(f, "missing --duration-seconds <n> for capture-passive.")
            }
            Self::MissingOutDir => write!(f, "missing --out <output-dir> for analyze-pcap."),
            Self::MissingCaptureConfirmation => write!(
                f,
                "capture-passive requires --i-understand-passive-capture to confirm local authorization and receive-only intent"
            ),
            Self::InvalidNumericArgument(arg) => write!(f, "invalid numeric argument `{arg}`."),
            Self::UnexpectedArgument(arg) => write!(f, "unexpected argument `{arg}`."),
            Self::InputNotFound(path) => {
                write!(f, "input capture does not exist: {}", path.display())
            }
            Self::InputNotFile(path) => {
                write!(f, "input capture is not a file: {}", path.display())
            }
            Self::UnsupportedMode(mode) => {
                write!(f, "unsupported operation mode for MVP 0.1: {mode}")
            }
            Self::UnsafeRuntimeConfig => write!(f, "runtime config is not passive/offline-safe"),
            Self::AnalysisFailed(err) => write!(f, "offline analysis failed: {err}"),
            Self::EvidencePackFailed(err) => write!(f, "evidence pack failed: {err}"),
            Self::FixtureValidationFailed(err) => write!(f, "fixture validation failed: {err}"),
            Self::PassiveCaptureFailed(err) => write!(f, "passive capture failed: {err}"),
        }
    }
}

impl std::error::Error for CliError {}

pub fn run<I, S>(args: I) -> Result<(), CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let command = parse(args)?;
    let config = config_for_command(&command)?;
    logging::init(&config);

    match command {
        Command::Help => {
            println!("{HELP}");
            Ok(())
        }
        Command::AnalyzePcap(args) => run_analyze_pcap(args, &config),
        Command::ValidateFixtures(args) => run_validate_fixtures(args, &config),
        Command::CapturePassive(args) => run_capture_passive(args, &config),
    }
}

fn config_for_command(command: &Command) -> Result<RuntimeConfig, CliError> {
    let config = match command {
        Command::CapturePassive(_) => RuntimeConfig::listen_only(),
        Command::Help | Command::AnalyzePcap(_) | Command::ValidateFixtures(_) => {
            RuntimeConfig::default()
        }
    };

    let valid = match command {
        Command::CapturePassive(_) => config.validate_listen_only(),
        Command::Help | Command::AnalyzePcap(_) | Command::ValidateFixtures(_) => {
            config.validate_passive_defaults()
        }
    };

    if valid {
        Ok(config)
    } else {
        Err(CliError::UnsafeRuntimeConfig)
    }
}

pub fn parse<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut args = args
        .into_iter()
        .map(Into::into)
        .map(|value| value.to_string_lossy().into_owned());

    let _program = args.next();
    let Some(command) = args.next() else {
        return Err(CliError::MissingCommand);
    };

    match command.as_str() {
        "--help" | "-h" => Ok(Command::Help),
        "analyze-pcap" => parse_analyze_pcap(args.collect()),
        "validate-fixtures" => parse_validate_fixtures(args.collect()),
        "capture-passive" => parse_capture_passive(args.collect()),
        other => Err(CliError::UnknownCommand(other.to_owned())),
    }
}

fn parse_analyze_pcap(args: Vec<String>) -> Result<Command, CliError> {
    let mut input: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut index = 0;

    while index < args.len() {
        match args[index].as_str() {
            "--out" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(CliError::MissingOutDir);
                };
                out_dir = Some(PathBuf::from(value));
            }
            value if value.starts_with('-') => {
                return Err(CliError::UnexpectedArgument(value.to_owned()));
            }
            value => {
                if input.is_some() {
                    return Err(CliError::UnexpectedArgument(value.to_owned()));
                }
                input = Some(PathBuf::from(value));
            }
        }
        index += 1;
    }

    let input = input.ok_or(CliError::MissingInput)?;
    let out_dir = out_dir.ok_or(CliError::MissingOutDir)?;

    Ok(Command::AnalyzePcap(AnalyzePcapArgs { input, out_dir }))
}

fn parse_validate_fixtures(args: Vec<String>) -> Result<Command, CliError> {
    let mut out_dir: Option<PathBuf> = None;
    let mut index = 0;

    while index < args.len() {
        match args[index].as_str() {
            "--out" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(CliError::MissingOutDir);
                };
                out_dir = Some(PathBuf::from(value));
            }
            value => return Err(CliError::UnexpectedArgument(value.to_owned())),
        }
        index += 1;
    }

    let out_dir = out_dir.ok_or(CliError::MissingOutDir)?;
    Ok(Command::ValidateFixtures(ValidateFixturesArgs { out_dir }))
}

fn parse_capture_passive(args: Vec<String>) -> Result<Command, CliError> {
    let mut interface: Option<String> = None;
    let mut duration_seconds: Option<u64> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut max_bytes = 10 * 1024 * 1024;
    let mut max_packets = 10_000;
    let mut confirmed = false;
    let mut index = 0;

    while index < args.len() {
        match args[index].as_str() {
            "--interface" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(CliError::MissingInterface);
                };
                interface = Some(value.to_owned());
            }
            "--duration-seconds" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(CliError::MissingDuration);
                };
                duration_seconds = Some(parse_positive_u64(value)?);
            }
            "--out" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(CliError::MissingOutDir);
                };
                out_dir = Some(PathBuf::from(value));
            }
            "--max-bytes" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(CliError::InvalidNumericArgument("--max-bytes".to_owned()));
                };
                max_bytes = parse_positive_u64(value)?;
            }
            "--max-packets" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(CliError::InvalidNumericArgument("--max-packets".to_owned()));
                };
                max_packets = parse_positive_u64(value)?;
            }
            "--i-understand-passive-capture" => {
                confirmed = true;
            }
            value => return Err(CliError::UnexpectedArgument(value.to_owned())),
        }
        index += 1;
    }

    let interface = interface.ok_or(CliError::MissingInterface)?;
    let duration_seconds = duration_seconds.ok_or(CliError::MissingDuration)?;
    let out_dir = out_dir.ok_or(CliError::MissingOutDir)?;
    if !confirmed {
        return Err(CliError::MissingCaptureConfirmation);
    }

    Ok(Command::CapturePassive(CapturePassiveArgs {
        interface,
        duration_seconds,
        out_dir,
        max_bytes,
        max_packets,
        confirmed,
    }))
}

fn parse_positive_u64(value: &str) -> Result<u64, CliError> {
    let parsed = value
        .parse::<u64>()
        .map_err(|_| CliError::InvalidNumericArgument(value.to_owned()))?;
    if parsed == 0 {
        return Err(CliError::InvalidNumericArgument(value.to_owned()));
    }
    Ok(parsed)
}

fn run_analyze_pcap(args: AnalyzePcapArgs, config: &RuntimeConfig) -> Result<(), CliError> {
    if config.operation_mode != OperationMode::OfflinePcap {
        return Err(CliError::UnsupportedMode(config.operation_mode));
    }

    capture::validate_offline_input(&args.input)?;
    let report = capture::analyze_offline_pcap(&args.input)
        .map_err(|err| CliError::AnalysisFailed(err.to_string()))?;
    let command_line = vec![
        "rustshield-auditor".to_owned(),
        "analyze-pcap".to_owned(),
        args.input.display().to_string(),
        "--out".to_owned(),
        args.out_dir.display().to_string(),
    ];
    let pack = evidence_pack::render_evidence_pack(&report, &args.input, command_line)
        .map_err(|err| CliError::EvidencePackFailed(err.to_string()))?;
    evidence_pack::write_evidence_pack(&args.out_dir, &pack)
        .map_err(|err| CliError::EvidencePackFailed(err.to_string()))?;

    println!(
        "offline analysis complete: manifest.json, report.json and report.md written to {}",
        args.out_dir.display()
    );
    Ok(())
}

fn run_validate_fixtures(
    args: ValidateFixturesArgs,
    config: &RuntimeConfig,
) -> Result<(), CliError> {
    if config.operation_mode != OperationMode::OfflinePcap {
        return Err(CliError::UnsupportedMode(config.operation_mode));
    }

    let summary = lab_fixtures::validate_lab_fixtures(&args.out_dir)
        .map_err(|err| CliError::FixtureValidationFailed(err.to_string()))?;

    println!(
        "lab fixture validation complete: {} case(s) passed; evidence written to {}",
        summary.cases.len(),
        args.out_dir.display()
    );
    Ok(())
}

fn run_capture_passive(args: CapturePassiveArgs, config: &RuntimeConfig) -> Result<(), CliError> {
    if config.operation_mode != OperationMode::ListenOnly || !config.validate_listen_only() {
        return Err(CliError::UnsupportedMode(config.operation_mode));
    }

    let artifacts_dir = args.out_dir.join("artifacts");
    std::fs::create_dir_all(&artifacts_dir)
        .map_err(|err| CliError::PassiveCaptureFailed(err.to_string()))?;
    let output_pcap = artifacts_dir.join("passive-capture.pcap");
    let capture_config = PassiveCaptureConfig {
        interface: args.interface.clone(),
        duration: Duration::from_secs(args.duration_seconds),
        max_bytes: args.max_bytes,
        max_packets: args.max_packets,
        output_pcap: output_pcap.clone(),
    };

    println!(
        "starting receive-only passive capture on interface `{}` for {} second(s); no packets will be transmitted",
        args.interface, args.duration_seconds
    );
    let summary = passive_capture::capture_passive(&capture_config)
        .map_err(|err| CliError::PassiveCaptureFailed(err.to_string()))?;

    let mut report = capture::analyze_offline_pcap(&summary.output_pcap)
        .map_err(|err| CliError::AnalysisFailed(err.to_string()))?;
    report.summary.operation_mode = "listen-only".to_owned();
    report.scope.notes.push(format!(
        "Passive local capture on interface `{}` for approximately {} ms.",
        summary.interface,
        summary.duration.as_millis()
    ));
    report.scope.notes.push(format!(
        "Capture limits: max_packets={}, max_bytes={}. Captured packets={}, bytes={}.",
        args.max_packets, args.max_bytes, summary.packets_captured, summary.bytes_captured
    ));
    report.limitations.push(
        "Capture was local listen-only using a receive socket; no scan, probe or protocol command was sent by the auditor."
            .to_owned(),
    );

    let command_line = vec![
        "rustshield-auditor".to_owned(),
        "capture-passive".to_owned(),
        "--interface".to_owned(),
        args.interface,
        "--duration-seconds".to_owned(),
        args.duration_seconds.to_string(),
        "--out".to_owned(),
        args.out_dir.display().to_string(),
        "--max-bytes".to_owned(),
        args.max_bytes.to_string(),
        "--max-packets".to_owned(),
        args.max_packets.to_string(),
        "--i-understand-passive-capture".to_owned(),
    ];
    let pack = evidence_pack::render_evidence_pack(&report, &summary.output_pcap, command_line)
        .map_err(|err| CliError::EvidencePackFailed(err.to_string()))?;
    evidence_pack::write_evidence_pack(&args.out_dir, &pack)
        .map_err(|err| CliError::EvidencePackFailed(err.to_string()))?;

    println!(
        "passive capture complete: {} packet(s), {} byte(s); evidence written to {}",
        summary.packets_captured,
        summary.bytes_captured,
        args.out_dir.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn parses_help() {
        assert_eq!(
            parse(["rustshield-auditor", "--help"]).unwrap(),
            Command::Help
        );
    }

    #[test]
    fn parses_analyze_pcap() {
        let command = parse([
            "rustshield-auditor",
            "analyze-pcap",
            "capture.pcap",
            "--out",
            "evidence",
        ])
        .unwrap();

        assert_eq!(
            command,
            Command::AnalyzePcap(AnalyzePcapArgs {
                input: PathBuf::from("capture.pcap"),
                out_dir: PathBuf::from("evidence"),
            })
        );
    }

    #[test]
    fn rejects_missing_out_dir() {
        let err = parse(["rustshield-auditor", "analyze-pcap", "capture.pcap"]).unwrap_err();
        assert_eq!(err, CliError::MissingOutDir);
    }

    #[test]
    fn parses_validate_fixtures() {
        let command = parse([
            "rustshield-auditor",
            "validate-fixtures",
            "--out",
            "target/public-demo",
        ])
        .unwrap();

        assert_eq!(
            command,
            Command::ValidateFixtures(ValidateFixturesArgs {
                out_dir: PathBuf::from("target/public-demo"),
            })
        );
    }

    #[test]
    fn parses_capture_passive_with_explicit_confirmation() {
        let command = parse([
            "rustshield-auditor",
            "capture-passive",
            "--interface",
            "lo",
            "--duration-seconds",
            "1",
            "--out",
            "evidence",
            "--max-bytes",
            "4096",
            "--max-packets",
            "4",
            "--i-understand-passive-capture",
        ])
        .unwrap();

        assert_eq!(
            command,
            Command::CapturePassive(CapturePassiveArgs {
                interface: "lo".to_owned(),
                duration_seconds: 1,
                out_dir: PathBuf::from("evidence"),
                max_bytes: 4096,
                max_packets: 4,
                confirmed: true,
            })
        );
    }

    #[test]
    fn capture_passive_requires_confirmation() {
        let err = parse([
            "rustshield-auditor",
            "capture-passive",
            "--interface",
            "lo",
            "--duration-seconds",
            "1",
            "--out",
            "evidence",
        ])
        .unwrap_err();

        assert_eq!(err, CliError::MissingCaptureConfirmation);
    }

    #[test]
    fn analyze_pcap_writes_markdown_and_json_reports() {
        let input = crate::capture::tests::write_temp_capture(
            "cli-minimal.pcap",
            &crate::capture::tests::minimal_pcap(),
        );
        let out_dir =
            std::env::temp_dir().join(format!("rustshield-cli-out-{}", std::process::id()));
        fs::remove_dir_all(&out_dir).ok();

        let result = run([
            "rustshield-auditor",
            "analyze-pcap",
            input.to_str().unwrap(),
            "--out",
            out_dir.to_str().unwrap(),
        ]);

        assert!(result.is_ok());
        assert!(out_dir.join("manifest.json").is_file());
        assert!(out_dir.join("report.json").is_file());
        assert!(out_dir.join("report.md").is_file());
        assert!(out_dir.join("artifacts").join("README.md").is_file());

        fs::remove_file(input).ok();
        fs::remove_dir_all(out_dir).ok();
    }

    #[test]
    fn validate_fixtures_writes_lab_summary() {
        let out_dir =
            std::env::temp_dir().join(format!("rustshield-cli-fixtures-{}", std::process::id()));
        fs::remove_dir_all(&out_dir).ok();

        let result = run([
            "rustshield-auditor",
            "validate-fixtures",
            "--out",
            out_dir.to_str().unwrap(),
        ]);

        assert!(result.is_ok());
        assert!(out_dir.join("validation-summary.md").is_file());
        assert!(out_dir.join("validation-summary.json").is_file());
        assert!(out_dir
            .join("evidence-packs")
            .join("modbus-read-write-invalid")
            .join("manifest.json")
            .is_file());
        assert!(out_dir
            .join("evidence-packs")
            .join("mavlink-heartbeat-arm-signed-invalid")
            .join("manifest.json")
            .is_file());

        fs::remove_dir_all(out_dir).ok();
    }
}
