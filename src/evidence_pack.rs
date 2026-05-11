use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::core::{ArtifactRef, EvidenceManifest, EvidenceReport};
use crate::reports;

pub const MANIFEST_NAME: &str = "manifest.json";
pub const REPORT_JSON_NAME: &str = "report.json";
pub const REPORT_MARKDOWN_NAME: &str = "report.md";
pub const ARTIFACTS_DIR: &str = "artifacts";
pub const ARTIFACTS_README_NAME: &str = "README.md";

pub fn render_evidence_pack(
    report: &EvidenceReport,
    input_path: &Path,
    command_line: Vec<String>,
) -> Result<EvidencePackRender, EvidencePackError> {
    let report_json = reports::render_json(report).map_err(EvidencePackError::Report)?;
    let report_markdown = reports::render_markdown(report).map_err(EvidencePackError::Report)?;
    let artifacts_readme = render_artifacts_readme(input_path);
    let input_sha256 = sha256_file(input_path)?;

    let mut hashes = BTreeMap::new();
    hashes.insert(
        format!("input:{}", input_path.display()),
        input_sha256.clone(),
    );
    hashes.insert(
        REPORT_JSON_NAME.to_owned(),
        sha256_hex(report_json.as_bytes()),
    );
    hashes.insert(
        REPORT_MARKDOWN_NAME.to_owned(),
        sha256_hex(report_markdown.as_bytes()),
    );
    hashes.insert(
        format!("{ARTIFACTS_DIR}/{ARTIFACTS_README_NAME}"),
        sha256_hex(artifacts_readme.as_bytes()),
    );

    let manifest = EvidenceManifest {
        schema_version: "rustshield-field-auditor.evidence-pack.v1".to_owned(),
        tool_name: env!("CARGO_PKG_NAME").to_owned(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        generated_at: reproducible_generated_at(),
        operation_mode: report.summary.operation_mode.clone(),
        input_refs: vec![ArtifactRef {
            id: "input-pcap".to_owned(),
            path: input_path.display().to_string(),
            sha256: Some(input_sha256),
            description: "Offline PCAP/PCAPNG input; referenced and hashed, not copied into the evidence pack by default.".to_owned(),
        }],
        output_artifacts: vec![
            ArtifactRef {
                id: "manifest".to_owned(),
                path: MANIFEST_NAME.to_owned(),
                sha256: None,
                description: "Evidence pack manifest; self hash is intentionally omitted to avoid recursive manifest mutation.".to_owned(),
            },
            ArtifactRef {
                id: "report-json".to_owned(),
                path: REPORT_JSON_NAME.to_owned(),
                sha256: hashes.get(REPORT_JSON_NAME).cloned(),
                description: "Machine-readable evidence report.".to_owned(),
            },
            ArtifactRef {
                id: "report-markdown".to_owned(),
                path: REPORT_MARKDOWN_NAME.to_owned(),
                sha256: hashes.get(REPORT_MARKDOWN_NAME).cloned(),
                description: "Human-readable evidence report.".to_owned(),
            },
            ArtifactRef {
                id: "artifacts-readme".to_owned(),
                path: format!("{ARTIFACTS_DIR}/{ARTIFACTS_README_NAME}"),
                sha256: hashes
                    .get(&format!("{ARTIFACTS_DIR}/{ARTIFACTS_README_NAME}"))
                    .cloned(),
                description: "Explains artifact handling and why input captures are not copied by default.".to_owned(),
            },
        ],
        command_line,
        environment: BTreeMap::from([
            ("target_os".to_owned(), std::env::consts::OS.to_owned()),
            ("target_arch".to_owned(), std::env::consts::ARCH.to_owned()),
        ]),
        limitations: report.limitations.clone(),
        hashes,
    };
    let manifest_json =
        serde_json::to_string_pretty(&manifest).map_err(EvidencePackError::ManifestJson)?;

    Ok(EvidencePackRender {
        manifest_json,
        report_json,
        report_markdown,
        artifacts_readme,
    })
}

pub fn write_evidence_pack(
    output_dir: &Path,
    pack: &EvidencePackRender,
) -> Result<(), EvidencePackError> {
    let artifacts_dir = output_dir.join(ARTIFACTS_DIR);
    fs::create_dir_all(&artifacts_dir).map_err(|err| EvidencePackError::Write {
        path: artifacts_dir,
        source: err,
    })?;

    write_file(output_dir.join(REPORT_JSON_NAME), &pack.report_json)?;
    write_file(output_dir.join(REPORT_MARKDOWN_NAME), &pack.report_markdown)?;
    write_file(
        output_dir.join(ARTIFACTS_DIR).join(ARTIFACTS_README_NAME),
        &pack.artifacts_readme,
    )?;
    write_file(output_dir.join(MANIFEST_NAME), &pack.manifest_json)?;

    Ok(())
}

fn write_file(path: PathBuf, contents: &str) -> Result<(), EvidencePackError> {
    fs::write(&path, contents).map_err(|err| EvidencePackError::Write { path, source: err })
}

fn render_artifacts_readme(input_path: &Path) -> String {
    format!(
        "# Evidence Artifacts\n\n- Input capture: `{}`\n- The input capture is referenced and hashed by `manifest.json`.\n- The input capture is not copied into this evidence pack by default because PCAP/PCAPNG files may contain sensitive network data.\n",
        input_path.display()
    )
}

fn reproducible_generated_at() -> String {
    std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(|epoch| format!("unix:{epoch}"))
        .unwrap_or_else(|| "reproducible:unspecified".to_owned())
}

fn sha256_file(path: &Path) -> Result<String, EvidencePackError> {
    let bytes = fs::read(path).map_err(|err| EvidencePackError::ReadInput {
        path: path.to_path_buf(),
        source: err,
    })?;
    Ok(sha256_hex(&bytes))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    to_hex(&hasher.finalize())
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidencePackRender {
    pub manifest_json: String,
    pub report_json: String,
    pub report_markdown: String,
    pub artifacts_readme: String,
}

#[derive(Debug)]
pub enum EvidencePackError {
    Report(crate::reports::ReportRenderError),
    ManifestJson(serde_json::Error),
    ReadInput {
        path: PathBuf,
        source: std::io::Error,
    },
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
}

impl std::fmt::Display for EvidencePackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Report(err) => write!(f, "{err}"),
            Self::ManifestJson(err) => write!(f, "failed to render manifest JSON: {err}"),
            Self::ReadInput { path, source } => {
                write!(
                    f,
                    "could not read input artifact {}: {source}",
                    path.display()
                )
            }
            Self::Write { path, source } => {
                write!(
                    f,
                    "could not write evidence artifact {}: {source}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for EvidencePackError {}

struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    bit_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buffer: [0; 64],
            buffer_len: 0,
            bit_len: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((input.len() as u64) * 8);

        if self.buffer_len > 0 {
            let needed = 64 - self.buffer_len;
            let take = needed.min(input.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&input[..take]);
            self.buffer_len += take;
            input = &input[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffer_len = 0;
            }
        }

        while input.len() >= 64 {
            self.compress(input[..64].try_into().expect("exact block"));
            input = &input[64..];
        }

        if !input.is_empty() {
            self.buffer[..input.len()].copy_from_slice(input);
            self.buffer_len = input.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..].fill(0);
            let block = self.buffer;
            self.compress(&block);
            self.buffer_len = 0;
        }

        self.buffer[self.buffer_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&self.bit_len.to_be_bytes());
        let block = self.buffer;
        self.compress(&block);

        let mut out = [0_u8; 32];
        for (index, word) in self.state.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];

        let mut w = [0_u32; 64];
        for (index, chunk) in block.chunks_exact(4).take(16).enumerate() {
            w[index] = u32::from_be_bytes(chunk.try_into().expect("word"));
        }
        for index in 16..64 {
            let s0 = w[index - 15].rotate_right(7)
                ^ w[index - 15].rotate_right(18)
                ^ (w[index - 15] >> 3);
            let s1 = w[index - 2].rotate_right(17)
                ^ w[index - 2].rotate_right(19)
                ^ (w[index - 2] >> 10);
            w[index] = w[index - 16]
                .wrapping_add(s0)
                .wrapping_add(w[index - 7])
                .wrapping_add(s1);
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[index])
                .wrapping_add(w[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::tests::sample_report;

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn renders_reproducible_manifest_for_same_inputs() {
        let input = crate::capture::tests::write_temp_capture(
            "manifest-fixture.pcap",
            &crate::capture::tests::minimal_pcap(),
        );
        let command_line = vec![
            "rustshield-auditor".to_owned(),
            "analyze-pcap".to_owned(),
            input.display().to_string(),
            "--out".to_owned(),
            "evidence".to_owned(),
        ];

        let first = render_evidence_pack(&sample_report(), &input, command_line.clone()).unwrap();
        let second = render_evidence_pack(&sample_report(), &input, command_line).unwrap();
        fs::remove_file(input).ok();

        assert_eq!(first.manifest_json, second.manifest_json);
        assert!(first.manifest_json.contains("\"manifest.json\""));
        assert!(first.manifest_json.contains("\"report.json\""));
        assert!(first.manifest_json.contains("\"report.md\""));
        assert!(first.manifest_json.contains("\"sha256\""));
        assert!(first
            .artifacts_readme
            .contains("not copied into this evidence pack by default"));
    }
}
