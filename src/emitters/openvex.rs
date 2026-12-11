use crate::inventory::BinaryRecord;
use crate::soundness::{OpenVexJustification, OpenVexStatus, TriageFinding};
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use uuid::Uuid;

pub const OPENVEX_CONTEXT_V020: &str = "https://openvex.dev/ns/v0.2.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenVexDocument {
    #[serde(rename = "@context")]
    pub context: String,
    #[serde(rename = "@id")]
    pub id: String,
    pub author: String,
    pub role: String,
    pub timestamp: String,
    pub version: u32,
    pub tooling: String,
    pub statements: Vec<OpenVexStatement>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenVexStatement {
    pub vulnerability: OpenVexVulnerability,
    pub timestamp: String,
    pub products: Vec<OpenVexProduct>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact_statement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_statement: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenVexVulnerability {
    #[serde(rename = "@id")]
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenVexProduct {
    #[serde(rename = "@id")]
    pub id: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identifiers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hashes: BTreeMap<String, String>,
}

pub fn build_openvex(
    findings: &[TriageFinding],
    binaries: &[BinaryRecord],
    author: &str,
) -> OpenVexDocument {
    let now = Utc::now().to_rfc3339();
    let doc_uuid = Uuid::new_v4();

    // Aggregate primary firmware hashes (BSI TR-03183-2 SHA-256 & SHA-512)
    let primary_hashes = binaries.first().map(|b| {
        let mut h = BTreeMap::new();
        h.insert("sha-256".to_string(), b.sha256.clone());
        h.insert("sha-512".to_string(), b.sha512.clone());
        h
    });

    let statements = findings
        .iter()
        .map(|f| {
            let mut identifiers = BTreeMap::new();
            identifiers.insert("purl".to_string(), f.upstream_purl.clone());

            let product = OpenVexProduct {
                id: f.upstream_purl.clone(),
                identifiers,
                hashes: primary_hashes.clone().unwrap_or_default(),
            };

            let status = f.openvex_status.as_str().to_string();
            let justification = match f.openvex_status {
                OpenVexStatus::NotAffected => f
                    .openvex_justification
                    .as_ref()
                    .map(|j| j.as_str().to_string()),
                _ => None,
            };

            let impact_statement = if f.openvex_status == OpenVexStatus::NotAffected {
                Some(f.rationale.clone())
            } else {
                None
            };

            let action_statement = if f.openvex_status == OpenVexStatus::Affected {
                Some(format!(
                    "Patch or mitigate {} in {}; verified reachable via {}",
                    f.cve_id,
                    f.upstream_purl,
                    f.witness_path
                        .as_ref()
                        .map(|p| p.join(" -> "))
                        .unwrap_or_else(|| "static call graph".to_string())
                ))
            } else {
                None
            };

            let kev_override_note = f
                .kev_override_applied
                .as_ref()
                .map(|ov| format!("kev_override={}@{}", ov.approver, ov.approved_at))
                .unwrap_or_else(|| "kev_override=none".to_string());

            let status_notes = format!(
                "cisa_kev={}; localization_confidence={}; {}; build_ids=[{}]; detail={}",
                f.cisa_kev,
                f.localization_confidence,
                kev_override_note,
                f.build_id_proofs.join(", "),
                f.rationale
            );

            OpenVexStatement {
                vulnerability: OpenVexVulnerability {
                    id: format!("https://nvd.nist.gov/vuln/detail/{}", f.cve_id),
                    name: f.cve_id.clone(),
                    description: format!(
                        "Static ELF reachability triage for {} ({})",
                        f.cve_id, f.ecosystem
                    ),
                    aliases: Vec::new(),
                },
                timestamp: now.clone(),
                products: vec![product],
                status,
                status_notes: Some(status_notes),
                justification,
                impact_statement,
                action_statement,
            }
        })
        .collect();

    OpenVexDocument {
        context: OPENVEX_CONTEXT_V020.to_string(),
        id: format!("https://vexgate.local/vex/{}", doc_uuid),
        author: author.to_string(),
        role: "Medical Device Manufacturer / Product Security".to_string(),
        timestamp: now,
        version: 1,
        tooling: format!("vexgate/{}", env!("CARGO_PKG_VERSION")),
        statements,
    }
}

pub fn write_openvex(doc: &OpenVexDocument, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(doc)?;
    fs::write(path, json).with_context(|| format!("failed to write OpenVEX to {:?}", path))?;
    Ok(())
}

pub fn is_valid_openvex_status(s: &str) -> bool {
    matches!(
        s,
        "not_affected" | "affected" | "under_investigation" | "fixed"
    )
}

pub fn is_valid_openvex_justification(j: &str) -> bool {
    matches!(
        j,
        "component_not_present"
            | "vulnerable_code_not_present"
            | "vulnerable_code_not_in_execute_path"
            | "vulnerable_code_cannot_be_controlled_by_adversary"
            | "inline_mitigations_already_exist"
    )
}

pub fn parse_openvex_justification(j: &str) -> Option<OpenVexJustification> {
    match j {
        "component_not_present" => Some(OpenVexJustification::ComponentNotPresent),
        "vulnerable_code_not_present" => Some(OpenVexJustification::VulnerableCodeNotPresent),
        "vulnerable_code_not_in_execute_path" => {
            Some(OpenVexJustification::VulnerableCodeNotInExecutePath)
        }
        "vulnerable_code_cannot_be_controlled_by_adversary" => {
            Some(OpenVexJustification::VulnerableCodeCannotBeControlledByAdversary)
        }
        "inline_mitigations_already_exist" => {
            Some(OpenVexJustification::InlineMitigationsAlreadyExist)
        }
        _ => None,
    }
}
