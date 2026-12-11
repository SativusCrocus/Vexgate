use crate::emitters::openvex::OpenVexDocument;
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycloneDxSbom {
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    #[serde(rename = "serialNumber")]
    pub serial_number: String,
    pub version: u32,
    #[serde(default)]
    pub components: Vec<SbomComponent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomComponent {
    #[serde(rename = "bom-ref")]
    pub bom_ref: Option<String>,
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub purl: Option<String>,
}

impl CycloneDxSbom {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read CycloneDX SBOM {:?}", path))?;
        let sbom: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse CycloneDX SBOM {:?}", path))?;
        Ok(sbom)
    }

    pub fn resolve_bom_link(&self, target_purl: &str) -> Option<String> {
        let clean_serial = self
            .serial_number
            .strip_prefix("urn:uuid:")
            .unwrap_or(&self.serial_number);
        let base_target = target_purl.split('@').next().unwrap_or(target_purl);

        let matched = self
            .components
            .iter()
            .find(|c| c.purl.as_deref() == Some(target_purl))
            .or_else(|| {
                self.components.iter().find(|c| {
                    c.purl
                        .as_deref()
                        .map(|p| p.split('@').next().unwrap_or(p) == base_target)
                        .unwrap_or(false)
                })
            });

        matched.map(|comp| {
            let bom_ref = comp
                .bom_ref
                .as_deref()
                .or(comp.purl.as_deref())
                .unwrap_or(&comp.name);
            format!("urn:cdx:{}/{}#{}", clean_serial, self.version, bom_ref)
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycloneDxVexDocument {
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    #[serde(rename = "serialNumber")]
    pub serial_number: String,
    pub version: u32,
    pub metadata: CdxMetadata,
    pub vulnerabilities: Vec<CdxVulnerability>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxMetadata {
    pub timestamp: String,
    pub tools: CdxTools,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxTools {
    pub components: Vec<CdxToolComponent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxToolComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxVulnerability {
    pub id: String,
    pub source: CdxSource,
    pub analysis: CdxAnalysis,
    pub affects: Vec<CdxAffects>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CdxProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxSource {
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxAnalysis {
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxAffects {
    #[serde(rename = "ref")]
    pub target_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxProperty {
    pub name: String,
    pub value: String,
}

/// Mechanically translates an OpenVEX 0.2.0 document into a BOM-linked CycloneDX 1.6 VEX JSON.
pub fn translate_openvex_to_cyclonedx(
    openvex: &OpenVexDocument,
    sbom: Option<&CycloneDxSbom>,
) -> CycloneDxVexDocument {
    let vulnerabilities = openvex
        .statements
        .iter()
        .map(|stmt| {
            let state = match stmt.status.as_str() {
                "not_affected" => "not_affected",
                "affected" => "exploitable",
                "under_investigation" => "in_triage",
                "fixed" => "resolved",
                _ => "in_triage",
            }
            .to_string();

            let justification = if state == "not_affected" {
                stmt.justification.as_deref().map(|j| {
                    match j {
                        "vulnerable_code_not_present" | "component_not_present" => {
                            "code_not_present"
                        }
                        "vulnerable_code_not_in_execute_path" => "code_not_reachable",
                        "vulnerable_code_cannot_be_controlled_by_adversary" => {
                            "protected_at_runtime"
                        }
                        "inline_mitigations_already_exist" => "protected_by_mitigating_control",
                        _ => "code_not_reachable",
                    }
                    .to_string()
                })
            } else {
                None
            };

            let response = match state.as_str() {
                "exploitable" => vec!["update".to_string()],
                "not_affected" => vec!["will_not_fix".to_string()],
                _ => Vec::new(),
            };

            let detail = stmt
                .impact_statement
                .clone()
                .or_else(|| stmt.action_statement.clone())
                .or_else(|| stmt.status_notes.clone())
                .unwrap_or_else(|| "Translated from OpenVEX 0.2.0".to_string());

            let affects: Vec<CdxAffects> = stmt
                .products
                .iter()
                .map(|p| {
                    let target_ref = sbom
                        .and_then(|s| s.resolve_bom_link(&p.id))
                        .unwrap_or_else(|| p.id.clone());
                    CdxAffects { target_ref }
                })
                .collect();

            let mut properties = Vec::new();
            properties.push(CdxProperty {
                name: "vexgate:openvex_id".to_string(),
                value: openvex.id.clone(),
            });
            if let Some(ref notes) = stmt.status_notes {
                let is_kev = notes.contains("cisa_kev=true");
                properties.push(CdxProperty {
                    name: "vexgate:cisa_kev".to_string(),
                    value: is_kev.to_string(),
                });
                properties.push(CdxProperty {
                    name: "vexgate:status_notes".to_string(),
                    value: notes.clone(),
                });
            }

            CdxVulnerability {
                id: stmt.vulnerability.name.clone(),
                source: CdxSource {
                    name: "NVD".to_string(),
                    url: stmt.vulnerability.id.clone(),
                },
                analysis: CdxAnalysis {
                    state,
                    justification,
                    response,
                    detail,
                },
                affects,
                properties,
            }
        })
        .collect();

    CycloneDxVexDocument {
        bom_format: "CycloneDX".to_string(),
        spec_version: "1.6".to_string(),
        serial_number: format!("urn:uuid:{}", Uuid::new_v4()),
        version: 1,
        metadata: CdxMetadata {
            timestamp: Utc::now().to_rfc3339(),
            tools: CdxTools {
                components: vec![CdxToolComponent {
                    component_type: "application".to_string(),
                    name: "vexgate".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }],
            },
        },
        vulnerabilities,
    }
}

pub fn write_cyclonedx(doc: &CycloneDxVexDocument, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(doc)?;
    fs::write(path, json).with_context(|| format!("failed to write CycloneDX VEX to {:?}", path))?;
    Ok(())
}

pub fn is_valid_cyclonedx_state(s: &str) -> bool {
    matches!(
        s,
        "resolved"
            | "resolved_with_pedigree"
            | "exploitable"
            | "in_triage"
            | "false_positive"
            | "not_affected"
    )
}

pub fn is_valid_cyclonedx_justification(j: &str) -> bool {
    matches!(
        j,
        "code_not_present"
            | "code_not_reachable"
            | "requires_configuration"
            | "requires_dependency"
            | "requires_environment"
            | "protected_by_compiler"
            | "protected_at_runtime"
            | "protected_at_perimeter"
            | "protected_by_mitigating_control"
    )
}
