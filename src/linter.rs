use crate::emitters::cyclonedx::{
    is_valid_cyclonedx_justification, is_valid_cyclonedx_state, CycloneDxSbom, CycloneDxVexDocument,
};
use crate::emitters::openvex::{
    is_valid_openvex_justification, is_valid_openvex_status, OpenVexDocument, OPENVEX_CONTEXT_V020,
};
use crate::soundness::FdaLifecycleConfig;
use anyhow::{Context, Result};
use time::{macros::format_description, Date};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LintDiagnostic {
    pub code: String,
    pub severity: LintSeverity,
    pub artifact: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LintReport {
    pub passed: bool,
    pub estar_mode: bool,
    pub diagnostics: Vec<LintDiagnostic>,
}

pub fn run_lint(
    estar_mode: bool,
    openvex_path: Option<&Path>,
    cyclonedx_path: Option<&Path>,
    sbom_path: Option<&Path>,
    lifecycle_path: Option<&Path>,
) -> Result<LintReport> {
    let mut diagnostics = Vec::new();

    let lifecycle = if let Some(p) = lifecycle_path {
        Some(FdaLifecycleConfig::load(p)?)
    } else {
        None
    };

    let sbom = if let Some(p) = sbom_path {
        Some(CycloneDxSbom::load(p)?)
    } else {
        None
    };

    if estar_mode && lifecycle.is_none() {
        diagnostics.push(LintDiagnostic {
            code: "ESTAR-001".to_string(),
            severity: LintSeverity::Error,
            artifact: "fda-lifecycle.toml".to_string(),
            message: "--estar mode requires --lifecycle <fda-lifecycle.toml> with support levels and EoS dates".to_string(),
        });
    }

    // 1. Lint fda-lifecycle.toml
    if let Some(ref lc) = lifecycle {
        let artifact = lifecycle_path
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "fda-lifecycle.toml".to_string());

        for (idx, comp) in lc.components.iter().enumerate() {
            if !is_valid_purl(&comp.purl) {
                diagnostics.push(LintDiagnostic {
                    code: "PURL-001".to_string(),
                    severity: LintSeverity::Error,
                    artifact: artifact.clone(),
                    message: format!(
                        "lifecycle component[{}] '{}' lacks a valid pkg: PURL",
                        idx, comp.purl
                    ),
                });
            }

            let missing_support = comp
                .support_level
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true);
            if missing_support {
                diagnostics.push(LintDiagnostic {
                    code: "ESTAR-002".to_string(),
                    severity: LintSeverity::Error,
                    artifact: artifact.clone(),
                    message: format!(
                        "component '{}' is missing required FDA 524B support_level",
                        comp.purl
                    ),
                });
            }

            match comp.end_of_support_date.as_deref().map(str::trim) {
                None | Some("") => {
                    diagnostics.push(LintDiagnostic {
                        code: "ESTAR-003".to_string(),
                        severity: LintSeverity::Error,
                        artifact: artifact.clone(),
                        message: format!(
                            "component '{}' is missing required FDA 524B end_of_support_date (YYYY-MM-DD)",
                            comp.purl
                        ),
                    });
                }
                Some(date_str) => {
                    if Date::parse(date_str, format_description!("[year]-[month]-[day]")).is_err() {
                        diagnostics.push(LintDiagnostic {
                            code: "ESTAR-004".to_string(),
                            severity: LintSeverity::Error,
                            artifact: artifact.clone(),
                            message: format!(
                                "component '{}' has invalid end_of_support_date '{}' (expected YYYY-MM-DD)",
                                comp.purl, date_str
                            ),
                        });
                    }
                }
            }
        }
    }

    // 2. Lint CycloneDX SBOM for free-text component names lacking valid pkg: PURLs
    if let Some(ref sbom_doc) = sbom {
        let artifact = sbom_path
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "sbom.cdx.json".to_string());

        for comp in &sbom_doc.components {
            match comp.purl.as_deref() {
                Some(p) if is_valid_purl(p) => {
                    if estar_mode {
                        if let Some(ref lc) = lifecycle {
                            if lc.find_component(p).is_none() {
                                diagnostics.push(LintDiagnostic {
                                    code: "ESTAR-005".to_string(),
                                    severity: LintSeverity::Error,
                                    artifact: artifact.clone(),
                                    message: format!(
                                        "SBOM component '{}' ({}) has no support_level / EoS entry in fda-lifecycle.toml",
                                        comp.name, p
                                    ),
                                });
                            }
                        }
                    }
                }
                _ => {
                    diagnostics.push(LintDiagnostic {
                        code: "PURL-002".to_string(),
                        severity: LintSeverity::Error,
                        artifact: artifact.clone(),
                        message: format!(
                            "SBOM component '{}' uses free-text name without a valid pkg: PURL",
                            comp.name
                        ),
                    });
                }
            }
        }
    }

    // 3. Lint OpenVEX 0.2.0 document
    if let Some(p) = openvex_path {
        let raw = fs::read_to_string(p)
            .with_context(|| format!("failed to read OpenVEX file {:?}", p))?;
        let doc: OpenVexDocument = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse OpenVEX JSON {:?}", p))?;
        let artifact = p.display().to_string();

        if doc.context != OPENVEX_CONTEXT_V020 {
            diagnostics.push(LintDiagnostic {
                code: "OPENVEX-001".to_string(),
                severity: LintSeverity::Error,
                artifact: artifact.clone(),
                message: format!(
                    "OpenVEX @context '{}' does not match '{}'",
                    doc.context, OPENVEX_CONTEXT_V020
                ),
            });
        }

        for stmt in &doc.statements {
            let cve = &stmt.vulnerability.name;

            if !is_valid_openvex_status(&stmt.status) {
                diagnostics.push(LintDiagnostic {
                    code: "OPENVEX-002".to_string(),
                    severity: LintSeverity::Error,
                    artifact: artifact.clone(),
                    message: format!("{} has invalid OpenVEX status '{}'", cve, stmt.status),
                });
            }

            match (&stmt.status[..], stmt.justification.as_deref()) {
                ("not_affected", Some(j)) => {
                    if !is_valid_openvex_justification(j) {
                        diagnostics.push(LintDiagnostic {
                            code: "OPENVEX-003".to_string(),
                            severity: LintSeverity::Error,
                            artifact: artifact.clone(),
                            message: format!(
                                "{} has invalid OpenVEX justification '{}'",
                                cve, j
                            ),
                        });
                    }
                }
                ("not_affected", None) => {
                    diagnostics.push(LintDiagnostic {
                        code: "OPENVEX-004".to_string(),
                        severity: LintSeverity::Error,
                        artifact: artifact.clone(),
                        message: format!(
                            "{} has status 'not_affected' without a required OpenVEX justification",
                            cve
                        ),
                    });
                }
                (_, Some(j)) => {
                    diagnostics.push(LintDiagnostic {
                        code: "OPENVEX-005".to_string(),
                        severity: LintSeverity::Error,
                        artifact: artifact.clone(),
                        message: format!(
                            "{} sets justification '{}' on non-not_affected status '{}'",
                            cve, j, stmt.status
                        ),
                    });
                }
                _ => {}
            }

            for prod in &stmt.products {
                if !is_valid_purl(&prod.id) {
                    diagnostics.push(LintDiagnostic {
                        code: "PURL-003".to_string(),
                        severity: LintSeverity::Error,
                        artifact: artifact.clone(),
                        message: format!(
                            "{} product @id '{}' is not a valid pkg: PURL",
                            cve, prod.id
                        ),
                    });
                }
            }

            // CISA KEV audit gate
            let is_kev = stmt
                .status_notes
                .as_deref()
                .map(|n| n.contains("cisa_kev=true"))
                .unwrap_or(false);
            if is_kev {
                let has_override = lifecycle
                    .as_ref()
                    .and_then(|lc| lc.find_kev_override(cve))
                    .is_some();
                if stmt.status == "affected" || stmt.status == "under_investigation" {
                    diagnostics.push(LintDiagnostic {
                        code: "KEV-001".to_string(),
                        severity: LintSeverity::Error,
                        artifact: artifact.clone(),
                        message: format!(
                            "Unaddressed CISA KEV vulnerability {} has status '{}'",
                            cve, stmt.status
                        ),
                    });
                } else if stmt.status == "not_affected" && !has_override {
                    diagnostics.push(LintDiagnostic {
                        code: "KEV-002".to_string(),
                        severity: LintSeverity::Error,
                        artifact: artifact.clone(),
                        message: format!(
                            "CISA KEV vulnerability {} marked not_affected without human kev_override sign-off in fda-lifecycle.toml",
                            cve
                        ),
                    });
                }
            }
        }
    }

    // 4. Lint CycloneDX 1.6 VEX document
    if let Some(p) = cyclonedx_path {
        let raw = fs::read_to_string(p)
            .with_context(|| format!("failed to read CycloneDX VEX file {:?}", p))?;
        let doc: CycloneDxVexDocument = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse CycloneDX VEX JSON {:?}", p))?;
        let artifact = p.display().to_string();

        if doc.bom_format != "CycloneDX" || doc.spec_version != "1.6" {
            diagnostics.push(LintDiagnostic {
                code: "CDX-001".to_string(),
                severity: LintSeverity::Error,
                artifact: artifact.clone(),
                message: format!(
                    "expected CycloneDX specVersion 1.6, found {} {}",
                    doc.bom_format, doc.spec_version
                ),
            });
        }

        for vuln in &doc.vulnerabilities {
            let state = &vuln.analysis.state;
            if !is_valid_cyclonedx_state(state) {
                diagnostics.push(LintDiagnostic {
                    code: "CDX-002".to_string(),
                    severity: LintSeverity::Error,
                    artifact: artifact.clone(),
                    message: format!("{} has invalid CycloneDX analysis.state '{}'", vuln.id, state),
                });
            }

            match (state.as_str(), vuln.analysis.justification.as_deref()) {
                ("not_affected", Some(j)) => {
                    if !is_valid_cyclonedx_justification(j) {
                        diagnostics.push(LintDiagnostic {
                            code: "CDX-003".to_string(),
                            severity: LintSeverity::Error,
                            artifact: artifact.clone(),
                            message: format!(
                                "{} has invalid CycloneDX analysis.justification '{}'",
                                vuln.id, j
                            ),
                        });
                    }
                }
                ("not_affected", None) => {
                    diagnostics.push(LintDiagnostic {
                        code: "CDX-004".to_string(),
                        severity: LintSeverity::Error,
                        artifact: artifact.clone(),
                        message: format!(
                            "{} has state 'not_affected' without required CycloneDX justification",
                            vuln.id
                        ),
                    });
                }
                (_, Some(j)) => {
                    diagnostics.push(LintDiagnostic {
                        code: "CDX-005".to_string(),
                        severity: LintSeverity::Error,
                        artifact: artifact.clone(),
                        message: format!(
                            "{} sets justification '{}' on non-not_affected state '{}'",
                            vuln.id, j, state
                        ),
                    });
                }
                _ => {}
            }

            for aff in &vuln.affects {
                if !aff.target_ref.starts_with("urn:cdx:") && !is_valid_purl(&aff.target_ref) {
                    diagnostics.push(LintDiagnostic {
                        code: "CDX-006".to_string(),
                        severity: LintSeverity::Error,
                        artifact: artifact.clone(),
                        message: format!(
                            "{} affects.ref '{}' must be a BOM-link (urn:cdx:...) or valid pkg: PURL",
                            vuln.id, aff.target_ref
                        ),
                    });
                }
            }

            let is_kev = vuln
                .properties
                .iter()
                .any(|prop| prop.name == "vexgate:cisa_kev" && prop.value == "true");
            if is_kev && (state == "exploitable" || state == "in_triage") {
                diagnostics.push(LintDiagnostic {
                    code: "KEV-003".to_string(),
                    severity: LintSeverity::Error,
                    artifact: artifact.clone(),
                    message: format!(
                        "Unaddressed CISA KEV vulnerability {} in CycloneDX VEX has state '{}'",
                        vuln.id, state
                    ),
                });
            }
        }
    }

    let has_errors = diagnostics
        .iter()
        .any(|d| d.severity == LintSeverity::Error);

    Ok(LintReport {
        passed: !has_errors,
        estar_mode,
        diagnostics,
    })
}

pub fn is_valid_purl(s: &str) -> bool {
    // Minimal strict Package URL validation: pkg:<type>/<name>...
    if !s.starts_with("pkg:") {
        return false;
    }
    let rest = &s[4..];
    let Some((ptype, name_part)) = rest.split_once('/') else {
        return false;
    };
    !ptype.is_empty()
        && ptype
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '+' || c == '-')
        && !name_part.trim().is_empty()
        && !name_part.contains(char::is_whitespace)
}
