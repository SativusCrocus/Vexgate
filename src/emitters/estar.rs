use crate::inventory::BinaryRecord;
use crate::soundness::{FdaLifecycleConfig, TriageFinding};
use anyhow::{Context, Result};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct EstarRow {
    pub cve_id: String,
    pub component_purl: String,
    pub support_level: String,
    pub end_of_support_date: String,
    pub cisa_kev: String,
    pub openvex_status: String,
    pub cyclonedx_state: String,
    pub justification: String,
    pub build_id_proof: String,
    pub primary_sha256: String,
    pub primary_sha512: String,
    pub clinical_disposition: String,
    pub rationale: String,
}

pub fn build_estar_rows(
    findings: &[TriageFinding],
    binaries: &[BinaryRecord],
    lifecycle: Option<&FdaLifecycleConfig>,
) -> Vec<EstarRow> {
    let primary_sha256 = binaries
        .first()
        .map(|b| b.sha256.clone())
        .unwrap_or_else(|| "N/A".to_string());
    let primary_sha512 = binaries
        .first()
        .map(|b| b.sha512.clone())
        .unwrap_or_else(|| "N/A".to_string());

    findings
        .iter()
        .map(|f| {
            let comp = lifecycle.and_then(|lc| lc.find_component(&f.upstream_purl));
            let support_level = comp
                .and_then(|c| c.support_level.clone())
                .unwrap_or_else(|| "MISSING".to_string());
            let end_of_support_date = comp
                .and_then(|c| c.end_of_support_date.clone())
                .unwrap_or_else(|| "MISSING".to_string());
            let clinical_disposition = comp
                .and_then(|c| c.clinical_disposition.clone())
                .unwrap_or_else(|| default_clinical_disposition(f));

            let justification = match (&f.openvex_justification, &f.cyclonedx_justification) {
                (Some(oj), Some(cj)) => format!("{} / {}", oj.as_str(), cj.as_str()),
                _ => "N/A".to_string(),
            };

            let cisa_kev = if f.cisa_kev {
                if let Some(ref ov) = f.kev_override_applied {
                    format!("YES (Human Override: {})", ov.approver)
                } else {
                    "YES (Action Required)".to_string()
                }
            } else {
                "NO".to_string()
            };

            EstarRow {
                cve_id: f.cve_id.clone(),
                component_purl: f.upstream_purl.clone(),
                support_level,
                end_of_support_date,
                cisa_kev,
                openvex_status: f.openvex_status.as_str().to_string(),
                cyclonedx_state: f.cyclonedx_state.as_str().to_string(),
                justification,
                build_id_proof: f.build_id_proofs.join("; "),
                primary_sha256: primary_sha256.clone(),
                primary_sha512: primary_sha512.clone(),
                clinical_disposition,
                rationale: f.rationale.clone(),
            }
        })
        .collect()
}

fn default_clinical_disposition(f: &TriageFinding) -> String {
    match f.openvex_status {
        crate::soundness::OpenVexStatus::NotAffected => {
            "No clinical safety impact; statically verified not affected".to_string()
        }
        crate::soundness::OpenVexStatus::Affected => {
            "Clinical risk assessment and remediation required prior to release".to_string()
        }
        crate::soundness::OpenVexStatus::UnderInvestigation => {
            "Pending engineering & clinical security review (fail-closed)".to_string()
        }
        crate::soundness::OpenVexStatus::Fixed => {
            "Remediated in target firmware build".to_string()
        }
    }
}

pub fn write_estar_csv(rows: &[EstarRow], path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut wtr = csv::Writer::from_path(path)
        .with_context(|| format!("failed to create eSTAR CSV {:?}", path))?;
    wtr.write_record([
        "CVE ID",
        "Component PURL",
        "Support Level",
        "End of Support (EoS)",
        "CISA KEV",
        "OpenVEX Status",
        "CycloneDX State",
        "Justification",
        "Build-ID Proof",
        "SHA-256 (BSI TR-03183-2)",
        "SHA-512 (BSI TR-03183-2)",
        "Clinical Disposition",
        "Audit Rationale",
    ])?;

    for r in rows {
        wtr.write_record([
            &r.cve_id,
            &r.component_purl,
            &r.support_level,
            &r.end_of_support_date,
            &r.cisa_kev,
            &r.openvex_status,
            &r.cyclonedx_state,
            &r.justification,
            &r.build_id_proof,
            &r.primary_sha256,
            &r.primary_sha512,
            &r.clinical_disposition,
            &r.rationale,
        ])?;
    }
    wtr.flush()?;
    Ok(())
}

pub fn write_estar_markdown(
    rows: &[EstarRow],
    lifecycle: Option<&FdaLifecycleConfig>,
    path: &Path,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut md = String::new();
    md.push_str("# FDA eSTAR Section V.A.4 — Cybersecurity Vulnerability Justification Table\n\n");
    if let Some(dev) = lifecycle.and_then(|l| l.device.as_ref()) {
        md.push_str(&format!(
            "- **Device**: {} (Firmware `{}`)\n",
            dev.name, dev.firmware_version
        ));
        if let Some(ref sub) = dev.fda_submission_type {
            md.push_str(&format!("- **Submission Type**: {}\n", sub));
        }
        if let Some(ref qmsr) = dev.qmsr_effective_date {
            md.push_str(&format!("- **QMSR / Section 524B Baseline**: {}\n", qmsr));
        }
        md.push('\n');
    }

    md.push_str("| CVE ID | Component PURL | Support Level | EoS Date | CISA KEV | OpenVEX | CycloneDX | Justification | Build-ID Proof | Clinical Disposition | Rationale |\n");
    md.push_str("|---|---|---|---|---|---|---|---|---|---|---|\n");

    for r in rows {
        let esc = |s: &str| s.replace('|', "\\|").replace('\n', " ");
        md.push_str(&format!(
            "| {} | `{}` | {} | {} | {} | `{}` | `{}` | {} | {} | {} | {} |\n",
            esc(&r.cve_id),
            esc(&r.component_purl),
            esc(&r.support_level),
            esc(&r.end_of_support_date),
            esc(&r.cisa_kev),
            esc(&r.openvex_status),
            esc(&r.cyclonedx_state),
            esc(&r.justification),
            esc(&r.build_id_proof),
            esc(&r.clinical_disposition),
            esc(&r.rationale),
        ));
    }

    fs::write(path, md).with_context(|| format!("failed to write eSTAR Markdown {:?}", path))?;
    Ok(())
}
