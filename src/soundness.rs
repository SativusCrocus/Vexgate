use crate::callgraph::{normalize_symbol, WholeFirmwareCallGraph};
use crate::inventory::{BinaryRecord, DebugSymbolStatus};
use crate::symdb::CveSymbolRecord;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FdaLifecycleConfig {
    #[serde(default)]
    pub device: Option<DeviceMetadata>,
    #[serde(default)]
    pub components: Vec<ComponentLifecycle>,
    #[serde(default)]
    pub kev_override: Vec<KevOverride>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceMetadata {
    pub name: String,
    pub firmware_version: String,
    #[serde(default)]
    pub fda_submission_type: Option<String>,
    #[serde(default)]
    pub qmsr_effective_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentLifecycle {
    pub purl: String,
    #[serde(default)]
    pub support_level: Option<String>,
    #[serde(default)]
    pub end_of_support_date: Option<String>,
    #[serde(default)]
    pub clinical_disposition: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KevOverride {
    pub cve_id: String,
    pub approver: String,
    pub approved_at: String,
    pub rationale: String,
}

impl FdaLifecycleConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read lifecycle TOML {:?}", path))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse lifecycle TOML {:?}", path))?;
        Ok(cfg)
    }

    pub fn find_kev_override(&self, cve_id: &str) -> Option<&KevOverride> {
        self.kev_override.iter().find(|k| {
            k.cve_id.eq_ignore_ascii_case(cve_id)
                && !k.approver.trim().is_empty()
                && !k.approved_at.trim().is_empty()
                && !k.rationale.trim().is_empty()
        })
    }

    pub fn find_component(&self, purl: &str) -> Option<&ComponentLifecycle> {
        // Exact match first, then prefix match ignoring version if needed
        if let Some(exact) = self.components.iter().find(|c| c.purl == purl) {
            return Some(exact);
        }
        let base = purl.split('@').next().unwrap_or(purl);
        self.components
            .iter()
            .find(|c| c.purl.split('@').next().unwrap_or(&c.purl) == base)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OpenVexStatus {
    NotAffected,
    Affected,
    UnderInvestigation,
    Fixed,
}

impl OpenVexStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotAffected => "not_affected",
            Self::Affected => "affected",
            Self::UnderInvestigation => "under_investigation",
            Self::Fixed => "fixed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OpenVexJustification {
    ComponentNotPresent,
    VulnerableCodeNotPresent,
    VulnerableCodeNotInExecutePath,
    VulnerableCodeCannotBeControlledByAdversary,
    InlineMitigationsAlreadyExist,
}

impl OpenVexJustification {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ComponentNotPresent => "component_not_present",
            Self::VulnerableCodeNotPresent => "vulnerable_code_not_present",
            Self::VulnerableCodeNotInExecutePath => "vulnerable_code_not_in_execute_path",
            Self::VulnerableCodeCannotBeControlledByAdversary => {
                "vulnerable_code_cannot_be_controlled_by_adversary"
            }
            Self::InlineMitigationsAlreadyExist => "inline_mitigations_already_exist",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CycloneDxState {
    NotAffected,
    Exploitable,
    InTriage,
    Resolved,
}

impl CycloneDxState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotAffected => "not_affected",
            Self::Exploitable => "exploitable",
            Self::InTriage => "in_triage",
            Self::Resolved => "resolved",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CycloneDxJustification {
    CodeNotPresent,
    CodeNotReachable,
    RequiresConfiguration,
    RequiresDependency,
    RequiresEnvironment,
    ProtectedByCompiler,
    ProtectedAtRuntime,
    ProtectedAtPerimeter,
    ProtectedByMitigatingControl,
}

impl CycloneDxJustification {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CodeNotPresent => "code_not_present",
            Self::CodeNotReachable => "code_not_reachable",
            Self::RequiresConfiguration => "requires_configuration",
            Self::RequiresDependency => "requires_dependency",
            Self::RequiresEnvironment => "requires_environment",
            Self::ProtectedByCompiler => "protected_by_compiler",
            Self::ProtectedAtRuntime => "protected_at_runtime",
            Self::ProtectedAtPerimeter => "protected_at_perimeter",
            Self::ProtectedByMitigatingControl => "protected_by_mitigating_control",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageFinding {
    pub cve_id: String,
    pub upstream_purl: String,
    pub ecosystem: String,
    pub cisa_kev: bool,
    pub localization_confidence: String,
    pub openvex_status: OpenVexStatus,
    pub openvex_justification: Option<OpenVexJustification>,
    pub cyclonedx_state: CycloneDxState,
    pub cyclonedx_justification: Option<CycloneDxJustification>,
    pub witness_path: Option<Vec<String>>,
    pub matched_symbols: Vec<String>,
    pub escalation_reasons: Vec<String>,
    pub build_id_proofs: Vec<String>,
    pub kev_override_applied: Option<KevOverride>,
    pub rationale: String,
}

/// Fail-Closed Soundness Gate evaluating a single CVE record against the
/// whole-firmware call graph, binary inventory, and FDA lifecycle policy.
pub fn evaluate_cve(
    cve: &CveSymbolRecord,
    callgraph: &WholeFirmwareCallGraph,
    binaries: &[BinaryRecord],
    lifecycle: Option<&FdaLifecycleConfig>,
) -> TriageFinding {
    let norm_targets: Vec<String> = cve
        .affected_symbols
        .iter()
        .map(|s| normalize_symbol(s))
        .filter(|s| !s.is_empty())
        .collect();

    let build_id_proofs: Vec<String> = binaries
        .iter()
        .map(|b| match &b.build_id {
            Some(bid) => format!("{}:{}({:?})", b.file_name, bid, b.debug_symbols),
            None => format!("{}:NO_BUILD_ID({:?})", b.file_name, b.debug_symbols),
        })
        .collect();

    // -------------------------------------------------------------------------
    // RULE 4 (Positive Reachability): Direct or DWARF-inlined path from entries
    // Always takes precedence because a concrete execution path is proven.
    // -------------------------------------------------------------------------
    for sym in &norm_targets {
        if callgraph.reachable_symbols.contains(sym) {
            let path = callgraph.witness_paths.get(sym).cloned();
            let via_inline = callgraph.dwarf_inlined_symbols.contains(sym);
            let path_str = path
                .as_ref()
                .map(|p| p.join(" -> "))
                .unwrap_or_else(|| sym.clone());
            let rationale = if via_inline {
                format!(
                    "Reachable via DWARF DW_TAG_inlined_subroutine path: {}",
                    path_str
                )
            } else {
                format!("Reachable via static call path: {}", path_str)
            };
            return TriageFinding {
                cve_id: cve.cve_id.clone(),
                upstream_purl: cve.upstream_purl.clone(),
                ecosystem: cve.ecosystem.clone(),
                cisa_kev: cve.cisa_kev,
                localization_confidence: cve.localization_confidence.clone(),
                openvex_status: OpenVexStatus::Affected,
                openvex_justification: None,
                cyclonedx_state: CycloneDxState::Exploitable,
                cyclonedx_justification: None,
                witness_path: path,
                matched_symbols: vec![sym.clone()],
                escalation_reasons: Vec::new(),
                build_id_proofs,
                kev_override_applied: None,
                rationale,
            };
        }
    }

    // -------------------------------------------------------------------------
    // Collect Fail-Closed Escalation Conditions (Rule 3)
    // -------------------------------------------------------------------------
    let mut escalation_reasons: Vec<String> = Vec::new();

    if cve.localization_confidence != "exact_patch_diff" {
        escalation_reasons.push(format!(
            "localization_confidence is '{}' (required 'exact_patch_diff')",
            cve.localization_confidence
        ));
    }

    if norm_targets.is_empty() {
        escalation_reasons.push("missing patch-localized affected_symbols".to_string());
    }

    // Check Build-ID verification and debug symbols across firmware binaries
    let missing_debug_bins: Vec<String> = binaries
        .iter()
        .filter(|b| b.debug_symbols == DebugSymbolStatus::Missing)
        .map(|b| b.logical_path.clone())
        .collect();
    if !missing_debug_bins.is_empty() {
        escalation_reasons.push(format!(
            "debug_symbols missing for binaries: {}",
            missing_debug_bins.join(", ")
        ));
    }

    let missing_build_id_bins: Vec<String> = binaries
        .iter()
        .filter(|b| b.build_id.is_none())
        .map(|b| b.logical_path.clone())
        .collect();
    if !missing_build_id_bins.is_empty() {
        escalation_reasons.push(format!(
            "missing .note.gnu.build-id on binaries: {}",
            missing_build_id_bins.join(", ")
        ));
    }

    // Check address-taken relocations and .rodata vtable references for affected symbols
    let addr_taken_hits: Vec<String> = norm_targets
        .iter()
        .filter(|s| {
            callgraph.address_taken_symbols.contains(*s) || callgraph.vtable_symbols.contains(*s)
        })
        .cloned()
        .collect();
    if !addr_taken_hits.is_empty() {
        escalation_reasons.push(format!(
            "address-taken relocation or vtable reference detected for symbols: {}",
            addr_taken_hits.join(", ")
        ));
    }

    // Check reachable dlopen / dlmopen / dlsym
    if !callgraph.reachable_dl_symbols.is_empty() {
        let dl_list: Vec<String> = callgraph.reachable_dl_symbols.iter().cloned().collect();
        escalation_reasons.push(format!(
            "reachable dynamic loader symbols detected: {}",
            dl_list.join(", ")
        ));
    }

    // Determine symbol presence in ELF + DWARF inlines
    let present_syms: Vec<String> = norm_targets
        .iter()
        .filter(|s| {
            callgraph.defined_symbols.contains(*s) || callgraph.dwarf_inlined_symbols.contains(*s)
        })
        .cloned()
        .collect();

    // Check Kconfig and --gc-sections / -Map exclusion proofs
    let kconfig_excluded = !cve.kconfig_guards.is_empty()
        && cve
            .kconfig_guards
            .iter()
            .any(|g| matches!(callgraph.kconfig_flags.get(g), Some(false)));

    let gc_excluded = !norm_targets.is_empty()
        && norm_targets
            .iter()
            .all(|s| callgraph.gc_eliminated_symbols.contains(s));

    // If any fail-closed escalation condition fired -> Rule 3 (under_investigation / in_triage)
    if !escalation_reasons.is_empty() {
        let rationale = format!(
            "Fail-closed escalation to under_investigation: {}",
            escalation_reasons.join("; ")
        );
        return TriageFinding {
            cve_id: cve.cve_id.clone(),
            upstream_purl: cve.upstream_purl.clone(),
            ecosystem: cve.ecosystem.clone(),
            cisa_kev: cve.cisa_kev,
            localization_confidence: cve.localization_confidence.clone(),
            openvex_status: OpenVexStatus::UnderInvestigation,
            openvex_justification: None,
            cyclonedx_state: CycloneDxState::InTriage,
            cyclonedx_justification: None,
            witness_path: None,
            matched_symbols: present_syms,
            escalation_reasons,
            build_id_proofs,
            kev_override_applied: None,
            rationale,
        };
    }

    // Candidate dismissal (Rule 1 or Rule 2)
    let (candidate_ovx_just, candidate_cdx_just, candidate_rationale) = if present_syms.is_empty() {
        if kconfig_excluded || gc_excluded {
            // RULE 1: Kconfig / --gc-sections excluded AND absent from ELF & DWARF inlines
            let mut proofs = Vec::new();
            if kconfig_excluded {
                proofs.push(format!("Kconfig disabled ({})", cve.kconfig_guards.join(", ")));
            }
            if gc_excluded {
                proofs.push(format!(
                    "linker --gc-sections/-Map eliminated ({})",
                    norm_targets.join(", ")
                ));
            }
            (
                OpenVexJustification::VulnerableCodeNotPresent,
                CycloneDxJustification::CodeNotPresent,
                format!(
                    "Vulnerable symbols absent from Build-ID-verified ELF and DWARF inlines; proven excluded by {}",
                    proofs.join(" and ")
                ),
            )
        } else {
            // Absent from ELF/DWARF without Kconfig or --gc-sections proof -> fail closed
            let reason =
                "affected symbols absent from ELF/DWARF without Kconfig or --gc-sections exclusion proof"
                    .to_string();
            return TriageFinding {
                cve_id: cve.cve_id.clone(),
                upstream_purl: cve.upstream_purl.clone(),
                ecosystem: cve.ecosystem.clone(),
                cisa_kev: cve.cisa_kev,
                localization_confidence: cve.localization_confidence.clone(),
                openvex_status: OpenVexStatus::UnderInvestigation,
                openvex_justification: None,
                cyclonedx_state: CycloneDxState::InTriage,
                cyclonedx_justification: None,
                witness_path: None,
                matched_symbols: Vec::new(),
                escalation_reasons: vec![reason.clone()],
                build_id_proofs,
                kev_override_applied: None,
                rationale: format!("Fail-closed escalation to under_investigation: {}", reason),
            };
        }
    } else {
        // RULE 2: Present in Build-ID-verified ELF, zero direct/inlined path from entry points,
        // zero address-taken relocations/vtables, and no reachable dlopen/dlsym
        (
            OpenVexJustification::VulnerableCodeNotInExecutePath,
            CycloneDxJustification::CodeNotReachable,
            format!(
                "Symbols [{}] present in Build-ID-verified ELF with zero direct or DWARF-inlined path from entry points, zero address-taken relocations/vtables, and no reachable dlopen/dlsym",
                present_syms.join(", ")
            ),
        )
    };

    // -------------------------------------------------------------------------
    // CISA KEV Human Sign-Off Gate:
    // Never auto-dismiss any cisa_kev == true vulnerability unless
    // fda-lifecycle.toml contains an explicit human kev_override sign-off.
    // -------------------------------------------------------------------------
    if cve.cisa_kev {
        let kev_override = lifecycle.and_then(|lc| lc.find_kev_override(&cve.cve_id));
        match kev_override {
            Some(ov) => {
                return TriageFinding {
                    cve_id: cve.cve_id.clone(),
                    upstream_purl: cve.upstream_purl.clone(),
                    ecosystem: cve.ecosystem.clone(),
                    cisa_kev: true,
                    localization_confidence: cve.localization_confidence.clone(),
                    openvex_status: OpenVexStatus::NotAffected,
                    openvex_justification: Some(candidate_ovx_just),
                    cyclonedx_state: CycloneDxState::NotAffected,
                    cyclonedx_justification: Some(candidate_cdx_just),
                    witness_path: None,
                    matched_symbols: present_syms,
                    escalation_reasons: Vec::new(),
                    build_id_proofs,
                    kev_override_applied: Some(ov.clone()),
                    rationale: format!(
                        "{}; CISA KEV human sign-off by {} ({}): {}",
                        candidate_rationale, ov.approver, ov.approved_at, ov.rationale
                    ),
                };
            }
            None => {
                let reason =
                    "CISA KEV vulnerability cannot be auto-dismissed without explicit human kev_override sign-off in fda-lifecycle.toml"
                        .to_string();
                return TriageFinding {
                    cve_id: cve.cve_id.clone(),
                    upstream_purl: cve.upstream_purl.clone(),
                    ecosystem: cve.ecosystem.clone(),
                    cisa_kev: true,
                    localization_confidence: cve.localization_confidence.clone(),
                    openvex_status: OpenVexStatus::UnderInvestigation,
                    openvex_justification: None,
                    cyclonedx_state: CycloneDxState::InTriage,
                    cyclonedx_justification: None,
                    witness_path: None,
                    matched_symbols: present_syms,
                    escalation_reasons: vec![reason.clone()],
                    build_id_proofs,
                    kev_override_applied: None,
                    rationale: format!("Fail-closed KEV gate: {}", reason),
                };
            }
        }
    }

    TriageFinding {
        cve_id: cve.cve_id.clone(),
        upstream_purl: cve.upstream_purl.clone(),
        ecosystem: cve.ecosystem.clone(),
        cisa_kev: false,
        localization_confidence: cve.localization_confidence.clone(),
        openvex_status: OpenVexStatus::NotAffected,
        openvex_justification: Some(candidate_ovx_just),
        cyclonedx_state: CycloneDxState::NotAffected,
        cyclonedx_justification: Some(candidate_cdx_just),
        witness_path: None,
        matched_symbols: present_syms,
        escalation_reasons: Vec::new(),
        build_id_proofs,
        kev_override_applied: None,
        rationale: candidate_rationale,
    }
}
