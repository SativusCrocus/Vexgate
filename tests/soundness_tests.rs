use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use tempfile::TempDir;
use vexgate::callgraph::WholeFirmwareCallGraph;
use vexgate::digest::FirmwareCallGraphDigest;
use vexgate::emitters::cyclonedx::{translate_openvex_to_cyclonedx, CycloneDxSbom};
use vexgate::emitters::openvex::build_openvex;
use vexgate::inventory::{DebugSymbolStatus, FirmwareInventory};
use vexgate::linter::run_lint;
use vexgate::soundness::{
    evaluate_cve, CycloneDxJustification, CycloneDxState, FdaLifecycleConfig,
    OpenVexJustification, OpenVexStatus,
};
use vexgate::symdb::{CveSymbolRecord, SymDb};

fn vexgate_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_vexgate"))
}

/// Compiles a C program with GCC into an unstripped debug ELF (in `debugfs/`) and
/// a stripped shipped ELF (in `rootfs/`), preserving identical `.note.gnu.build-id`.
fn compile_c_pair(
    dir: &Path,
    name: &str,
    c_source: &str,
    extra_gcc_args: &[&str],
    strip_shipped: bool,
) -> (PathBuf, PathBuf, String) {
    let src_path = dir.join(format!("{}.c", name));
    fs::write(&src_path, c_source).expect("write C source");

    let debug_dir = dir.join("debugfs");
    let rootfs_dir = dir.join("rootfs");
    fs::create_dir_all(&debug_dir).unwrap();
    fs::create_dir_all(&rootfs_dir).unwrap();

    let debug_elf = debug_dir.join(format!("{}.debug", name));
    let shipped_elf = rootfs_dir.join(name);

    let mut cmd = Command::new("gcc");
    cmd.arg(&src_path)
        .arg("-o")
        .arg(&debug_elf)
        .arg("-g")
        .arg("-Wl,--build-id=sha1");
    for arg in extra_gcc_args {
        cmd.arg(arg);
    }

    let output = cmd.output().expect("invoke gcc");
    assert!(
        output.status.success(),
        "gcc failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr_log = String::from_utf8_lossy(&output.stderr).to_string();

    fs::copy(&debug_elf, &shipped_elf).expect("copy to shipped");
    if strip_shipped {
        let strip_out = Command::new("strip")
            .arg("--strip-all")
            .arg(&shipped_elf)
            .output()
            .expect("invoke strip");
        assert!(
            strip_out.status.success(),
            "strip failed: {}",
            String::from_utf8_lossy(&strip_out.stderr)
        );
    }

    (rootfs_dir, debug_dir, stderr_log)
}

fn make_cve(
    cve_id: &str,
    purl: &str,
    symbols: &[&str],
    kconfig: &[&str],
    cisa_kev: bool,
    confidence: &str,
) -> CveSymbolRecord {
    CveSymbolRecord {
        cve_id: cve_id.to_string(),
        ecosystem: "c".to_string(),
        upstream_purl: purl.to_string(),
        cisa_kev,
        localization_confidence: confidence.to_string(),
        patch_commits: vec!["0123456789abcdef".to_string()],
        affected_symbols: symbols.iter().map(|s| s.to_string()).collect(),
        kconfig_guards: kconfig.iter().map(|s| s.to_string()).collect(),
        extractor_version: "symdb-test/1.0".to_string(),
    }
}

#[test]
fn test_1_kconfig_and_gc_sections_absent_cve_2026_38755() {
    let tmp = TempDir::new().unwrap();
    let c_code = r#"
        #include <stdio.h>
        __attribute__((noinline)) void tls_legacy_renegotiate(void) {
            puts("legacy renegotiation");
        }
        int main(void) {
            puts("infusion pump ok");
            return 0;
        }
    "#;

    let (rootfs, debugfs, gc_stderr) = compile_c_pair(
        tmp.path(),
        "pump_gc",
        c_code,
        &[
            "-ffunction-sections",
            "-fdata-sections",
            "-Wl,--gc-sections",
            "-Wl,--print-gc-sections",
        ],
        true,
    );

    let gc_log_path = tmp.path().join("gc.log");
    fs::write(&gc_log_path, &gc_stderr).unwrap();

    let kconfig_path = tmp.path().join(".config");
    fs::write(&kconfig_path, "# CONFIG_OPENSSL_LEGACY_RENEG is not set\n").unwrap();

    let inv = FirmwareInventory::load(&rootfs, Some(&debugfs)).unwrap();
    assert_eq!(inv.binaries.len(), 1);
    assert_eq!(inv.binaries[0].debug_symbols, DebugSymbolStatus::Paired);
    assert_eq!(inv.binaries[0].sha256.len(), 64);
    assert_eq!(inv.binaries[0].sha512.len(), 128);

    let cg = WholeFirmwareCallGraph::build(&inv, &[&gc_log_path], &[] as &[&Path], Some(&kconfig_path))
        .unwrap();
    assert!(
        cg.gc_eliminated_symbols.contains("tls_legacy_renegotiate"),
        "expected --print-gc-sections to capture tls_legacy_renegotiate, log was:\n{}",
        gc_stderr
    );

    let cve = make_cve(
        "CVE-2026-38755",
        "pkg:generic/openssl@3.0.15",
        &["tls_legacy_renegotiate"],
        &["CONFIG_OPENSSL_LEGACY_RENEG"],
        false,
        "exact_patch_diff",
    );

    let finding = evaluate_cve(&cve, &cg, &inv.binaries, None);
    assert_eq!(finding.openvex_status, OpenVexStatus::NotAffected);
    assert_eq!(
        finding.openvex_justification,
        Some(OpenVexJustification::VulnerableCodeNotPresent)
    );
    assert_eq!(finding.cyclonedx_state, CycloneDxState::NotAffected);
    assert_eq!(
        finding.cyclonedx_justification,
        Some(CycloneDxJustification::CodeNotPresent)
    );
}

#[test]
fn test_2_unreachable_symbol_cve_2022_30065() {
    let tmp = TempDir::new().unwrap();
    let c_code = r#"
        #include <stdio.h>
        __attribute__((noinline, used)) int awk_evaluate(int x) {
            return x * 42;
        }
        int main(void) {
            puts("healthy telemetry loop");
            return 0;
        }
    "#;

    let (rootfs, debugfs, _) = compile_c_pair(tmp.path(), "busybox_demo", c_code, &["-O0"], true);
    let inv = FirmwareInventory::load(&rootfs, Some(&debugfs)).unwrap();
    assert_eq!(inv.binaries[0].debug_symbols, DebugSymbolStatus::Paired);

    let cg = WholeFirmwareCallGraph::build(&inv, &[] as &[&Path], &[] as &[&Path], None).unwrap();
    assert!(
        cg.defined_symbols.contains("awk_evaluate"),
        "awk_evaluate should be present in Build-ID-paired debug symtab"
    );
    assert!(
        !cg.reachable_symbols.contains("awk_evaluate"),
        "awk_evaluate must not be reachable from main"
    );

    let cve = make_cve(
        "CVE-2022-30065",
        "pkg:generic/busybox@1.36.1",
        &["awk_evaluate"],
        &[],
        false,
        "exact_patch_diff",
    );

    let finding = evaluate_cve(&cve, &cg, &inv.binaries, None);
    assert_eq!(finding.openvex_status, OpenVexStatus::NotAffected);
    assert_eq!(
        finding.openvex_justification,
        Some(OpenVexJustification::VulnerableCodeNotInExecutePath)
    );
    assert_eq!(finding.cyclonedx_state, CycloneDxState::NotAffected);
    assert_eq!(
        finding.cyclonedx_justification,
        Some(CycloneDxJustification::CodeNotReachable)
    );
}

#[test]
fn test_3_dwarf_inlined_subroutine_capture() {
    let tmp = TempDir::new().unwrap();
    let c_code = r#"
        #include <stdio.h>
        static inline __attribute__((always_inline)) int inflate_header_fast(int v) {
            return (v ^ 0x5A) + 7;
        }
        __attribute__((noinline)) int process_packet(int v) {
            return inflate_header_fast(v);
        }
        int main(int argc, char **argv) {
            (void)argv;
            printf("%d\n", process_packet(argc));
            return 0;
        }
    "#;

    let (rootfs, debugfs, _) =
        compile_c_pair(tmp.path(), "pump_inline", c_code, &["-O2"], true);
    let inv = FirmwareInventory::load(&rootfs, Some(&debugfs)).unwrap();
    let cg = WholeFirmwareCallGraph::build(&inv, &[] as &[&Path], &[] as &[&Path], None).unwrap();

    assert!(
        cg.dwarf_inlined_symbols.contains("inflate_header_fast"),
        "expected DWARF DW_TAG_inlined_subroutine to capture inflate_header_fast"
    );
    assert!(
        cg.reachable_symbols.contains("inflate_header_fast"),
        "expected inflate_header_fast to be reachable via process_packet -> inflate_header_fast"
    );

    let cve = make_cve(
        "CVE-2025-41002",
        "pkg:generic/zlib@1.3.1",
        &["inflate_header_fast"],
        &[],
        false,
        "exact_patch_diff",
    );

    let finding = evaluate_cve(&cve, &cg, &inv.binaries, None);
    assert_eq!(finding.openvex_status, OpenVexStatus::Affected);
    assert_eq!(finding.cyclonedx_state, CycloneDxState::Exploitable);
    assert!(finding.openvex_justification.is_none());
    assert!(finding.witness_path.is_some());
}

#[test]
fn test_4_rela_function_pointer_fail_closed_escalation() {
    let tmp = TempDir::new().unwrap();
    let c_code = r#"
        #include <stdio.h>
        typedef int (*cb_t)(int);
        __attribute__((noinline)) int xml_callback_handler(int x) {
            return x + 13;
        }
        static cb_t const callback_table[] = { xml_callback_handler };
        __attribute__((noinline)) int dispatch(int idx, int val) {
            return callback_table[idx](val);
        }
        int main(int argc, char **argv) {
            (void)argv;
            printf("%d\n", dispatch(0, argc));
            return 0;
        }
    "#;

    let (rootfs, debugfs, _) =
        compile_c_pair(tmp.path(), "pump_fptr", c_code, &["-O0"], true);
    let inv = FirmwareInventory::load(&rootfs, Some(&debugfs)).unwrap();
    let cg = WholeFirmwareCallGraph::build(&inv, &[] as &[&Path], &[] as &[&Path], None).unwrap();

    assert!(
        cg.address_taken_symbols.contains("xml_callback_handler")
            || cg.vtable_symbols.contains("xml_callback_handler"),
        "expected .rela.* / .data.rel.ro callback table to flag xml_callback_handler as address-taken"
    );

    let cve = make_cve(
        "CVE-2025-51234",
        "pkg:generic/libxml2@2.12.7",
        &["xml_callback_handler"],
        &[],
        false,
        "exact_patch_diff",
    );

    let finding = evaluate_cve(&cve, &cg, &inv.binaries, None);
    assert_eq!(finding.openvex_status, OpenVexStatus::UnderInvestigation);
    assert_eq!(finding.cyclonedx_state, CycloneDxState::InTriage);
    assert!(finding
        .escalation_reasons
        .iter()
        .any(|r| r.contains("address-taken")));
}

#[test]
fn test_5_dlsym_fail_closed_escalation() {
    let tmp = TempDir::new().unwrap();
    let c_code = r#"
        #include <dlfcn.h>
        #include <stdio.h>
        __attribute__((noinline, used)) int plugin_secret_fn(void) {
            return 99;
        }
        int main(void) {
            void *h = dlopen(NULL, RTLD_LAZY);
            if (h) {
                void *p = dlsym(h, "plugin_secret_fn");
                printf("%p\n", p);
            }
            return 0;
        }
    "#;

    let (rootfs, debugfs, _) =
        compile_c_pair(tmp.path(), "pump_dlsym", c_code, &["-O0", "-ldl"], true);
    let inv = FirmwareInventory::load(&rootfs, Some(&debugfs)).unwrap();
    let cg = WholeFirmwareCallGraph::build(&inv, &[] as &[&Path], &[] as &[&Path], None).unwrap();

    assert!(
        cg.reachable_dl_symbols.contains("dlsym") || cg.reachable_dl_symbols.contains("dlopen"),
        "expected reachable dlopen/dlsym, got imported={:?}, reachable={:?}",
        cg.imported_dl_symbols,
        cg.reachable_dl_symbols
    );

    let cve = make_cve(
        "CVE-2026-11111",
        "pkg:generic/openssl@3.0.15",
        &["plugin_secret_fn"],
        &[],
        false,
        "exact_patch_diff",
    );

    let finding = evaluate_cve(&cve, &cg, &inv.binaries, None);
    assert_eq!(finding.openvex_status, OpenVexStatus::UnderInvestigation);
    assert_eq!(finding.cyclonedx_state, CycloneDxState::InTriage);
    assert!(finding
        .escalation_reasons
        .iter()
        .any(|r| r.contains("dynamic loader")));
}

#[test]
fn test_6_missing_build_id_fail_closed_escalation() {
    let tmp = TempDir::new().unwrap();
    let src_path = tmp.path().join("no_bid.c");
    fs::write(
        &src_path,
        r#"
        #include <stdio.h>
        __attribute__((noinline, used)) int dead_fn(void) { return 1; }
        int main(void) { puts("no build id"); return 0; }
        "#,
    )
    .unwrap();

    let elf_path = tmp.path().join("no_bid.elf");
    let out = Command::new("gcc")
        .arg(&src_path)
        .arg("-o")
        .arg(&elf_path)
        .arg("-Wl,--build-id=none")
        .output()
        .unwrap();
    assert!(out.status.success());

    let strip_out = Command::new("strip")
        .arg("--strip-all")
        .arg(&elf_path)
        .output()
        .unwrap();
    assert!(strip_out.status.success());

    let inv = FirmwareInventory::load(&elf_path, None).unwrap();
    assert_eq!(inv.binaries.len(), 1);
    assert!(inv.binaries[0].build_id.is_none());
    assert_eq!(inv.binaries[0].debug_symbols, DebugSymbolStatus::Missing);

    let cg = WholeFirmwareCallGraph::build(&inv, &[] as &[&Path], &[] as &[&Path], None).unwrap();
    let cve = make_cve(
        "CVE-2022-30065",
        "pkg:generic/busybox@1.36.1",
        &["dead_fn"],
        &[],
        false,
        "exact_patch_diff",
    );

    let finding = evaluate_cve(&cve, &cg, &inv.binaries, None);
    assert_eq!(finding.openvex_status, OpenVexStatus::UnderInvestigation);
    assert_eq!(finding.cyclonedx_state, CycloneDxState::InTriage);
    assert!(finding
        .escalation_reasons
        .iter()
        .any(|r| r.contains("build-id") || r.contains("debug_symbols")));
}

#[test]
fn test_7_cisa_kev_human_signoff_gate() {
    let tmp = TempDir::new().unwrap();
    let c_code = r#"
        #include <stdio.h>
        __attribute__((noinline, used)) int legacy_rsa_backdoor_hook(void) { return 0; }
        int main(void) { puts("ok"); return 0; }
    "#;
    let (rootfs, debugfs, _) = compile_c_pair(tmp.path(), "pump_kev", c_code, &["-O0"], true);
    let inv = FirmwareInventory::load(&rootfs, Some(&debugfs)).unwrap();
    let cg = WholeFirmwareCallGraph::build(&inv, &[] as &[&Path], &[] as &[&Path], None).unwrap();

    let kev_cve = make_cve(
        "CVE-2024-3094",
        "pkg:generic/openssl@3.0.15",
        &["legacy_rsa_backdoor_hook"],
        &[],
        true,
        "exact_patch_diff",
    );

    // Without human kev_override -> MUST fail closed to under_investigation
    let blocked = evaluate_cve(&kev_cve, &cg, &inv.binaries, None);
    assert_eq!(blocked.openvex_status, OpenVexStatus::UnderInvestigation);
    assert_eq!(blocked.cyclonedx_state, CycloneDxState::InTriage);
    assert!(blocked.rationale.contains("kev_override"));

    // With explicit human kev_override in fda-lifecycle.toml -> allowed to dismiss
    let lifecycle_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/fda-lifecycle.toml");
    let lifecycle = FdaLifecycleConfig::load(&lifecycle_path).unwrap();
    let approved = evaluate_cve(&kev_cve, &cg, &inv.binaries, Some(&lifecycle));
    assert_eq!(approved.openvex_status, OpenVexStatus::NotAffected);
    assert_eq!(
        approved.openvex_justification,
        Some(OpenVexJustification::VulnerableCodeNotInExecutePath)
    );
    assert!(approved.kev_override_applied.is_some());
}

#[test]
fn test_8_firmware_cg_bin_postmarket_query_subsecond() {
    let tmp = TempDir::new().unwrap();
    let c_code = r#"
        #include <stdio.h>
        __attribute__((noinline, used)) int awk_evaluate(int x) { return x + 1; }
        int main(void) { puts("pump"); return 0; }
    "#;
    let (rootfs, debugfs, _) = compile_c_pair(tmp.path(), "pump_q", c_code, &["-O0"], true);
    let inv = FirmwareInventory::load(&rootfs, Some(&debugfs)).unwrap();
    let cg = WholeFirmwareCallGraph::build(&inv, &[] as &[&Path], &[] as &[&Path], None).unwrap();

    let digest_path = tmp.path().join("firmware.cg.bin");
    let digest = FirmwareCallGraphDigest::new(inv.rootfs_label.clone(), inv.binaries.clone(), cg);
    digest.write_to_file(&digest_path).unwrap();

    let symdb_path = tmp.path().join("symdb.sqlite");
    let mut db = SymDb::open(&symdb_path).unwrap();
    db.import_jsonl(&Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample_symdb.jsonl"))
        .unwrap();

    let t0 = Instant::now();
    let out = Command::new(vexgate_bin())
        .args([
            "query",
            "--digest",
            digest_path.to_str().unwrap(),
            "--cve",
            "CVE-2022-30065",
            "--symdb",
            symdb_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let elapsed = t0.elapsed();
    assert!(
        out.status.success(),
        "vexgate query failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed.as_millis() < 1000,
        "postmarket query must be sub-second, took {:?}",
        elapsed
    );

    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["finding"]["cve_id"], "CVE-2022-30065");
    assert_eq!(json["finding"]["openvex_status"], "not_affected");
    assert_eq!(
        json["finding"]["openvex_justification"],
        "vulnerable_code_not_in_execute_path"
    );
}

#[test]
fn test_9_vexgate_lint_estar_catches_violations_and_passes_valid() {
    let tmp = TempDir::new().unwrap();

    // A) Failing case: missing support_level/EoS, free-text SBOM component, invalid justification, unaddressed KEV
    let bad_lifecycle = tmp.path().join("bad-lifecycle.toml");
    fs::write(
        &bad_lifecycle,
        r#"
        [[components]]
        purl = "busybox-free-text"
        "#,
    )
    .unwrap();

    let bad_sbom = tmp.path().join("bad-sbom.cdx.json");
    fs::write(
        &bad_sbom,
        r#"{
          "bomFormat": "CycloneDX",
          "specVersion": "1.6",
          "serialNumber": "urn:uuid:11111111-1111-1111-1111-111111111111",
          "version": 1,
          "components": [
            { "bom-ref": "c1", "name": "OpenSSL Custom Build" }
          ]
        }"#,
    )
    .unwrap();

    let bad_openvex = tmp.path().join("bad-openvex.json");
    fs::write(
        &bad_openvex,
        r#"{
          "@context": "https://openvex.dev/ns/v0.2.0",
          "@id": "https://vexgate.local/vex/test",
          "author": "test",
          "role": "qa",
          "timestamp": "2026-02-03T00:00:00Z",
          "version": 1,
          "tooling": "vexgate/0.1.0",
          "statements": [
            {
              "vulnerability": { "@id": "https://nvd.nist.gov/vuln/detail/CVE-2024-3094", "name": "CVE-2024-3094", "description": "kev" },
              "timestamp": "2026-02-03T00:00:00Z",
              "products": [{ "@id": "pkg:generic/openssl@3.0.15" }],
              "status": "not_affected",
              "justification": "bogus_justification",
              "status_notes": "cisa_kev=true"
            }
          ]
        }"#,
    )
    .unwrap();

    let report = run_lint(
        true,
        Some(&bad_openvex),
        None,
        Some(&bad_sbom),
        Some(&bad_lifecycle),
    )
    .unwrap();
    assert!(!report.passed, "expected bad artifacts to fail --estar lint");
    let codes: Vec<&str> = report.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"PURL-001"), "missing PURL-001 in {:?}", codes);
    assert!(codes.contains(&"ESTAR-002"), "missing ESTAR-002 in {:?}", codes);
    assert!(codes.contains(&"ESTAR-003"), "missing ESTAR-003 in {:?}", codes);
    assert!(codes.contains(&"PURL-002"), "missing PURL-002 in {:?}", codes);
    assert!(
        codes.contains(&"OPENVEX-003"),
        "missing OPENVEX-003 in {:?}",
        codes
    );
    assert!(codes.contains(&"KEV-002"), "missing KEV-002 in {:?}", codes);

    // B) Passing case: valid SBOM + lifecycle + BOM-linked OpenVEX & CycloneDX VEX
    let valid_sbom_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample_sbom.cdx.json");
    let valid_lc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/fda-lifecycle.toml");
    let sbom = CycloneDxSbom::load(&valid_sbom_path).unwrap();
    let lc = FdaLifecycleConfig::load(&valid_lc_path).unwrap();

    let c_code = r#"
        #include <stdio.h>
        __attribute__((noinline, used)) int awk_evaluate(int x) { return x; }
        int main(void) { puts("clean"); return 0; }
    "#;
    let (rootfs, debugfs, _) = compile_c_pair(tmp.path(), "pump_clean", c_code, &["-O0"], true);
    let inv = FirmwareInventory::load(&rootfs, Some(&debugfs)).unwrap();
    let cg = WholeFirmwareCallGraph::build(&inv, &[] as &[&Path], &[] as &[&Path], None).unwrap();

    let cve = make_cve(
        "CVE-2022-30065",
        "pkg:generic/busybox@1.36.1",
        &["awk_evaluate"],
        &[],
        false,
        "exact_patch_diff",
    );
    let finding = evaluate_cve(&cve, &cg, &inv.binaries, Some(&lc));
    let ovx = build_openvex(&[finding], &inv.binaries, "MedCorp QA");
    let cdx = translate_openvex_to_cyclonedx(&ovx, Some(&sbom));
    assert_eq!(
        cdx.vulnerabilities[0].affects[0].target_ref,
        "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#comp-busybox-1.36.1"
    );

    let ovx_path = tmp.path().join("valid-openvex.json");
    let cdx_path = tmp.path().join("valid-cyclonedx.vex.json");
    fs::write(&ovx_path, serde_json::to_string_pretty(&ovx).unwrap()).unwrap();
    fs::write(&cdx_path, serde_json::to_string_pretty(&cdx).unwrap()).unwrap();

    let clean_report = run_lint(
        true,
        Some(&ovx_path),
        Some(&cdx_path),
        Some(&valid_sbom_path),
        Some(&valid_lc_path),
    )
    .unwrap();
    assert!(
        clean_report.passed,
        "expected clean artifacts to pass --estar lint, got {:?}",
        clean_report.diagnostics
    );
}
