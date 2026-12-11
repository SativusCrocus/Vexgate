use anyhow::{bail, Result};
use clap::Parser;
use std::fs;
use std::time::Instant;
use vexgate::callgraph::WholeFirmwareCallGraph;
use vexgate::cli::{AnalyzeArgs, Cli, Commands, LintArgs, OutputFormat, QueryArgs, SymdbImportArgs};
use vexgate::digest::FirmwareCallGraphDigest;
use vexgate::emitters::cyclonedx::{
    translate_openvex_to_cyclonedx, write_cyclonedx, CycloneDxSbom,
};
use vexgate::emitters::estar::{build_estar_rows, write_estar_csv, write_estar_markdown};
use vexgate::emitters::openvex::{build_openvex, write_openvex};
use vexgate::inventory::FirmwareInventory;
use vexgate::linter::run_lint;
use vexgate::soundness::{evaluate_cve, FdaLifecycleConfig};
use vexgate::symdb::SymDb;

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::SymdbImport(args) => cmd_symdb_import(args),
        Commands::Analyze(args) => cmd_analyze(args),
        Commands::Query(args) => cmd_query(args),
        Commands::Lint(args) => cmd_lint(args),
    }
}

fn cmd_symdb_import(args: SymdbImportArgs) -> Result<()> {
    let mut db = SymDb::open(&args.db)?;
    let count = db.import_jsonl(&args.input)?;
    println!(
        "Imported {} CVE-to-Symbol records from {:?} into {:?}",
        count, args.input, args.db
    );
    Ok(())
}

fn cmd_analyze(args: AnalyzeArgs) -> Result<()> {
    let start = Instant::now();
    fs::create_dir_all(&args.out_dir)?;

    let inventory = FirmwareInventory::load(&args.rootfs, args.debugfs.as_deref())?;
    let callgraph = WholeFirmwareCallGraph::build(
        &inventory,
        &args.gc_logs,
        &args.map_files,
        args.kconfig.as_deref(),
    )?;

    let symdb = SymDb::open(&args.symdb)?;
    let cves = symdb.list_all()?;

    let lifecycle = match &args.lifecycle {
        Some(p) => Some(FdaLifecycleConfig::load(p)?),
        None => None,
    };

    let sbom = match &args.sbom {
        Some(p) => Some(CycloneDxSbom::load(p)?),
        None => None,
    };

    let mut findings = Vec::with_capacity(cves.len());
    for cve in &cves {
        findings.push(evaluate_cve(
            cve,
            &callgraph,
            &inventory.binaries,
            lifecycle.as_ref(),
        ));
    }

    // 1. Write immutable firmware.cg.bin digest
    let digest = FirmwareCallGraphDigest::new(
        inventory.rootfs_label.clone(),
        inventory.binaries.clone(),
        callgraph,
    );
    let digest_path = args.out_dir.join("firmware.cg.bin");
    digest.write_to_file(&digest_path)?;

    // 2. Emit OpenVEX 0.2.0
    let openvex = build_openvex(&findings, &inventory.binaries, &args.author);
    let openvex_path = args.out_dir.join("openvex.json");
    write_openvex(&openvex, &openvex_path)?;

    // 3. Translate mechanically to BOM-linked CycloneDX 1.6 VEX
    let cyclonedx = translate_openvex_to_cyclonedx(&openvex, sbom.as_ref());
    let cyclonedx_path = args.out_dir.join("cyclonedx.vex.json");
    write_cyclonedx(&cyclonedx, &cyclonedx_path)?;

    // 4. Emit FDA eSTAR Section V.A.4 CSV & Markdown
    let estar_rows = build_estar_rows(&findings, &inventory.binaries, lifecycle.as_ref());
    let estar_csv_path = args.out_dir.join("estar_v_a_4.csv");
    let estar_md_path = args.out_dir.join("estar_v_a_4.md");
    write_estar_csv(&estar_rows, &estar_csv_path)?;
    write_estar_markdown(&estar_rows, lifecycle.as_ref(), &estar_md_path)?;

    println!(
        "vexgate analyze complete in {:.2?} | binaries={} | cves={} | outputs={:?}",
        start.elapsed(),
        inventory.binaries.len(),
        findings.len(),
        args.out_dir
    );
    for f in &findings {
        let just = f
            .openvex_justification
            .as_ref()
            .map(|j| j.as_str())
            .unwrap_or("-");
        println!(
            "  {} | openvex={} ({}) | cyclonedx={} | kev={}",
            f.cve_id,
            f.openvex_status.as_str(),
            just,
            f.cyclonedx_state.as_str(),
            f.cisa_kev
        );
    }
    Ok(())
}

fn cmd_query(args: QueryArgs) -> Result<()> {
    let start = Instant::now();
    let digest = FirmwareCallGraphDigest::read_from_file(&args.digest)?;
    let symdb = SymDb::open(&args.symdb)?;
    let lifecycle = match &args.lifecycle {
        Some(p) => Some(FdaLifecycleConfig::load(p)?),
        None => None,
    };

    let finding = digest.query_cve(&args.cve, &symdb, lifecycle.as_ref())?;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    match args.format {
        OutputFormat::Json => {
            let out = serde_json::json!({
                "query_latency_ms": elapsed_ms,
                "finding": finding
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        OutputFormat::Text => {
            println!(
                "CVE: {} ({:.2} ms)\n  OpenVEX:   {} ({:?})\n  CycloneDX: {} ({:?})\n  CISA KEV:  {}\n  Rationale: {}",
                finding.cve_id,
                elapsed_ms,
                finding.openvex_status.as_str(),
                finding.openvex_justification,
                finding.cyclonedx_state.as_str(),
                finding.cyclonedx_justification,
                finding.cisa_kev,
                finding.rationale
            );
        }
    }
    Ok(())
}

fn cmd_lint(args: LintArgs) -> Result<()> {
    let report = run_lint(
        args.estar,
        args.openvex.as_deref(),
        args.cyclonedx.as_deref(),
        args.sbom.as_deref(),
        args.lifecycle.as_deref(),
    )?;

    println!("{}", serde_json::to_string_pretty(&report)?);
    if !report.passed {
        bail!(
            "vexgate lint failed with {} diagnostic(s)",
            report.diagnostics.len()
        );
    }
    Ok(())
}
