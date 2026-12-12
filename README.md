<div align="center">

<img src="docs/assets/vexgate-banner.svg" alt="Vexgate — from firmware to defensible vulnerability evidence" width="100%">

[![Rust](https://img.shields.io/badge/Rust-2021-111827?style=flat-square&logo=rust)](https://www.rust-lang.org/)
![Version](https://img.shields.io/badge/source%20version-0.1.0-0f766e?style=flat-square)
![License declaration](https://img.shields.io/badge/declared%20license-Apache--2.0-334155?style=flat-square)
![VEX](https://img.shields.io/badge/OpenVEX-0.2.0-0369a1?style=flat-square)
![CycloneDX](https://img.shields.io/badge/CycloneDX-1.6-0369a1?style=flat-square)

**Local-first firmware reachability analysis and vulnerability evidence compilation.**

[Browser workspace](#browser-evidence-workspace) · [Architecture](#architecture) · [Decision policy](#decision-policy) · [Quickstart](#quickstart) · [Outputs](#outputs) · [Trust boundaries](#trust-boundaries)

</div>

> **Status:** Vexgate v0.1.0 is an early release. See [Linux CI](https://github.com/SativusCrocus/Vexgate/actions/workflows/ci.yml) for build and test results. Passing CI does not certify production readiness or regulatory compliance.

## Browser evidence workspace

The redesigned [Vexgate workspace](web/index.html) runs without a framework, CDN, external scripts or a server-side upload API. It imports OpenVEX 0.2.0, CycloneDX JSON and native eSTAR CSV artifacts, offers searchable review queues and session notes, and downloads explicitly unverified review summaries. The animated pipeline is illustrative; the browser does not run the firmware compiler.

Run locally from the repository root:

```bash
python3 -m http.server 8000 --bind 127.0.0.1 --directory web
```

Open `http://127.0.0.1:8000` in your browser. For real reachability evidence, execute the Rust CLI and import its outputs. No browser-generated decision, sign-off, estimate or sample is a regulatory submission. Pro pricing is a planning estimate only; billing is not connected.

## Why Vexgate?

A software bill of materials identifies components. It does not, by itself, establish whether a vulnerable function is reachable in the shipped firmware. Vexgate combines ELF inventory, build evidence, a CVE-to-symbol index and static call-graph analysis to produce explainable VEX findings. Missing evidence is a reason for investigation, not automatic clearance.

Designed to support evidence preparation for medical-device cybersecurity (FDA Section 524B and eSTAR V.A.4) and EU Cyber Resilience Act workflows. It is not a regulatory certification or a substitute for clinical risk assessment.

| Capability | Implementation |
|---|---|
| Firmware intake | Directory, ELF or compressed rootfs; SHA-256/SHA-512 inventory |
| Symbol provenance | GNU Build-ID matching of shipped and companion debug ELFs |
| Reachability | Direct branches/calls, DWARF inline edges, shared-library relationships |
| Evidence gate | Relocations, vtables, dynamic-loader signals, linker/Kconfig evidence |
| Postmarket triage | Embedded SQLite symbol index and checksum-verified compressed graph |
| Reporting | OpenVEX, CycloneDX VEX, eSTAR CSV/Markdown and lint diagnostics |

## Architecture

<img src="docs/assets/architecture.svg" alt="Animated pipeline from firmware, debug symbols and CVE index through inventory, call graph and decision gate to VEX outputs and graph digest" width="100%">

`symdb-import` creates or updates the local SQLite index. `analyze` inventories the firmware, builds its graph, evaluates indexed CVEs, writes the graph digest and emits reporting artifacts. `query` verifies and reuses the saved graph with the current symbol index and lifecycle input. `lint` checks the supplied documents separately.

## Decision policy

<img src="docs/assets/decision-gate.svg" alt="Animated decision tree: reachable means affected, incomplete evidence means under investigation, qualifying exclusion or unreachable evidence passes through the KEV gate" width="100%">

| Rule | Evidence | OpenVEX | CycloneDX |
|---|---|---|---|
| 4 | Reachable affected symbol, including inline paths | affected | exploitable |
| 3 | Insufficient localization, missing debug evidence, unresolved risk signals or absent exclusion proof | under_investigation | in_triage |
| 1 | Absent symbols plus Kconfig or linker exclusion evidence | not_affected* | not_affected* |
| 2 | Present symbols without a modeled execution path or flagged uncertainty | not_affected* | not_affected* |

\* Candidate dismissals for CISA KEV records require a matching human override in the lifecycle file; otherwise they remain under investigation. Positive reachability takes precedence. These are implemented classifications, not universal proofs of exploitability or non-exploitability.

## Quickstart

Requires Rust/Cargo and a native C toolchain for bundled SQLite and ELF/DWARF integration tests. Run from the complete source checkout.

```bash
cargo build --release --locked
cargo test --locked
export PATH="$PWD/target/release:$PATH"
vexgate --help
```

### 1. Import vulnerability-to-symbol records

```bash
vexgate symdb-import --db symdb.sqlite --input fixtures/sample_symdb.jsonl
```

### 2. Analyze firmware

Supply your own firmware and matching build artifacts; the example paths below are placeholders, not shipped firmware images.

```bash
vexgate analyze \
  --rootfs firmware.tar.zst \
  --debugfs debugfs.tar.zst \
  --symdb symdb.sqlite \
  --sbom fixtures/sample_sbom.cdx.json \
  --lifecycle fixtures/fda-lifecycle.toml \
  --gc-log build/gc.log \
  --kconfig build/.config \
  --out-dir vexgate-out
```

### 3. Re-triage a CVE against saved evidence

```bash
vexgate query --digest vexgate-out/firmware.cg.bin \
  --cve CVE-2022-30065 --symdb symdb.sqlite \
  --lifecycle fixtures/fda-lifecycle.toml --format text
```

### 4. Lint the reporting artifacts

```bash
vexgate lint --estar --openvex vexgate-out/openvex.json \
  --cyclonedx vexgate-out/cyclonedx.vex.json \
  --sbom fixtures/sample_sbom.cdx.json \
  --lifecycle fixtures/fda-lifecycle.toml
```

## Outputs

| Artifact | Purpose |
|---|---|
| `openvex.json` | OpenVEX 0.2.0 statements |
| `cyclonedx.vex.json` | CycloneDX 1.6 VEX, with SBOM references when supplied |
| `estar_v_a_4.csv` / `.md` | Reviewable eSTAR-oriented evidence tables |
| `firmware.cg.bin` | Versioned zstd-compressed graph payload with SHA-256 integrity check |

## Source map

| Module | Responsibility |
|---|---|
| `src/inventory.rs` | Archive and ELF intake, hashes, Build-ID pairing |
| `src/symdb.rs` | SQLite CVE-to-symbol database and JSONL importer |
| `src/callgraph.rs` | x86-64, AArch64 and RISC-V direct-flow modeling, DWARF and build evidence |
| `src/soundness.rs` | Four-rule triage and lifecycle override gate |
| `src/digest.rs` | Graph serialization, verification and reuse |
| `src/emitters/` | OpenVEX, CycloneDX and eSTAR formatting |
| `src/linter.rs` | Document and lifecycle checks |
| `tests/soundness_tests.rs` | Soundness and ELF/DWARF test cases |

## Trust boundaries

- Static reachability is bounded by the analyzer's instruction, symbol, loader and build-evidence coverage. Independent validation is required before using negative findings in safety-critical decisions.
- A SHA-256 checksum detects corruption; it does not establish origin, prevent rewriting or replace a signed evidence chain.
- Build-ID matching is not a substitute for independently authenticated build provenance.
- KEV overrides are records in a local configuration, not cryptographically verified approvals.
- The sample SBOM, CVE-to-symbol mappings and lifecycle records are synthetic or illustrative, not validated vulnerability intelligence. Never use them to clear real findings or reuse example sign-offs for real devices.
- Keep proprietary firmware, debug binaries, symbol databases and customer evidence out of public repositories. Review untrusted archives in isolation.

## Development and license

Licensed under [Apache-2.0](LICENSE). No benchmark or formal soundness guarantee is asserted here.

<p align="center"><sub>VEXGATE / FIRMWARE SECURITY ENGINEERING / EVIDENCE FIRST</sub></p>
