use crate::inventory::{BinaryRecord, ElfArch, FirmwareInventory};
use anyhow::{Context, Result};
use gimli::{AttributeValue, DebugInfoOffset, EndianSlice, LittleEndian, RunTimeEndian, UnitOffset};
use object::elf;
use object::{
    Endianness, Object, ObjectSection, ObjectSymbol, ObjectSymbolTable, RelocationTarget, SectionKind, SymbolKind,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    DirectCall,
    DwarfInlined,
    DynamicLink,
    EntryInit,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CallEdge {
    pub caller: String,
    pub callee: String,
    pub kind: EdgeKind,
    pub binary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WholeFirmwareCallGraph {
    /// Entry-point symbols (_start, main, .init_array, vector tables)
    pub entry_points: BTreeSet<String>,
    /// All symbols defined across all analyzed binaries (normalized names)
    pub defined_symbols: BTreeSet<String>,
    /// Mapping from normalized symbol name -> set of binaries defining it
    pub symbol_binaries: BTreeMap<String, BTreeSet<String>>,
    /// Directed adjacency list: caller -> Vec<(callee, EdgeKind, binary)>
    pub edges: Vec<CallEdge>,
    /// Symbols present as DWARF DW_TAG_inlined_subroutine DIEs
    pub dwarf_inlined_symbols: BTreeSet<String>,
    /// Symbols whose addresses are taken via .rela.* relocations or RIP-relative LEA
    pub address_taken_symbols: BTreeSet<String>,
    /// Symbols referenced from .rodata / .data.rel.ro vtables or function pointer tables
    pub vtable_symbols: BTreeSet<String>,
    /// Dynamic loader symbols (dlopen, dlmopen, dlsym) imported by any binary
    pub imported_dl_symbols: BTreeSet<String>,
    /// Dynamic loader symbols reachable from entry points
    pub reachable_dl_symbols: BTreeSet<String>,
    /// Symbols proven eliminated by GNU ld/lld --print-gc-sections or -Map/--cref
    pub gc_eliminated_symbols: BTreeSet<String>,
    /// Kconfig flags parsed from .config (true = enabled =y/=m, false = disabled)
    pub kconfig_flags: BTreeMap<String, bool>,
    /// All symbols reachable from entry_points via direct or DWARF-inlined edges
    pub reachable_symbols: BTreeSet<String>,
    /// Shortest witness call path from an entry point to each reachable symbol
    pub witness_paths: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone)]
struct FuncRange {
    name: String,
    start: u64,
    end: u64,
}

impl WholeFirmwareCallGraph {
    pub fn build(
        inventory: &FirmwareInventory,
        gc_logs: &[impl AsRef<Path>],
        map_files: &[impl AsRef<Path>],
        kconfig_path: Option<&Path>,
    ) -> Result<Self> {
        let mut entry_points = BTreeSet::new();
        let mut defined_symbols = BTreeSet::new();
        let mut symbol_binaries: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut edge_set: BTreeSet<CallEdge> = BTreeSet::new();
        let mut dwarf_inlined_symbols = BTreeSet::new();
        let mut address_taken_symbols = BTreeSet::new();
        let mut vtable_symbols = BTreeSet::new();
        let mut imported_dl_symbols = BTreeSet::new();
        let mut gc_eliminated_symbols = BTreeSet::new();
        let mut kconfig_flags = BTreeMap::new();

        // Parse --print-gc-sections logs
        for log_path in gc_logs {
            let content = fs::read_to_string(log_path.as_ref())
                .with_context(|| format!("failed to read gc-sections log {:?}", log_path.as_ref()))?;
            parse_gc_sections_log(&content, &mut gc_eliminated_symbols);
        }

        // Parse -Map / --cref linker maps
        for map_path in map_files {
            let content = fs::read_to_string(map_path.as_ref())
                .with_context(|| format!("failed to read linker map {:?}", map_path.as_ref()))?;
            parse_linker_map(&content, &mut gc_eliminated_symbols);
        }

        // Parse Kconfig .config
        if let Some(kc) = kconfig_path {
            let content = fs::read_to_string(kc)
                .with_context(|| format!("failed to read Kconfig {:?}", kc))?;
            parse_kconfig(&content, &mut kconfig_flags);
        }

        // Track exported symbols per library for DT_NEEDED cross-binary linking
        let mut exports_by_lib: HashMap<String, BTreeSet<String>> = HashMap::new();
        let mut imports_by_bin: Vec<(String, Vec<String>, BTreeSet<String>)> = Vec::new();

        for bin in &inventory.binaries {
            let shipped_bytes = fs::read(&bin.shipped_path)
                .with_context(|| format!("failed to read shipped ELF {:?}", bin.shipped_path))?;
            let shipped_obj = object::File::parse(&*shipped_bytes)
                .with_context(|| format!("failed to parse shipped ELF {:?}", bin.shipped_path))?;

            let debug_bytes_opt = match &bin.debug_path {
                Some(p) if p != &bin.shipped_path => Some(fs::read(p)?),
                _ => None,
            };
            let debug_obj_ref = match &debug_bytes_opt {
                Some(b) => Some(object::File::parse(&**b)?),
                None => None,
            };
            let sym_obj = debug_obj_ref.as_ref().unwrap_or(&shipped_obj);

            // 1. Collect defined functions & addresses from symtab + dynsym
            let mut addr_to_func: HashMap<u64, String> = HashMap::new();
            let mut func_ranges: Vec<FuncRange> = Vec::new();
            let mut bin_exports: BTreeSet<String> = BTreeSet::new();
            let mut bin_imports: BTreeSet<String> = BTreeSet::new();

            collect_symbols(
                sym_obj,
                &shipped_obj,
                bin,
                &mut addr_to_func,
                &mut func_ranges,
                &mut defined_symbols,
                &mut symbol_binaries,
                &mut bin_exports,
                &mut bin_imports,
                &mut imported_dl_symbols,
            );

            if let Some(ref soname) = bin.soname {
                exports_by_lib
                    .entry(soname.clone())
                    .or_default()
                    .extend(bin_exports.iter().cloned());
            }
            exports_by_lib
                .entry(bin.file_name.clone())
                .or_default()
                .extend(bin_exports.iter().cloned());
            imports_by_bin.push((
                bin.logical_path.clone(),
                bin.dt_needed.clone(),
                bin_imports,
            ));

            // 2. Build PLT stub address -> imported symbol mapping
            let (plt_map, got_to_sym) = build_plt_symbol_map(&shipped_obj, &bin.arch);

            // 3. Collect entry points (_start, main, e_entry, .init_array, vector tables)
            collect_entry_points(
                &shipped_obj,
                sym_obj,
                bin,
                &addr_to_func,
                &mut entry_points,
                &mut edge_set,
            );

            // 4. Linear direct call/branch decoding across executable functions
            decode_direct_calls(
                &shipped_obj,
                &bin.arch,
                &bin.logical_path,
                &func_ranges,
                &addr_to_func,
                &plt_map,
                &got_to_sym,
                &mut edge_set,
                &mut address_taken_symbols,
            );

            // 5. Inspect relocations (.rela.dyn, .rela.plt, .rela.text, etc.) & .rodata/.data.rel.ro vtables
            inspect_relocations_and_vtables(
                &shipped_obj,
                sym_obj,
                &addr_to_func,
                &mut address_taken_symbols,
                &mut vtable_symbols,
            );

            // 6. Extract DWARF DW_TAG_inlined_subroutine DIE edges from Build-ID-matched debug ELF
            let dwarf_obj = debug_obj_ref.as_ref().unwrap_or(&shipped_obj);
            if dwarf_obj.section_by_name(".debug_info").is_some() {
                extract_dwarf_inlines(
                    dwarf_obj,
                    &bin.logical_path,
                    &mut dwarf_inlined_symbols,
                    &mut defined_symbols,
                    &mut symbol_binaries,
                    &mut edge_set,
                )?;
            }
        }

        // Cross-binary DT_NEEDED symbol linking (already unified by symbol name,
        // plus explicit DynamicLink edges when a library exports an imported symbol)
        for (bin_path, needed, imports) in &imports_by_bin {
            for lib in needed {
                if let Some(exports) = exports_by_lib.get(lib) {
                    for sym in imports {
                        if exports.contains(sym) {
                            edge_set.insert(CallEdge {
                                caller: format!("{}@plt", sym),
                                callee: sym.clone(),
                                kind: EdgeKind::DynamicLink,
                                binary: bin_path.clone(),
                            });
                        }
                    }
                }
            }
        }

        // Compute BFS reachability & shortest witness paths from entry_points
        let mut adj: HashMap<String, Vec<String>> = HashMap::new();
        for edge in &edge_set {
            adj.entry(edge.caller.clone())
                .or_default()
                .push(edge.callee.clone());
        }

        let mut reachable_symbols = BTreeSet::new();
        let mut witness_paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut queue: VecDeque<String> = VecDeque::new();

        for ep in &entry_points {
            if reachable_symbols.insert(ep.clone()) {
                witness_paths.insert(ep.clone(), vec![ep.clone()]);
                queue.push_back(ep.clone());
            }
        }

        while let Some(curr) = queue.pop_front() {
            if let Some(neighbors) = adj.get(&curr) {
                let curr_path = witness_paths.get(&curr).cloned().unwrap_or_default();
                for next in neighbors {
                    if reachable_symbols.insert(next.clone()) {
                        let mut next_path = curr_path.clone();
                        next_path.push(next.clone());
                        witness_paths.insert(next.clone(), next_path);
                        queue.push_back(next.clone());
                    }
                }
            }
        }

        let mut reachable_dl_symbols = BTreeSet::new();
        for dl_sym in &imported_dl_symbols {
            if reachable_symbols.contains(dl_sym) {
                reachable_dl_symbols.insert(dl_sym.clone());
            }
        }

        Ok(Self {
            entry_points,
            defined_symbols,
            symbol_binaries,
            edges: edge_set.into_iter().collect(),
            dwarf_inlined_symbols,
            address_taken_symbols,
            vtable_symbols,
            imported_dl_symbols,
            reachable_dl_symbols,
            gc_eliminated_symbols,
            kconfig_flags,
            reachable_symbols,
            witness_paths,
        })
    }
}

pub fn normalize_symbol(raw: &str) -> String {
    // Strip ELF symbol versioning (e.g. "dlsym@GLIBC_2.2.5" or "foo@@GLIBC_2.34")
    let base = raw.split('@').next().unwrap_or(raw);
    base.trim().to_string()
}

fn is_dl_symbol(sym: &str) -> bool {
    matches!(sym, "dlopen" | "dlmopen" | "dlsym" | "dlvsym")
}

#[allow(clippy::too_many_arguments)]
fn collect_symbols(
    sym_obj: &object::File<'_>,
    shipped_obj: &object::File<'_>,
    bin: &BinaryRecord,
    addr_to_func: &mut HashMap<u64, String>,
    func_ranges: &mut Vec<FuncRange>,
    defined_symbols: &mut BTreeSet<String>,
    symbol_binaries: &mut BTreeMap<String, BTreeSet<String>>,
    bin_exports: &mut BTreeSet<String>,
    bin_imports: &mut BTreeSet<String>,
    imported_dl_symbols: &mut BTreeSet<String>,
) {
    let mut seen_ranges: HashSet<(u64, String)> = HashSet::new();

    for obj in [sym_obj, shipped_obj] {
        for sym in obj.symbols().chain(obj.dynamic_symbols()) {
            let Ok(raw_name) = sym.name() else { continue };
            if raw_name.is_empty() {
                continue;
            }
            let name = normalize_symbol(raw_name);
            if name.is_empty() {
                continue;
            }

            if sym.is_undefined() {
                bin_imports.insert(name.clone());
                if is_dl_symbol(&name) {
                    imported_dl_symbols.insert(name);
                }
                continue;
            }

            let addr = sym.address();
            let size = sym.size();
            let kind = sym.kind();

            if kind == SymbolKind::Text || (kind == SymbolKind::Unknown && addr != 0 && size > 0) {
                defined_symbols.insert(name.clone());
                symbol_binaries
                    .entry(name.clone())
                    .or_default()
                    .insert(bin.logical_path.clone());
                if sym.is_global() {
                    bin_exports.insert(name.clone());
                }
                if addr != 0 {
                    // Prefer non-internal names if multiple symbols share an address
                    addr_to_func
                        .entry(addr)
                        .and_modify(|existing| {
                            if existing.starts_with('.') || existing.starts_with('$') {
                                *existing = name.clone();
                            }
                        })
                        .or_insert_with(|| name.clone());

                    let end = if size > 0 { addr + size } else { addr + 4 };
                    if seen_ranges.insert((addr, name.clone())) {
                        func_ranges.push(FuncRange {
                            name,
                            start: addr,
                            end,
                        });
                    }
                }
            }
        }
    }

    func_ranges.sort_by_key(|r| r.start);
}

fn build_plt_symbol_map(
    obj: &object::File<'_>,
    arch: &ElfArch,
) -> (HashMap<u64, String>, HashMap<u64, String>) {
    let mut plt_map = HashMap::new();

    // Map GOT slot address -> dynamic symbol name from dynamic_relocations() (.rela.plt / .rela.dyn)
    let mut got_to_sym: HashMap<u64, String> = HashMap::new();
    if let Some(dyn_relocs) = obj.dynamic_relocations() {
        for (offset, reloc) in dyn_relocs {
            if let RelocationTarget::Symbol(sym_idx) = reloc.target() {
                if let Some(sym) = obj
                    .dynamic_symbol_table()
                    .and_then(|st| st.symbol_by_index(sym_idx).ok())
                    .or_else(|| obj.symbol_by_index(sym_idx).ok())
                {
                    if let Ok(raw) = sym.name() {
                        let name = normalize_symbol(raw);
                        if !name.is_empty() {
                            got_to_sym.insert(offset, name);
                        }
                    }
                }
            }
        }
    }
    for sec in obj.sections() {
        for (offset, reloc) in sec.relocations() {
            if let RelocationTarget::Symbol(sym_idx) = reloc.target() {
                if let Some(sym) = obj
                    .dynamic_symbol_table()
                    .and_then(|st| st.symbol_by_index(sym_idx).ok())
                    .or_else(|| obj.symbol_by_index(sym_idx).ok())
                {
                    if let Ok(raw) = sym.name() {
                        let name = normalize_symbol(raw);
                        if !name.is_empty() {
                            got_to_sym.entry(offset).or_insert(name);
                        }
                    }
                }
            }
        }
    }

    // Scan .plt.sec, .plt.got, and .plt for indirect jumps referencing GOT slots
    for sec_name in [".plt.sec", ".plt.got", ".plt"] {
        if let Some(sec) = obj.section_by_name(sec_name) {
            let base = sec.address();
            if let Ok(data) = sec.data() {
                match arch {
                    ElfArch::X86_64 => {
                        // Each PLT stub is typically 16 bytes; scan for `ff 25 <disp32>` (`jmp [rip + disp32]`)
                        let mut i = 0usize;
                        while i + 6 <= data.len() {
                            if data[i] == 0xFF && data[i + 1] == 0x25 {
                                let disp = i32::from_le_bytes([
                                    data[i + 2],
                                    data[i + 3],
                                    data[i + 4],
                                    data[i + 5],
                                ]) as i64;
                                let rip_next = (base + i as u64 + 6) as i64;
                                let got_addr = (rip_next + disp) as u64;
                                if let Some(sym_name) = got_to_sym.get(&got_addr) {
                                    // Stub starts on 16-byte boundary containing this jump (e.g. endbr64 + bnd jmp)
                                    let align: u64 = if sec_name == ".plt.got" { 8 } else { 16 };
                                    let stub_start = base + ((i as u64) / align) * align;
                                    plt_map.insert(stub_start, sym_name.clone());
                                    plt_map.insert(base + i as u64, sym_name.clone());
                                }
                            }
                            i += 1;
                        }
                    }
                    ElfArch::AArch64 => {
                        // AArch64 PLT stub: ADRP x16, page; LDR x17, [x16, #imm12*8]
                        let mut i = 0usize;
                        while i + 8 <= data.len() {
                            let insn0 = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                            let insn1 = u32::from_le_bytes(data[i + 4..i + 8].try_into().unwrap());
                            // ADRP: (insn & 0x9F000000) == 0x90000000
                            if (insn0 & 0x9F00_0000) == 0x9000_0000
                                && (insn1 & 0xFFC0_0000) == 0xF940_0000
                            {
                                let immlo = ((insn0 >> 29) & 0x3) as i64;
                                let immhi = ((insn0 >> 5) & 0x7_FFFF) as i64;
                                let mut imm = (immhi << 2) | immlo;
                                if (imm & (1 << 20)) != 0 {
                                    imm |= !((1 << 21) - 1);
                                }
                                let pc_page = ((base + i as u64) & !0xFFF) as i64;
                                let page = pc_page + (imm << 12);
                                let ldr_off = (((insn1 >> 10) & 0xFFF) as i64) * 8;
                                let got_addr = (page + ldr_off) as u64;
                                if let Some(sym_name) = got_to_sym.get(&got_addr) {
                                    plt_map.insert(base + i as u64, sym_name.clone());
                                }
                            }
                            i += 4;
                        }
                    }
                    ElfArch::RiscV64 | ElfArch::RiscV32 => {
                        // RISC-V PLT stub: AUIPC t3, hi20; LD/LW t3, lo12(t3)
                        let mut i = 0usize;
                        while i + 8 <= data.len() {
                            let insn0 = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                            let insn1 = u32::from_le_bytes(data[i + 4..i + 8].try_into().unwrap());
                            if (insn0 & 0x7F) == 0x17 && (insn1 & 0x7F) == 0x03 {
                                let hi20 = (insn0 & 0xFFFF_F000) as i32 as i64;
                                let lo12 = ((insn1 as i32) >> 20) as i64;
                                let got_addr = ((base + i as u64) as i64 + hi20 + lo12) as u64;
                                if let Some(sym_name) = got_to_sym.get(&got_addr) {
                                    plt_map.insert(base + i as u64, sym_name.clone());
                                }
                            }
                            i += 4;
                        }
                    }
                    ElfArch::Other(_) => {}
                }
            }
        }
    }

    (plt_map, got_to_sym)
}

fn collect_entry_points(
    shipped_obj: &object::File<'_>,
    sym_obj: &object::File<'_>,
    bin: &BinaryRecord,
    addr_to_func: &HashMap<u64, String>,
    entry_points: &mut BTreeSet<String>,
    edge_set: &mut BTreeSet<CallEdge>,
) {
    // ELF e_entry
    let e_entry = shipped_obj.entry();
    if e_entry != 0 {
        if let Some(name) = addr_to_func.get(&e_entry) {
            entry_points.insert(name.clone());
        }
    }

    // Standard entry symbols
    if !bin.is_shared_library {
        for candidate in ["_start", "main", "Reset_Handler", "_reset"] {
            if addr_to_func.values().any(|v| v == candidate) {
                entry_points.insert(candidate.to_string());
            }
        }
        // In glibc/musl executables, _start invokes __libc_start_main(main, ...)
        if entry_points.contains("_start") && entry_points.contains("main") {
            edge_set.insert(CallEdge {
                caller: "_start".to_string(),
                callee: "main".to_string(),
                kind: EdgeKind::EntryInit,
                binary: bin.logical_path.clone(),
            });
        }
    }

    // .init_array / .preinit_array / embedded vector tables (.isr_vector, .vectors)
    let ptr_size = if shipped_obj.is_64() { 8usize } else { 4usize };
    let is_le = shipped_obj.endianness() == Endianness::Little;

    for sec_name in [".init_array", ".preinit_array", ".isr_vector", ".vectors"] {
        if let Some(sec) = shipped_obj
            .section_by_name(sec_name)
            .or_else(|| sym_obj.section_by_name(sec_name))
        {
            if let Ok(data) = sec.data() {
                for chunk in data.chunks_exact(ptr_size) {
                    let addr = if ptr_size == 8 {
                        let arr: [u8; 8] = chunk.try_into().unwrap();
                        if is_le {
                            u64::from_le_bytes(arr)
                        } else {
                            u64::from_be_bytes(arr)
                        }
                    } else {
                        let arr: [u8; 4] = chunk.try_into().unwrap();
                        if is_le {
                            u32::from_le_bytes(arr) as u64
                        } else {
                            u32::from_be_bytes(arr) as u64
                        }
                    };
                    if let Some(target_sym) = addr_to_func.get(&addr) {
                        entry_points.insert(target_sym.clone());
                    }
                }
            }
        }
    }

    // Check .rela.dyn R_*_RELATIVE entries targeting .init_array for PIE binaries
    if let Some(init_sec) = shipped_obj.section_by_name(".init_array") {
        let init_start = init_sec.address();
        let init_end = init_start + init_sec.size();
        if let Some(rela_dyn) = shipped_obj.section_by_name(".rela.dyn") {
            for (offset, reloc) in rela_dyn.relocations() {
                if offset >= init_start && offset < init_end {
                    let target_addr = reloc.addend() as u64;
                    if let Some(target_sym) = addr_to_func.get(&target_addr) {
                        entry_points.insert(target_sym.clone());
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_direct_calls(
    shipped_obj: &object::File<'_>,
    arch: &ElfArch,
    bin_path: &str,
    func_ranges: &[FuncRange],
    addr_to_func: &HashMap<u64, String>,
    plt_map: &HashMap<u64, String>,
    got_to_sym: &HashMap<u64, String>,
    edge_set: &mut BTreeSet<CallEdge>,
    address_taken_symbols: &mut BTreeSet<String>,
) {
    for sec in shipped_obj.sections() {
        if sec.kind() != SectionKind::Text {
            continue;
        }
        let sec_name = sec.name().unwrap_or("");
        if sec_name == ".plt" || sec_name == ".plt.sec" {
            continue;
        }
        let sec_addr = sec.address();
        let Ok(data) = sec.data() else { continue };
        let sec_end = sec_addr + data.len() as u64;

        for func in func_ranges {
            if func.start < sec_addr || func.start >= sec_end {
                continue;
            }
            let rel_start = (func.start - sec_addr) as usize;
            let rel_end = ((func.end.min(sec_end)) - sec_addr) as usize;
            if rel_end <= rel_start {
                continue;
            }
            let slice = &data[rel_start..rel_end];

            match arch {
                ElfArch::X86_64 => {
                    let mut i = 0usize;
                    while i < slice.len() {
                        let op = slice[i];
                        // Direct CALL rel32 (0xE8) or tail-call JMP rel32 (0xE9)
                        if (op == 0xE8 || op == 0xE9) && i + 5 <= slice.len() {
                            let rel = i32::from_le_bytes([
                                slice[i + 1],
                                slice[i + 2],
                                slice[i + 3],
                                slice[i + 4],
                            ]) as i64;
                            let target = ((func.start + i as u64 + 5) as i64 + rel) as u64;
                            if let Some(callee) =
                                plt_map.get(&target).or_else(|| addr_to_func.get(&target))
                            {
                                if callee != &func.name {
                                    edge_set.insert(CallEdge {
                                        caller: func.name.clone(),
                                        callee: callee.clone(),
                                        kind: EdgeKind::DirectCall,
                                        binary: bin_path.to_string(),
                                    });
                                }
                            }
                        }
                        // Direct GOT indirect CALL [rip + disp32] (FF 15) or JMP [rip + disp32] (FF 25)
                        if op == 0xFF
                            && i + 6 <= slice.len()
                            && (slice[i + 1] == 0x15 || slice[i + 1] == 0x25)
                        {
                            let disp = i32::from_le_bytes([
                                slice[i + 2],
                                slice[i + 3],
                                slice[i + 4],
                                slice[i + 5],
                            ]) as i64;
                            let target_got = ((func.start + i as u64 + 6) as i64 + disp) as u64;
                            if let Some(callee) = got_to_sym.get(&target_got) {
                                if callee != &func.name {
                                    edge_set.insert(CallEdge {
                                        caller: func.name.clone(),
                                        callee: callee.clone(),
                                        kind: EdgeKind::DirectCall,
                                        binary: bin_path.to_string(),
                                    });
                                }
                            }
                        }
                        // PIE address-taken function pointer via RIP-relative LEA:
                        // REX.W (0x48 or 0x4C) + 0x8D + ModRM (mod=00, rm=101 => (modrm & 0xC7) == 0x05) + disp32
                        if (op == 0x48 || op == 0x4C)
                            && i + 7 <= slice.len()
                            && slice[i + 1] == 0x8D
                            && (slice[i + 2] & 0xC7) == 0x05
                        {
                            let disp = i32::from_le_bytes([
                                slice[i + 3],
                                slice[i + 4],
                                slice[i + 5],
                                slice[i + 6],
                            ]) as i64;
                            let target = ((func.start + i as u64 + 7) as i64 + disp) as u64;
                            if let Some(target_sym) = addr_to_func.get(&target) {
                                // Ignore standard CRT startup passing main to __libc_start_main
                                if func.name != "_start"
                                    && target_sym != "main"
                                    && target_sym != &func.name
                                {
                                    address_taken_symbols.insert(target_sym.clone());
                                }
                            }
                        }
                        i += 1;
                    }
                }
                ElfArch::AArch64 => {
                    let mut i = 0usize;
                    while i + 4 <= slice.len() {
                        let insn = u32::from_le_bytes(slice[i..i + 4].try_into().unwrap());
                        // BL imm26 (0x94000000) or B imm26 (0x14000000)
                        let top6 = insn & 0xFC00_0000;
                        if top6 == 0x9400_0000 || top6 == 0x1400_0000 {
                            let mut imm26 = (insn & 0x03FF_FFFF) as i64;
                            if (imm26 & (1 << 25)) != 0 {
                                imm26 |= !((1 << 26) - 1);
                            }
                            let target = ((func.start + i as u64) as i64 + (imm26 << 2)) as u64;
                            if let Some(callee) =
                                plt_map.get(&target).or_else(|| addr_to_func.get(&target))
                            {
                                if callee != &func.name {
                                    edge_set.insert(CallEdge {
                                        caller: func.name.clone(),
                                        callee: callee.clone(),
                                        kind: EdgeKind::DirectCall,
                                        binary: bin_path.to_string(),
                                    });
                                }
                            }
                        }
                        i += 4;
                    }
                }
                ElfArch::RiscV64 | ElfArch::RiscV32 => {
                    let mut i = 0usize;
                    while i + 4 <= slice.len() {
                        let insn = u32::from_le_bytes(slice[i..i + 4].try_into().unwrap());
                        // JAL rd, imm20: opcode 0x6F
                        if (insn & 0x7F) == 0x6F {
                            let imm20 = ((insn >> 31) & 0x1) as i64;
                            let imm10_1 = ((insn >> 21) & 0x3FF) as i64;
                            let imm11 = ((insn >> 20) & 0x1) as i64;
                            let imm19_12 = ((insn >> 12) & 0xFF) as i64;
                            let mut imm = (imm20 << 20)
                                | (imm19_12 << 12)
                                | (imm11 << 11)
                                | (imm10_1 << 1);
                            if (imm & (1 << 20)) != 0 {
                                imm |= !((1 << 21) - 1);
                            }
                            let target = ((func.start + i as u64) as i64 + imm) as u64;
                            if let Some(callee) =
                                plt_map.get(&target).or_else(|| addr_to_func.get(&target))
                            {
                                if callee != &func.name {
                                    edge_set.insert(CallEdge {
                                        caller: func.name.clone(),
                                        callee: callee.clone(),
                                        kind: EdgeKind::DirectCall,
                                        binary: bin_path.to_string(),
                                    });
                                }
                            }
                        }
                        i += 2;
                    }
                }
                ElfArch::Other(_) => {}
            }
        }
    }
}

fn inspect_relocations_and_vtables(
    shipped_obj: &object::File<'_>,
    sym_obj: &object::File<'_>,
    addr_to_func: &HashMap<u64, String>,
    address_taken_symbols: &mut BTreeSet<String>,
    vtable_symbols: &mut BTreeSet<String>,
) {
    let init_array_range = shipped_obj
        .section_by_name(".init_array")
        .map(|s| (s.address(), s.address() + s.size()));
    let fini_array_range = shipped_obj
        .section_by_name(".fini_array")
        .map(|s| (s.address(), s.address() + s.size()));
    let rodata_ranges: Vec<(u64, u64)> = [".rodata", ".data.rel.ro", ".data.rel.ro.local"]
        .iter()
        .filter_map(|name| shipped_obj.section_by_name(name))
        .map(|s| (s.address(), s.address() + s.size()))
        .collect();

    let in_init_fini = |off: u64| {
        init_array_range.map_or(false, |(a, b)| off >= a && off < b)
            || fini_array_range.map_or(false, |(a, b)| off >= a && off < b)
    };
    let in_rodata = |off: u64| rodata_ranges.iter().any(|(a, b)| off >= *a && off < *b);

    // 1. Inspect dynamic_relocations() (.rela.dyn / .rela.plt) and section relocations
    for obj in [shipped_obj, sym_obj] {
        if let Some(dyn_relocs) = obj.dynamic_relocations() {
            for (offset, reloc) in dyn_relocs {
                if in_init_fini(offset) {
                    continue;
                }
                let raw_type = match reloc.flags() {
                    object::RelocationFlags::Elf { r_type } => r_type,
                    _ => elf::RelocationType(0),
                };
                if matches!(
                    raw_type,
                    elf::R_X86_64_RELATIVE | elf::R_AARCH64_RELATIVE | elf::R_RISCV_RELATIVE
                ) {
                    let target_addr = reloc.addend() as u64;
                    if let Some(sym_name) = addr_to_func.get(&target_addr) {
                        if !is_crt_internal(sym_name) {
                            address_taken_symbols.insert(sym_name.clone());
                            if in_rodata(offset) {
                                vtable_symbols.insert(sym_name.clone());
                            }
                        }
                    }
                }
            }
        }
        for sec in obj.sections() {
            let sec_name = sec.name().unwrap_or("");
            if !sec_name.starts_with(".rela.") && !sec_name.starts_with(".rel.") {
                continue;
            }
            for (offset, reloc) in sec.relocations() {
                if in_init_fini(offset) {
                    continue;
                }
                let raw_type = match reloc.flags() {
                    object::RelocationFlags::Elf { r_type } => r_type,
                    _ => elf::RelocationType(0),
                };

                // PIE RELATIVE relocations store target function address in r_addend
                if matches!(
                    raw_type,
                    elf::R_X86_64_RELATIVE | elf::R_AARCH64_RELATIVE | elf::R_RISCV_RELATIVE
                ) {
                    let target_addr = reloc.addend() as u64;
                    if let Some(sym_name) = addr_to_func.get(&target_addr) {
                        if !is_crt_internal(sym_name) {
                            address_taken_symbols.insert(sym_name.clone());
                            if in_rodata(offset) {
                                vtable_symbols.insert(sym_name.clone());
                            }
                        }
                    }
                    continue;
                }

                // Direct PLT jump slots are normal direct calls, not address-taken pointers
                if matches!(
                    raw_type,
                    elf::R_X86_64_JUMP_SLOT
                        | elf::R_X86_64_PLT32
                        | elf::R_AARCH64_JUMP_SLOT
                        | elf::R_AARCH64_CALL26
                        | elf::R_RISCV_JUMP_SLOT
                        | elf::R_RISCV_CALL
                        | elf::R_RISCV_CALL_PLT
                ) {
                    continue;
                }

                // Absolute / GOT / data relocations referencing a function symbol
                if let RelocationTarget::Symbol(sym_idx) = reloc.target() {
                    let sym_opt = obj
                        .symbol_by_index(sym_idx)
                        .ok()
                        .or_else(|| obj.dynamic_symbol_table().and_then(|st| st.symbol_by_index(sym_idx).ok()));
                    if let Some(sym) = sym_opt {
                        if let Ok(raw) = sym.name() {
                            let name = normalize_symbol(raw);
                            if !name.is_empty()
                                && !is_crt_internal(&name)
                                && (sym.kind() == SymbolKind::Text
                                    || addr_to_func.values().any(|v| v == &name))
                            {
                                address_taken_symbols.insert(name.clone());
                                if sec_name.contains("rodata")
                                    || sec_name.contains("data.rel.ro")
                                    || in_rodata(offset)
                                {
                                    vtable_symbols.insert(name);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Scan .rodata and .data.rel.ro raw pointers for non-PIE vtables & callback tables
    let ptr_size = if shipped_obj.is_64() { 8usize } else { 4usize };
    let is_le = shipped_obj.endianness() == Endianness::Little;
    for sec_name in [".rodata", ".data.rel.ro", ".data.rel.ro.local"] {
        if let Some(sec) = shipped_obj.section_by_name(sec_name) {
            if let Ok(data) = sec.data() {
                for chunk in data.chunks_exact(ptr_size) {
                    let val = if ptr_size == 8 {
                        let arr: [u8; 8] = chunk.try_into().unwrap();
                        if is_le {
                            u64::from_le_bytes(arr)
                        } else {
                            u64::from_be_bytes(arr)
                        }
                    } else {
                        let arr: [u8; 4] = chunk.try_into().unwrap();
                        if is_le {
                            u32::from_le_bytes(arr) as u64
                        } else {
                            u32::from_be_bytes(arr) as u64
                        }
                    };
                    if let Some(sym_name) = addr_to_func.get(&val) {
                        if !is_crt_internal(sym_name) {
                            vtable_symbols.insert(sym_name.clone());
                            address_taken_symbols.insert(sym_name.clone());
                        }
                    }
                }
            }
        }
    }
}

fn is_crt_internal(name: &str) -> bool {
    matches!(
        name,
        "_start"
            | "main"
            | "__libc_csu_init"
            | "__libc_csu_fini"
            | "frame_dummy"
            | "__do_global_dtors_aux"
            | "register_tm_clones"
            | "deregister_tm_clones"
            | "_init"
            | "_fini"
    )
}

fn extract_dwarf_inlines(
    obj: &object::File<'_>,
    bin_path: &str,
    dwarf_inlined_symbols: &mut BTreeSet<String>,
    defined_symbols: &mut BTreeSet<String>,
    symbol_binaries: &mut BTreeMap<String, BTreeSet<String>>,
    edge_set: &mut BTreeSet<CallEdge>,
) -> Result<()> {
    let endian = match obj.endianness() {
        Endianness::Little => RunTimeEndian::Little,
        Endianness::Big => RunTimeEndian::Big,
    };

    let load_section = |id: gimli::SectionId| -> Result<Cow<'_, [u8]>, gimli::Error> {
        match obj.section_by_name(id.name()) {
            Some(sec) => Ok(sec.uncompressed_data().unwrap_or(Cow::Borrowed(&[]))),
            None => Ok(Cow::Borrowed(&[])),
        }
    };

    let dwarf_sections = gimli::DwarfSections::load(load_section)?;
    let dwarf = dwarf_sections.borrow(|section| EndianSlice::new(section, endian));

    // Pass 1: Collect global DebugInfoOffset -> symbol name across all compilation units
    let mut global_names: HashMap<DebugInfoOffset, String> = HashMap::new();
    let mut units_iter = dwarf.units();
    while let Some(header) = units_iter.next()? {
        let unit = dwarf.unit(header)?;
        let mut entries = unit.entries();
        while let Some((_, entry)) = entries.next_dfs()? {
            if entry.tag() == gimli::DW_TAG_subprogram {
                if let Some(name) = extract_die_direct_name(&dwarf, &unit, entry) {
                    if let Some(dio) = entry.offset().to_debug_info_offset(&unit.header) {
                        global_names.insert(dio, name);
                    }
                }
            }
        }
    }

    // Pass 2: Walk each unit's DIE tree to extract DW_TAG_inlined_subroutine edges
    let mut units_iter = dwarf.units();
    while let Some(header) = units_iter.next()? {
        let unit = dwarf.unit(header)?;
        let mut unit_names: HashMap<UnitOffset, String> = HashMap::new();
        {
            let mut entries = unit.entries();
            while let Some((_, entry)) = entries.next_dfs()? {
                if entry.tag() == gimli::DW_TAG_subprogram {
                    if let Some(name) = extract_die_direct_name(&dwarf, &unit, entry) {
                        unit_names.insert(entry.offset(), name);
                    }
                }
            }
        }

        let mut entries = unit.entries();
        let mut depth: isize = 0;
        let mut fn_stack: Vec<(isize, String)> = Vec::new();

        while let Some((delta_depth, entry)) = entries.next_dfs()? {
            depth += delta_depth;
            while let Some((d, _)) = fn_stack.last() {
                if *d >= depth {
                    fn_stack.pop();
                } else {
                    break;
                }
            }

            match entry.tag() {
                gimli::DW_TAG_subprogram => {
                    if let Some(name) =
                        resolve_die_name(&dwarf, &unit, entry, &unit_names, &global_names)
                    {
                        let norm = normalize_symbol(&name);
                        if !norm.is_empty() {
                            fn_stack.push((depth, norm));
                        }
                    }
                }
                gimli::DW_TAG_inlined_subroutine => {
                    if let Some(inlined_name) =
                        resolve_die_name(&dwarf, &unit, entry, &unit_names, &global_names)
                    {
                        let norm = normalize_symbol(&inlined_name);
                        if !norm.is_empty() {
                            dwarf_inlined_symbols.insert(norm.clone());
                            defined_symbols.insert(norm.clone());
                            symbol_binaries
                                .entry(norm.clone())
                                .or_default()
                                .insert(bin_path.to_string());

                            if let Some((_, caller)) = fn_stack.last() {
                                if caller != &norm {
                                    edge_set.insert(CallEdge {
                                        caller: caller.clone(),
                                        callee: norm.clone(),
                                        kind: EdgeKind::DwarfInlined,
                                        binary: bin_path.to_string(),
                                    });
                                }
                            }
                            fn_stack.push((depth, norm));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let _ = LittleEndian;
    Ok(())
}

fn extract_die_direct_name<R: gimli::Reader>(
    dwarf: &gimli::Dwarf<R>,
    unit: &gimli::Unit<R>,
    entry: &gimli::DebuggingInformationEntry<'_, '_, R>,
) -> Option<String> {
    // Prefer DW_AT_name for readable C symbols, fallback to DW_AT_linkage_name
    for attr_name in [
        gimli::DW_AT_name,
        gimli::DW_AT_linkage_name,
        gimli::DW_AT_MIPS_linkage_name,
    ] {
        if let Ok(Some(attr)) = entry.attr(attr_name) {
            if let Ok(s) = dwarf.attr_string(unit, attr.value()) {
                if let Ok(text) = s.to_string_lossy() {
                    if !text.is_empty() {
                        return Some(text.into_owned());
                    }
                }
            }
        }
    }
    None
}

fn resolve_die_name<R: gimli::Reader>(
    dwarf: &gimli::Dwarf<R>,
    unit: &gimli::Unit<R>,
    entry: &gimli::DebuggingInformationEntry<'_, '_, R>,
    unit_names: &HashMap<UnitOffset<R::Offset>, String>,
    global_names: &HashMap<DebugInfoOffset<R::Offset>, String>,
) -> Option<String> {
    if let Some(direct) = extract_die_direct_name(dwarf, unit, entry) {
        return Some(direct);
    }
    for ref_attr in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Ok(Some(attr)) = entry.attr(ref_attr) {
            match attr.value() {
                AttributeValue::UnitRef(offset) => {
                    if let Some(name) = unit_names.get(&offset) {
                        return Some(name.clone());
                    }
                }
                AttributeValue::DebugInfoRef(offset) => {
                    if let Some(name) = global_names.get(&offset) {
                        return Some(name.clone());
                    }
                }
                _ => {}
            }
        }
    }
    None
}

pub fn parse_gc_sections_log(content: &str, out: &mut BTreeSet<String>) {
    for line in content.lines() {
        // GNU ld:  ld: removing unused section '.text.unused_fn' in file 'foo.o'
        // lld:     ld.lld: removing unused section foo.o:(.text.unused_fn)
        if !line.contains("removing unused section") {
            continue;
        }
        if let Some(sym) = extract_text_section_symbol(line) {
            out.insert(sym);
        }
    }
}

pub fn parse_linker_map(content: &str, out: &mut BTreeSet<String>) {
    let mut in_discarded = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Discarded input sections") {
            in_discarded = true;
            continue;
        }
        if in_discarded {
            if trimmed.starts_with("Memory Configuration")
                || trimmed.starts_with("Linker script and memory map")
                || trimmed.starts_with("Cross Reference Table")
            {
                in_discarded = false;
                continue;
            }
            if let Some(sym) = extract_text_section_symbol(trimmed) {
                out.insert(sym);
            }
        }
    }
}

fn extract_text_section_symbol(text: &str) -> Option<String> {
    for prefix in [".text.unlikely.", ".text.startup.", ".text.hot.", ".text."] {
        if let Some(idx) = text.find(prefix) {
            let rest = &text[idx + prefix.len()..];
            let sym: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
                .collect();
            if !sym.is_empty() {
                return Some(sym);
            }
        }
    }
    None
}

pub fn parse_kconfig(content: &str, out: &mut BTreeMap<String, bool>) {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("# ") {
            if let Some(sym) = rest.strip_suffix(" is not set") {
                if sym.starts_with("CONFIG_") {
                    out.insert(sym.trim().to_string(), false);
                }
            }
        } else if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key.starts_with("CONFIG_") {
                let enabled = matches!(val, "y" | "m" | "Y" | "M");
                out.insert(key.to_string(), enabled);
            }
        }
    }
}
