use anyhow::{bail, Context, Result};
use bzip2::read::BzDecoder;
use flate2::read::GzDecoder;
use object::elf;
use object::read::elf::ElfFile;
use object::{Architecture, Endianness, Object};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use tempfile::TempDir;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DebugSymbolStatus {
    Paired,
    Embedded,
    Missing,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ElfArch {
    X86_64,
    AArch64,
    RiscV64,
    RiscV32,
    Other(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryRecord {
    /// Logical path inside rootfs (e.g. "usr/bin/infusion_ctl" or "pump.elf")
    pub logical_path: String,
    /// Basename of the binary
    pub file_name: String,
    /// BSI TR-03183-2 SHA-256 hex digest
    pub sha256: String,
    /// BSI TR-03183-2 SHA-512 hex digest
    pub sha512: String,
    /// Hex-encoded .note.gnu.build-id if present
    pub build_id: Option<String>,
    /// Debug symbol pairing status
    pub debug_symbols: DebugSymbolStatus,
    /// Architecture
    pub arch: ElfArch,
    /// DT_NEEDED shared library dependencies
    pub dt_needed: Vec<String>,
    /// DT_SONAME if present
    pub soname: Option<String>,
    /// Whether this ELF is primarily a shared library
    pub is_shared_library: bool,
    /// Local filesystem path to the shipped ELF (not serialized into digest)
    #[serde(skip)]
    pub shipped_path: PathBuf,
    /// Local filesystem path to the Build-ID-matched unstripped debug ELF (not serialized into digest)
    #[serde(skip)]
    pub debug_path: Option<PathBuf>,
}

pub struct FirmwareInventory {
    pub binaries: Vec<BinaryRecord>,
    pub rootfs_label: String,
    _temp_dirs: Vec<TempDir>,
}

impl FirmwareInventory {
    pub fn load(rootfs: &Path, debugfs: Option<&Path>) -> Result<Self> {
        let mut temp_dirs = Vec::new();
        let (rootfs_dir, single_file_root) = materialize_input(rootfs, &mut temp_dirs)?;

        // Index debugfs by exact Build-ID bytes
        let mut debug_by_build_id: HashMap<Vec<u8>, PathBuf> = HashMap::new();
        if let Some(dbg_input) = debugfs {
            let (dbg_dir, dbg_single) = materialize_input(dbg_input, &mut temp_dirs)?;
            let dbg_files = collect_elf_files(&dbg_dir, dbg_single.as_deref())?;
            for (path, _) in dbg_files {
                if let Ok(bytes) = fs::read(&path) {
                    if let Ok(obj) = object::File::parse(&*bytes) {
                        let has_debug = has_debug_symbols(&obj);
                        if has_debug {
                            if let Ok(Some(bid)) = obj.build_id() {
                                if !bid.is_empty() {
                                    debug_by_build_id.insert(bid.to_vec(), path);
                                }
                            }
                        }
                    }
                }
            }
        }

        let shipped_files = collect_elf_files(&rootfs_dir, single_file_root.as_deref())?;
        let mut binaries = Vec::new();

        for (disk_path, logical_path) in shipped_files {
            let bytes = fs::read(&disk_path)
                .with_context(|| format!("failed to read ELF {:?}", disk_path))?;
            if !is_elf_magic(&bytes) {
                continue;
            }
            let obj = match object::File::parse(&*bytes) {
                Ok(o) => o,
                Err(_) => continue,
            };

            let sha256 = hex::encode(Sha256::digest(&bytes));
            let sha512 = hex::encode(Sha512::digest(&bytes));
            let build_id_bytes = obj.build_id().ok().flatten().map(|b| b.to_vec());
            let build_id_hex = build_id_bytes.as_ref().map(hex::encode);

            let shipped_has_debug = has_debug_symbols(&obj);
            let (debug_symbols, debug_path) = match (&build_id_bytes, shipped_has_debug) {
                (Some(bid), _) if debug_by_build_id.contains_key(bid) => (
                    DebugSymbolStatus::Paired,
                    debug_by_build_id.get(bid).cloned(),
                ),
                (Some(_), true) => (DebugSymbolStatus::Embedded, Some(disk_path.clone())),
                // If Build-ID is absent, we cannot cryptographically verify pairing;
                // mark debug_symbols as Missing if stripped (or unverified).
                (None, true) => (DebugSymbolStatus::Embedded, Some(disk_path.clone())),
                _ => (DebugSymbolStatus::Missing, None),
            };

            let arch = match obj.architecture() {
                Architecture::X86_64 => ElfArch::X86_64,
                Architecture::Aarch64 => ElfArch::AArch64,
                Architecture::Riscv64 => ElfArch::RiscV64,
                Architecture::Riscv32 => ElfArch::RiscV32,
                other => ElfArch::Other(format!("{:?}", other)),
            };

            let (dt_needed, soname, is_shared_library) = extract_elf_dynamic_info(&bytes, &logical_path);

            let file_name = Path::new(&logical_path)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| logical_path.clone());

            binaries.push(BinaryRecord {
                logical_path,
                file_name,
                sha256,
                sha512,
                build_id: build_id_hex,
                debug_symbols,
                arch,
                dt_needed,
                soname,
                is_shared_library,
                shipped_path: disk_path,
                debug_path,
            });
        }

        binaries.sort_by(|a, b| a.logical_path.cmp(&b.logical_path));

        let rootfs_label = rootfs
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| rootfs.to_string_lossy().to_string());

        Ok(Self {
            binaries,
            rootfs_label,
            _temp_dirs: temp_dirs,
        })
    }
}

fn is_elf_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && &bytes[0..4] == b"\x7fELF"
}

fn has_debug_symbols(obj: &object::File<'_>) -> bool {
    obj.section_by_name(".debug_info").is_some()
}

fn extract_elf_dynamic_info(bytes: &[u8], logical_path: &str) -> (Vec<String>, Option<String>, bool) {
    let mut dt_needed = Vec::new();
    let mut soname = None;
    let mut is_shared = false;

    if let Ok(elf64) = ElfFile::<elf::FileHeader64<Endianness>>::parse(bytes) {
        let e = elf64.endian();
        let e_type = elf64.elf_header().e_type.get(e);
        if let Ok(Some((dyn_entries, str_idx))) = elf64.elf_section_table().dynamic(e, bytes) {
            if let Ok(strings) = elf64.elf_section_table().strings(e, bytes, str_idx) {
                for entry in dyn_entries {
                    let tag = entry.d_tag.get(e) as u32;
                    let val = entry.d_val.get(e);
                    if tag == elf::DT_NEEDED {
                        if let Ok(name_bytes) = strings.get(val as u32) {
                            if let Ok(s) = std::str::from_utf8(name_bytes) {
                                dt_needed.push(s.to_string());
                            }
                        }
                    } else if tag == elf::DT_SONAME {
                        if let Ok(name_bytes) = strings.get(val as u32) {
                            if let Ok(s) = std::str::from_utf8(name_bytes) {
                                soname = Some(s.to_string());
                            }
                        }
                    }
                }
            }
        }
        is_shared = e_type == elf::ET_DYN
            && (soname.is_some() || logical_path.contains(".so"));
    } else if let Ok(elf32) = ElfFile::<elf::FileHeader32<Endianness>>::parse(bytes) {
        let e = elf32.endian();
        let e_type = elf32.elf_header().e_type.get(e);
        if let Ok(Some((dyn_entries, str_idx))) = elf32.elf_section_table().dynamic(e, bytes) {
            if let Ok(strings) = elf32.elf_section_table().strings(e, bytes, str_idx) {
                for entry in dyn_entries {
                    let tag = entry.d_tag.get(e);
                    let val = entry.d_val.get(e);
                    if tag == elf::DT_NEEDED {
                        if let Ok(name_bytes) = strings.get(val) {
                            if let Ok(s) = std::str::from_utf8(name_bytes) {
                                dt_needed.push(s.to_string());
                            }
                        }
                    } else if tag == elf::DT_SONAME {
                        if let Ok(name_bytes) = strings.get(val) {
                            if let Ok(s) = std::str::from_utf8(name_bytes) {
                                soname = Some(s.to_string());
                            }
                        }
                    }
                }
            }
        }
        is_shared = e_type == elf::ET_DYN
            && (soname.is_some() || logical_path.contains(".so"));
    }

    (dt_needed, soname, is_shared)
}

fn materialize_input(
    input: &Path,
    temp_dirs: &mut Vec<TempDir>,
) -> Result<(PathBuf, Option<PathBuf>)> {
    if !input.exists() {
        bail!("input path does not exist: {:?}", input);
    }
    if input.is_dir() {
        return Ok((input.to_path_buf(), None));
    }

    let name = input
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    if name.ends_with(".tar.zst") || name.ends_with(".tzst") {
        let dir = TempDir::new()?;
        let file = File::open(input)?;
        let decoder = zstd::stream::read::Decoder::new(file)?;
        safe_unpack_tar(decoder, dir.path())?;
        let path = dir.path().to_path_buf();
        temp_dirs.push(dir);
        Ok((path, None))
    } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        let dir = TempDir::new()?;
        let file = File::open(input)?;
        let decoder = GzDecoder::new(file);
        safe_unpack_tar(decoder, dir.path())?;
        let path = dir.path().to_path_buf();
        temp_dirs.push(dir);
        Ok((path, None))
    } else if name.ends_with(".tar.bz2") || name.ends_with(".tbz2") {
        let dir = TempDir::new()?;
        let file = File::open(input)?;
        let decoder = BzDecoder::new(file);
        safe_unpack_tar(decoder, dir.path())?;
        let path = dir.path().to_path_buf();
        temp_dirs.push(dir);
        Ok((path, None))
    } else if name.ends_with(".tar") {
        let dir = TempDir::new()?;
        let file = File::open(input)?;
        safe_unpack_tar(file, dir.path())?;
        let path = dir.path().to_path_buf();
        temp_dirs.push(dir);
        Ok((path, None))
    } else {
        // Single ELF file
        let parent = input
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        Ok((parent, Some(input.to_path_buf())))
    }
}

fn safe_unpack_tar<R: Read>(reader: R, dest: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let rel_path = entry.path()?.into_owned();
        // Reject path traversal components
        let mut clean = PathBuf::new();
        for comp in rel_path.components() {
            match comp {
                Component::Normal(c) => clean.push(c),
                Component::CurDir => {}
                Component::RootDir | Component::Prefix(_) => {}
                Component::ParentDir => {
                    bail!(
                        "refusing to unpack tar entry with parent traversal: {:?}",
                        rel_path
                    );
                }
            }
        }
        if clean.as_os_str().is_empty() {
            continue;
        }
        let target = dest.join(&clean);
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.header().entry_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            entry.unpack(&target)?;
        }
    }
    Ok(())
}

fn collect_elf_files(root: &Path, single_file: Option<&Path>) -> Result<Vec<(PathBuf, String)>> {
    let mut results = Vec::new();
    if let Some(file) = single_file {
        let mut magic = [0u8; 4];
        if let Ok(mut f) = File::open(file) {
            if f.read_exact(&mut magic).is_ok() && &magic == b"\x7fELF" {
                let logical = file
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| file.to_string_lossy().to_string());
                results.push((file.to_path_buf(), logical));
            }
        }
        return Ok(results);
    }

    for entry in WalkDir::new(root).follow_links(false) {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let mut magic = [0u8; 4];
        if let Ok(mut f) = File::open(path) {
            if f.read_exact(&mut magic).is_ok() && &magic == b"\x7fELF" {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .replace('\\', "/");
                results.push((path.to_path_buf(), rel));
            }
        }
    }
    Ok(results)
}
