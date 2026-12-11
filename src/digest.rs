use crate::callgraph::WholeFirmwareCallGraph;
use crate::inventory::BinaryRecord;
use crate::soundness::{evaluate_cve, FdaLifecycleConfig, TriageFinding};
use crate::symdb::SymDb;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

const DIGEST_MAGIC: &[u8; 6] = b"VXCG\x00\x01";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirmwareCallGraphDigest {
    pub schema_version: u32,
    pub created_at: String,
    pub rootfs_label: String,
    pub binaries: Vec<BinaryRecord>,
    pub callgraph: WholeFirmwareCallGraph,
}

impl FirmwareCallGraphDigest {
    pub fn new(
        rootfs_label: String,
        binaries: Vec<BinaryRecord>,
        callgraph: WholeFirmwareCallGraph,
    ) -> Self {
        Self {
            schema_version: 1,
            created_at: Utc::now().to_rfc3339(),
            rootfs_label,
            binaries,
            callgraph,
        }
    }

    /// Writes immutable `firmware.cg.bin`:
    /// [6-byte magic "VXCG\x00\x01"][32-byte SHA-256 of compressed payload][zstd-compressed JSON payload]
    pub fn write_to_file(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let json_bytes = serde_json::to_vec(self)?;
        let compressed = zstd::stream::encode_all(&json_bytes[..], 3)
            .context("failed to zstd-compress firmware.cg.bin payload")?;
        let checksum = Sha256::digest(&compressed);

        let mut file = fs::File::create(path)
            .with_context(|| format!("failed to create digest file {:?}", path))?;
        file.write_all(DIGEST_MAGIC)?;
        file.write_all(&checksum)?;
        file.write_all(&compressed)?;
        file.sync_all()?;
        Ok(())
    }

    /// Reads and cryptographically verifies `firmware.cg.bin`.
    pub fn read_from_file(path: &Path) -> Result<Self> {
        let mut raw = Vec::new();
        fs::File::open(path)
            .with_context(|| format!("failed to open digest file {:?}", path))?
            .read_to_end(&mut raw)?;

        if raw.len() < DIGEST_MAGIC.len() + 32 {
            bail!("digest file {:?} is truncated or invalid", path);
        }
        if &raw[0..DIGEST_MAGIC.len()] != DIGEST_MAGIC {
            bail!("digest file {:?} has invalid magic header", path);
        }

        let stored_hash = &raw[DIGEST_MAGIC.len()..DIGEST_MAGIC.len() + 32];
        let compressed = &raw[DIGEST_MAGIC.len() + 32..];
        let computed_hash = Sha256::digest(compressed);
        if stored_hash != computed_hash.as_slice() {
            bail!(
                "digest file {:?} failed SHA-256 integrity verification",
                path
            );
        }

        let json_bytes = zstd::stream::decode_all(compressed)
            .context("failed to decompress firmware.cg.bin payload")?;
        let digest: Self = serde_json::from_slice(&json_bytes)
            .context("failed to deserialize firmware.cg.bin payload")?;
        Ok(digest)
    }

    /// Sub-second postmarket CVE re-triage directly from the immutable digest.
    pub fn query_cve(
        &self,
        cve_id: &str,
        symdb: &SymDb,
        lifecycle: Option<&FdaLifecycleConfig>,
    ) -> Result<TriageFinding> {
        let Some(record) = symdb.get_cve(cve_id)? else {
            bail!("CVE '{}' not found in SymDB", cve_id);
        };
        Ok(evaluate_cve(
            &record,
            &self.callgraph,
            &self.binaries,
            lifecycle,
        ))
    }
}
