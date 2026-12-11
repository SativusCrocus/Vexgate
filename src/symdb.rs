use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CveSymbolRecord {
    pub cve_id: String,
    pub ecosystem: String,
    pub upstream_purl: String,
    #[serde(default)]
    pub cisa_kev: bool,
    pub localization_confidence: String,
    #[serde(default)]
    pub patch_commits: Vec<String>,
    #[serde(default)]
    pub affected_symbols: Vec<String>,
    #[serde(default)]
    pub kconfig_guards: Vec<String>,
    pub extractor_version: String,
}

pub struct SymDb {
    conn: Connection,
}

impl SymDb {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create parent directory for SymDB {:?}", path)
                })?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open SQLite SymDB at {:?}", path))?;
        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS cve_symbols (
                cve_id TEXT PRIMARY KEY,
                ecosystem TEXT NOT NULL,
                upstream_purl TEXT NOT NULL,
                cisa_kev INTEGER NOT NULL DEFAULT 0,
                localization_confidence TEXT NOT NULL,
                patch_commits TEXT NOT NULL,
                affected_symbols TEXT NOT NULL,
                kconfig_guards TEXT NOT NULL,
                extractor_version TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_cve_symbols_purl ON cve_symbols(upstream_purl);
            CREATE INDEX IF NOT EXISTS idx_cve_symbols_kev ON cve_symbols(cisa_kev);
            "#,
        )?;
        Ok(())
    }

    pub fn upsert(&self, rec: &CveSymbolRecord) -> Result<()> {
        let patch_commits_json = serde_json::to_string(&rec.patch_commits)?;
        let affected_symbols_json = serde_json::to_string(&rec.affected_symbols)?;
        let kconfig_guards_json = serde_json::to_string(&rec.kconfig_guards)?;

        self.conn.execute(
            r#"
            INSERT INTO cve_symbols (
                cve_id, ecosystem, upstream_purl, cisa_kev,
                localization_confidence, patch_commits, affected_symbols,
                kconfig_guards, extractor_version
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ON CONFLICT(cve_id) DO UPDATE SET
                ecosystem = excluded.ecosystem,
                upstream_purl = excluded.upstream_purl,
                cisa_kev = excluded.cisa_kev,
                localization_confidence = excluded.localization_confidence,
                patch_commits = excluded.patch_commits,
                affected_symbols = excluded.affected_symbols,
                kconfig_guards = excluded.kconfig_guards,
                extractor_version = excluded.extractor_version
            "#,
            params![
                rec.cve_id,
                rec.ecosystem,
                rec.upstream_purl,
                if rec.cisa_kev { 1i64 } else { 0i64 },
                rec.localization_confidence,
                patch_commits_json,
                affected_symbols_json,
                kconfig_guards_json,
                rec.extractor_version,
            ],
        )?;
        Ok(())
    }

    pub fn import_jsonl(&mut self, jsonl_path: &Path) -> Result<usize> {
        let file = File::open(jsonl_path)
            .with_context(|| format!("failed to open JSONL file {:?}", jsonl_path))?;
        let reader = BufReader::new(file);
        let tx = self.conn.transaction()?;
        let mut count = 0usize;

        for (line_idx, line_res) in reader.lines().enumerate() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let rec: CveSymbolRecord = serde_json::from_str(trimmed).with_context(|| {
                format!(
                    "failed to parse JSONL record at {:?}:{}",
                    jsonl_path,
                    line_idx + 1
                )
            })?;
            let patch_commits_json = serde_json::to_string(&rec.patch_commits)?;
            let affected_symbols_json = serde_json::to_string(&rec.affected_symbols)?;
            let kconfig_guards_json = serde_json::to_string(&rec.kconfig_guards)?;

            tx.execute(
                r#"
                INSERT INTO cve_symbols (
                    cve_id, ecosystem, upstream_purl, cisa_kev,
                    localization_confidence, patch_commits, affected_symbols,
                    kconfig_guards, extractor_version
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                ON CONFLICT(cve_id) DO UPDATE SET
                    ecosystem = excluded.ecosystem,
                    upstream_purl = excluded.upstream_purl,
                    cisa_kev = excluded.cisa_kev,
                    localization_confidence = excluded.localization_confidence,
                    patch_commits = excluded.patch_commits,
                    affected_symbols = excluded.affected_symbols,
                    kconfig_guards = excluded.kconfig_guards,
                    extractor_version = excluded.extractor_version
                "#,
                params![
                    rec.cve_id,
                    rec.ecosystem,
                    rec.upstream_purl,
                    if rec.cisa_kev { 1i64 } else { 0i64 },
                    rec.localization_confidence,
                    patch_commits_json,
                    affected_symbols_json,
                    kconfig_guards_json,
                    rec.extractor_version,
                ],
            )?;
            count += 1;
        }

        tx.commit()?;
        Ok(count)
    }

    pub fn get_cve(&self, cve_id: &str) -> Result<Option<CveSymbolRecord>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT cve_id, ecosystem, upstream_purl, cisa_kev,
                   localization_confidence, patch_commits, affected_symbols,
                   kconfig_guards, extractor_version
            FROM cve_symbols
            WHERE cve_id = ?1
            "#,
        )?;
        let mut rows = stmt.query(params![cve_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_record(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn list_all(&self) -> Result<Vec<CveSymbolRecord>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT cve_id, ecosystem, upstream_purl, cisa_kev,
                   localization_confidence, patch_commits, affected_symbols,
                   kconfig_guards, extractor_version
            FROM cve_symbols
            ORDER BY cve_id ASC
            "#,
        )?;
        let rows = stmt.query_map([], |row| {
            let patch_commits_str: String = row.get(5)?;
            let affected_symbols_str: String = row.get(6)?;
            let kconfig_guards_str: String = row.get(7)?;
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)? != 0,
                row.get::<_, String>(4)?,
                patch_commits_str,
                affected_symbols_str,
                kconfig_guards_str,
                row.get::<_, String>(8)?,
            ))
        })?;

        let mut records = Vec::new();
        for item in rows {
            let (
                cve_id,
                ecosystem,
                upstream_purl,
                cisa_kev,
                localization_confidence,
                patch_commits_str,
                affected_symbols_str,
                kconfig_guards_str,
                extractor_version,
            ) = item?;
            records.push(CveSymbolRecord {
                cve_id,
                ecosystem,
                upstream_purl,
                cisa_kev,
                localization_confidence,
                patch_commits: serde_json::from_str(&patch_commits_str)?,
                affected_symbols: serde_json::from_str(&affected_symbols_str)?,
                kconfig_guards: serde_json::from_str(&kconfig_guards_str)?,
                extractor_version,
            });
        }
        Ok(records)
    }
}

fn row_to_record(row: &rusqlite::Row<'_>) -> Result<CveSymbolRecord> {
    let patch_commits_str: String = row.get(5)?;
    let affected_symbols_str: String = row.get(6)?;
    let kconfig_guards_str: String = row.get(7)?;
    Ok(CveSymbolRecord {
        cve_id: row.get(0)?,
        ecosystem: row.get(1)?,
        upstream_purl: row.get(2)?,
        cisa_kev: row.get::<_, i64>(3)? != 0,
        localization_confidence: row.get(4)?,
        patch_commits: serde_json::from_str(&patch_commits_str)?,
        affected_symbols: serde_json::from_str(&affected_symbols_str)?,
        kconfig_guards: serde_json::from_str(&kconfig_guards_str)?,
        extractor_version: row.get(8)?,
    })
}
