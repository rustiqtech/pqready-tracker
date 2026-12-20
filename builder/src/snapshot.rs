//! Reading one snapshot directory: `snapshot.json` and the CSVs that pqready
//! writes. Only the columns the site uses are read; other columns are ignored,
//! so new scanner columns don't break the build.

use anyhow::{Context, Result, bail};
use pqready_schema::{CallsRow, PqRow, SummaryRow, VulnerableRow};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// `snapshot.json`: what was scanned, when, and with which pqready.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Meta {
    pub date: String,
    pub slot: u64,
    pub pqready_commit: String,
    pub schema_version: u32,
}

/// One profile.csv row: only columns pqready computes. The columns `profile`
/// copies in from hand-made inputs (see [`is_hand_made`]) are dropped.
#[derive(Debug, Clone, Serialize)]
pub struct ProfileRow {
    pub program_id: String,
    /// The program's own name, from its security.txt or IDL (see `name_source`).
    pub name: String,
    /// Where pqready found the name: "security_txt", "anchor_idl_account" or "program_metadata".
    pub name_source: String,
    pub project_url: String,
    pub source_code: String,
    pub uses: String,
    pub crypto_roles: String,
    pub upgrade_authority: String,
    pub upgrade_authority_kind: String,
    pub authority_programs: Option<usize>,
    /// Other pqready columns, by name.
    pub extra: BTreeMap<String, String>,
}

/// Columns that `pqready profile` copies in from hand-made inputs (--labels,
/// --reviews, --activity) rather than computing: they attribute programs to
/// people or carry review notes, so the site never shows or publishes them.
pub fn is_hand_made(column: &str) -> bool {
    column == "label"
        || ["label_", "review_", "activity_"]
            .iter()
            .any(|p| column.starts_with(p))
}

/// One snapshot directory, as read from disk.
#[derive(Debug, Clone)]
pub struct RawSnapshot {
    pub dir: PathBuf,
    pub meta: Meta,
    pub summary: Vec<SummaryRow>,
    pub vulnerable: Vec<VulnerableRow>,
    pub pq: Vec<PqRow>,
    /// None when profile was not run for this snapshot.
    pub profile: Option<Vec<ProfileRow>>,
    /// None when the scan wrote no calls.csv: snapshots from before pqready did.
    pub calls: Option<Vec<CallsRow>>,
}

/// The CSV files of a snapshot, offered for download.
pub const SNAPSHOT_FILES: [&str; 6] = [
    "scan_summary.csv",
    "vulnerable.csv",
    "pq.csv",
    "calls.csv",
    "profile.csv",
    "authorities.csv",
];

/// Snapshot directories under `data`: subdirectories holding a snapshot.json.
pub fn find_snapshots(data: &Path) -> Result<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    for entry in fs::read_dir(data).with_context(|| format!("reading {}", data.display()))? {
        let path = entry?.path();
        if path.join("snapshot.json").is_file() {
            dirs.push(path);
        }
    }
    dirs.sort();
    Ok(dirs)
}

fn read_rows<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>> {
    let mut reader =
        csv::Reader::from_path(path).with_context(|| format!("reading {}", path.display()))?;
    reader
        .deserialize()
        .collect::<Result<_, _>>()
        .with_context(|| format!("reading {}", path.display()))
}

/// Read profile.csv by header name, keeping the columns the site doesn't name.
fn read_profile(path: &Path) -> Result<Vec<ProfileRow>> {
    let mut reader =
        csv::Reader::from_path(path).with_context(|| format!("reading {}", path.display()))?;
    let headers = reader.headers()?.clone();
    let mut rows = Vec::new();
    for record in reader.records() {
        let record = record.with_context(|| format!("reading {}", path.display()))?;
        let mut fields: BTreeMap<String, String> = headers
            .iter()
            .zip(record.iter())
            .filter(|(h, _)| !is_hand_made(h))
            .map(|(h, v)| (h.to_string(), v.to_string()))
            .collect();
        let mut take = |k: &str| fields.remove(k).unwrap_or_default();
        let program_id = take("program_id");
        if program_id.is_empty() {
            bail!("{}: a row has no program_id", path.display());
        }
        rows.push(ProfileRow {
            program_id,
            name: take("name"),
            name_source: take("name_source"),
            project_url: take("project_url"),
            source_code: take("source_code"),
            uses: take("uses"),
            crypto_roles: take("crypto_roles"),
            upgrade_authority: take("upgrade_authority"),
            upgrade_authority_kind: take("upgrade_authority_kind"),
            authority_programs: take("authority_programs").parse().ok(),
            extra: fields,
        });
    }
    Ok(rows)
}

/// Read one snapshot directory.
pub fn read_snapshot(dir: &Path) -> Result<RawSnapshot> {
    let meta_path = dir.join("snapshot.json");
    let meta: Meta = serde_json::from_slice(
        &fs::read(&meta_path).with_context(|| format!("reading {}", meta_path.display()))?,
    )
    .with_context(|| format!("parsing {}", meta_path.display()))?;
    if meta.schema_version != pqready_schema::SCHEMA_VERSION {
        bail!(
            "{}: schema_version {} but the builder reads {}; upgrade this snapshot",
            dir.display(),
            meta.schema_version,
            pqready_schema::SCHEMA_VERSION
        );
    }
    let profile_path = dir.join("profile.csv");
    let calls_path = dir.join("calls.csv");
    Ok(RawSnapshot {
        dir: dir.to_path_buf(),
        summary: read_rows(&dir.join("scan_summary.csv"))?,
        vulnerable: read_rows(&dir.join("vulnerable.csv"))?,
        pq: read_rows(&dir.join("pq.csv"))?,
        profile: if profile_path.is_file() {
            Some(read_profile(&profile_path)?)
        } else {
            None
        },
        calls: if calls_path.is_file() {
            Some(read_rows(&calls_path)?)
        } else {
            None
        },
        meta,
    })
}
