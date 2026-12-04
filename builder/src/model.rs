//! A snapshot with its rows joined by program, the shape every page is built from.

use crate::snapshot::{Meta, ProfileRow, RawSnapshot};
use anyhow::{Result, bail};
use pqready_schema::{Confidence, LoaderVersion, PqRow, VulnerableRow};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Program {
    pub id: String,
    pub loader: LoaderVersion,
    pub upgradeable: bool,
    pub parse_ok: bool,
    /// Strongest confidence among the program's vulnerable rows.
    pub vulnerable: Option<Confidence>,
    /// Strongest confidence among its PQ rows.
    pub post_quantum: Option<Confidence>,
    pub vulnerable_rows: Vec<VulnerableRow>,
    pub pq_rows: Vec<PqRow>,
    pub profile: Option<ProfileRow>,
}

impl Program {
    /// The upgrade authority's kind: "key", "pda", "immutable", or "unknown"
    /// when the program is upgradeable but has no profile row.
    pub fn authority(&self) -> &str {
        if !self.upgradeable {
            return "immutable";
        }
        match self
            .profile
            .as_ref()
            .map(|p| p.upgrade_authority_kind.as_str())
        {
            Some(k @ ("key" | "pda")) => k,
            _ => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub dir: PathBuf,
    pub meta: Meta,
    pub programs: BTreeMap<String, Program>,
    pub has_profile: bool,
}

impl Snapshot {
    /// Join the rows of a raw snapshot by program. Rows for a program missing
    /// from scan_summary.csv are an error: the files come from one scan.
    pub fn from_raw(raw: RawSnapshot) -> Result<Self> {
        let mut programs: BTreeMap<String, Program> = BTreeMap::new();
        for s in raw.summary {
            let id = s.program_id.clone();
            let p = Program {
                id: s.program_id,
                loader: s.loader,
                upgradeable: s.upgradeable,
                parse_ok: s.parse_ok,
                vulnerable: s.vulnerable,
                post_quantum: s.post_quantum,
                vulnerable_rows: Vec::new(),
                pq_rows: Vec::new(),
                profile: None,
            };
            if programs.insert(id.clone(), p).is_some() {
                bail!(
                    "{}: program {id} appears twice in scan_summary.csv",
                    raw.dir.display()
                );
            }
        }
        let missing = |file: &str, id: &str| {
            anyhow::anyhow!(
                "{}: {file} has a row for {id}, which scan_summary.csv lacks",
                raw.dir.display()
            )
        };
        for r in raw.vulnerable {
            let id = r.program_id.clone();
            programs
                .get_mut(&id)
                .ok_or_else(|| missing("vulnerable.csv", &id))?
                .vulnerable_rows
                .push(r);
        }
        for r in raw.pq {
            let id = r.program_id.clone();
            programs
                .get_mut(&id)
                .ok_or_else(|| missing("pq.csv", &id))?
                .pq_rows
                .push(r);
        }
        let has_profile = raw.profile.is_some();
        for r in raw.profile.unwrap_or_default() {
            let id = r.program_id.clone();
            programs
                .get_mut(&id)
                .ok_or_else(|| missing("profile.csv", &id))?
                .profile = Some(r);
        }
        Ok(Snapshot {
            dir: raw.dir,
            meta: raw.meta,
            programs,
            has_profile,
        })
    }
}
