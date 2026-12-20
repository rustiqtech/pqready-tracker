//! A snapshot with its rows joined by program, the shape every page is built from.

use crate::snapshot::{Meta, ProfileRow, RawSnapshot};
use anyhow::{Result, bail};
use pqready_schema::{CallsRow, Confidence, LoaderVersion, PqRow, Signing, VulnerableRow};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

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
    /// None when the snapshot has no calls.csv.
    pub calls: Option<Calls>,
}

/// Each program, by ID, with the programs on the other end of its invocations and how each
/// invocation is signed for, from calls.csv.
pub type Edges = BTreeMap<String, BTreeMap<String, BTreeSet<Signing>>>;

/// The call graph of a snapshot, from calls.csv: what pqready says each program invokes.
#[derive(Debug, Clone, Default)]
pub struct Calls {
    /// For each invoking program, each program it invokes.
    pub invokes: Edges,
    /// For each invoked program, scanned or not, each program that invokes it.
    pub invoked_by: Edges,
}

impl Calls {
    /// The call graph from calls.csv's `rows`, whose programs are rows of scan_summary.csv:
    /// `order`, its program IDs in its order. A row number outside it, or a row naming its
    /// invoked program both ways or neither, is an error: the files come from one scan, and
    /// their row orders agree.
    fn from_rows(rows: Vec<CallsRow>, order: &[String], dir: &Path) -> Result<Calls> {
        let id = |line: usize, row: usize| {
            order.get(row).cloned().ok_or_else(|| {
                anyhow::anyhow!(
                    "{}: calls.csv row {line} names row {row} of scan_summary.csv, which has {}",
                    dir.display(),
                    order.len()
                )
            })
        };
        let mut calls = Calls::default();
        for (i, r) in rows.into_iter().enumerate() {
            let line = i + 1;
            let program = id(line, r.program)?;
            let invoked = match (r.invoked, r.invoked_key) {
                (Some(row), None) => id(line, row)?,
                (None, Some(key)) => key,
                _ => bail!(
                    "{}: calls.csv row {line} must name its invoked program by exactly one of \
                     invoked and invoked_key",
                    dir.display()
                ),
            };
            let by = calls.invoked_by.entry(invoked.clone()).or_default();
            by.entry(program.clone()).or_default().insert(r.signing);
            let to = calls.invokes.entry(program).or_default();
            to.entry(invoked).or_default().insert(r.signing);
        }
        Ok(calls)
    }
}

impl Snapshot {
    /// Join the rows of a raw snapshot by program. Rows for a program missing
    /// from scan_summary.csv are an error: the files come from one scan.
    pub fn from_raw(raw: RawSnapshot) -> Result<Self> {
        let mut programs: BTreeMap<String, Program> = BTreeMap::new();
        let order: Vec<String> = raw.summary.iter().map(|s| s.program_id.clone()).collect();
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
        let calls = match raw.calls {
            Some(rows) => Some(Calls::from_rows(rows, &order, &raw.dir)?),
            None => None,
        };
        Ok(Snapshot {
            dir: raw.dir,
            meta: raw.meta,
            programs,
            has_profile,
            calls,
        })
    }
}
