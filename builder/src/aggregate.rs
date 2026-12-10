//! The numbers the pages show, computed from joined snapshots. Pure functions:
//! everything here is tested on the fixture snapshots.

use crate::model::{Program, Snapshot};
use pqready_schema::{Class, Confidence, PqKind, VulnerableKind};
use serde::Serialize;
use std::collections::BTreeMap;

/// The overview's headline counts. All counts are programs.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Headline {
    pub scanned: usize,
    pub parsed: usize,
    pub confirmed: usize,
    pub review: usize,
    pub pq_confirmed: usize,
    pub pq_and_vulnerable: usize,
    pub immutable_confirmed: usize,
    /// Confirmed vulnerable programs that can be upgraded.
    pub upgradeable_confirmed: usize,
    /// Of those, how many have a single-key authority, and how many have a known kind.
    pub single_key: usize,
    pub authority_known: usize,
    /// single_key / authority_known, in whole percent; None when no kind is known.
    pub single_key_percent: Option<u32>,
}

fn is(c: Option<Confidence>, want: Confidence) -> bool {
    c == Some(want)
}

pub fn headline(s: &Snapshot) -> Headline {
    let ps = || s.programs.values();
    let confirmed = || ps().filter(|p| is(p.vulnerable, Confidence::Confirmed));
    let upgradeable: Vec<&Program> = confirmed().filter(|p| p.upgradeable).collect();
    let single_key = upgradeable
        .iter()
        .filter(|p| p.authority() == "key")
        .count();
    let authority_known = upgradeable
        .iter()
        .filter(|p| matches!(p.authority(), "key" | "pda"))
        .count();
    Headline {
        scanned: s.programs.len(),
        parsed: ps().filter(|p| p.parse_ok).count(),
        confirmed: confirmed().count(),
        review: ps()
            .filter(|p| is(p.vulnerable, Confidence::Review))
            .count(),
        pq_confirmed: ps()
            .filter(|p| is(p.post_quantum, Confidence::Confirmed))
            .count(),
        pq_and_vulnerable: confirmed()
            .filter(|p| is(p.post_quantum, Confidence::Confirmed))
            .count(),
        immutable_confirmed: confirmed().filter(|p| !p.upgradeable).count(),
        upgradeable_confirmed: upgradeable.len(),
        single_key,
        authority_known,
        single_key_percent: (authority_known > 0)
            .then(|| ((single_key * 100 + authority_known / 2) / authority_known) as u32),
    }
}

/// The primitive a vulnerable row stands for, as shown on the site; None for
/// rows that are not a primitive (the sysvar, Poseidon, unknown syscalls).
pub fn primitive(kind: VulnerableKind, name: &str) -> Option<&'static str> {
    Some(match (kind, name) {
        (VulnerableKind::Syscall, "sol_alt_bn128_group_op" | "sol_alt_bn128_compression") => {
            "alt_bn128"
        }
        (VulnerableKind::Syscall, "sol_secp256k1_recover") => "secp256k1_recover",
        (VulnerableKind::Syscall, n) if n.starts_with("sol_curve_") => "curve syscalls",
        (VulnerableKind::Syscall, "sol_big_mod_exp") => "big_mod_exp",
        (VulnerableKind::PrecompileRef, "ed25519_precompile") => "Ed25519 precompile",
        (VulnerableKind::PrecompileRef, "secp256k1_precompile") => "secp256k1 precompile",
        (VulnerableKind::PrecompileRef, "secp256r1_precompile") => "secp256r1 precompile",
        (VulnerableKind::PrecompileRef, "zk_elgamal_proof_program") => "ZK ElGamal program",
        _ => return None,
    })
}

/// A primitive or post-quantum scheme, at the strongest confidence of its rows.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Badge {
    pub label: String,
    pub confidence: Confidence,
}

/// One badge per label, at the strongest confidence among its rows; Weak rows don't
/// count. Confirmed badges first, then review, each by label.
fn badges(rows: impl IntoIterator<Item = (String, Confidence)>) -> Vec<Badge> {
    let mut best: BTreeMap<String, Confidence> = BTreeMap::new();
    for (label, c) in rows.into_iter().filter(|&(_, c)| c != Confidence::Weak) {
        best.entry(label)
            .and_modify(|b| *b = (*b).min(c))
            .or_insert(c);
    }
    let mut out: Vec<Badge> = best
        .into_iter()
        .map(|(label, confidence)| Badge { label, confidence })
        .collect();
    out.sort_by_key(|b| b.confidence);
    out
}

/// The program's quantum-vulnerable primitives. A name `primitive` doesn't know is shown
/// as pqready wrote it.
pub fn vulnerable_badges(p: &Program) -> Vec<Badge> {
    badges(
        p.vulnerable_rows
            .iter()
            .filter(|r| r.class == Class::QuantumVulnerable)
            .map(|r| {
                let label =
                    primitive(r.kind, &r.name).map_or_else(|| r.name.clone(), str::to_string);
                (label, r.confidence)
            }),
    )
}

/// The program's post-quantum schemes. A scheme `pq_scheme` doesn't know is shown as
/// pqready wrote it.
pub fn pq_badges(p: &Program) -> Vec<Badge> {
    badges(
        p.pq_rows
            .iter()
            .filter(|r| r.class == Class::PqImplementation)
            .map(|r| {
                let label =
                    pq_scheme(r.kind, &r.scheme).map_or_else(|| r.scheme.clone(), str::to_string);
                (label, r.confidence)
            }),
    )
}

/// Each primitive a program uses, with the strongest confidence of its rows.
/// Weak rows and rows of other classes don't count.
pub fn program_primitives(p: &Program) -> BTreeMap<&'static str, Confidence> {
    let mut out: BTreeMap<&'static str, Confidence> = BTreeMap::new();
    for r in &p.vulnerable_rows {
        if r.class != Class::QuantumVulnerable || r.confidence == Confidence::Weak {
            continue;
        }
        if let Some(prim) = primitive(r.kind, &r.name) {
            let c = out.entry(prim).or_insert(r.confidence);
            *c = (*c).min(r.confidence);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PrimitiveCount {
    pub label: &'static str,
    pub confirmed: usize,
    pub review: usize,
}

/// Programs per primitive, by confidence; largest first.
pub fn by_primitive(s: &Snapshot) -> Vec<PrimitiveCount> {
    let mut counts: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    for p in s.programs.values() {
        for (prim, c) in program_primitives(p) {
            let e = counts.entry(prim).or_default();
            match c {
                Confidence::Confirmed => e.0 += 1,
                Confidence::Review => e.1 += 1,
                Confidence::Weak => {}
            }
        }
    }
    let mut out: Vec<PrimitiveCount> = counts
        .into_iter()
        .map(|(label, (confirmed, review))| PrimitiveCount {
            label,
            confirmed,
            review,
        })
        .collect();
    out.sort_by(|a, b| (b.confirmed, b.review, a.label).cmp(&(a.confirmed, a.review, b.label)));
    out
}

/// The PQ scheme a pq.csv row is evidence of. Tables and hash chains name their scheme;
/// constants are named "<scheme> <constant>".
pub fn pq_scheme(kind: PqKind, scheme: &str) -> Option<&'static str> {
    let first = match kind {
        PqKind::Constant => scheme.split_whitespace().next().unwrap_or(""),
        PqKind::Table | PqKind::HashChain => scheme,
    };
    Some(match first {
        "ml-dsa" => "ml-dsa",
        "ml-kem" => "ml-kem",
        "falcon" | "fn-dsa" => "fn-dsa",
        "babybear" | "koalabear" | "goldilocks" => "stark",
        "winternitz" => "winternitz",
        _ => return None,
    })
}

const PQ_SCHEMES: [(&str, &str); 5] = [
    ("ml-dsa", "ML-DSA (FIPS 204)"),
    ("ml-kem", "ML-KEM (FIPS 203)"),
    ("fn-dsa", "FN-DSA (Falcon)"),
    ("winternitz", "Winternitz hash chains"),
    ("stark", "STARK fields"),
];

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PqSchemeCount {
    pub label: &'static str,
    /// Programs with the scheme's tables in data.
    pub confirmed: usize,
    /// Of those, programs that also have confirmed vulnerable evidence.
    pub also_vulnerable: usize,
    /// Programs whose best evidence of the scheme needs review.
    pub review: usize,
    /// Programs with only weak evidence of the scheme.
    pub weak_leads: usize,
}

/// Programs per PQ scheme, in a fixed order.
pub fn pq_schemes(s: &Snapshot) -> Vec<PqSchemeCount> {
    PQ_SCHEMES
        .iter()
        .map(|&(key, label)| {
            let mut out = PqSchemeCount {
                label,
                confirmed: 0,
                also_vulnerable: 0,
                review: 0,
                weak_leads: 0,
            };
            for p in s.programs.values() {
                let best = p
                    .pq_rows
                    .iter()
                    .filter(|r| pq_scheme(r.kind, &r.scheme) == Some(key))
                    .map(|r| r.confidence)
                    .min();
                match best {
                    Some(Confidence::Confirmed) => {
                        out.confirmed += 1;
                        out.also_vulnerable += usize::from(is(p.vulnerable, Confidence::Confirmed));
                    }
                    Some(Confidence::Weak) => out.weak_leads += 1,
                    Some(Confidence::Review) => out.review += 1,
                    None => {}
                }
            }
            out
        })
        .collect()
}

/// Confirmed vulnerable programs by who can upgrade them.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuthoritySplit {
    pub key: usize,
    pub pda: usize,
    pub immutable: usize,
    /// Upgradeable, but the authority's kind is not in profile.csv.
    pub unknown: usize,
}

pub fn authority_split(s: &Snapshot) -> AuthoritySplit {
    let mut out = AuthoritySplit {
        key: 0,
        pda: 0,
        immutable: 0,
        unknown: 0,
    };
    for p in s
        .programs
        .values()
        .filter(|p| is(p.vulnerable, Confidence::Confirmed))
    {
        match p.authority() {
            "key" => out.key += 1,
            "pda" => out.pda += 1,
            "immutable" => out.immutable += 1,
            _ => out.unknown += 1,
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TrendPoint {
    pub date: String,
    pub confirmed: usize,
    pub pq_confirmed: usize,
}

/// Confirmed counts per snapshot, oldest first. `snapshots` must be in date order.
pub fn trend(snapshots: &[Snapshot]) -> Vec<TrendPoint> {
    snapshots
        .iter()
        .map(|s| {
            let h = headline(s);
            TrendPoint {
                date: s.meta.date.clone(),
                confirmed: h.confirmed,
                pq_confirmed: h.pq_confirmed,
            }
        })
        .collect()
}

/// One row of a program table.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProgramSummary {
    pub id: String,
    /// The program's own name from its security.txt or IDL; empty when it declares none.
    pub name: String,
    /// "security.txt" or "IDL"; empty when there is no name.
    pub name_source: &'static str,
    pub primitives: Vec<Badge>,
    pub pq: Vec<Badge>,
    pub authority: String,
    /// The upgrade authority's address; empty when immutable or not profiled.
    pub upgrade_authority: String,
}

/// Programs with confirmed or review evidence.
pub fn program_summaries(s: &Snapshot) -> Vec<ProgramSummary> {
    let mut rows: Vec<ProgramSummary> = s
        .programs
        .values()
        .filter_map(|p| {
            let primitives = vulnerable_badges(p);
            let pq = pq_badges(p);
            if primitives.is_empty() && pq.is_empty() {
                return None;
            }
            Some(ProgramSummary {
                id: p.id.clone(),
                name: p
                    .profile
                    .as_ref()
                    .map(|r| r.name.clone())
                    .unwrap_or_default(),
                name_source: match p.profile.as_ref().map(|r| r.name_source.as_str()) {
                    Some("security_txt") => "security.txt",
                    Some("anchor_idl_account" | "program_metadata") => "IDL",
                    _ => "",
                },
                primitives,
                pq,
                authority: p.authority().to_string(),
                upgrade_authority: p
                    .profile
                    .as_ref()
                    .map(|r| r.upgrade_authority.clone())
                    .unwrap_or_default(),
            })
        })
        .collect();
    // Badges come strongest first. PQ-only programs come last.
    let level = |b: &[Badge]| b.first().map(|b| b.confidence);
    rows.sort_by(|a, b| {
        let key = |r: &ProgramSummary| {
            let vulnerable = level(&r.primitives);
            (
                vulnerable.is_none(),
                vulnerable,
                vulnerable.is_none().then(|| level(&r.pq)),
                r.name.is_empty(),
                r.name.clone(),
                r.id.clone(),
            )
        };
        key(a).cmp(&key(b))
    });
    rows
}

/// One upgrade authority that controls listed programs.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuthoritySummary {
    pub address: String,
    /// "key" or "pda".
    pub kind: String,
    /// Its programs in [`program_summaries`].
    pub listed: usize,
    /// Every program it controls, listed or not; None when profile.csv leaves it blank.
    pub programs: Option<usize>,
}

/// The upgrade authorities of the listed programs: most listed programs first, then
/// single keys before PDAs, then by address.
pub fn authority_summaries(s: &Snapshot) -> Vec<AuthoritySummary> {
    let mut by_address: BTreeMap<String, AuthoritySummary> = BTreeMap::new();
    for row in program_summaries(s) {
        if !matches!(row.authority.as_str(), "key" | "pda") {
            continue;
        }
        let programs = s.programs[&row.id]
            .profile
            .as_ref()
            .and_then(|p| p.authority_programs);
        by_address
            .entry(row.upgrade_authority.clone())
            .or_insert_with(|| AuthoritySummary {
                address: row.upgrade_authority,
                kind: row.authority,
                listed: 0,
                programs,
            })
            .listed += 1;
    }
    let mut out: Vec<AuthoritySummary> = by_address.into_values().collect();
    out.sort_by(|a, b| {
        let key = |r: &AuthoritySummary| (std::cmp::Reverse(r.listed), r.kind != "key");
        key(a).cmp(&key(b)).then_with(|| a.address.cmp(&b.address))
    });
    out
}

/// Headline counts over [`authority_summaries`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuthorityCounts {
    pub authorities: usize,
    pub keys: usize,
    pub key_programs: usize,
    pub pdas: usize,
    pub pda_programs: usize,
    /// Single keys that control more than one listed program, and those programs.
    pub shared_keys: usize,
    pub shared_key_programs: usize,
}

pub fn authority_counts(authorities: &[AuthoritySummary]) -> AuthorityCounts {
    let keys = || authorities.iter().filter(|a| a.kind == "key");
    let pdas = || authorities.iter().filter(|a| a.kind == "pda");
    let shared = || keys().filter(|a| a.listed > 1);
    AuthorityCounts {
        authorities: authorities.len(),
        keys: keys().count(),
        key_programs: keys().map(|a| a.listed).sum(),
        pdas: pdas().count(),
        pda_programs: pdas().map(|a| a.listed).sum(),
        shared_keys: shared().count(),
        shared_key_programs: shared().map(|a| a.listed).sum(),
    }
}
