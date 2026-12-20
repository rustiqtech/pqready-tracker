//! The numbers the pages show, computed from joined snapshots. Pure functions:
//! everything here is tested on the fixture snapshots.

use crate::model::{Program, Snapshot};
use pqready_schema::{Class, Confidence, PqKind, Signing, VulnerableKind};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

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
    /// How many programs invoke it; None when the snapshot has no calls.csv.
    pub invoked_by: Option<usize>,
}

/// The program's own name and where pqready found it: "security.txt" or "IDL"; both empty
/// when it declares none.
fn name_of(p: &Program) -> (String, &'static str) {
    let profile = p.profile.as_ref();
    let name = profile.map(|r| r.name.clone()).unwrap_or_default();
    let source = match profile.map(|r| r.name_source.as_str()) {
        Some("security_txt") => "security.txt",
        Some("anchor_idl_account" | "program_metadata") => "IDL",
        _ => "",
    };
    (name, source)
}

/// The upgrade authority's address; empty when immutable or not profiled.
fn upgrade_authority(p: &Program) -> String {
    p.profile
        .as_ref()
        .map(|r| r.upgrade_authority.clone())
        .unwrap_or_default()
}

/// How many programs invoke the program `id`; None when the snapshot has no calls.csv.
fn invoked_by_count(s: &Snapshot, id: &str) -> Option<usize> {
    let calls = s.calls.as_ref()?;
    Some(calls.invoked_by.get(id).map_or(0, BTreeMap::len))
}

/// How many programs the program `id` invokes; None when the snapshot has no calls.csv.
fn invokes_count(s: &Snapshot, id: &str) -> Option<usize> {
    let calls = s.calls.as_ref()?;
    Some(calls.invokes.get(id).map_or(0, BTreeMap::len))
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
            let (name, name_source) = name_of(p);
            Some(ProgramSummary {
                id: p.id.clone(),
                name,
                name_source,
                primitives,
                pq,
                authority: p.authority().to_string(),
                upgrade_authority: upgrade_authority(p),
                invoked_by: invoked_by_count(s, &p.id),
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

/// How a program signs for an invocation, as the pages show pqready's `signing`: by the
/// authority that signs. `class` names its style and its filter value; `phrase` is `label`
/// within a sentence.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct SigningBadge {
    pub class: &'static str,
    pub label: &'static str,
    pub phrase: &'static str,
}

pub fn signing_badge(s: Signing) -> SigningBadge {
    let (class, label, phrase) = match s {
        Signing::Signed => ("pda", "PDA signs", "PDA signs"),
        Signing::Unsigned => ("passed", "Signers passed on", "signers passed on"),
        Signing::Unknown => ("unknown", "Signing unknown", "signing unknown"),
    };
    SigningBadge {
        class,
        label,
        phrase,
    }
}

/// A program on the other end of a program's invocations.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Neighbour {
    pub id: String,
    pub name: String,
    pub name_source: &'static str,
    /// It has a row in scan_summary.csv.
    pub scanned: bool,
    /// How the invoking program signs for its invocations, in `Signing`'s order.
    pub signing: Vec<SigningBadge>,
    pub primitives: Vec<Badge>,
    pub authority: String,
    pub upgrade_authority: String,
    /// How many programs invoke it.
    pub invoked_by: usize,
}

/// One quantum-vulnerable primitive or post-quantum scheme pqready found in a program, from
/// one row of vulnerable.csv or pq.csv. Weak rows are left out, as from the badges.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    pub label: String,
    /// "Quantum-vulnerable" or "Post-quantum".
    pub class: &'static str,
    pub confidence: Confidence,
    /// pqready's evidence, as it wrote it.
    pub evidence: String,
}

/// A program in one snapshot.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HistoryRow {
    pub date: String,
    pub primitives: Vec<Badge>,
    pub pq: Vec<Badge>,
    pub authority: String,
    /// None when that snapshot has no calls.csv.
    pub invokes: Option<usize>,
    pub invoked_by: Option<usize>,
}

/// How many neighbours a program has with each signing, in `Signing`'s order; signings no
/// neighbour has are left out.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SigningCount {
    pub signing: SigningBadge,
    pub programs: usize,
}

/// Everything a program's page shows: one in the latest snapshot's scan_summary.csv, or one
/// that was not scanned but that scanned programs invoke.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProgramDetail {
    pub id: String,
    pub name: String,
    pub name_source: &'static str,
    pub scanned: bool,
    /// "v3" and so on; empty when not scanned.
    pub loader: String,
    pub upgradeable: bool,
    pub primitives: Vec<Badge>,
    pub pq: Vec<Badge>,
    pub findings: Vec<Finding>,
    pub authority: String,
    pub upgrade_authority: String,
    /// Every program the upgrade authority controls; None when profile.csv leaves it blank.
    pub authority_programs: Option<usize>,
    /// Of those, how many the programs page lists.
    pub authority_listed: usize,
    /// The snapshot has calls.csv.
    pub calls: bool,
    /// The programs it invokes: those it signs for as its PDAs first, then by name and ID.
    pub invokes: Vec<Neighbour>,
    pub invokes_signing: Vec<SigningCount>,
    /// The programs that invoke it: named ones first, then by ID.
    pub invoked_by: Vec<Neighbour>,
    pub invoked_by_signing: Vec<SigningCount>,
    /// How many programs it reaches through invocations, one after another: a lower bound,
    /// as only invocations whose program ID pqready reads are known.
    pub reaches: usize,
    /// The program in each snapshot that has it, newest first.
    pub history: Vec<HistoryRow>,
}

/// The program `id`'s neighbours `edges` in snapshot `s`, each with how it is signed for.
fn neighbours(s: &Snapshot, edges: Option<&BTreeMap<String, BTreeSet<Signing>>>) -> Vec<Neighbour> {
    let Some(edges) = edges else {
        return Vec::new();
    };
    edges
        .iter()
        .map(|(id, signing)| {
            let program = s.programs.get(id);
            let (name, name_source) = program.map(name_of).unwrap_or_default();
            Neighbour {
                id: id.clone(),
                name,
                name_source,
                scanned: program.is_some(),
                signing: signing.iter().map(|&g| signing_badge(g)).collect(),
                primitives: program.map(vulnerable_badges).unwrap_or_default(),
                authority: program.map_or("", Program::authority).to_string(),
                upgrade_authority: program.map(upgrade_authority).unwrap_or_default(),
                invoked_by: invoked_by_count(s, id).unwrap_or(0),
            }
        })
        .collect()
}

/// For each signing, how many of `ns` have it.
fn signing_counts(ns: &[Neighbour]) -> Vec<SigningCount> {
    [Signing::Signed, Signing::Unsigned, Signing::Unknown]
        .into_iter()
        .map(signing_badge)
        .map(|signing| SigningCount {
            signing,
            programs: ns.iter().filter(|n| n.signing.contains(&signing)).count(),
        })
        .filter(|c| c.programs > 0)
        .collect()
}

/// How many programs `id` reaches through `s`'s invocations, itself left out.
fn reaches(s: &Snapshot, id: &str) -> usize {
    let Some(calls) = &s.calls else {
        return 0;
    };
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut next = vec![id];
    while let Some(at) = next.pop() {
        for to in calls.invokes.get(at).into_iter().flat_map(BTreeMap::keys) {
            if to != id && seen.insert(to) {
                next.push(to);
            }
        }
    }
    seen.len()
}

/// The program's findings: its vulnerable rows, then its PQ rows, each without weak ones.
fn findings(p: &Program) -> Vec<Finding> {
    let vulnerable = p
        .vulnerable_rows
        .iter()
        .filter(|r| r.class == Class::QuantumVulnerable && r.confidence != Confidence::Weak)
        .map(|r| Finding {
            label: primitive(r.kind, &r.name).map_or_else(|| r.name.clone(), str::to_string),
            class: "Quantum-vulnerable",
            confidence: r.confidence,
            evidence: r.evidence.clone(),
        });
    let pq = p
        .pq_rows
        .iter()
        .filter(|r| r.class == Class::PqImplementation && r.confidence != Confidence::Weak)
        .map(|r| Finding {
            label: pq_scheme(r.kind, &r.scheme).map_or_else(|| r.scheme.clone(), str::to_string),
            class: "Post-quantum",
            confidence: r.confidence,
            evidence: match &r.form {
                Some(form) => format!("{} {form}", r.kind),
                None => r.kind.to_string(),
            },
        });
    vulnerable.chain(pq).collect()
}

/// The page of every program in the latest of `snapshots`, and of every program its
/// invocations name that was not scanned. `snapshots` must be in date order.
pub fn program_details(snapshots: &[Snapshot]) -> Vec<ProgramDetail> {
    let Some(latest) = snapshots.last() else {
        return Vec::new();
    };
    let listed: BTreeMap<String, usize> = authority_summaries(latest)
        .into_iter()
        .map(|a| (a.address, a.listed))
        .collect();
    let calls = latest.calls.as_ref();
    let unscanned = calls
        .into_iter()
        .flat_map(|c| c.invoked_by.keys())
        .filter(|id| !latest.programs.contains_key(*id));
    let ids: Vec<&String> = latest.programs.keys().chain(unscanned).collect();
    ids.into_iter()
        .map(|id| {
            let program = latest.programs.get(id);
            let (name, name_source) = program.map(name_of).unwrap_or_default();
            let mut invokes = neighbours(latest, calls.and_then(|c| c.invokes.get(id)));
            invokes.sort_by(|a, b| {
                let key = |n: &Neighbour| {
                    let first = n.signing.first().map(|g| g.class != "pda");
                    (first, n.name.is_empty(), n.name.clone(), n.id.clone())
                };
                key(a).cmp(&key(b))
            });
            let mut callers = neighbours(latest, calls.and_then(|c| c.invoked_by.get(id)));
            callers.sort_by(|a, b| {
                let key = |n: &Neighbour| (n.name.is_empty(), n.name.clone(), n.id.clone());
                key(a).cmp(&key(b))
            });
            let authority_address = program.map(upgrade_authority).unwrap_or_default();
            let history = snapshots
                .iter()
                .rev()
                .filter_map(|s| {
                    let p = s.programs.get(id)?;
                    Some(HistoryRow {
                        date: s.meta.date.clone(),
                        primitives: vulnerable_badges(p),
                        pq: pq_badges(p),
                        authority: p.authority().to_string(),
                        invokes: invokes_count(s, id),
                        invoked_by: invoked_by_count(s, id),
                    })
                })
                .collect();
            ProgramDetail {
                id: id.clone(),
                name,
                name_source,
                scanned: program.is_some(),
                loader: program.map(|p| p.loader.to_string()).unwrap_or_default(),
                upgradeable: program.is_some_and(|p| p.upgradeable),
                primitives: program.map(vulnerable_badges).unwrap_or_default(),
                pq: program.map(pq_badges).unwrap_or_default(),
                findings: program.map(findings).unwrap_or_default(),
                authority: program.map_or("", Program::authority).to_string(),
                authority_programs: program
                    .and_then(|p| p.profile.as_ref())
                    .and_then(|r| r.authority_programs),
                authority_listed: listed.get(&authority_address).copied().unwrap_or(0),
                upgrade_authority: authority_address,
                calls: calls.is_some(),
                invokes_signing: signing_counts(&invokes),
                invokes,
                invoked_by_signing: signing_counts(&callers),
                invoked_by: callers,
                reaches: reaches(latest, id),
                history,
            }
        })
        .collect()
}

/// One program as search finds it: a JSON array, to keep search-index.js small. In order: its
/// ID, name, upgrade authority's address, authority kind, quantum-vulnerable and post-quantum
/// badges as [label, confidence] pairs, how many programs invoke it (null without calls.csv),
/// and whether it was scanned.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SearchEntry(
    pub String,
    pub String,
    pub String,
    pub String,
    pub Vec<(String, Confidence)>,
    pub Vec<(String, Confidence)>,
    pub Option<usize>,
    pub bool,
);

/// Every program with a page, as search finds it, in the order of `details`.
pub fn search_index(details: &[ProgramDetail]) -> Vec<SearchEntry> {
    let pairs = |b: &[Badge]| b.iter().map(|b| (b.label.clone(), b.confidence)).collect();
    details
        .iter()
        .map(|d| {
            SearchEntry(
                d.id.clone(),
                d.name.clone(),
                d.upgrade_authority.clone(),
                d.authority.clone(),
                pairs(&d.primitives),
                pairs(&d.pq),
                d.calls.then_some(d.invoked_by.len()),
                d.scanned,
            )
        })
        .collect()
}
