//! The numbers the overview shows, on the fixture snapshots in tests/fixtures/data.
//! Each fixture program covers one case; the comments say which.

use pqready_schema::{Confidence, PqKind};
use pqready_tracker_builder::aggregate::*;
use pqready_tracker_builder::model::Snapshot;
use pqready_tracker_builder::site::load_snapshots;
use std::path::Path;

fn snapshots() -> Vec<Snapshot> {
    load_snapshots(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/data")).unwrap()
}

fn latest() -> Snapshot {
    snapshots().pop().unwrap()
}

fn labels(badges: &[Badge]) -> Vec<(&str, Confidence)> {
    badges
        .iter()
        .map(|b| (b.label.as_str(), b.confidence))
        .collect()
}

#[test]
fn snapshots_load_oldest_first() {
    let s = snapshots();
    assert_eq!(
        s.iter().map(|s| s.meta.date.as_str()).collect::<Vec<_>>(),
        ["2026-11-01", "2026-12-01"]
    );
}

#[test]
fn headline_counts() {
    let h = headline(&latest());
    assert_eq!(
        h,
        Headline {
            scanned: 10,
            parsed: 9,              // P09 failed to parse
            confirmed: 5,           // P01 P02 P03 P04 P10
            review: 1,              // P05; P07 (weak only) is not counted
            pq_confirmed: 3,        // P04, P06, P08
            pq_and_vulnerable: 1,   // P04
            immutable_confirmed: 1, // P03
            upgradeable_confirmed: 4,
            single_key: 2,      // P02, P04
            authority_known: 3, // P01 is a PDA; P10 has no profile row
            single_key_percent: Some(67),
        }
    );
}

#[test]
fn primitives_by_confidence() {
    let p = by_primitive(&latest());
    let got: Vec<(&str, usize, usize)> =
        p.iter().map(|c| (c.label, c.confirmed, c.review)).collect();
    assert_eq!(
        got,
        [
            ("Ed25519 precompile", 1, 1), // P03 confirmed, P05 review
            ("alt_bn128", 1, 0),
            ("curve syscalls", 1, 0),
            ("secp256k1_recover", 1, 0),
            ("secp256r1 precompile", 1, 0),
        ]
    );
    // Weak rows (Poseidon, the sysvar) and unknown syscalls are not primitives.
    assert!(
        p.iter().all(
            |c| !["sol_poseidon", "instructions_sysvar", "sol_custom_thing"].contains(&c.label)
        )
    );
}

#[test]
fn pq_scheme_counts() {
    let got: Vec<(&str, usize, usize, usize, usize)> = pq_schemes(&latest())
        .iter()
        .map(|s| {
            (
                s.label,
                s.confirmed,
                s.also_vulnerable,
                s.review,
                s.weak_leads,
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("ML-DSA (FIPS 204)", 1, 1, 0, 0), // P04, also vulnerable
            ("ML-KEM (FIPS 203)", 1, 0, 0, 1), // P06 confirmed; P07 only a weak constant
            ("FN-DSA (Falcon)", 0, 0, 0, 0),
            ("Winternitz hash chains", 1, 0, 1, 0), // P08 confirmed; P02 a single loop
            ("STARK fields", 0, 0, 0, 0),
        ]
    );
}

#[test]
fn scheme_names_from_tables_and_constants() {
    assert_eq!(pq_scheme(PqKind::Table, "ml-dsa"), Some("ml-dsa"));
    assert_eq!(pq_scheme(PqKind::Table, "falcon"), Some("fn-dsa"));
    assert_eq!(
        pq_scheme(PqKind::Constant, "ml-kem qinv (2^16)"),
        Some("ml-kem")
    );
    assert_eq!(pq_scheme(PqKind::Constant, "goldilocks p"), Some("stark"));
    assert_eq!(pq_scheme(PqKind::Table, "keccak-f1600"), None);
    assert_eq!(
        pq_scheme(PqKind::HashChain, "winternitz"),
        Some("winternitz")
    );
}

#[test]
fn who_can_migrate() {
    assert_eq!(
        authority_split(&latest()),
        AuthoritySplit {
            key: 2,
            pda: 1,
            immutable: 1,
            unknown: 1
        }
    );
}

#[test]
fn trend_across_snapshots() {
    let t = trend(&snapshots());
    let got: Vec<(&str, usize, usize)> = t
        .iter()
        .map(|p| (p.date.as_str(), p.confirmed, p.pq_confirmed))
        .collect();
    assert_eq!(got, [("2026-11-01", 3, 0), ("2026-12-01", 5, 3)]);
}

#[test]
fn program_table_order_and_contents() {
    let rows = program_summaries(&latest());
    let order: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    // Confirmed: named programs by name (Alpha, Bravo, Charlie), then unnamed by ID;
    // then review; then PQ only.
    assert_eq!(
        order,
        ["P01", "P02", "P03", "P04", "P10", "P05", "P06", "P08"]
    );
    let alpha = rows.iter().find(|r| r.id == "P01").unwrap();
    assert_eq!(
        (alpha.name.as_str(), alpha.name_source),
        ("Alpha", "security.txt")
    );
    let wallet = rows.iter().find(|r| r.id == "P04").unwrap();
    assert_eq!(
        (wallet.name.as_str(), wallet.name_source),
        ("", ""),
        "no declared name: none is shown"
    );
    assert_eq!(labels(&wallet.pq), [("ml-dsa", Confidence::Confirmed)]);
    assert_eq!(wallet.authority, "key");
    let claims = rows.iter().find(|r| r.id == "P05").unwrap();
    assert_eq!(
        labels(&claims.primitives),
        [("Ed25519 precompile", Confidence::Review)]
    );
    let chains = rows.iter().find(|r| r.id == "P08").unwrap();
    assert_eq!(labels(&chains.pq), [("winternitz", Confidence::Confirmed)]);
    let bravo = rows.iter().find(|r| r.id == "P02").unwrap();
    assert_eq!(
        labels(&bravo.pq),
        [("winternitz", Confidence::Review)],
        "then PQ only, confirmed before review"
    );
    assert!(
        rows.iter().all(|r| r.id != "P07" && r.id != "P09"),
        "weak-only and clean programs are not listed"
    );
}
