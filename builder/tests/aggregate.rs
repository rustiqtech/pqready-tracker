//! The numbers the overview shows, on the fixture snapshots in tests/fixtures/data/mainnet.
//! Each fixture program covers one case; the comments say which.

use pqready_schema::{Confidence, PqKind};
use pqready_tracker_builder::aggregate::*;
use pqready_tracker_builder::model::Snapshot;
use pqready_tracker_builder::site::load_snapshots;
use std::path::Path;

fn snapshots() -> Vec<Snapshot> {
    load_snapshots(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/data/mainnet"))
        .unwrap()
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

#[test]
fn authorities_of_listed_programs() {
    let got = authority_summaries(&latest());
    let rows: Vec<(&str, &str, usize, Option<usize>)> = got
        .iter()
        .map(|a| (a.address.as_str(), a.kind.as_str(), a.listed, a.programs))
        .collect();
    // Auth02 is a key over P02, P04 and P05 (and two unlisted programs); P03 and P08
    // are immutable and P10 is not profiled, so they have no authority here. Auth06
    // leaves its total blank.
    assert_eq!(
        rows,
        [
            ("Auth02", "key", 3, Some(5)),
            ("Auth01", "pda", 1, Some(1)),
            ("Auth06", "pda", 1, None),
        ]
    );
    assert_eq!(
        authority_counts(&got),
        AuthorityCounts {
            authorities: 3,
            keys: 1,
            key_programs: 3,
            pdas: 2,
            pda_programs: 2,
            shared_keys: 1,
            shared_key_programs: 3,
        }
    );
}

const SYSTEM: &str = "11111111111111111111111111111111";

/// A detail's neighbours as (ID, signing classes).
fn edges(ns: &[Neighbour]) -> Vec<(&str, Vec<&str>)> {
    ns.iter()
        .map(|n| (n.id.as_str(), n.signing.iter().map(|g| g.class).collect()))
        .collect()
}

#[test]
fn call_graph_from_calls_csv() {
    // calls.csv names programs by their rows in scan_summary.csv: P01 invokes P02 signed and
    // unsigned, P02 invokes P04, P03 invokes P02 signed, P04 invokes the system program, which
    // was not scanned, and P10 invokes P01.
    let details = program_details(&snapshots());
    let detail = |id: &str| details.iter().find(|d| d.id == id).unwrap();
    assert_eq!(
        edges(&detail("P01").invokes),
        [("P02", vec!["pda", "passed"])]
    );
    // Named callers first: Alpha, Charlie.
    assert_eq!(
        edges(&detail("P02").invoked_by),
        [("P01", vec!["pda", "passed"]), ("P03", vec!["pda"])]
    );
    let counts: Vec<(&str, usize)> = detail("P02")
        .invoked_by_signing
        .iter()
        .map(|c| (c.signing.class, c.programs))
        .collect();
    assert_eq!(counts, [("pda", 2), ("passed", 1)]);
    // P10 reaches P01, P02, P04 and the system program.
    assert_eq!(detail("P10").reaches, 4);
    assert_eq!(detail("P05").reaches, 0);

    // The system program has a page of its own, with only what invokes it.
    let system = detail(SYSTEM);
    assert!(!system.scanned && system.history.is_empty() && system.invokes.is_empty());
    assert_eq!(edges(&system.invoked_by), [("P04", vec!["unknown"])]);
    let callee = &detail("P04").invokes[0];
    assert!(!callee.scanned);
    assert_eq!(callee.invoked_by, 1);

    // Every scanned program has a page, then the system program.
    let ids: Vec<&str> = details.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids.len(), 11);
    assert_eq!(ids.last(), Some(&SYSTEM));
}

#[test]
fn history_shows_invocations_only_where_calls_csv_is() {
    let details = program_details(&snapshots());
    let p02 = details.iter().find(|d| d.id == "P02").unwrap();
    let rows: Vec<(&str, Option<usize>, Option<usize>)> = p02
        .history
        .iter()
        .map(|h| (h.date.as_str(), h.invokes, h.invoked_by))
        .collect();
    // 2026-11-01 has no calls.csv.
    assert_eq!(
        rows,
        [("2026-12-01", Some(1), Some(2)), ("2026-11-01", None, None)]
    );
}

#[test]
fn invoked_by_in_the_program_table() {
    let rows = program_summaries(&latest());
    let p02 = rows.iter().find(|r| r.id == "P02").unwrap();
    assert_eq!(p02.invoked_by, Some(2));
    let older = program_summaries(&snapshots()[0]);
    assert!(older.iter().all(|r| r.invoked_by.is_none()));
}

#[test]
fn search_finds_every_page() {
    let details = program_details(&snapshots());
    let index = search_index(&details);
    assert_eq!(index.len(), details.len());
    let p02 = index.iter().find(|e| e.0 == "P02").unwrap();
    assert_eq!(
        (p02.1.as_str(), p02.2.as_str(), p02.3.as_str(), p02.6, p02.7),
        ("Bravo", "Auth02", "key", Some(2), true)
    );
    let system = index.iter().find(|e| e.0 == SYSTEM).unwrap();
    assert_eq!((system.6, system.7), (Some(1), false));
}

/// A calls.csv row outside scan_summary.csv, or naming its invoked program both ways or
/// neither, is refused: the two files come from one scan and their row orders agree.
#[test]
fn calls_csv_must_agree_with_scan_summary() {
    let fixtures =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/data/mainnet/2026-12-01");
    let cases = [
        (
            "0,10,,signed",
            "names row 10 of scan_summary.csv, which has 10",
        ),
        ("0,1,P02,signed", "exactly one of invoked and invoked_key"),
        ("0,,,signed", "exactly one of invoked and invoked_key"),
    ];
    for (case, (rows, refused)) in cases.into_iter().enumerate() {
        let name = format!("tracker-calls-{}-{case}", std::process::id());
        let data = std::env::temp_dir().join(name);
        let dir = data.join("2026-12-01");
        let _ = std::fs::remove_dir_all(&data);
        std::fs::create_dir_all(&dir).unwrap();
        for f in [
            "snapshot.json",
            "scan_summary.csv",
            "vulnerable.csv",
            "pq.csv",
        ] {
            std::fs::copy(fixtures.join(f), dir.join(f)).unwrap();
        }
        std::fs::write(
            dir.join("calls.csv"),
            format!("program,invoked,invoked_key,signing\n{rows}\n"),
        )
        .unwrap();
        let err = load_snapshots(&data).unwrap_err();
        assert!(format!("{err:#}").contains(refused), "{rows}: {err:#}");
    }
}
