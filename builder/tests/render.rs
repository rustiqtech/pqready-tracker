//! The built site, from the fixture snapshots: the rendered overview and programs pages (as golden
//! files), determinism, internal links, and template strictness.

use pqready_tracker_builder::aggregate;
use pqready_tracker_builder::site::{self, Config};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn manifest() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn config() -> Config {
    Config {
        templates: manifest().join("templates"),
        static_dir: manifest().join("static"),
        pqready_repo: Some("https://github.com/OWNER/pqready".into()),
        tracker_repo: Some("https://github.com/OWNER/pqready-tracker/".into()),
    }
}

/// A fresh directory under the system temp directory, unique per test.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tracker-build-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build(name: &str) -> PathBuf {
    let out = scratch(name);
    site::build(&manifest().join("tests/fixtures/data"), &out, &config()).unwrap();
    out
}

#[test]
fn overview_page() {
    let out = build("golden");
    insta::assert_snapshot!("index", fs::read_to_string(out.join("index.html")).unwrap());
}

#[test]
fn authorities_page() {
    let out = build("authorities");
    let html = fs::read_to_string(out.join("authorities.html")).unwrap();
    insta::assert_snapshot!("authorities", html);

    // Each authority links to its own programs on the programs page.
    let snapshots = site::load_snapshots(&manifest().join("tests/fixtures/data")).unwrap();
    let authorities = aggregate::authority_summaries(snapshots.last().unwrap());
    assert_eq!(html.matches("<tr data-kind=").count(), authorities.len());
    for a in &authorities {
        assert!(
            html.contains(&format!(r#"href="programs.html?q={}""#, a.address)),
            "{} has no link to its programs",
            a.address
        );
        assert!(
            unescape(&html).contains(&format!(r#"href="{}{}""#, site::EXPLORER, a.address)),
            "{} has no explorer link",
            a.address
        );
    }
}

#[test]
fn builds_are_identical() {
    let (a, b) = (build("det-a"), build("det-b"));
    let files = |d: &Path| -> Vec<(PathBuf, Vec<u8>)> {
        let mut v: Vec<_> = walk(d)
            .into_iter()
            .map(|p| {
                (
                    p.strip_prefix(d).unwrap().to_path_buf(),
                    fs::read(&p).unwrap(),
                )
            })
            .collect();
        v.sort();
        v
    };
    assert_eq!(files(&a), files(&b));
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// Every href and src in every page that points inside the site resolves to a file.
#[test]
fn internal_links_resolve() {
    let out = build("links");
    let mut checked = 0;
    for page in walk(&out)
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "html"))
    {
        let html = fs::read_to_string(&page).unwrap();
        for attr in ["href=\"", "src=\""] {
            for (i, _) in html.match_indices(attr) {
                let rest = &html[i + attr.len()..];
                // Attribute values are HTML-escaped (minijinja writes / as &#x2f;).
                let target = unescape(&rest[..rest.find('"').unwrap()]);
                let target = target.as_str();
                if target.starts_with("http://")
                    || target.starts_with("https://")
                    || target.starts_with('#')
                    || target.starts_with("mailto:")
                {
                    continue;
                }
                let path = page
                    .parent()
                    .unwrap()
                    .join(target.split(['#', '?']).next().unwrap());
                let path = if path.is_dir() {
                    path.join("index.html")
                } else {
                    path
                };
                assert!(
                    path.is_file(),
                    "{}: link to {target} has no file",
                    page.display()
                );
                checked += 1;
            }
        }
    }
    assert!(
        checked >= 8,
        "expected the stylesheet, nav and downloads to be checked, got {checked}"
    );
}

fn unescape(s: &str) -> String {
    s.replace("&#x2f;", "/")
        .replace("&#x27;", "'")
        .replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// A template that uses a value the context lacks fails, instead of printing nothing.
#[test]
fn missing_values_are_errors() {
    let dir = scratch("strict");
    fs::write(dir.join("t.html"), "{{ headline.confimed }}").unwrap();
    let env = site::environment(&dir);
    let err = env
        .get_template("t.html")
        .unwrap()
        .render(minijinja::context!(headline => minijinja::context!(confirmed => 1)));
    assert!(err.is_err());
}

/// A snapshot without profile.csv still builds; authorities are then unknown.
#[test]
fn snapshot_without_profile() {
    let data = scratch("noprofile-data");
    let src = manifest().join("tests/fixtures/data/2026-12-01");
    fs::create_dir_all(data.join("2026-12-01")).unwrap();
    for f in [
        "snapshot.json",
        "scan_summary.csv",
        "vulnerable.csv",
        "pq.csv",
    ] {
        fs::copy(src.join(f), data.join("2026-12-01").join(f)).unwrap();
    }
    let out = scratch("noprofile-out");
    site::build(&data, &out, &config()).unwrap();
    let snaps = site::load_snapshots(&data).unwrap();
    assert!(!snaps[0].has_profile);
    let split = pqready_tracker_builder::aggregate::authority_split(&snaps[0]);
    assert_eq!(
        (split.key, split.pda, split.immutable, split.unknown),
        (0, 0, 1, 4)
    );
    assert!(
        !out.join("data/2026-12-01/profile.csv").exists(),
        "only files that exist are offered"
    );
}

/// Columns copied in from hand-made inputs (labels, reviews, activity) are not
/// pqready output: they are neither shown nor published.
#[test]
fn hand_made_columns_are_not_published() {
    let out = build("handmade");
    let page = fs::read_to_string(out.join("index.html")).unwrap();
    for text in ["Hand-made label", "looks real", "1200"] {
        assert!(!page.contains(text), "page shows {text:?}");
    }
    for file in ["profile.csv", "authorities.csv"] {
        let published = fs::read_to_string(out.join("data/2026-12-01").join(file)).unwrap();
        let header = published.lines().next().unwrap();
        assert!(
            header
                .split(',')
                .all(|c| !pqready_tracker_builder::snapshot::is_hand_made(c)),
            "{file} publishes a hand-made column: {header}"
        );
        assert!(
            !published.contains("Hand-made label") && !published.contains("looks real"),
            "{file}"
        );
    }
    let profile = fs::read_to_string(out.join("data/2026-12-01/profile.csv")).unwrap();
    assert!(
        profile
            .lines()
            .next()
            .unwrap()
            .ends_with("authority_flagged_programs"),
        "pqready's own columns are kept"
    );
    // Files without such columns are published byte for byte.
    let src = manifest().join("tests/fixtures/data/2026-12-01/vulnerable.csv");
    assert_eq!(
        fs::read(out.join("data/2026-12-01/vulnerable.csv")).unwrap(),
        fs::read(src).unwrap()
    );
}

#[test]
fn hand_made_column_names() {
    use pqready_tracker_builder::snapshot::is_hand_made;
    for c in [
        "label",
        "label_matched_by",
        "label_team",
        "review_verdict",
        "activity_calls",
    ] {
        assert!(is_hand_made(c), "{c}");
    }
    for c in [
        "name",
        "name_source",
        "upgrade_authority_kind",
        "labels_x",
        "reviewed",
    ] {
        assert!(!is_hand_made(c), "{c}");
    }
}

#[test]
fn thousands_separators() {
    assert_eq!(site::thousands(0), "0");
    assert_eq!(site::thousands(999), "999");
    assert_eq!(site::thousands(25080), "25,080");
    assert_eq!(site::thousands(433000000), "433,000,000");
}

fn hrefs(html: &str) -> BTreeSet<String> {
    html.match_indices("href=\"")
        .map(|(i, m)| {
            let rest = &html[i + m.len()..];
            unescape(&rest[..rest.find('"').unwrap()])
        })
        .collect()
}

#[test]
fn repository_links() {
    let repo = "https://github.com/OWNER/pqready-tracker";
    let links = hrefs(&fs::read_to_string(build("repo").join("index.html")).unwrap());
    for target in [
        repo.to_string(),
        format!("{repo}/blob/HEAD/LICENSE-APACHE"),
        format!("{repo}/blob/HEAD/LICENSE-CC"),
        format!("{repo}/tree/HEAD/data/2026-12-01"),
    ] {
        assert!(links.contains(&target), "no link to {target}");
    }

    // Built without the repository: nothing links into it.
    let out = scratch("no-repo");
    let config = Config {
        tracker_repo: None,
        ..config()
    };
    site::build(&manifest().join("tests/fixtures/data"), &out, &config).unwrap();
    let links_without = hrefs(&fs::read_to_string(out.join("index.html")).unwrap());
    assert!(links_without.iter().all(|l| !l.starts_with(repo)));
}

#[test]
fn programs_page() {
    let out = build("programs");
    let html = fs::read_to_string(out.join("programs.html")).unwrap();
    insta::assert_snapshot!("programs", html);

    // One row per program the summaries list, not just the overview's first few.
    let snapshots = site::load_snapshots(&manifest().join("tests/fixtures/data")).unwrap();
    let programs = aggregate::program_summaries(snapshots.last().unwrap());
    assert_eq!(html.matches("<tr data-authority=").count(), programs.len());
    for p in &programs {
        assert!(
            unescape(&html).contains(&format!(r#"href="programs/{}.html""#, p.id)),
            "{} missing, or not linked to its page",
            p.id
        );
    }
}

/// Every program scanned, and every one invoked but not scanned, has a page named by its ID,
/// linked to the explorer; search's index lists them all.
#[test]
fn program_pages() {
    let out = build("program-pages");
    let snapshots = site::load_snapshots(&manifest().join("tests/fixtures/data")).unwrap();
    let details = aggregate::program_details(&snapshots);
    for d in &details {
        let html = fs::read_to_string(out.join(format!("programs/{}.html", d.id))).unwrap();
        let html = unescape(&html);
        assert!(
            html.contains(&format!(r#"href="{}{}""#, site::EXPLORER, d.id)),
            "{}",
            d.id
        );
        let title = &html[html.find("<title>").unwrap()..html.find("</title>").unwrap()];
        assert!(title.contains(&d.id), "{}: the title names its ID", d.id);
    }
    let p02 = unescape(&fs::read_to_string(out.join("programs/P02.html")).unwrap());
    for text in [
        "Bravo",
        "PDA signs",
        "Signers passed on",
        r#"href="../programs/P01.html""#,
        r#"href="../programs/P04.html""#,
    ] {
        assert!(p02.contains(text), "P02's page lacks {text}");
    }
    let system =
        fs::read_to_string(out.join("programs/11111111111111111111111111111111.html")).unwrap();
    assert!(system.contains("not scanned in this snapshot") && system.contains("P04.html"));

    let script = fs::read_to_string(out.join("search-index.js")).unwrap();
    let json = script
        .strip_prefix("pqreadySearchIndex(")
        .and_then(|s| s.strip_suffix(");\n"))
        .unwrap();
    let index: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(index.as_array().unwrap().len(), details.len());
    assert!(out.join("search.html").is_file());
}

/// Each authority's count of all its programs opens search for it.
#[test]
fn authorities_link_to_search() {
    let out = build("authorities-search");
    let html = unescape(&fs::read_to_string(out.join("authorities.html")).unwrap());
    assert!(html.contains(r#"href="search.html?q=Auth02""#));
}
