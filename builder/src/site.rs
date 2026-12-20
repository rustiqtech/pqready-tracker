//! Writing the site: page contexts, rendering with minijinja, static files and
//! the latest snapshot's CSVs for download.

use crate::aggregate::{
    self, AuthoritySplit, Headline, PqSchemeCount, ProgramDetail, ProgramSummary, TrendPoint,
};
use crate::chart::{self, TrendChart};
use crate::model::Snapshot;
use crate::snapshot::{self, Meta};
use anyhow::{Context, Result, bail};
use minijinja::{Environment, UndefinedBehavior, path_loader};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

/// Where the builder finds its templates and static files, and optional links.
#[derive(Debug, Clone)]
pub struct Config {
    pub templates: PathBuf,
    pub static_dir: PathBuf,
    /// Base URL of the pqready repository, to link the commit of each snapshot.
    pub pqready_repo: Option<String>,
    /// Base URL of this tracker's repository, to link its source, licences and each snapshot's
    /// data folder.
    pub tracker_repo: Option<String>,
}

/// How many programs the overview's table shows.
pub const OVERVIEW_PROGRAMS: usize = 25;

/// Read every snapshot under `data`, oldest first.
pub fn load_snapshots(data: &Path) -> Result<Vec<Snapshot>> {
    let mut out = Vec::new();
    for dir in snapshot::find_snapshots(data)? {
        out.push(Snapshot::from_raw(snapshot::read_snapshot(&dir)?)?);
    }
    if out.is_empty() {
        bail!(
            "no snapshot directories (with a snapshot.json) under {}",
            data.display()
        );
    }
    out.sort_by(|a, b| a.meta.date.cmp(&b.meta.date));
    Ok(out)
}

/// The template environment: templates read from `dir`, and a missing value
/// in a template is an error rather than empty text.
pub fn environment(dir: &Path) -> Environment<'static> {
    let mut env = Environment::new();
    env.set_loader(path_loader(dir));
    env.set_undefined_behavior(UndefinedBehavior::Strict);
    env.add_filter("thousands", thousands);
    env.add_global("explorer", EXPLORER);
    env
}

/// Where program and authority addresses link: an explorer page for the address.
pub const EXPLORER: &str = "https://solscan.io/account/";

/// 25080 → "25,080".
pub fn thousands(v: u64) -> String {
    let digits = v.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[derive(Debug, Serialize)]
struct NavItem {
    label: &'static str,
    /// None for pages not built yet: shown, but not linked.
    href: Option<String>,
    current: bool,
}

fn nav(root: &str, current: &str) -> Vec<NavItem> {
    let item = |label, href: Option<&str>| NavItem {
        label,
        href: href.map(|h| format!("{root}{h}")),
        current: label == current,
    };
    vec![
        item("Overview", Some("index.html")),
        item("Programs", Some("programs.html")),
        item("Authorities", Some("authorities.html")),
    ]
}

#[derive(Debug, Serialize)]
struct Download {
    name: &'static str,
    href: String,
}

#[derive(Debug, Serialize)]
struct PrimitiveBar {
    label: &'static str,
    confirmed: usize,
    review: usize,
    confirmed_width: f64,
    review_width: f64,
}

#[derive(Debug, Serialize)]
struct IndexPage {
    root: &'static str,
    nav: Vec<NavItem>,
    meta: Meta,
    commit_href: Option<String>,
    tracker: Option<Repo>,
    headline: Headline,
    primitives: Vec<PrimitiveBar>,
    pq: Vec<PqSchemeCount>,
    authority: AuthoritySplit,
    trend: Option<TrendChart>,
    trend_points: Vec<TrendPoint>,
    programs: Vec<ProgramSummary>,
    programs_total: usize,
    /// The snapshot has calls.csv.
    calls: bool,
    downloads: Vec<Download>,
}

/// This tracker's repository, as the page links it.
#[derive(Debug, Serialize)]
struct Repo {
    href: String,
    /// `owner/name`, from the URL's last two path segments.
    name: String,
    /// The latest snapshot's folder.
    data_href: String,
}

impl Repo {
    fn new(url: &str, date: &str) -> Repo {
        let href = url.trim_end_matches('/').to_string();
        let mut segments = href.rsplit('/');
        let repo = segments.next().unwrap_or_default();
        let owner = segments.next().unwrap_or_default();
        Repo {
            // HEAD: the default branch, whatever it is called.
            data_href: format!("{href}/tree/HEAD/data/{date}"),
            name: format!("{owner}/{repo}"),
            href,
        }
    }
}

#[derive(Debug, Serialize)]
struct ProgramsPage {
    root: &'static str,
    nav: Vec<NavItem>,
    meta: Meta,
    commit_href: Option<String>,
    tracker: Option<Repo>,
    programs: Vec<ProgramSummary>,
    calls: bool,
    /// How many programs the snapshot scanned, all of which search finds.
    scanned: usize,
}

/// One program's page, under `programs/`.
#[derive(Debug, Serialize)]
struct ProgramPage<'a> {
    root: &'static str,
    nav: Vec<NavItem>,
    meta: Meta,
    commit_href: Option<String>,
    tracker: Option<Repo>,
    program: &'a ProgramDetail,
}

#[derive(Debug, Serialize)]
struct SearchPage {
    root: &'static str,
    nav: Vec<NavItem>,
    meta: Meta,
    commit_href: Option<String>,
    tracker: Option<Repo>,
    scanned: usize,
}

#[derive(Debug, Serialize)]
struct AuthoritiesPage {
    root: &'static str,
    nav: Vec<NavItem>,
    meta: Meta,
    commit_href: Option<String>,
    tracker: Option<Repo>,
    counts: aggregate::AuthorityCounts,
    authorities: Vec<aggregate::AuthoritySummary>,
}

/// What a build wrote, relative to the output directory.
#[derive(Debug, Default)]
pub struct Report {
    pub files: Vec<PathBuf>,
}

impl Report {
    fn write(&mut self, out: &Path, rel: &str, contents: &[u8]) -> Result<()> {
        let path = out.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, contents).with_context(|| format!("writing {}", path.display()))?;
        self.files.push(PathBuf::from(rel));
        Ok(())
    }
}

/// A CSV file as it may be published: unchanged, unless it has columns copied
/// in from hand-made inputs, which are removed.
pub fn publishable_csv(path: &Path) -> Result<Vec<u8>> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let mut reader = csv::Reader::from_reader(bytes.as_slice());
    let headers = reader.headers()?.clone();
    let keep: Vec<usize> = (0..headers.len())
        .filter(|&i| !snapshot::is_hand_made(&headers[i]))
        .collect();
    if keep.len() == headers.len() {
        return Ok(bytes);
    }
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record(keep.iter().map(|&i| &headers[i]))?;
    for record in reader.records() {
        let record = record.with_context(|| format!("reading {}", path.display()))?;
        writer.write_record(keep.iter().map(|&i| &record[i]))?;
    }
    Ok(writer.into_inner()?)
}

/// Build the site from the snapshots under `data` into `out`. Files are
/// overwritten one by one; `out` is not cleared first.
pub fn build(data: &Path, out: &Path, config: &Config) -> Result<Report> {
    let snapshots = load_snapshots(data)?;
    let latest = snapshots
        .last()
        .expect("load_snapshots returns at least one");
    let env = environment(&config.templates);
    let mut report = Report::default();

    // The latest snapshot's files, for download, without hand-made columns.
    let mut downloads = Vec::new();
    for name in std::iter::once("snapshot.json").chain(snapshot::SNAPSHOT_FILES) {
        let src = latest.dir.join(name);
        if src.is_file() {
            let rel = format!("data/{}/{name}", latest.meta.date);
            let bytes = if name.ends_with(".csv") {
                publishable_csv(&src)?
            } else {
                fs::read(&src)?
            };
            report.write(out, &rel, &bytes)?;
            downloads.push(Download { name, href: rel });
        }
    }

    let headline = aggregate::headline(latest);
    let counts = aggregate::by_primitive(latest);
    let max = counts
        .iter()
        .map(|c| c.confirmed + c.review)
        .max()
        .unwrap_or(0);
    let primitives = counts
        .into_iter()
        .map(|c| PrimitiveBar {
            label: c.label,
            confirmed: c.confirmed,
            review: c.review,
            confirmed_width: chart::percent(c.confirmed, max),
            review_width: chart::percent(c.review, max),
        })
        .collect();
    let trend_points = aggregate::trend(&snapshots);
    let all_programs = aggregate::program_summaries(latest);
    let commit_href = config.pqready_repo.as_ref().map(|r| {
        format!(
            "{}/tree/{}",
            r.trim_end_matches('/'),
            latest.meta.pqready_commit
        )
    });
    let tracker = || {
        config
            .tracker_repo
            .as_deref()
            .map(|r| Repo::new(r, &latest.meta.date))
    };

    let page = ProgramsPage {
        root: "",
        nav: nav("", "Programs"),
        meta: latest.meta.clone(),
        commit_href: commit_href.clone(),
        tracker: tracker(),
        programs: all_programs.clone(),
        calls: latest.calls.is_some(),
        scanned: latest.programs.len(),
    };
    let html = env
        .get_template("programs.html")?
        .render(minijinja::value::Serde(&page))
        .context("rendering programs.html")?;
    report.write(out, "programs.html", html.as_bytes())?;

    let authorities = aggregate::authority_summaries(latest);
    let page = AuthoritiesPage {
        root: "",
        nav: nav("", "Authorities"),
        meta: latest.meta.clone(),
        commit_href: commit_href.clone(),
        tracker: tracker(),
        counts: aggregate::authority_counts(&authorities),
        authorities,
    };
    let html = env
        .get_template("authorities.html")?
        .render(minijinja::value::Serde(&page))
        .context("rendering authorities.html")?;
    report.write(out, "authorities.html", html.as_bytes())?;

    let page = IndexPage {
        root: "",
        nav: nav("", "Overview"),
        commit_href: commit_href.clone(),
        tracker: tracker(),
        meta: latest.meta.clone(),
        headline,
        primitives,
        pq: aggregate::pq_schemes(latest),
        authority: aggregate::authority_split(latest),
        trend: chart::trend_chart(&trend_points),
        trend_points,
        programs_total: all_programs.len(),
        programs: all_programs.into_iter().take(OVERVIEW_PROGRAMS).collect(),
        calls: latest.calls.is_some(),
        downloads,
    };
    let html = env
        .get_template("index.html")?
        .render(minijinja::value::Serde(&page))
        .context("rendering index.html")?;
    report.write(out, "index.html", html.as_bytes())?;

    // A page for every program scanned, and for every one invoked but not scanned, named by
    // its ID: names need not be unique.
    let details = aggregate::program_details(&snapshots);
    let template = env.get_template("program.html")?;
    for program in &details {
        let page = ProgramPage {
            root: "../",
            nav: nav("../", "Programs"),
            meta: latest.meta.clone(),
            commit_href: commit_href.clone(),
            tracker: tracker(),
            program,
        };
        let html = template
            .render(minijinja::value::Serde(&page))
            .with_context(|| format!("rendering the page of {}", program.id))?;
        report.write(
            out,
            &format!("programs/{}.html", program.id),
            html.as_bytes(),
        )?;
    }

    // The index as a script, which loads from a site opened from disk too (static/search.js).
    let index = serde_json::to_string(&aggregate::search_index(&details))?;
    let script = format!("pqreadySearchIndex({index});\n");
    report.write(out, "search-index.js", script.as_bytes())?;
    let page = SearchPage {
        root: "",
        nav: nav("", ""),
        meta: latest.meta.clone(),
        commit_href: commit_href.clone(),
        tracker: tracker(),
        scanned: latest.programs.len(),
    };
    let html = env
        .get_template("search.html")?
        .render(minijinja::value::Serde(&page))
        .context("rendering search.html")?;
    report.write(out, "search.html", html.as_bytes())?;

    // Static files: a flat directory, copied as is.
    let mut statics: Vec<PathBuf> = fs::read_dir(&config.static_dir)
        .with_context(|| format!("reading {}", config.static_dir.display()))?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<_, _>>()?;
    statics.sort();
    for src in statics.into_iter().filter(|p| p.is_file()) {
        let name = src
            .file_name()
            .and_then(|n| n.to_str())
            .context("static file name")?
            .to_string();
        report.write(out, &format!("static/{name}"), &fs::read(&src)?)?;
    }

    Ok(report)
}
