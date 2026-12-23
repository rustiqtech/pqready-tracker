//! Writing the site: one site per cluster under `<cluster>/`, each with its page contexts
//! rendered with minijinja, its static files and its latest snapshot's CSVs for download; and a
//! top page leading to the first cluster.

use crate::aggregate::{
    self, AuthoritySplit, Headline, PqSchemeCount, ProgramDetail, ProgramSummary, TrendPoint,
};
use crate::chart::{self, TrendChart};
use crate::model::Snapshot;
use crate::snapshot::{self, Meta};
use anyhow::{Context, Result, bail};
use minijinja::{Environment, UndefinedBehavior, path_loader};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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

/// The file under the data directory that lists the clusters.
pub const CLUSTERS_FILE: &str = "clusters.json";

/// Where a cluster's explorer URL takes the address.
const ADDRESS: &str = "{address}";

/// One cluster the tracker follows, as the clusters file lists it.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cluster {
    /// The directory of its snapshots under the data directory, and of its pages in the site.
    pub id: String,
    /// What the site calls it.
    pub name: String,
    /// An explorer page for an address on this cluster, with `{address}` where the address goes.
    pub explorer: String,
}

impl Cluster {
    /// The explorer page for `address` on this cluster.
    pub fn explorer_href(&self, address: &str) -> String {
        self.explorer.replace(ADDRESS, address)
    }
}

/// Read the clusters file under `data`: the clusters in the order the switch shows them, the
/// first being where the top page leads. Each needs a directory of its own under `data`, and
/// every directory there must be listed, so no cluster's snapshots go unpublished unnoticed.
pub fn load_clusters(data: &Path) -> Result<Vec<Cluster>> {
    let path = data.join(CLUSTERS_FILE);
    let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let clusters: Vec<Cluster> =
        serde_json::from_slice(&bytes).with_context(|| format!("reading {}", path.display()))?;
    if clusters.is_empty() {
        bail!("{} lists no clusters", path.display());
    }
    let mut ids = BTreeSet::new();
    for cluster in &clusters {
        let id = cluster.id.as_str();
        if id.is_empty()
            || !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            bail!(
                "{}: cluster id {id:?} is not lowercase letters, digits and hyphens",
                path.display()
            );
        }
        if !ids.insert(id) {
            bail!("{}: cluster {id} is listed twice", path.display());
        }
        if cluster.explorer.matches(ADDRESS).count() != 1 {
            bail!(
                "{}: the explorer of {id} must hold {ADDRESS} once",
                path.display()
            );
        }
        if !data.join(id).is_dir() {
            bail!(
                "{} lists {id}, but there is no {}",
                path.display(),
                data.join(id).display()
            );
        }
    }
    for entry in fs::read_dir(data).with_context(|| format!("reading {}", data.display()))? {
        let dir = entry?.path();
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        if dir.is_dir() && !ids.contains(name) {
            bail!(
                "{} is not a cluster {} lists",
                dir.display(),
                path.display()
            );
        }
    }
    Ok(clusters)
}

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
    env
}

/// The environment for one cluster's pages: [`environment`], with the filter `explorer` that
/// turns an address into its page on the cluster's explorer.
fn cluster_environment(dir: &Path, cluster: &Cluster) -> Environment<'static> {
    let mut env = environment(dir);
    let cluster = cluster.clone();
    env.add_filter("explorer", move |address: &str| {
        cluster.explorer_href(address)
    });
    env
}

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

/// One cluster in the switch: the same page on that cluster.
#[derive(Debug, Serialize)]
struct ClusterLink<'a> {
    name: &'a str,
    href: String,
    current: bool,
}

/// Which page a page is, to find its counterpart on each cluster.
#[derive(Clone, Copy)]
enum Place<'a> {
    /// A page every cluster has, by its path from the cluster's top.
    Page(&'static str),
    /// A program's page, which a cluster has only if it has the program.
    Program(&'a str),
}

/// What base.html shows around every page: the navigation, the cluster switch and the footer.
#[derive(Debug, Serialize)]
struct BasePage<'a> {
    /// The way from the page up to its cluster's top: "" or "../".
    root: &'static str,
    nav: Vec<NavItem>,
    cluster: &'a Cluster,
    clusters: Vec<ClusterLink<'a>>,
    meta: &'a Meta,
    commit_href: Option<String>,
    tracker: Option<Repo>,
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
struct IndexPage<'a> {
    #[serde(flatten)]
    base: BasePage<'a>,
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
    /// The latest snapshot's folder of the cluster.
    data_href: String,
}

impl Repo {
    fn new(url: &str, cluster: &str, date: &str) -> Repo {
        let href = url.trim_end_matches('/').to_string();
        let mut segments = href.rsplit('/');
        let repo = segments.next().unwrap_or_default();
        let owner = segments.next().unwrap_or_default();
        Repo {
            // HEAD: the default branch, whatever it is called.
            data_href: format!("{href}/tree/HEAD/data/{cluster}/{date}"),
            name: format!("{owner}/{repo}"),
            href,
        }
    }
}

#[derive(Debug, Serialize)]
struct ProgramsPage<'a> {
    #[serde(flatten)]
    base: BasePage<'a>,
    programs: Vec<ProgramSummary>,
    calls: bool,
    /// How many programs the snapshot scanned, all of which search finds.
    scanned: usize,
}

/// One program's page, under `programs/`.
#[derive(Debug, Serialize)]
struct ProgramPage<'a> {
    #[serde(flatten)]
    base: BasePage<'a>,
    program: &'a ProgramDetail,
}

#[derive(Debug, Serialize)]
struct SearchPage<'a> {
    #[serde(flatten)]
    base: BasePage<'a>,
    scanned: usize,
}

#[derive(Debug, Serialize)]
struct AuthoritiesPage<'a> {
    #[serde(flatten)]
    base: BasePage<'a>,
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

/// One cluster's snapshots, and the programs that have pages.
struct ClusterSite {
    cluster: Cluster,
    snapshots: Vec<Snapshot>,
    details: Vec<ProgramDetail>,
    /// The IDs of `details`, for the switch to tell which programs the cluster has.
    ids: BTreeSet<String>,
}

impl ClusterSite {
    fn latest(&self) -> &Snapshot {
        self.snapshots
            .last()
            .expect("load_snapshots returns at least one")
    }
}

/// The switch on a page of `current` that is at `place`, `root` below its cluster's top: each
/// cluster's counterpart of the page, or for a program a cluster lacks, its search for the ID.
fn cluster_links<'a>(
    sites: &'a [ClusterSite],
    current: &Cluster,
    root: &str,
    place: Place,
) -> Vec<ClusterLink<'a>> {
    sites
        .iter()
        .map(|site| {
            let page = match place {
                Place::Page(page) => page.to_string(),
                Place::Program(id) if site.ids.contains(id) => format!("programs/{id}.html"),
                Place::Program(id) => format!("search.html?q={id}"),
            };
            ClusterLink {
                name: &site.cluster.name,
                href: format!("{root}../{}/{page}", site.cluster.id),
                current: site.cluster.id == current.id,
            }
        })
        .collect()
}

/// The top page: it leads to the first cluster, and links every cluster.
#[derive(Debug, Serialize)]
struct TopPage<'a> {
    clusters: Vec<&'a Cluster>,
}

/// Build the site from the clusters and snapshots under `data` into `out`: each cluster's pages
/// under `<cluster>/`, and the top page. Files are overwritten one by one; `out` is not cleared
/// first.
pub fn build(data: &Path, out: &Path, config: &Config) -> Result<Report> {
    let sites = load_clusters(data)?
        .into_iter()
        .map(|cluster| {
            let snapshots = load_snapshots(&data.join(&cluster.id))?;
            let details = aggregate::program_details(&snapshots);
            let ids = details.iter().map(|d| d.id.clone()).collect();
            Ok(ClusterSite {
                cluster,
                snapshots,
                details,
                ids,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let mut report = Report::default();
    for site in &sites {
        build_cluster(site, &sites, out, config, &mut report)?;
    }
    let page = TopPage {
        clusters: sites.iter().map(|s| &s.cluster).collect(),
    };
    let html = environment(&config.templates)
        .get_template("top.html")?
        .render(minijinja::value::Serde(&page))
        .context("rendering the top page")?;
    report.write(out, "index.html", html.as_bytes())?;
    Ok(report)
}

/// Build one cluster's pages under `out/<cluster>/`.
fn build_cluster(
    site: &ClusterSite,
    sites: &[ClusterSite],
    out: &Path,
    config: &Config,
    report: &mut Report,
) -> Result<()> {
    let cluster = &site.cluster;
    let snapshots = &site.snapshots;
    let latest = site.latest();
    let env = cluster_environment(&config.templates, cluster);
    let mut write =
        |rel: &str, contents: &[u8]| report.write(out, &format!("{}/{rel}", cluster.id), contents);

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
            write(&rel, &bytes)?;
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
    let trend_points = aggregate::trend(snapshots);
    let all_programs = aggregate::program_summaries(latest);
    let commit_href = config.pqready_repo.as_ref().map(|r| {
        format!(
            "{}/tree/{}",
            r.trim_end_matches('/'),
            latest.meta.pqready_commit
        )
    });
    // What every page shows around its content: `root` leads to the cluster's top, `current`
    // names the page in the navigation.
    let base = |root: &'static str, current: &str, place: Place| BasePage {
        root,
        nav: nav(root, current),
        cluster,
        clusters: cluster_links(sites, cluster, root, place),
        meta: &latest.meta,
        commit_href: commit_href.clone(),
        tracker: config
            .tracker_repo
            .as_deref()
            .map(|r| Repo::new(r, &cluster.id, &latest.meta.date)),
    };

    let page = ProgramsPage {
        base: base("", "Programs", Place::Page("programs.html")),
        programs: all_programs.clone(),
        calls: latest.calls.is_some(),
        scanned: latest.programs.len(),
    };
    let html = env
        .get_template("programs.html")?
        .render(minijinja::value::Serde(&page))
        .context("rendering programs.html")?;
    write("programs.html", html.as_bytes())?;

    let authorities = aggregate::authority_summaries(latest);
    let page = AuthoritiesPage {
        base: base("", "Authorities", Place::Page("authorities.html")),
        counts: aggregate::authority_counts(&authorities),
        authorities,
    };
    let html = env
        .get_template("authorities.html")?
        .render(minijinja::value::Serde(&page))
        .context("rendering authorities.html")?;
    write("authorities.html", html.as_bytes())?;

    let page = IndexPage {
        base: base("", "Overview", Place::Page("index.html")),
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
    write("index.html", html.as_bytes())?;

    // A page for every program scanned, and for every one invoked but not scanned, named by
    // its ID: names need not be unique.
    let template = env.get_template("program.html")?;
    for program in &site.details {
        let page = ProgramPage {
            base: base("../", "Programs", Place::Program(&program.id)),
            program,
        };
        let html = template
            .render(minijinja::value::Serde(&page))
            .with_context(|| format!("rendering the page of {}", program.id))?;
        write(&format!("programs/{}.html", program.id), html.as_bytes())?;
    }

    // The index as a script, which loads from a site opened from disk too (static/search.js).
    let index = serde_json::to_string(&aggregate::search_index(&site.details))?;
    let script = format!("pqreadySearchIndex({index});\n");
    write("search-index.js", script.as_bytes())?;
    let page = SearchPage {
        base: base("", "", Place::Page("search.html")),
        scanned: latest.programs.len(),
    };
    let html = env
        .get_template("search.html")?
        .render(minijinja::value::Serde(&page))
        .context("rendering search.html")?;
    write("search.html", html.as_bytes())?;

    // Static files: a flat directory, copied as is, so each cluster's site stands on its own.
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
        write(&format!("static/{name}"), &fs::read(&src)?)?;
    }

    Ok(())
}
