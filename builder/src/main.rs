use anyhow::Result;
use clap::{Parser, Subcommand};
use pqready_tracker_builder::site;
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Build the PQ readiness tracker's static site from pqready snapshots")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Render the site from the data/<cluster>/<date>/ snapshots into an output directory.
    Build {
        /// Directory holding clusters.json and one subdirectory of snapshots per cluster.
        #[arg(long, default_value = "data")]
        data: PathBuf,
        #[arg(long, default_value = "public")]
        out: PathBuf,
        #[arg(long, default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/templates"))]
        templates: PathBuf,
        #[arg(long = "static", default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/static"))]
        static_dir: PathBuf,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Build {
            data,
            out,
            templates,
            static_dir,
        } => {
            let report = site::build(
                &data,
                &out,
                &site::Config {
                    templates,
                    static_dir,
                    pqready_repo: Some(pqready_schema::REPOSITORY.to_string())
                        .filter(|r| !r.is_empty()),
                    tracker_repo: Some(env!("CARGO_PKG_REPOSITORY").to_string())
                        .filter(|r| !r.is_empty()),
                },
            )?;
            eprintln!("wrote {} files to {}", report.files.len(), out.display());
            Ok(())
        }
    }
}
