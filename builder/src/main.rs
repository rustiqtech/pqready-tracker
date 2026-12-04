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
    /// Render the site from data/<date>/ snapshots into an output directory.
    Build {
        /// Directory holding one subdirectory per snapshot.
        #[arg(long, default_value = "data")]
        data: PathBuf,
        #[arg(long, default_value = "public")]
        out: PathBuf,
        #[arg(long, default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/templates"))]
        templates: PathBuf,
        #[arg(long = "static", default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/static"))]
        static_dir: PathBuf,
        /// Base URL of the pqready repository, to link each snapshot's commit.
        #[arg(long)]
        pqready_repo: Option<String>,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Build {
            data,
            out,
            templates,
            static_dir,
            pqready_repo,
        } => {
            let report = site::build(
                &data,
                &out,
                &site::Config {
                    templates,
                    static_dir,
                    pqready_repo,
                },
            )?;
            eprintln!("wrote {} files to {}", report.files.len(), out.display());
            Ok(())
        }
    }
}
