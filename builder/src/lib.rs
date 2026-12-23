//! Builds the tracker's static site from pqready snapshots.
//!
//! `data/clusters.json` lists the clusters, and `data/<cluster>/<date>/` holds
//! one snapshot: `snapshot.json` and the CSVs pqready writes. The build reads
//! every snapshot, joins each by program ([`model`]), computes what the pages
//! show ([`aggregate`], [`chart`]) and renders a site per cluster with
//! minijinja templates ([`site`]).

pub mod aggregate;
pub mod chart;
pub mod model;
pub mod site;
pub mod snapshot;
