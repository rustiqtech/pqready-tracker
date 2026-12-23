# Solana PQ Readiness Tracker

[![publish](https://github.com/rustiqtech/pqready-tracker/actions/workflows/publish.yml/badge.svg)](https://github.com/rustiqtech/pqready-tracker/actions/workflows/publish.yml)

Snapshots of [pqready](https://github.com/rustiqtech/pqready) scans and the static site built from them.

## Layout

- `data/clusters.json`: the clusters the tracker follows, in the order the site's cluster switch
  shows them; the site's top page leads to the first. Each names the directory of its snapshots
  (`id`, also its path in the site), what the site calls it, and its explorer's page for an
  address, with `{address}` where the address goes:
  ```json
  [{"id": "mainnet", "name": "Mainnet", "explorer": "https://solscan.io/account/{address}"},
   {"id": "edgenet", "name": "Edgenet",
    "explorer": "https://explorer.solana.com/address/{address}?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com"}]
  ```
  Every directory under `data/` must be listed, and every cluster listed needs a snapshot.
- `data/<cluster>/<date>/`: one snapshot per directory, as pqready writes it, plus `snapshot.json`:
  ```json
  {"date": "2026-12-01", "slot": 433000000, "pqready_commit": "<full commit hash>",
   "schema_version": 1}
  ```
  Files: `scan_summary.csv`, `vulnerable.csv`, `pq.csv`, and optionally `calls.csv`, `profile.csv` and
  `authorities.csv`.
  Commit the files in the row order pqready writes them. The row orders of `scan_summary.csv` and
  `calls.csv` must agree: `calls.csv` names programs by their row in `scan_summary.csv`, so neither is
  re-sorted on its own. The build refuses a `calls.csv` row that names a row `scan_summary.csv` lacks.
  Only pqready's own output is shown or published. Columns that `pqready profile` copies in from
  hand-made inputs (`--labels`, `--reviews`, `--activity`: `label`, `label_*`, `review_*`,
  `activity_*`) are dropped from the site and from the published copies of the files.
- `builder/`: the site builder (Rust, minijinja templates). Reads every snapshot and writes a site per
  cluster under `<cluster>/`, each standing on its own: the overview, programs and authorities pages; a page per program under `programs/<program ID>.html`,
  for every program the latest snapshot scanned and every one its programs invoke that was not
  scanned; and a search page over all of them, from `search-index.js`. Every page's cluster switch
  links the same page on each cluster, or for a program a cluster lacks, that cluster's search for
  its ID.
- `.github/workflows/publish.yml`: tests the builder, builds the site, deploys to GitHub Pages.

## Building locally

```sh
cargo run --manifest-path builder/Cargo.toml -- build --data data --out public
# open public/index.html
```

## Testing

```sh
cargo test --manifest-path builder/Cargo.toml
```

The tests run on small fixture clusters and snapshots in `builder/tests/fixtures/data/` and cover the
aggregates, the rendered overview (a golden file under `builder/tests/snapshots/`), that two builds
are identical, that internal links resolve, and that templates fail on missing values.
After an intended change to the overview, review the new golden file with
`cargo insta review` (from `cargo install cargo-insta`) or accept it with
`INSTA_UPDATE=always cargo test`.
