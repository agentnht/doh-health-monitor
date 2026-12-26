# TX-05 baseline state reader

This is a self-contained, version-controlled copy of the state-reader contract
used by the experimental Rust Core source revision:

- Repository: `agentnht/doh-health-monitor`
- Source commit: `872b80369371854c086db3e791f40fa4fe92dc91`
- Source file: `rust-core/src/transaction.rs`
- Frozen types: `InstalledState`, `ServiceState`, `UpdateState`
- Frozen readers: `read_installed_state()`, `read_update_state()`, and their
  bounded `read_json()` helper.

The source revision was experimental and pre-release. It was never deployed to
VPS and was not a released Rust production generation. TX-05 compares current
writer output with this frozen reader baseline; it does not claim compatibility
with a previously deployed Rust release.

The reader implementation and schema are stored in this repository. CI does
not fetch the historical commit, inspect historical workflow runs, or download
historical Actions artifacts. The source commit above is provenance only.

Do not update this fixture when current state schemas evolve. A deliberate
baseline change requires a separately reviewed compatibility decision and a
new documented source revision.
