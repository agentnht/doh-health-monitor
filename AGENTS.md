# CI and workflow instructions

## Default development workflow

- CI should be change-aware and module-oriented by default.
- Detect changed paths against the correct base commit and map them to affected modules and required dependants.
- Run formatting, compilation, linting, unit tests, and integration tests for affected modules and required dependants only.
- Changes to shared manifests, common Rust modules/crates, build scripts, toolchain files, or workflows must expand the validation set as appropriate.
- Documentation-only changes should not trigger compilation or packaging unless a relevant documentation check exists.
- Do not build the complete plugin ZIP during ordinary development CI.

## Full validation must remain available

- Keep the complete validation workflow and all commands/scripts needed by it.
- Provide a manual `workflow_dispatch` option that forces the full CI suite regardless of the diff.
- Release/tag or explicit package-release triggers must run the full release build, ZIP verification, checksum generation, and artifact publication.
- Keep a clear full-suite path for pre-merge/integration validation.
- If changed-file detection, base-revision detection, or path-to-module mapping fails or is uncertain, run the full relevant suite.
- Temporary test exclusions must be tracked and restored at the agreed completion point.

## Workflow change and validation checklist

Before changing CI:
- Inspect every affected workflow and called script.
- Inventory existing jobs, commands, artifacts, and dependencies so required checks are not lost.
- Review the path-to-module mapping, including shared files and cross-module dependencies.
- Keep routine module checks separate from full-suite/release packaging.

After changing CI:
- Exercise a representative selective run and a forced full run.
- Validate release packaging separately.
- Inspect actual Actions logs to confirm skipped jobs were intentionally skipped and ZIP creation did not run in routine CI.
- Update this file when CI policy or full-workflow restoration controls change.

The dynamic CI migration is complete only after both selective and forced-full paths have been exercised successfully.
