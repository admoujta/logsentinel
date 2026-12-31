# Changelog

## 1.0.0 · Prepared for review

This entry describes the local release candidate. Publication, integration
and tagging are separate decisions. See the [proposed release notes](docs/release-notes.md)
and [release checklist](docs/release-checklist.md).

### Included from the nine integrated phases

- Python CLI, normalized UTC event contract, bounded ingestion and verified source replay.
- Six explainable rules, authentication timelines and factor-based prioritization for incidents and unmatched findings.
- Optional experimental anomaly analysis with separate rule results and documented synthetic evaluation.
- Private SQLite investigations, scoped history and backups, an optional eleven-view dashboard and three scoped PDF report types with detached verification.

### Release preparation

- Set distribution metadata to 1.0.0. The CLI reads the installed version.
  Reinstall after changing source versions. No new runtime dependency,
  SQL migration, detector, model, policy or scientific dataset.
- Include five TOML examples in distributions and synthetic test resources
  in the source archive. Add a local archive consistency check.
- Reuse the official dashboard shield and validated synthetic examples.
  Add seven missing workstation views, nine architecture diagrams, installation
  profiles, CLI guidance, rehearsal scripts and recovery instructions.
- Document [trust boundaries and vulnerability reporting](SECURITY.md).
  Existing plaintext storage, unresolved dependency exposure and limits
  of anomaly detection and detached integrity checks remain applicable.

## 0.1.0 · Development baseline

The integrated Phase 9 baseline at `275d591ed8518f7823029c1795f1be44b830b419`
used package version 0.1.0. Earlier measurement records retain their original
versions. This entry makes no claim about historical release tags.
