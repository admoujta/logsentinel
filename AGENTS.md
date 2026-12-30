# LogSentinel development instructions

These instructions apply throughout this repository. Read the README and relevant
documents under docs before editing. Identify the requested phase and stay within
it. Phase 1 provides packaging, the event contract, CLI version command and checks.
The architecture diagrams include future work.

## Start and finish a change

1. Inspect git status, branches, recent commits and staged and unstaged diffs.
   Read affected files first. Preserve unrelated changes and stop on conflicting edits.
2. Keep main stable. Integrate on develop and branch major features from develop
   using feature/<short-description>. Never merge into main without explicit approval.
3. Implement the smallest complete change. Update tests and documentation together
   with any behavior or contract changes. Write original code.
4. Run relevant checks before each commit. Stage explicit paths, inspect
   `git diff --cached` and run `git diff --cached --check`. Check for sensitive
   content and generated files even when ignore rules are present.
5. Make small atomic Conventional Commits in English, for example
   `test: reject timestamps without offsets`. Never rewrite history or force push.
   Ask for approval before any push.
6. Report branch, paths changed, real commit IDs, checks run, failures, limitations,
   remaining work and final git status. Distinguish local checks from hosted CI.

## Environment and checks

Use Python 3.12+ in a local .venv. Follow the README for installation.
Use the installed package without PYTHONPATH changes. Run from the root.

```sh
python -m pip check
ruff check .
ruff format --check .
python -m pytest
logsentinel version
```

Use `ruff format` on edited paths if necessary. Add concise Pytest cases for
success, invalid inputs and regressions. Use tmp_path for disposable files,
fixed timestamps and deterministic synthetic data. Keep tests independent of
network access, user configuration and execution order. Check the installed
entry point after packaging changes.

## Design boundaries

- Keep runtime code under src/logsentinel and tests under tests. Prefer small
  typed functions and explicit dependencies. Avoid import-time I/O and global state.
- Keep CLI and future dashboard handlers thin. Share domain logic and validation.
  Delay optional imports until a feature needs them. Explain dependency additions.
- Use pyproject.toml as the version source. Keep platform support, Ruff, Pytest
  and the workflow matrix aligned. Document public interfaces in the README.
- Preserve source provenance, explicit timezone offsets and UTC ordering.
  Review schema changes against docs/event-schema.md and add compatibility tests.

## Evidence handling and safety

- Use only synthetic fixtures in development, examples, issues and CI. Never
  commit credentials, private identifiers, real logs, databases, reports or secrets.
- Keep all analysis local. No telemetry, external enrichment, remote assets or
  uploads of case material. Keep dependency installation separate from analysis.
- Treat log contents as inert data. Validate types, lengths, encoding, paths and
  file sizes before use. Never evaluate input or interpolate it into shell or SQL.
  Escape rendered values. Return safe error codes without dumping validation data.
- Preserve source files read-only. Track rejected records and incomplete runs.
  Keep generated artifacts outside version control and avoid overwriting evidence.
- Explain each lead through supporting observations and limitations. Require human
  review. Never claim a finding proves compromise or automate offensive actions.
