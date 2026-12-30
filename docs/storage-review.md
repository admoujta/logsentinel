# Investigation storage verification

See the [Phase 7.1 capacity study](storage-performance.md) and
[native security policy](sqlite-security.md) for the current revision.
The Phase 7 measurements and test counts below are preserved for comparison.

## Performance

Run `python benchmarks/storage.py` from the installed checkout on macOS
or Linux. Each JSON line describes a fresh child process and a fresh
temporary store. The first two workloads use seed 42. The two-file test
uses five failures followed by a separate success per identity for 2,000
identities. The last uses one success each for 10,000 identities. Generation
and independent SHA-256 calculations surround the timed operations. Every
trial checks the original hashes against imported digests and final bytes,
and confirms database integrity and saved run metadata in the backup.

Apple M2, macOS 27.0.1, Python 3.13.5, SQLite 3.49.1. Three processes per
workload, all 12 verified. Times in seconds are medians. Throughput uses
median elapsed time. RSS is the largest child high-water mark, including
setup, reads and backup. Sizes use binary MiB. There was no WAL in any run.

| Workload | Verified import | Analysis | Result inserts | Final sweep | Total | Events/s | Peak RSS | DB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10k | 0.230 | 0.330 | 0.489 | 0.0017 | 1.081 | 9,248 | 60.61 | 51.50 |
| 100k | 2.193 | 3.110 | 4.642 | 0.0128 | 10.122 | 9,879 | 191.95 | 409.62 |
| 12k across two files | 0.315 | 0.450 | 0.579 | 0.0018 | 1.384 | 8,672 | 69.41 | 58.95 |
| 10k identities | 0.256 | 0.528 | 1.220 | 0.0016 | 2.068 | 4,835 | 87.42 | 119.16 |

| Workload | Three elapsed times (s) | Findings / incidents / assessments | Rule lookup (ms) | Risk page (ms) | Backup (s) |
| --- | --- | --- | ---: | ---: | ---: |
| 10k | 1.371, 1.081, 1.058 | 3750 / 1250 / 2500 | 1.81 | 4.66 | 0.463 |
| 100k | 10.562, 10.103, 10.122 | 28504 / 8002 / 20500 | 1.89 | 5.92 | 4.486 |
| 12k across two files | 1.384, 1.382, 1.395 | 4000 / 2000 / 2000 | 1.72 | 4.37 | 0.508 |
| 10k identities | 2.068, 2.047, 2.119 | 10000 / 0 / 10000 | 1.72 | 4.61 | 0.734 |

Total covers initialization through commit, including case creation and
connection checks. Import includes parsing, replay, event inserts and commit.
Analysis includes opening the verified inputs and running the deterministic
engines. Result inserts include serialization, association rows, completion
and audit, excluding the final sweep and commit. Component medians need
not add to total. All tests here use deterministic risk with no ML fitting.
The separate read timings are medians of seven service calls per trial,
including open, schema checks and decoding. EXPLAIN QUERY PLAN showed
SEARCH using finding_rule for LS-004 and risk_rank for score order with
offset 500. Both requests limit rows to 20. Backup time includes native
copy and source and destination checks. The harness also compares both
run lists and status reports.

The [Phase 5 risk CLI](risk-evaluation.md) processed 100k in 3.323 s at
30,096/s and 187.50 MiB. The Phase 6 forest baseline used 6.951 s,
14,387/s and 368.14 MiB. The [Phase 6.1 measurements](ml-results.md)
were 6.789 s, 14,729/s and 315.58 MiB for forest and 6.698 s, 14,931/s
and 330.23 MiB for SVM. The current service timer excludes CLI startup and
rendering but includes durable storage. The difference between medians
is not a controlled estimate of pure SQLite cost. Direct timing identifies
derived writes as the largest 100k stage. Repeated runs retain full indexed
snapshots, so estimate disk needs from result volume and reserve backup
space. Synthetic throughput does not predict real case capacity.

## Security review

The scope is a trusted local operator using authorized evidence copies.
No unresolved critical or high-severity application defect was identified
within that scope. The following ratings describe impact and residual
exposure, without claiming protection against a compromised host.

| Severity and disposition | Issue or boundary | Check or mitigation |
| --- | --- | --- |
| High, corrected during review | An evidence change during the success audit could occur after the final sweep | Stage success before the sweep. Both import and analysis roll back on injected late changes |
| High, corrected during review | A database replacement could be detected only after commit | Precommit identity and permissions check. Renamed original retained its pre-transaction ledger |
| High-impact controls tested | Cross-case references, injected filters, partial writes, duplicate identity inflation | Composite foreign keys, bound values, fixed projections, rejection of invalid filters, scoped digest uniqueness and atomic commits |
| Medium, mitigated | A case could grow beyond the largest supported analysis input | Enforce aggregate file, byte and event caps. Test the 33rd source and duplicate at capacity. Findings can still exceed engine limits |
| Medium, residual | Sensitive plaintext and unauthenticated local administrators | Private files, restricted directories, human redaction, protected volumes and trusted operator. Audit history can be changed by an owner |
| Medium, residual | Filesystem changes between checks and commit, hard crashes, lock contention and disk exhaustion | Path guards, rollback journal, bounded waits, checked backups and recovery to a new path. No simultaneous multi-file snapshot |
| Low, residual | Audit or stdout delivery can fail independently | Failure recording is best effort. Inspect stored state before retrying. Protect stdout and shell history |

Real temporary databases exercise checksum drift, schema changes, deferred
and immediate constraints, interrupted replay, SQL errors, concurrent readers
and writers, rollback after staged writes and a real SQLITE_FULL caused by
a page limit. Failure injection also covers memory pressure and replacement
of source bytes or inode. A graceful interruption test does not simulate
physical power loss. CLI tests cover sensitive display fields, both ML
dependency modes and explicit config selection. The manual eight-event
exercise reproduced three findings, one incident and scores 68 and 13.
A duplicate kept eight events. The backup and fresh restore both had one case
and passed schema, integrity and foreign key checks.

## Reproduction

Run from an installed environment. The main suite measurement uses the ML
extra and Coverage.py installed separately for development.

```sh
python -m pip check
ruff check .
ruff format --check .
python -m pytest -q
python -m coverage run --branch --source=logsentinel -m pytest -q
python -m coverage report -m
python -m coverage json -o -
logsentinel version
python benchmarks/storage.py
```

For each supported interpreter, extract a fresh git archive into an empty
private directory, create a new virtual environment there and activate it.
Run the following without editable installs or import-path overrides.
The first run has only core runtime packages plus development tools.

```sh
python -m pip install --upgrade --only-binary=:all: 'pip>=26.2'
python -m pip install '.[dev]'
python -m pip check
ruff check .
ruff format --check .
logsentinel db init --db data/local/check.db --json
python -m pytest -q
python -m pip install '.[dev,ml]'
python -m pip check
logsentinel db init --db data/local/check.db --json
python -m pytest -q
```

## Local compatibility and regression results

| Python | Linked SQLite | Core passed / skipped | ML passed | Dependency checks |
| --- | --- | --- | --- | --- |
| 3.12.13 | 3.54.1 | 484 / 13 | 532 | Both passed |
| 3.13.5 | 3.49.1 | 484 / 13 | 532 | Both passed |
| 3.14.6 | 3.54.1 | 484 / 13 | 532 | Both passed |

Each installation imported the package from site-packages. Core environments
had no scikit-learn. Some optional test modules skip at collection, so
the core count omits multiple ML parametrizations. Repeating init after
installing ML verified packaged SQL and schema compatibility. The existing
[workflow](../.github/workflows/ci.yml) exercises both modes on all three
interpreters. The feature branch was tested locally. Hosted results require
publication.

The original ML-enabled baseline passed 484 tests before implementation.
All previous tests and evaluation data are unchanged. The new 48 tests
bring the total to 532. Local statement coverage was 2,827/2,827 (100%)
and branch coverage was 789/790 (99.87%). No lines were excluded.
The inherited correlation edge from line 53 to 55 in strategies.py
requires an unmatched mandatory IP after grouping by that same IP.
The validated strict policy requires LC-002 and the grouping key requires
one matching IP. Optional IP mode takes the user_host branch instead.
No artificial invalid grouping was added.

The 27 historical evaluation tests also passed separately. Holdout pooled
detection F1 was 0.56 and pipeline grouping F1 was 0.60. Risk ordering
matched 45 of 69 pairs with Precision@5 of 0.80 and NDCG@5 of 0.7197.
The original forest still had zero holdout true positives. Persistence
does not retune models or turn scores into compromise probabilities.
See the [Phase 6.1 study](ml-results.md) for the separate frozen cohorts.

## Dependency review

No runtime dependency was added. pip check passed in the working environment
and both modes of every clean installation. In a separate environment,
pip-audit 2.10.1 found no known vulnerabilities in the installed external
Python packages in the six environments and the development environment.
The audit used exact installed versions including transitive dependencies
with resolution disabled. The lists were not artifact-hash locked. Run
the following during development with pip-audit installed separately.
Only package names and versions go to the advisory service.

```sh
python -m pip list --format=freeze | grep -vi '^logsentinel==' > "$private/pins.txt"
"$audit/bin/pip-audit" --disable-pip --no-deps -r "$private/pins.txt"
python -c 'import sqlite3; print(sqlite3.sqlite_version)'
```

Set private to an empty private scratch directory and audit to the scanner
environment path. Do not run advisory checks on a case workstation that must
remain disconnected. The application performs none of these network checks.

The Python package scan does not cover linked SQLite, OS libraries or the
hosted runner. The [SQLite advisory register](https://www.sqlite.org/cves.html)
lists fixes in 3.54.0 that postdate the 3.49.1 library on Python 3.13 here.
The application does not accept SQL, third-party databases, WAL imports,
full-text extensions or supplied changesets as evidence. Keep SQLite patched
and restrict the store and backups to trusted local files. Database opening
precedes schema validation. Never rely on those checks to sandbox a hostile
database. See [SQLite security guidance](https://www.sqlite.org/security.html).
No independent binary audit, host patch attestation, hardware power-loss
test or hosted Actions run was available for this local review.

## Phase 7.1 diagnostic protocol

Run `python benchmarks/storage.py` for unprofiled trials. The harness now
samples the primary rollback journal immediately before explicit commits
and reports the largest observation separately from WAL bytes. This is
a sampling point, not a guaranteed peak or a measure of physical writes.

Run `python benchmarks/storage_profile.py` separately on the same checkout
for a 100k synthetic case. Use the argument small for a 10k smoke check.
The profiler reports cProfile times for derived writes, JSON sizes and
unique payload counts, row counts, and allocation, payload, unused bytes
and overflow page counts per object. It uses a read-only dbstat connection
after closing the writer. When the active build lacks dbstat, the helper
requires a local python3.12 build with that module. No extension is loaded.

Three diagnostic rounds reinsert 2,048 pre-serialized findings into an
additional provisional run on this disposable store. Compare single calls
with batches of 256 and a separate batch control without the four secondary
finding indexes. Each probe rolls back to a savepoint. Uniqueness, foreign
keys and durability stay enabled. Index removal and fixture preparation
are outside timing. These warm probes exclude serialization, association
writes and commit, so they do not predict total speedup. Never use profiling
helpers on a live investigation.

## Phase 7.1 security and regression results

**PASS for local review.** The starting revision 11c813f had 532 passing
tests and covered 2,827/2,827 statements and 789/790 branches. The current
suite passed 554 tests. All 22 additional cases use real temporary databases.
Coverage reached 2,868/2,868 statements and 805/806 branches (99.88%).
The same inherited edge remains uncovered. No new exclusions were added.

| Interpreter | SQLite | Core passed / skipped | ML passed | Checks |
| --- | --- | --- | --- | --- |
| 3.12.13 | 3.54.1 | 506 / 13 | 554 | Passed |
| 3.13.5 | 3.49.1 | 506 / 13 | 554 | Passed |
| 3.14.6 | 3.54.1 | 506 / 13 | 554 | Passed |

The clean non-editable matrix used the runtime, tests and harnesses at
72f70f3. The core checks verified that scikit-learn was absent. Both modes
ran pip check, advisory scans, the installed CLI and idempotent schema
initialization. The archive builds used Pydantic 2.14.4, Typer 0.34.0,
Pytest 9.2.0, Ruff 0.17.8 and pip 26.3.1. The ML installations included
NumPy 2.6.0, SciPy 1.18.1 and scikit-learn 1.10.0. The benchmark environment
used Typer 0.31.1 and Coverage.py 7.18.1. Ruff lint and formatting passed.
pip-audit 2.10.1 reported no known vulnerabilities in the pinned external
Python packages across six clean checks and the local environment. See
the [native advisory matrix](sqlite-security.md) for the separate linked
library assessment. No Phase 7.1 hosted workflow was triggered.

The 27 historical evaluation tests passed on both revisions. The earlier
holdout detection, grouping and ranking metrics above were reproduced.
The original ML holdout retained zero forest true positives. The separate
Phase 6.1 frozen results remain historical measurements. No new selection
or tuning was conducted. All previous datasets, tests and engines remain
unchanged.

### Findings and remediation

| Rating | Observation and outcome |
| --- | --- |
| Critical / high | No unresolved applicable issue identified in the supported trusted-store model. No arbitrary SQL, untrusted database admission or executable models are part of that model |
| Medium, corrected | Backup previously wrote directly to the destination. Stage privately, verify and close, finish the source read transaction, then publish via exclusive hard link. Tested interruption, substitution and destination creation during publication |
| Medium, mitigated | Reject unsupported SQLite capabilities and check FK activation. Disable views and triggers and bound SQL length. The older 3.13 native library still merits a maintained patch build |
| Medium, mitigated | The 4 MiB page guard previously counted only JSON payloads. Count all selected text before decoding, including normalized events |
| Medium, residual | A trusted account can alter SQLite files. Foreign keys enforce relationships, not the semantic truth of arbitrary owner-written payloads. Use protected volumes and independently preserved evidence |
| Low, residual | Competing operations can fail and require retry. An unavailable audit destination cannot record its own failure. Inspect committed runs before retrying |

The tests checked all primary keys, 25 foreign keys, 16 secondary indexes
and both migrations. Direct SQL attempts to mix case and run keys, move
links across runs, substitute unregistered digests and reference nonexistent
ordinals failed. Closing and reopening preserved relationships. Identical
evidence can be reviewed independently in separate cases. Unique source
keys and stable policy IDs distinguish deduplication from a new run.

Two concurrent updates and two concurrent analyses were exercised in
separate tests. Only one writer succeeded per pair. A held reader caused
an actual busy commit and rollback. SQLite page exhaustion, memory
failure, denied audit inserts, an interrupted replay, source modification,
inode replacement and an abrupt child exit left no new completed analysis.
Failed runs are best effort. A success audit is part of the same transaction
as its run. A filesystem change after the final sweep remains possible.

A concurrent reader and a reserved writer allowed a consistent backup of
the earlier state. An active journal blocked a new backup. Damaged pages,
bad migration ledgers, unsupported versions and broken foreign keys blocked
restoration. A private pre-crash snapshot restored to a new path, and native
recovery of the known synthetic test journal also recovered exactly the
previous run. The application refuses residual sidecars. This test does
not establish physical power-loss durability.

Git ignore checks covered case stores, staging names, backups, journals,
WAL, SHM and dedicated evidence and export directories. Human output omits
notes and sensitive event fields. JSON is sensitive. Shell redirection
creates the destination under the operator's umask. The application
cannot guarantee permissions of an arbitrary consumer or redirected file.
