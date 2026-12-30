# Local investigation storage

An investigation is the unit of ownership. A run records one immutable
analysis of an explicit set of verified sources. Retrieval reads SQLite and
never invokes a parser or an estimator. Case management uses the same offline
POSIX trust boundary as [ingestion](ingestion.md).

```mermaid
flowchart TD
    A[Typer commands] --> B[Investigation services]
    B --> C[Read-only file guards]
    C --> D[Ingestion or rule, correlation and risk engines]
    D --> E[Optional experimental ML]
    D --> F[Transactional repositories]
    E --> F
    F --> G[Final descriptor and path verification]
    G -->|Pass| H[Commit results and audit together]
    G -->|Fail| I[Rollback then attempt a failure audit]
    B --> J[Bounded stored queries and summary]
```

See the [schema and dictionary](storage-schema.md) and the
[security review and benchmark results](storage-review.md).

## Persistence contract

Use native SQLite and packaged, ordered SQL migrations. Open connections
per operation. Keep SQL out of the command layer. Enable foreign keys,
disable trusted schema and use full synchronization with rollback journaling.
Serialize mutations with an immediate transaction. Limit lock waits.
Database files, journals, backups and machine output are sensitive.

One verified digest within one case owns the physical record ordinals.
Never trust embedded record numbers for this relationship. Store normalized
observations without raw lines. Save a local locator for explicit reanalysis,
keep it out of query and audit output and reject changed bytes. A digest
binds content to a run without establishing acquisition authenticity.

Preserve immutable domain IDs within a run. Use relational references for
membership, ordering and provenance, with versioned domain snapshots for
explanations. All derived writes and the completion audit share a transaction.
Filesystem verification and database commit cannot be atomic across files.
Work with authorized, immutable copies on a trusted local machine.

## Lifecycle and imports

Create an OPEN case, move it to IN_PROGRESS, then RESOLVED and CLOSED.
Reopen either inactive state into IN_PROGRESS. Closure records UTC time
and actor. Reopening clears those current fields and preserves history.
Only active cases allow metadata edits, imports and new analyses. No
application command deletes cases or history.

The first import binds a digest to a parser and the absolute path of a
local forensic copy. A verified identical reimport refreshes the locator,
keeps the original import time and records DUPLICATE. Conflicting parsers
fail. A changed file is a different source. Keep all registered copies
available for reanalysis. Up to 150,000 events per source are inserted
in batches of 512 in one transaction. Any rejection invalidates the import.

## Analysis publication

A new run covers every registered digest in the case. Open each copy
under an additional evidence guard. Compare the independently parsed
manifest with the stored digest, size, parser and accepted count. Run
the existing deterministic pipeline with an optional risk policy. ML
requires a separate explicit call, uses default risk policy and checks
its results against the independent deterministic run. Training and
calibration remain external and their verified manifests are retained
in the model card. No fitted object is stored.

After staging, re-read all guarded blocks and recheck descriptors and
paths before committing the provisional completion row. Readers only see committed rows.
On failure roll back first. If the case and database remain available,
write a FAILED run with zero results and a failure audit in a separate
transaction. A lock, exhausted disk or hard kill can prevent that entry.
There is no automatic retry or result reuse.

## Stored reads

Use Cases.search with a validated Query. Pages default to 25 rows,
accept 1–100 with offsets 0–2,000,000 and cap stored UTF-8 text across all selected
columns at 4 MiB per page before JSON decoding. Use smaller pages for large explanations. Fixed order
includes unique tie breakers. A page has one read transaction. Concurrent
inserts can shift offsets between requests, so use a fixed run for review.
Digest and incident membership filters use case-scoped association queries.

Cases.export prepares a summary of at most 8 KiB with lifecycle dates,
priority, counts and the latest completed run. Counts across runs are
never added. The audit records summary preparation, not delivery to a
downstream consumer. No paths, notes, evidence content or actors appear.

## Command guide

Install the core package as in the [README](../README.md). In a fresh
trusted working directory with the environment active, run this synthetic
exercise once. Use a new path for each backup and generated file.

```sh
umask 077
db=data/local/logsentinel.db
logsentinel db init --db "$db"
logsentinel db status --db "$db"
logsentinel generate --output data/synthetic/demo.jsonl --rows 8
cid=$(logsentinel case create --title "SSH review" --db "$db" --json |
    python -c 'import json,sys; print(json.load(sys.stdin)["data"]["case_id"])')
logsentinel case list --db "$db" --status OPEN
logsentinel case show "$cid" --db "$db"
logsentinel case update "$cid" --db "$db" --priority HIGH --analyst operator
logsentinel case status "$cid" --db "$db" --status IN_PROGRESS --actor operator
logsentinel case import "$cid" --input data/synthetic/demo.jsonl --db "$db"
logsentinel case analyze "$cid" --db "$db"
logsentinel case findings "$cid" --db "$db" --rule-id LS-003 --severity high
logsentinel case incidents "$cid" --db "$db" --limit 5 --offset 0
logsentinel case risk "$cid" --db "$db" --min-score 50 --max-score 100
logsentinel case export "$cid" --db "$db"
logsentinel case history "$cid" --db "$db"
```

Use --config with analyze for a [risk policy](risk-engine.md). Only the separate
experimental command below loads ML dependencies. Supply earlier, disjoint
history and select a compatible ML configuration. Use a case containing
later evidence. Historical files are never added as case observations.

```sh
logsentinel case ml "$cid" --db "$db" --train-input train.jsonl \
    --calibration-input calibration.jsonl --config ml.toml
logsentinel case models "$cid" --db "$db"
logsentinel case anomalies "$cid" --db "$db"
```

Machine output uses --json and carries data and complete. Export always
writes JSON to stdout. Treat all machine output as sensitive. Avoid putting
secrets in shell history or metadata. Human output omits names, free text,
hosts, source addresses and paths. Exit 0 means success, 1 means rejected
records invalidated an import and 2 means an error. Incorrect CLI syntax
uses Typer diagnostics. A display failure after commit cannot undo it.
Check history and runs before retrying.

Use --limit and --offset on lists. Filter names below are long options.
Date ranges use --since inclusive and --until exclusive with explicit ISO
offsets, converted to UTC. Use --run-id to distinguish repeated analyses.

| Command | Other filters | Time field |
| --- | --- | --- |
| list | status | creation |
| sources | digest | import |
| events | digest | observation |
| runs | run-id, digest | finish |
| findings | run-id, digest, incident-id, severity, rule-id | last observation |
| incidents | run-id, digest, incident-id | last observation |
| risk | run-id, digest, incident-id, level, min-score, max-score | none |
| models | run-id | none |
| anomalies | run-id, digest | window start |
| history | run-id, digest | audit entry |

Unsupported combinations fail. Use lowercase severities and uppercase
states and priority bands. Digest means full lowercase SHA-256. CLI help
lists shared options and identifies the subset supported for each view.

## Capacity and write ordering

One case accepts at most 32 different files, 1 GiB and 1,000,000 observations
in aggregate, matching the largest configurable correlation input. Import does
not predict how many findings a source will trigger. Default analysis limits
are tighter. Plan separate cases if needed. The default policy permits 8 files,
256 MiB, 200,000 total events, 60,000 findings, 30,000 incidents and 60,000
assessments. ML also enforces its own combined history and case budgets.
Each storage connection limits a SQLite value or encoded row to 1 MiB and database
growth to 2 GiB. Reserve extra space for rollback files and backups.

The success audit and completion update are staged before the last evidence
sweep. They remain private until commit. The application checks database
identity at open, before commit and at normal exit. These checks narrow the
window for substitution. They cannot prevent an owner from racing SQLite.

## Initialization and migrations

Choose a private local POSIX directory owned by the operator. The filename
must end in .db, .sqlite, .sqlite3 or .backup. New databases use 16 KiB pages. Existing layouts
are preserved without automatic rewriting. New folders use mode 0700,
new files 0600 subject to umask. Existing stores must be regular, personally
owned, single-link files with no group or other access. Keep all ancestors
trusted. The direct parent must have no group or world write permissions.
Avoid symlinks, parent traversal, network mounts and shared scratch space.

Only db init creates a database or upgrades an existing supported version.
Installed SQL resources are read as bytes. Initialization sets application
ID 0x4C534E54, applies 001 (tables) then 002 (indexes), records SHA-256
checksums and sets user_version under one immediate transaction. On reopen
the application rebuilds the expected schema in memory and compares it with
sqlite_schema and the ordered migration ledger. Released migrations must
remain byte-identical. Append a numbered migration and update SCRIPTS to
extend the contract. SQL runs statement by statement without implicit commits.

Run db status to validate the current schema, SQLite structural integrity
and foreign keys. Back up with the matching release before upgrading.
For upgrade_required run db init with the new release on a checked working
copy. For foreign_database, unsupported_schema, migration_checksum,
schema_mismatch, migration_failed or integrity_failed, preserve all files,
verify the software and recover to a fresh path. An interrupted initialization
can leave an empty reserved path. Never reuse it as a fresh database.

## Concurrency, recovery and trust

Application connections enable foreign keys, defensive mode, FULL synchronous
writes and DELETE rollback journals. They disable trusted schema, extension
loading, views, triggers and attached databases. Storage requires SQLite
3.31.0 or later for trusted_schema and the defensive connection switches.
Use a current patched build. The CLI checks foreign key activation and
bounds SQL statements at 64 KiB independently of bound row values. No WAL is required. Use one local writer
at a time. BEGIN IMMEDIATE covers replay, analysis and storage. Existing
readers can see the prior committed state until SQLite needs exclusive
access. A new opener refuses pre-existing journal, WAL or shared-memory
paths, including symlinks. Other SQLite lock waits are bounded to 1500 ms.
Finish other operations before retrying. The CLI has no background workers.

Use SQLite's [online backup API](https://www.sqlite.org/backup.html)
through the command below with a trusted source. It holds a consistent
read transaction, copies 256 pages per step, checks a 120-second deadline
between steps and validates the source and destination. The limit does
not bound integrity scans or a stalled operating system call. Restore by
backing up a validated snapshot to a **new** path. Existing destinations
are refused. A private staging file in the destination directory is
validated and closed before publication by exclusive hard link. The
filesystem must support hard links. Ordinary failures remove the staging
name when it still identifies the original file. A process kill or I/O
failure may leave a hidden .backup or journal. A crash during publication
may leave two links to the same inode. Preserve both for recovery.
Use only a successfully completed and verified copy.

```sh
logsentinel db backup --db data/local/logsentinel.db --output backups/review.backup
logsentinel db status --db backups/review.backup
logsentinel db backup --db backups/review.backup --output data/local/restored.db
logsentinel db status --db data/local/restored.db
logsentinel case list --db data/local/restored.db
```

Backups contain sensitive normalized events, notes and original locators.
They do not include source files. Preserve the originals separately. After
moving a working copy, reimport verified identical files to rebind paths
on active cases. If a sidecar persists after a crash, preserve the whole
set for qualified recovery. Do not delete the journal, copy an active
main file alone or try to force initialization. The CLI deliberately does
not recover unknown sidecars. Restore the most recent verified snapshot
to a separate path and reconcile later work against retained originals.

Audit entries are append-only through the application. Actor labels are
operator assertions, without authentication. Failed mutations within
a known case receive best-effort entries. Invalid arguments, opening
failures and ordinary reads do not. There is no owner-resistant log,
access control between cases for a database reader, or encryption at rest.
Use private accounts and encrypted volumes for evidence, databases, journals,
backups and any redirected output. Use a restrictive umask (077). Keep
recovery keys under separate authorized custody. Never
open a database from an untrusted sender. Store evidence outside the
database directory. Keep exports under an ignored private exports folder.
