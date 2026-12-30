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
paths before recording completion. Readers only see committed rows.
On failure roll back first. If the case and database remain available,
write a FAILED run with zero results and a failure audit in a separate
transaction. A lock, exhausted disk or hard kill can prevent that entry.
There is no automatic retry or result reuse.

## Stored reads

Use Cases.search with a validated Query. Pages default to 25 rows,
accept 1–100 with offsets 0–2,000,000 and cap serialized result payloads
at 4 MiB per page. Use smaller pages for large explanations. Fixed order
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
Each connection limits a SQLite value or encoded row to 1 MiB and database
growth to 2 GiB. Reserve extra space for rollback files and backups.

The success audit and completion update are staged before the last evidence
sweep. They remain private until commit. The application checks database
identity at open, before commit and at normal exit. These checks narrow the
window for substitution. They cannot prevent an owner from racing SQLite.
