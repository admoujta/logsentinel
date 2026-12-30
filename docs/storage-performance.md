# Phase 7.1 storage measurements

The original [Phase 7 run](storage-review.md) at 100,000 events took
10.122 seconds at 9,879 events/s. It used 191.95 MiB peak RSS, 409.62 MiB
on disk and 4.642 seconds for derived writes. The original finding lookup,
risk page and backup took 1.89 ms, 5.92 ms and 4.486 seconds respectively.
These measurements remain historical reference points.

## Paired runs

The comparison below repeats both implementations on the same Apple M2
with macOS 27.0.1, Python 3.13.5 and SQLite 3.49.1. Run
`python benchmarks/storage.py` on 166f13e for baseline instrumentation
with the original runtime, then on the current checkout. Use
`python benchmarks/storage_profile.py` separately. Both commands use
synthetic temporary stores. See [timing boundaries](storage-review.md).
Each row uses three fresh processes. The independent SHA-256 values before
and after every trial agreed with the registered digests, the other revision
and the original Phase 7 fixtures. Event, finding, incident and assessment
counts were identical. No ML training occurs in this deterministic workflow.

Times in seconds are medians per component. Total includes initialization,
verified event import, deterministic analysis, result insertion, final input
verification and commit. Medians need not sum. Peak RSS is the largest
process maximum. Journal is the largest primary rollback journal sampled
at precommit, in bytes. All WAL sizes were zero.

| Workload | Revision | Import | Analysis | Insert | Sweep | Total | Events/s | RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10k | Before | 0.229 | 0.350 | 0.441 | 0.0015 | 1.080 | 9,262 | 66.06 |
| 10k | After | 0.214 | 0.315 | 0.316 | 0.0015 | 0.884 | 11,319 | 71.12 |
| 100k | Before | 2.566 | 3.082 | 5.620 | 0.0130 | 11.133 | 8,982 | 196.84 |
| 100k | After | 2.264 | 3.240 | 3.844 | 0.0132 | 9.613 | 10,403 | 197.97 |
| 12k two files | Before | 0.310 | 0.442 | 0.567 | 0.0018 | 1.439 | 8,339 | 74.70 |
| 12k two files | After | 0.308 | 0.444 | 0.455 | 0.0018 | 1.269 | 9,460 | 78.70 |
| 10k identities | Before | 0.341 | 0.526 | 1.212 | 0.0015 | 2.142 | 4,669 | 93.16 |
| 10k identities | After | 0.270 | 0.535 | 0.923 | 0.0015 | 1.773 | 5,639 | 97.98 |

| Workload | Revision | DB MiB | Journal bytes | Finding ms | Page ms | Backup s | Three total times (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| 10k | Before | 51.50 | 112,240 | 1.73 | 4.52 | 0.456 | 1.586, 1.080, 1.027 |
| 10k | After | 35.33 | 444,016 | 0.82 | 0.87 | 0.198 | 0.884, 0.868, 0.949 |
| 100k | Before | 409.62 | 112,240 | 1.96 | 5.59 | 5.246 | 12.270, 10.980, 11.133 |
| 100k | After | 280.02 | 444,016 | 0.87 | 0.89 | 2.163 | 9.654, 9.613, 9.053 |
| 12k two files | Before | 58.95 | 112,240 | 1.70 | 4.33 | 0.516 | 1.439, 1.346, 1.480 |
| 12k two files | After | 44.09 | 444,016 | 0.76 | 0.84 | 0.236 | 1.285, 1.269, 1.252 |
| 10k identities | Before | 119.16 | 91,720 | 1.74 | 4.53 | 0.890 | 2.142, 2.294, 2.095 |
| 10k identities | After | 62.27 | 362,056 | 0.75 | 0.81 | 0.337 | 1.831, 1.749, 1.773 |

At 100k, the new store was 31.64% smaller. Compared with the repeated
baseline the total fell 13.65%, derived insertion fell 31.61% and backup
fell 58.76%. Compared with the original recorded measurements the total
fell 5.03% and insertion fell 17.20%. The repeated baseline was slower
than the original. Treat these as observations from a single machine.
The profile and the page-size screen are separate diagnostic runs.

RSS increased in all four workloads. The 100k peak rose 1.13 MiB against
the repeated baseline and 6.02 MiB against the historical result. The
100k analysis stage varied from 3.082 to 3.240 seconds at the median.
Larger pages increase the size of each journaled page. The observed
journal grew from 112,240 to 444,016 bytes. Reserve room for the pages
changed by a transaction, including existing indexes. These samples do
not bound future journals. New empty stores and some specific tables can
grow even when the populated case shrinks.

## Allocation by object

The Python 3.13 writer has no dbstat. Python 3.12 with SQLite 3.54.1
read the closed fixture via [dbstat](https://www.sqlite.org/dbstat.html)
in query-only mode. Both physical allocations reconciled exactly to the
file length. Before, 104,862 pages of 4,096 bytes contained 172.79 MiB
of unused space and 57,008 overflow pages. After, 17,921 pages of 16,384
bytes contained 43.97 MiB unused and four overflow pages. Both freelists
were empty. Table storage fell from 314.77 to 187.31 MiB, automatic
indexes from 30.25 to 29.33 MiB, and named indexes from 64.58 to
63.36 MiB. The remaining pages hold sqlite_schema.

| Object | Rows if table | Before KiB | After KiB | Before overflow | After overflow |
| --- | ---: | ---: | ---: | ---: | ---: |
| anomalies | 0 | 4 | 16 | 0 | 0 |
| assessment_refs | 70512 | 17,188 | 15,920 | 0 | 0 |
| assessments | 20500 | 93,880 | 55,424 | 20500 | 0 |
| audit | 3 | 4 | 16 | 0 | 0 |
| cases | 1 | 4 | 16 | 0 | 0 |
| corroborations | 0 | 4 | 16 | 0 | 0 |
| events | 100000 | 20,884 | 21,120 | 0 | 0 |
| finding_refs | 78520 | 19,436 | 18,336 | 0 | 0 |
| findings | 28504 | 130,508 | 37,808 | 28504 | 0 |
| incidents | 8002 | 36,644 | 39,472 | 8004 | 4 |
| members | 16006 | 3,744 | 3,584 | 0 | 0 |
| migrations | 2 | 4 | 16 | 0 | 0 |
| models | 0 | 4 | 16 | 0 | 0 |
| run_sources | 1 | 4 | 16 | 0 | 0 |
| runs | 1 | 4 | 16 | 0 | 0 |
| sources | 1 | 4 | 16 | 0 | 0 |
| anomaly_time |  | 4 | 16 | 0 | 0 |
| case_audit |  | 4 | 16 | 0 | 0 |
| case_date |  | 4 | 16 | 0 | 0 |
| case_runs |  | 4 | 16 | 0 | 0 |
| case_state |  | 4 | 16 | 0 | 0 |
| event_time |  | 15,812 | 15,712 | 0 | 0 |
| finding_level |  | 5,364 | 5,552 | 0 | 0 |
| finding_rule |  | 5,368 | 5,648 | 0 | 0 |
| finding_source |  | 7,604 | 7,504 | 0 | 0 |
| finding_time |  | 5,436 | 5,440 | 0 | 0 |
| incident_identity |  | 1,272 | 1,168 | 0 | 0 |
| incident_time |  | 1,528 | 1,520 | 0 | 0 |
| risk_band |  | 3,336 | 3,200 | 0 | 0 |
| risk_rank |  | 3,200 | 3,120 | 0 | 0 |
| risk_source |  | 17,188 | 15,920 | 0 | 0 |
| run_digest |  | 4 | 16 | 0 | 0 |
| sqlite_autoindex_assessments_2 |  | 3,956 | 3,920 | 0 | 0 |
| sqlite_autoindex_assessments_3 |  | 3,736 | 3,696 | 0 | 0 |
| sqlite_autoindex_cases_1 |  | 4 | 16 | 0 | 0 |
| sqlite_autoindex_corroborations_2 |  | 4 | 16 | 0 | 0 |
| sqlite_autoindex_finding_refs_2 |  | 13,036 | 12,368 | 0 | 0 |
| sqlite_autoindex_findings_2 |  | 6,552 | 6,480 | 0 | 0 |
| sqlite_autoindex_members_2 |  | 3,692 | 3,536 | 0 | 0 |
| sqlite_schema |  | 16 | 16 | 0 | 0 |

Direct table bytes per row, excluding indexes and associations, went from
213.85 to 216.27 for events, 4,688.47 to 1,358.24 for findings, 4,689.26
to 5,051.15 for incidents and 4,689.42 to 2,768.50 for assessments. Whole
database bytes per event went from 4,295.15 to 2,936.18. Results depend
on firing rates, reference counts, explanation lengths and page fill.

## What repeats

For 28,504 findings, 8,002 incidents and 20,500 assessments, the stored
UTF-8 JSON totaled 25,467,090, 29,992,556 and 38,652,538 bytes respectively
on both layouts. All 57,006 payload hashes were distinct within their
tables. Top-level names including quotes and colon accounted for
14,659,570 bytes. In a separate layout sample the source digest appeared
28,504, 64,030 and 91,012 times respectively inside these snapshots.
The policy ID appeared in 20,500 assessments. All 57,006 snapshots
included their own domain ID. The event data repeated one host, 100 account
labels, four actions, three outcomes and 254 distinct source addresses,
using 3,436,312 characters across those five fields.

The two reference tables contain 78,520 and 70,512 rows. Their digest
columns alone represent 9,538,048 ASCII bytes before index copies.
Scoped IDs recur throughout indexes. These are overlapping measures.
Do not add them to the file size. Repeated strings support standalone
historical explanations and scoped relationships. No payload fields,
unique constraints, checksums, indexes or references were removed.

## Selecting a layout

The [SQLite B-tree format](https://www.sqlite.org/fileformat2.html)
limits local payload for index B-trees, including WITHOUT ROWID tables.
A 4 KiB page forced every finding and assessment into overflow. A separate
screen on the same 100k fixture measured 393.05 MiB at 8 KiB, 280.02 MiB
at 16 KiB and 273.72 MiB at 32 KiB. The last doubling saved only 6.30 MiB
while increasing each page written to the journal. At 16 KiB a larger
8 MiB cache did not consistently improve insertion over the default.
Only new stores request 16 KiB. The cache setting is unchanged. The
screen used one run per candidate and is exploratory. Retain existing
layouts and avoid rewriting an investigation to claim the savings.

## Insertion profile

cProfile measured only results.persist on a separate 100k run. These
times include instrumentation and exclude final verification and commit.
The stage used 57,007 execute calls and 57,007 executemany calls including
association generators. No per-finding SELECT or commit was issued.
Unique keys reject repeated relationships. The transaction begins before
analysis and ends after all writes, evidence checks and precommit checks.

| Cumulative seconds | Before | After |
| --- | ---: | ---: |
| persist | 6.751 | 4.324 |
| SQLite execute | 2.868 | 1.634 |
| SQLite executemany | 2.491 | 1.476 |
| Pydantic model_dump_json, 57,006 calls | 0.883 | 0.783 |

For 2,048 pre-serialized findings, medians of three savepoint probes
in milliseconds were 45.72 single, 43.40 batched and 37.04 batched without
the four secondary finding indexes on the old layout. On the new layout
they were 46.00, 44.52 and 22.12. EXPLAIN yielded ten IdxInsert operations
with all indexes versus six in the temporary control. Two Found operations
remained in each statement, including the parent lookup. Foreign keys
remained on. Their time is included in SQLite calls and cannot be reliably
isolated here. No FK-off estimate is reported. The modest isolated batch
gain did not justify buffering a second serialized result set. The live
path retains bounded event batches and streamed associations. Index
maintenance costs are measurable, but removing search indexes would harm
existing filters. No production index was removed.

## Query review and capacity

The finding filter searched finding_rule. At offset 500 the risk query
uses a covering risk_rank scan on the selected case and primary key
lookups for the 20 visible rows. On an existing 4 KiB populated store,
a separate 15-read median probe at offset 10,000 fell from 82.58 ms to
2.52 ms including open and decoding. The cache holds expected DDL only.
The service rechecks the live schema, migration ledger and case scope.
The API caps rows, offsets and selected text. Concurrent mutations can
still move an offset across independent page requests.

A separate second analysis of the same 100k fixture on 16 KiB pages
added 244.59 MiB without duplicating normalized events. Flagged ML windows,
different rules and high-cardinality data can produce very different
growth. Monitor actual file sizes, inventory retained runs and plan a new
case store before the 2 GiB ceiling. Allow for a full backup, a separate
restoration, rollback growth, filesystem overhead and external originals.
Failures at the configured limit roll back. No destructive pruning is
provided.
