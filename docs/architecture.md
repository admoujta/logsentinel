# Architecture

LogSentinel ships one installable package under `src/logsentinel`. Typer handles
arguments and exit codes in `cli.py`. The ingestion service works independently
of the CLI, so both interfaces share validation and provenance rules.

## System and trust boundaries

```mermaid
flowchart TD
  A[Analyst] --> C[Typer CLI]
  A --> D[Optional local dashboard]
  C --> E[Standalone engines]
  C --> S[Investigation services]
  D --> S
  S --> E
  F[Untrusted read-only evidence] --> V[Verified ingestion]
  V --> E
  E --> R[Rules, correlation and risk]
  E -. explicit history .-> M[Optional ML]
  S --> Q[Scoped repositories]
  Q --> B[(Private SQLite)]
  C --> P[Optional PDF generation]
  D --> P
  P --> B
  C --> H[Core detached verifier]
```

The core uses Pydantic, Typer and the standard library. No database is
required for standalone analysis. The `dashboard`, `ml` and `reporting`
extras are independent. Imports of their libraries are deferred. Findings
do not depend on a chart, a model or a PDF. No network collector or remote
inference service participates. Package installation is a separate trust decision.

Treat file contents, policy input and browser values as untrusted. The
workstation, filesystem, SQLite files, installed software and operator
are trusted. Keep evidence copies stable and protect plaintext outputs.
A digest binds bytes to a reference. Acquisition and custody remain external.

## Implemented ingestion pipeline

```mermaid
flowchart TD
  G[synthetic.py] -->|Exclusive create| F[Local file]
  F --> H[evidence.py checks identity and hashes original bytes]
  H --> B[Second pass hashes bounded chunks]
  B --> R[framing.py separates lines or JSON elements]
  R --> P[parsers.py decodes and maps fields]
  P --> M{SecurityEvent v1}
  M -->|Valid| A[Private outcome counters]
  M -->|Rejected| D[Safe reason and ordinal]
  A --> V{Final digest and identity checks}
  D --> V
  V -->|Match| S[Verified summary]
  S -->|Optional Python consumer| C[Replay with per-block digest checks]
  V -->|Mismatch| X[Abort and discard provisional results]
```

`ingestion.py` drives two source passes and optional replay. Only the final summary crosses the CLI
boundary on a completed scan. Structural failures abort the scan. Per-record
failures allow later records to be examined. Counters use fixed diagnostic
labels and a bounded example list. The standalone validator uses the same
code path without a consumer. See [format and security details](ingestion.md).

## Implemented detection path

```mermaid
flowchart TD
  C[Validated local TOML] --> E[Analysis limits and schedule]
  R[Block-checked replay] --> B[Private observation buffer]
  E --> B
  B --> V{Full return, zero rejections and matching counts?}
  V -->|No| X[Incomplete, no leads published]
  V -->|Yes| S[Sort UTC then physical ordinal]
  S --> D[Deduplicate equal-time observations]
  D --> W[Bounded active windows and schedule rules]
  W -->|Limit reached| X
  W -->|All records processed| F[Immutable findings and summary]
  F --> T[Human or JSON stdout]
```

The [detection engine](detection-engine.md) lives under `src/logsentinel/detection`.
Only analysis buffers compact observations for arbitrary input order. The
standalone validate and ingest commands retain their streaming behavior.

## Implemented correlation path

```mermaid
flowchart TD
  A[Repeated local inputs and validated policy] --> B[Open and fingerprint each source]
  B --> C[Run complete Phase 3 analysis per import]
  C --> D{All analyses and provenance valid?}
  D -->|No| X[Incomplete, discard provisional results]
  D -->|Yes| E[Deduplicate digests and sort unique leads]
  E --> F[Index failure bursts and match success records]
  F --> G[Build immutable incidents and unmatched IDs]
  F -->|Budget exceeded| X
  G --> H{All open sources still match?}
  H -->|No| X
  H -->|Yes| I[Publish result to caller]
  I --> J[CLI summary or JSON with final completion marker]
```

The [correlation engine](correlation-engine.md) owns the multi-file lifetime.
Its strategy module sees immutable findings and settings. Presentation, evidence
access and detection stay outside the matcher. Each detection window still
belongs to one source. Correlation never replays combined raw observations.

## Implemented prioritization path

The optional risk command uses the same private multi-file operation. Between
grouping and final source checks, `risk/engine.py` verifies the partition against
the original analyses, calls pure factor functions and sorts the resulting
frozen assessments. The public correlation result stays unchanged. Only
successful verification releases either result. The CLI streams a completed
case one subject at a time and writes the completion marker last. The
[risk service](risk-engine.md) requires no additional library or persistent state.

```mermaid
flowchart LR
  A[Findings and groups] --> B{Valid partition?}
  B -->|No| X[Withhold result]
  B -->|Yes| C[One assessment per incident or unmatched finding]
  C --> D[Severity, relationship, sampled frequency and context]
  D --> E[Sum points and classify]
  E --> F[Stable priority order]
  F --> G{All sources verified?}
  G -->|No| X
  G -->|Yes| H[Return queue]
```

Frequency takes the largest per-source sample to limit overlap. This can
undercount independent observations. Unknown context earns no extra points
and supplies no assurance. Scores order the queue and cannot be added
across subjects. See the [factor definitions](risk-methodology.md).

## Implemented optional anomaly analysis

```mermaid
flowchart TD
  A[Open all historical and case files] --> B[Verify and partition complete UTC buckets]
  B --> T[Fit profiles, scaling and forest or bounded SVM]
  T --> C[Calibrate on later baseline samples]
  C --> I[Score separate investigation windows]
  B --> R[Run existing case rules, correlation and risk]
  R --> J[Match physical trigger records]
  I --> J
  J --> V{All original files still verified?}
  V -->|Yes| O[Return independent signals and unchanged priority]
  V -->|No| X[Discard report]
```

The [ML service](ml-engine.md) holds a descriptor for every role through
inference. The separate rule pass costs an additional read of case evidence
and keeps the existing publication path intact. The feature pass buffers
normalized rows under a case-wide budget. Only historical fitting buckets
advance profiles. Calibration and case windows use frozen state. The numerical
libraries are imported only for optional ML analysis. Evaluation labels live
outside runtime analysis.

## Implemented investigation storage

[Case services](storage.md) use validated metadata, native SQLite repositories
and explicit transactions. Imports retain normalized fields and physical
ordinals. New runs reopen verified copies through the existing engines. Read
queries and summary exports use committed state alone. The [schema](storage-schema.md)
scopes evidence to cases and results to runs. New stores use 16 KiB
pages. The [capacity study](storage-performance.md) explains the layout,
bounded cache of packaged schema definitions and index-first pagination.
The [SQLite trust policy](sqlite-security.md) assumes controlled local
databases. Native backups stage and validate a private snapshot before
making the requested destination visible. The ordinary standalone commands
continue without opening a database.

```mermaid
flowchart TD
  A[Active case] --> B[Verified import by digest and ordinal]
  B --> C[(Committed evidence inventory)]
  C --> D[Reopen registered copies for a new run]
  D --> E[Compute and stage run-scoped results]
  E --> F{Counts, paths and bytes still agree?}
  F -->|Yes| G[Commit run and audit together]
  F -->|No| H[Roll back and attempt failure audit]
  G --> I[Indexed case and run queries]
```

The last file check and SQL commit cannot form a single atomic operation.
A new import changes the inventory without rewriting earlier runs.

## Dashboard and reporting

```mermaid
flowchart LR
  A[Browser on numeric loopback] --> B[Streamlit session]
  B --> C[Validate case and run]
  C --> D[Bounded stored projections]
  D --> E[Escaped tables and Plotly charts]
  C --> F[Confirmed case operations]
  C --> G[Reports and Exports]
  G --> H[Shared report service]
  I[Typer report generate] --> H
```

The [workstation](dashboard.md) limits evidence operations to an operator
root. A change of scope invalidates stale selections. Loopback supplies
no identity check. Only the CLI offers fresh evidence verification during
reporting. Report generation reads a stored completed run, even when that
optional check records changed or unavailable files.

## Report publication and independent verification

```mermaid
flowchart TD
  A[Validate scope and disclosure consent] --> B[Record request]
  B --> C[Bounded read snapshot and evidence statuses]
  C --> D[Project permitted fields and render with ReportLab]
  D --> E[Create detached manifest and check pair]
  E --> F[Private CLI files or session bytes]
  F --> G[Commit verification and completion audit]
  G --> H[Return pair to analyst]
  H --> I[Keep trusted reference separately]
  I --> J[Core verifier checks manifest, size and SHA-256]
  J --> K{Matches reference?}
  K -->|No| L[Reject pair]
  K -->|Yes| M[Report byte agreement]
```

Generation stops on failed authorization, layout, pair or audit checks.
The CLI links the manifest last. After interruption reconcile the directory
and audit history before use. Verification alone neither parses document
semantics nor authenticates its author. See [publication limits](reporting-architecture.md)
and [recovery](reporting-integrity.md).
