# Architecture

Phase 9 keeps one installable package under `src/logsentinel`. Typer handles
arguments and exit codes in `cli.py`. The ingestion service works independently
of the CLI, so both interfaces share validation and provenance rules.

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

## Implemented optional anomaly analysis

```mermaid
flowchart TD
  A[Open all historical and case files] --> B[Verify and partition complete UTC buckets]
  B --> T[Fit historical profiles, scaling and Isolation Forest]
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

## Target system

The [optional dashboard](dashboard.md) shares case services with the CLI.
The [reporting subsystem](reporting-architecture.md) reads completed runs and
records scoped audit events. Both interfaces use the same service.

```mermaid
flowchart TD
  A[Analyst] --> C[Typer CLI]
  A --> D[Streamlit and Plotly on loopback]
  C --> S[Case services]
  D --> S
  S --> I[Local import adapters]
  I --> E[SecurityEvent]
  S --> R[Case repository]
  R --> B[(SQLite)]
  S --> X[Rules and correlation]
  S --> M[Optional NumPy and scikit-learn]
  S --> P[Confidential PDF and detached manifest]
```

Keep decisions in case services so both interfaces produce the same results.
Use Python's sqlite3 for local transactions and indexed timeline queries without
a database server. Isolate SQL in the repository and bind query parameters.
Keep analysis dependencies out of the event model. Use bounded tabular batches
for analysis and retain source references through every transformation.

## Planned processing pipeline

```mermaid
flowchart LR
  F[Read-only local copy] --> H[Register source and digest]
  H --> P[Bound and parse records]
  P --> V{Valid event?}
  V -->|No| Q[Record location and safe error code]
  V -->|Yes| T[Store UTC timeline]
  T --> R[Rule matches]
  T --> B[Behavioral anomalies]
  R --> C[Correlate by entity and time]
  B --> C
  C --> L[Explain leads with evidence references]
  L --> A[Analyst review]
  A --> O[Local report]
```

Treat files and field contents as untrusted. Reject unsupported formats and
ambiguous times explicitly. Record parser version, time assumptions and import
counts in a case manifest. Mark interrupted imports incomplete and surface gaps
during review. Within each input, order equal timestamps by physical ordinal.

Keep case data on the analyst's machine. Disable telemetry, use bundled assets,
bind the UI to loopback and escape displayed fields. Restrict exports to
analyst-selected local destinations. The application assumes a trusted workstation
and cannot establish the authenticity of a source before acquisition.
