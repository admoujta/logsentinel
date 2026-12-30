# Architecture

Phase 2 keeps one installable package under `src/logsentinel`. Typer handles
arguments and exit codes in `cli.py`. The ingestion service works independently
of the CLI, so future interfaces can share validation and provenance rules.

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

## Target system

The diagram includes future services, storage and analysis. Phase 2 stops at
normalized events and an in-memory summary.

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
  S --> M[Pandas and scikit-learn]
  S --> P[ReportLab PDF export]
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
during review. Order equal timestamps by source ID and record number.

Keep case data on the analyst's machine. Disable telemetry, use bundled assets,
bind the future UI to loopback and escape displayed fields. Restrict exports to
analyst-selected local destinations. The application assumes a trusted workstation
and cannot establish the authenticity of a source before acquisition.
