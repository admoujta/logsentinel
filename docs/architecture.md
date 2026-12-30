# Architecture

Phase 1 uses a single installable package under `src/logsentinel`. The src layout
makes tests exercise an installed distribution. The two independent modules are
`cli.py` (Typer and package metadata) and `events.py` (Pydantic boundary model).
The version command has no reason to load evidence or initialize storage.

## Target system

The diagram shows the intended local application. Only the CLI shell and event
contract exist today. Add modules when they acquire behavior and tests.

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
