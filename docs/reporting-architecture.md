# From an analysis run to an A4 report

```mermaid
flowchart LR
  A[Typer or Streamlit] --> B[Validated request]
  B --> C[Complete run and request audit]
  C --> D[Scoped SQLite read transaction]
  D --> E[Optional CLI evidence checks]
  E --> F[Disclosure projection]
  F --> G[Local ReportLab vector canvas]
  G --> H[Canonical detached manifest]
  H --> I[Validate bytes and reference]
  I --> J[Private directory or session memory]
  J --> K[Verification and completion audit]
  K --> L[Return success]
```

The [package](../src/logsentinel/reporting) keeps interfaces separate from
the report service. The service holds an identity-checked audit connection.
A separate connection reads the run, current case metadata, run sources,
group counts, ordered details and optional history inside one read transaction.
All identifiers are bound parameters. Only case history and current case
metadata extend beyond the run. Nothing recalculates the analysis. A later
case rename, repeated registration or a new audit entry can change the
next report about the same run.

The case database stores a configuration fingerprint and engine release.
Reports retain those fields and available policy and model IDs. They
cannot reconstruct absent historical TOML, acquisition facts, missing
inputs or pre-import activity. The stored v1 rule IDs resolve to local
guidance. Incident member IDs connect timeline triggers to findings.
Source keys connect physical ordinals to full digests. Observation samples
are those preserved by the detector. Individual priority components use
earned and possible points in the order severity, correlation, frequency,
context. No scores are summed across subjects.

## Limits and ordering

| Resource | Contract |
| --- | --- |
| Sources | All run inputs, at most 32. Missing counts or excess fail |
| Summary distributions | At most 24 rule and band groups and four priority bands. Bars show fractions of the corresponding total |
| Findings | Critical first, then high, medium and low, then rule and finding ID |
| Incidents and anomalies | Earliest observed first, then stable ID |
| Assessments | Descending score, then assessment ID. Executive selects three per subject type |
| Forensic history | Most recent attempts and audit entries first. The current completion is necessarily outside the read snapshot |
| Detail | Up to 120 rows per section, or 10 with the short option. Missing sections and omitted counts are explicit |
| Memory | 8 MiB aggregate string budget on detail and inventory queries, SQLite 1 MiB individual value/row limit, separate bounded model card |
| Layout | 4,096 characters per wrapped field, measured 700-point block maximum, 96 A4 pages, 4 MiB PDF and 32 KiB canonical manifest |

A row stays on one page. Headers repeat when a table crosses a page.
Exceeding a hard limit fails closed. Unicode is normalized to NFC, with
unsupported glyphs represented as bracketed Unicode code points. Literal
canvas drawing avoids interpreting XML, links or inline image tags.
Bitstream Vera is loaded from the installed ReportLab distribution.
The shield uses vector geometry from the local dashboard logo. Rendering
is serialized within a process to protect ReportLab font state.

ReportLab is optional. A core installation can verify a pair without
loading any PDF parser. The pypdf parser belongs to the separate test
extra. Bandit and pip-audit belong to the audit extra. The dashboard uses
the existing Streamlit component API with static code and session data.
Browser Blob links are released on component teardown. This avoids
placing private downloads in a shared file directory or HTTP media cache.
