# Investigation schema v2

The [tables](../src/logsentinel/storage/sql/001.sql) and
[indexes](../src/logsentinel/storage/sql/002.sql) are the executable
specification. The diagram shows every declared foreign key. The migration
ledger is independent. A required parent can have zero children until
application validation and commit. Nullable associations are optional.

```mermaid
erDiagram
    migrations {
        INTEGER version PK
        TEXT checksum
        TEXT applied
    }
    cases ||--o{ sources : registers
    cases ||--o{ runs : owns
    cases ||--o{ audit : records
    sources ||--o{ events : contains
    sources ||--o{ run_sources : supplies
    runs ||--o{ run_sources : includes
    run_sources ||--o{ findings : produces
    findings ||--o{ finding_refs : cites
    events ||--o{ finding_refs : supports
    runs ||--o{ incidents : groups
    incidents ||--o{ members : orders
    findings ||--o| members : joins
    findings |o--o| assessments : individual
    incidents |o--o| assessments : grouped
    assessments ||--o{ assessment_refs : cites
    run_sources ||--o{ assessment_refs : scopes
    events ||--o{ assessment_refs : supports
    runs ||--o| models : fits
    models ||--o{ anomalies : flags
    run_sources ||--o{ anomalies : scopes
    events ||--o{ anomalies : anchors
    anomalies ||--o{ corroborations : links
    findings ||--o| corroborations : corroborates
    runs |o--o{ audit : concerns
    sources |o--o{ audit : concerns
```

## Data dictionary

C expands to case_id and R to case_id, run_id, in that order. Each row
below lists the entire primary key and all remaining columns. Columns are
non-null TEXT unless marked optional (?) or numeric (INTEGER, except REAL
as specified). Times are UTC ISO 8601 strings with microsecond precision.
IDs assigned by the case service are 32 lowercase UUID hex characters.
Domain IDs, evidence digests and fingerprints retain their engine values.
No cascade deletes are defined.

| Table | Primary key | Other fields and meaning |
| --- | --- | --- |
| migrations | version (positive integer) | checksum of packaged SQL bytes (SHA-256), applied timestamp |
| cases | C | title (1–160), description (≤2048), analyst? (1–64), status, priority, created, modified, closed?, closed_by? |
| sources | C, digest | locator (private local path), bytes (positive integer), format, imported, verified (integer 1), accepted (integer 1–150000), rejected (integer 0) |
| events | C, digest, ordinal (positive integer) | occurred, action, outcome (success, failure or unknown), host?, user?, source_ip? |
| runs | R | kind (rules or ml), engine (package version), config_id, started, finished, status (COMPLETE or FAILED), nonnegative integer counts for events, findings, incidents, assessments and anomalies |
| run_sources | R, digest | Links a run and its verified case evidence |
| findings | R, finding_id | digest, rule_id, rule_version, severity (lowercase band), observed (last observation), payload |
| finding_refs | R, finding_id, ordinal (integer) | digest constrained to finding source, position (nonnegative integer, unique within finding) |
| incidents | R, incident_id | observed (last observation), payload |
| members | R, incident_id, position (integer 0–2) | finding_id, unique in run |
| assessments | R, assessment_id | finding_id? or incident_id?, score (integer 0–100), level, policy_id, payload |
| assessment_refs | R, assessment_id, digest, ordinal (integer) | Links an assessment to a run source and a physical observation |
| models | R | model_id, algorithm, experimental (integer 1), payload |
| anomalies | R, anomaly_id | digest, ordinal (first record, integer), observed (window start), score and threshold (REAL, score strictly greater), payload |
| corroborations | R, anomaly_id, finding_id | Links a flagged window to a rule trigger, at most once per finding in the run |
| audit | entry (integer) | C, run_id?, at, actor (1–64), action, outcome (OK, FAILED or DUPLICATE), digest? |

Cases have one of OPEN, IN_PROGRESS, RESOLVED and CLOSED. Only CLOSED
has both closure fields. Priority and risk levels use LOW, MEDIUM, HIGH
and CRITICAL. The engine validates detailed result semantics. SQL enforces
one assessment subject, unique per kind and run. Reference keys include
the digest wherever an ordinal could otherwise be ambiguous. The event
foreign key to sources is deferred until commit for bounded replay.
A finding has an additional unique key on R, finding_id, digest for
the composite reference from finding_refs.

Payloads are data-only JSON snapshots. Findings retain rule explanations
and review guidance. Incidents retain ordered timelines, strategies and
links. Assessments include contributions, missing context, policy and
recommendations. Model cards retain algorithm settings, environment,
training and calibration manifests and thresholds. Only flagged windows
are stored, including the full ordinal list, feature values, deviations
and corroboration IDs. The first ordinal is a relational anchor. Other
window ordinals are retained in the validated snapshot. Search columns
deliberately duplicate selected values to avoid parsing JSON in SQLite.
There is no deserialization of executable estimator objects. Schema
integrity checks cannot authenticate manually edited payloads.

## Index dictionary

Composite primary keys provide exact scoped lookups. Most tables use
WITHOUT ROWID. Secondary indexes below are ordered left to right, ascending
unless marked DESC. SQLite can also walk an index backwards.

| Index | Columns after case_id unless stated |
| --- | --- |
| case_state | status, created, case_id (no leading case_id) |
| case_date | created, case_id (no leading case_id) |
| case_audit | at, entry |
| case_runs | finished, run_id |
| event_time | occurred, digest, ordinal |
| run_digest | digest, run_id |
| finding_time | observed, run_id, finding_id |
| finding_rule | rule_id, observed, run_id, finding_id |
| finding_level | severity, observed, run_id, finding_id |
| finding_source | digest, observed, run_id, finding_id |
| incident_time | observed, run_id, incident_id |
| incident_identity | incident_id, run_id |
| risk_rank | score DESC, run_id, assessment_id |
| risk_band | level, score DESC, run_id, assessment_id |
| risk_source | digest, run_id, assessment_id |
| anomaly_time | observed, run_id, anomaly_id |

Association predicates use EXISTS with bound parameters. Combined filters
may scan more entries than a simple indexed lookup. Offset cost grows
with depth. The service issues one SELECT for a result page after case
validation, with no per-result queries.

## Phase 7.1 physical layout

The two SQL migrations and all keys remain byte-identical. Fresh stores
request 16 KiB pages before the first transaction. This increases the local
payload limit for WITHOUT ROWID records. Existing stores and snapshots retain
their original page size. No automatic conversion or VACUUM runs. The page
count limit is computed from the actual page size. The service caches at
most three **expected** schema tuples keyed by packaged migration bytes.
It still reads each live schema and migration ledger on every open.

Risk pages with an offset select the ordered case, run and assessment keys
first, then join on all three columns for only the requested payloads.
Both orders use the same score and deterministic tie breakers. The unfiltered
slice uses the covering risk_rank index. Complex filters can require extra
lookups. This reduces overflow reads while leaving offset traversal linear.
