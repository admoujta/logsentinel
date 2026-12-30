# Incident correlation engine

Use `logsentinel correlate` or call the offline Python service directly.

```python
from pathlib import Path

from logsentinel.correlation.config import load_config
from logsentinel.correlation.engine import correlate

policy = load_config(Path("configs/correlation.toml"))
case = correlate([Path("data/synthetic/events.jsonl")], config=policy)
for incident in case.incidents:
    print(incident.incident_id, incident.rule_ids)
```

## Trust boundary

1. Read optional UTF-8 TOML through the [verified file interface](ingestion.md)
   with a 64 KiB ceiling. The default requires no file. Each input must have a
   recognized format and reside on a trusted local POSIX filesystem.
2. Open and fingerprint each path read-only. Keep that descriptor and its
   original block hashes through grouping. Call [analyze](detection-engine.md)
   separately for each import with default Phase 3 rules, UTC schedule and
   reduced remaining budgets. Require a successful full replay, matching
   digest, positive accepted count, zero rejections and in-range references
   to that same digest. No public operation accepts precomputed finding JSON.
3. Count each distinct digest once. Check repeated imports too and reject
   conflicting parser selections or inconsistent analyses of identical bytes.
   Duplicate finding IDs count once in the result. Every generated lead,
   including copies, consumes the workload budget. The reported
   event count includes accepted records before per-source duplicate suppression
   and excludes repeated imports. Different digests may still overlap in content.
4. Apply [the matching policy](correlation-strategies.md) in private memory.
   Validate the resulting timelines and enforce all caps. Re-read the original
   descriptors, checking blocks, full hashes, metadata and path bindings before
   returning a result. After every descriptor has closed, recheck every original
   path binding to catch changes during another source's cleanup. No original
   is opened for writing.
5. Trust only a normal return. Discard the case on `IngestionError`,
   `IncompleteAnalysis` or interruption. Exit 1 indicates rejected records,
   exit 2 signals configuration, resource, integrity or other handled failure.
   The CLI sends safe diagnostics to stderr. A hard kill may produce no diagnostic.

Final checks detect changes during the run within the filesystem assumptions.
They cannot authenticate acquisition, guarantee synchronized clocks, lock out
writers or provide an atomic filesystem snapshot across independently writable
paths. A file can still change after its own last metadata check, even while
another path is being checked. Use immutable local copies.
Evidence and settings stay on the workstation. No external enrichment, telemetry,
persistence, response action or risk score is involved.

## Configuration and capacity

Use [the reference TOML](../configs/correlation.toml). Omitted keys retain
defaults. Unknown keys, type coercions, duplicate or unknown strategies and
unsafe combinations fail with `invalid_correlation_config`. The [strategy
guide](correlation-strategies.md) explains `enabled_strategies` and
`required_context`. Correlation settings never change detection thresholds.

| Setting | Default | Allowed range | Meaning |
| --- | ---: | ---: | --- |
| window_seconds | 300 | 1–86400 | Inclusive trigger separation |
| max_duration_seconds | 600 | 1–604800 | Inclusive earliest observation to last trigger |
| max_files | 8 | 1–32 | All imports including copies |
| max_total_bytes | 268435456 | 1–1073741824 | Sum of input file sizes |
| max_total_events | 200000 | 1–1000000 | Accepted observations before deduplication |
| max_total_findings | 60000 | 1–200000 | All generated leads including repeated imports |
| max_candidate_comparisons | 500000 | 1–5000000 | Attempted burst comparisons and same-trigger or additional links |
| max_incidents | 30000 | 1–100000 | Output groups |
| max_findings_per_incident | 3 | 2–3 | Members in one group |
| max_evidence_references | 30 | 1–300 | Unique physical pairs in one group |

A window or duration miss leaves leads available as singletons. Exceeding a
capacity aborts the whole case, including a valid triple when the cap is two.
The existing 256 MiB file, 64 KiB record, 150,000 event, 20,000 active group
and 50,000 finding limits still apply per file. A first validation pass can
read all permitted bytes before the replay enforces the event cap. Existing
findings sample at most ten references and retain their observation count.
Correlation keeps all supplied references. Plan for long labels, open descriptors
and the Python runtime. These limits provide logical bounds, not OS quotas.

## Result and output

`CorrelationResult` holds sorted unique digests, repeated import count, unique
source event and finding totals, comparisons, incidents and uncorrelated IDs.
Every unique finding belongs to one incident or remains uncorrelated. The
frozen `SecurityIncident` carries its full findings in trigger order, including
detector samples, and derives its identifiers, time range, entities, evidence
pairs, recommendations and indicative ATT&CK references from that timeline.
Each pair has one directed link identifying the strategies and reason. The
incident ID hashes the slash-separated string `incident/1.0` followed by the
sorted finding IDs, each preceded by a slash. Paths and input order cannot
change the ID. Record the policy separately for reproducibility.

Human output limits presentation to 20 incidents. JSON serializes every incident
individually, escaping non-ASCII characters, and places `"complete": true` last.
Require exit 0 and a fully parsed document with that final flag. Partial stdout
can contain sensitive data even when serialization fails. Never redirect
output onto an input. Protect identifiers, timestamps and hashes, and escape
values again when rendering decoded data. Duration covers analysis and final
verification. Benchmarks also include process startup and human rendering.

## Complexity

For B imported bytes, per-file event counts Nᵢ, F findings, C charged comparisons
and R retained references, the expected time with hash indexes is
O(B + Σ Nᵢ log Nᵢ + F log F + C + R) under fixed rule, label and sample limits.
Each deque expires old bursts from its front on lookup. Removing a match costs
at most the backward scan already charged. Dormant contexts may retain expired
bursts until lookup or case end. A dense ambiguous context can require many
failed comparisons, bounded by the case budget. Space is O(max Nᵢ + F + R +
B / block_size + file_count) with 64 KiB blocks. Output streaming avoids
building a second complete incident tree.
