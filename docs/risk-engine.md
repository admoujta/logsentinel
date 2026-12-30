# Offline risk assessment

Use the installed package with verified local inputs and an optional policy.

```python
from pathlib import Path

from logsentinel.risk.config import load_config
from logsentinel.risk.engine import assess

policy = load_config(Path("configs/risk.toml"))
case = assess([Path("data/synthetic/events.jsonl")], config=policy)
for item in case.assessments:
    print(item.score, item.classification, item.rule_ids)
```

## Verification and ranking

The entry point accepts paths only. The [correlation service](correlation-engine.md)
runs detection and grouping once per case with the same verification and
work limits as before. A private preparation step uses full findings before
the final descriptor replay, close and path checks. No preliminary assessment
is returned. Rejected records, partial delivery, integrity failures, interruption
or exhaustion invalidate the case. Discard the entire run on any exception.

The ranker consumes each unique finding ID once, checking actual incident
members against the verified inventory and rejecting missing or reused IDs.
Each assessment validates the subject ID against its sole finding ID or the
Phase 4 incident digest of its member IDs. This checks structural consistency.
Only the verified pipeline establishes provenance from the supplied files.
Every incident and every ungrouped finding receives one assessment. The
assessment limit aborts the case before scoring. There is no truncation.
All subjects share one queue sorted by descending score then ascending subject
ID, including high-severity singletons. Ties convey equal priority. See the
[scoring policy](risk-methodology.md) for details.

Keep digest, corresponding parser format (same index in the result) and
one-based original physical ordinal together. Membership IDs and rule IDs
are in timeline order. References are the sorted union of detector samples.
Repeated imports are checked but contribute once. Separate subjects can
share records, for instance a spray and a burst. Never sum scores across
subjects. Different digests can contain the same activity. No cross-export
event identity or statistical independence is assumed.

All upstream limitations apply. Use authorized immutable local copies on a
trusted filesystem. Sequential final checks cannot guarantee an atomic
multi-file snapshot. A writer could still alter one file after its last check.
Digests cannot establish authenticity before acquisition or clock accuracy.
A mistaken match can change priority. Verify business context and the original
observations before escalation. No automated response or external lookup occurs.

With F unique findings, R retained references, A assessments and L configured
labels, additional ranking time is O(F + R + A log A + L) for bounded detector
samples and expected hash operations, with O(F + R + A + L) additional space.
A per-case cache holds up to 256 immutable factor breakdowns keyed only by
counts, severity level and flags. Each subject keeps its own provenance.
This excludes upstream analysis and grouping. Limits are logical budgets,
not process memory quotas.

## Command and output

```sh
logsentinel risk --input data/synthetic/events.jsonl
logsentinel risk --input data/synthetic/events.jsonl --input data/synthetic/edge.firewall --config configs/risk.toml --json
```

The default view uses one-based digest order and record numbers such as
`S1#3`. It omits paths, hashes, usernames, host labels and addresses. It
shows the first 20 subjects, counts ungrouped high and critical severity
findings, and includes the highest ranked such finding if outside the preview.
Its displayed rank is unchanged. The completion line follows the preview.

JSON has one assessments array ordered by priority, including factor budgets,
explanations, thresholds, links to subject and member IDs, parallel rule and
severity arrays, missing context, references, review actions and limitations.
The summary includes all four band counts, even when empty. Duration includes
verification and scoring and excludes rendering. Exit 1 means rejected records.
Exit 2 means a handled configuration, resource, integrity or output failure.
Diagnostics use stderr. Require exit 0 and a fully parsed JSON document with
the final `complete` field true. An interrupted stream may contain sensitive
partial data. Protect both views and never redirect onto an input.
