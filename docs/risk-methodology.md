# Investigation priority policy 1.0

A score orders leads for human review. It has no probability interpretation.
Integrity is a prerequisite to publication and earns zero points. Correlation
quality describes the observed relationship, even if it has a benign cause.

## Settings and identity

[Local TOML](../configs/risk.toml) is optional, verified and limited to 64 KiB.
Unknown fields and coercions fail. The four integer weights range from 0 to
100 and must total 100. Each factor rounds down independently. Default bands
are LOW 0–29, MEDIUM 30–59, HIGH 60–79 and CRITICAL 80–100. Override the
three inclusive lower thresholds with strictly increasing integers in 1–100.
Changing weights can make bands unreachable. The defaults prioritize existing
severity, then sequence quality. Repetition alone can add at most 20 points.
These are design judgments without statistical calibration.

Set frequency_saturation to 1–10, bounded by the default detector sample.
The critical_assets and sensitive_accounts arrays accept up to 1,024 unique
[v1 labels](event-schema.md) each. Keep these private. max_assessments accepts
1–200,000 and defaults to 60,000. The correlation table accepts the existing
[Phase 4 settings and limits](correlation-engine.md).

The policy ID is SHA-256 over the fully populated configuration encoded as
compact ASCII JSON with sorted keys, context arrays and enabled strategies.
This includes workload ceilings. Protect the fingerprint too, as small policy
changes can be guessed. Assessment IDs hash the ASCII slash-separated fields
`risk/1.0/<policy ID>/<subject type>/<subject ID>`. The subject is an existing
finding or incident. Input order, file paths, presentation and run time have
no role. Preserve the policy and installed software version for reproduction.

## Factors

| Factor | Default points | Calculation |
| --- | ---: | --- |
| Severity | 10 / 20 / 30 / 40 | Highest low / medium / high / critical severity, in quarters of the weight |
| Correlation quality | 0 / 15 / 25 | No sequence, a linked burst and later success (3/5), or direct LS-003 recovery (5/5) |
| Frequency | 0–20 | Weight × min(n, saturation) divided by saturation |
| Security context | 0–15 | Two fifths each for a configured critical host and sensitive account, one fifth for LS-004 |

A direct recovery demonstrates ordering within one detector window and exact
account, host and IP context, even for an ungrouped finding. A burst linked
only by Phase 4 carries less weight. It might cross files, use relaxed matching
or span a password correction. A second rule on the same successful observation
adds no sequence credit. Off-hours timing contributes only a small context
increment because schedules, shared services and maintenance often explain it.
Default rules use weekdays 08:00–18:00 UTC. No points come from IP reuse,
a source count, ATT&CK mappings or the number of alerts.

For n, take the union of physical failure or denial ordinals within each
digest across the subject's members. Remove successful triggers from both
LS-003 and LS-004 samples before counting. Use the largest per-digest count.
This conservative choice avoids summing overlapping exports that cannot be
proven independent. LS-002 samples distinct accounts. LS-006 samples denials.
Sampling can understate activity. With default settings a recovery retains
at most nine failures plus its success. Saturation at eight lets repeated
attempts increase priority while bounding the influence of noisy retries.
Increasing the retained count with all other factors fixed cannot reduce
priority. Regrouping or changing context can change the comparison.

Match only one distinct sampled label per dimension, with exact case and
Unicode. Absent, ambiguous and unlisted labels receive zero points and an
explicit unknown indicator. A match describes a sampled label, with no claim
about every record or account ownership. Confirm namespace and policy scope
independently. A configuration entry is an analyst assertion.

For five distinct failed logins then an off-hours recovery on one host, three
rules can cite six records. The default score is 30 + 25 + 12 + 3 = 70 (HIGH).
With both context matches it becomes 82 (CRITICAL). A stand-alone high severity
spray across five sampled accounts scores 30 + 0 + 12 + 0 = 42 (MEDIUM)
without context. A severity is an input to priority. The default detectors
emit at most high severity, so their theoretical ceiling is 90.
