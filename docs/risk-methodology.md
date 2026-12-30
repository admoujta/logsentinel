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
