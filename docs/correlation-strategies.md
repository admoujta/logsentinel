# Correlation strategies

An incident is a hypothesis about related authentication activity. A legitimate
password correction or scheduled service restart can explain multiple findings.
Confirm account ownership, source scope, clock accuracy and maintenance windows
before escalating. ATT&CK references describe possibilities inherited from rules.

## Policy version 1.0

| ID | Criterion | Constraint |
| --- | --- | --- |
| LC-001 | UTC trigger proximity | Gap at most `window_seconds`. The whole observed span must fit `max_duration_seconds`. |
| LC-002 | Exact normalized source IP | Required by default. Shared gateways and NAT cannot establish identity. |
| LC-003 | Exact single account label | Preserve domain qualifiers, case and Unicode. Missing or multiple labels are ambiguous. |
| LC-004 | Exact single host label | Scope the account to this host. Host aliases and different host labels stay separate. |
| LC-005 | Authentication sequence | One eligible failure burst followed by a success lead, or two rules on the same success. |
| LC-006 | Cross-file matching | Permit strict time ordering across distinct verified digests using the same context policy. |

All six are enabled by default. LC-001, LC-003, LC-004 and LC-005 are mandatory
for any grouping. Set `enabled_strategies = []` to return only uncorrelated IDs.
Remove LC-006 to isolate each digest. The default `ip_user_host` context also
requires LC-002. With `user_host`, IP changes and missing IPs are allowed.
LC-002 then records matching IPs when enabled. For example, to isolate files
and accept roaming users while still explaining matching addresses, use

```toml
required_context = "user_host"
enabled_strategies = ["LC-001", "LC-002", "LC-003", "LC-004", "LC-005"]
window_seconds = 90
max_duration_seconds = 360
```

Use that relaxation only after verifying host and identity namespaces. Identical
unqualified labels across tenants or recycled hostnames are indistinguishable.
Keep unrelated environments in separate runs.

## Sequence selection

1. Deduplicate identical finding IDs. Conflicting payloads abort. Sort by UTC
   trigger time, digest, physical trigger ordinal and rule ID. The trigger is
   the last reference in the detector's chronological sample. Earlier evidence
   can predate the first trigger in the timeline.
2. Index LS-001 login bursts and LS-005 SSH bursts by account, host, optional
   IP and optional file scope. Exclude LS-002 and LS-006 from matching. A
   multi-account sample or source-wide firewall rule lacks sufficient identity
   context. Keep excluded findings in unmatched output.
3. Bundle LS-003 recovery and LS-004 off-hours findings only when they share
   one physical success and matching context. Either can also stand alone
   as a candidate success. A shared clock tick across files cannot prove order.
   Within one file, a lower ordinal breaks a tie.
4. Search the matching queue newest first. Reject expired triggers and spans
   exceeding policy. For a same-file recovery, an LS-001 trigger must be at or
   after its first observed failure, comparing UTC time and then physical
   ordinal. An earlier sequence can end on the same clock tick. The default
   recovery sample retains its first failure. For LS-005, require every burst
   ordinal in the same file's LS-003 failure sample. This guards against SSH
   groups with missing or mixed usernames. An off-hours success alone cannot
   corroborate such a burst.
5. Consume at most one burst per success. A paired recovery and off-hours
   finding share a trigger, so the same corroboration supports both edges.
   Without a matching burst, the same-record pair can still form an incident.
   Emit one explanation per pair. No success re-enters the index. No connected
   component can grow through an intermediate member.

Link explanations preserve the trigger gap to microsecond precision, identify
optional IP matches and describe SSH corroboration. Latest compatible means
the newest eligible pending burst under the deterministic ordering above.
The greedy choice is deterministic and may pick the wrong burst. An incident
contains two or three findings. Repeated failures across files cannot combine
to meet a detection threshold. Overlapping exports with different bytes can
produce duplicate leads. Separate digests imply neither independent observations
nor distributed attacks. Sampled references can hide corroboration and cause
missed links. See the [measured error cases](correlation-evaluation.md).
