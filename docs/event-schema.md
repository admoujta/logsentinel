# Normalized security event v1

`logsentinel.events.SecurityEvent` describes one observation. The model
validates one event at a time. Phase 2 preserves source-supplied identifiers.
For missing identifiers it uses the SHA-256 of the original file and the one-based
record position. The verified file digest and physical ordinal identify an input
even when embedded IDs collide. See [ingestion](ingestion.md) for the precise
position rules and accepted timestamp profile. The [case store](storage.md) counts identical
bytes once per investigation. Record separate acquisition histories externally.

| Field | Contract |
| --- | --- |
| schema_version | String literal "1", supplied by default |
| source_id | Required source label or digest-derived identifier |
| record_number | Required positive integer supplied by the source or derived before rejecting records |
| timestamp | Required timezone-aware datetime or ISO 8601 text with offset, stored in UTC |
| action | Required label for the observed activity |
| outcome | success, failure or unknown. Defaults to unknown |
| host, user | Optional labels, default null |
| source_ip | Optional IPv4 or IPv6 text, default null |

Labels contain 1–256 characters with at least one non-whitespace character
and no C0 or C1 control characters or DEL, including in the required non-whitespace position. Extra fields are rejected. Instances are frozen.
Keep original timestamps and raw payloads in the source copy. Add a new schema
version and migration tests for incompatible changes.

## Synthetic example

```json
{
  "schema_version": "1",
  "source_id": "demo-auth",
  "record_number": 7,
  "timestamp": "2026-01-01T01:00:00+01:00",
  "action": "login",
  "outcome": "failure",
  "host": "demo-host",
  "user": "demo-user",
  "source_ip": "192.0.2.1"
}
```

The normalized time is midnight UTC. A failed login alone establishes only
the reported outcome. Use `SecurityEvent.model_json_schema()` for structural
metadata and the Python validators for full runtime checks.
