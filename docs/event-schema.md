# Normalized security event v1

`logsentinel.events.SecurityEvent` describes one observation. Within a case,
the pair of source ID and one-based record number locates the original record.
The future importer must assign unique source IDs and enforce pair uniqueness
across records. The model validates one event at a time.

| Field | Contract |
| --- | --- |
| schema_version | String literal "1", supplied by default |
| source_id | Required label identifying a source in the case manifest |
| record_number | Required positive integer, counted before skipping invalid records |
| timestamp | Required timezone-aware datetime or ISO 8601 text with offset, stored in UTC |
| action | Required label for the observed activity |
| outcome | success, failure or unknown. Defaults to unknown |
| host, user | Optional labels, default null |
| source_ip | Optional IPv4 or IPv6 text, default null |

Labels contain 1–256 characters with at least one non-whitespace character
and no ASCII control characters. Extra fields are rejected. Instances are frozen.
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
