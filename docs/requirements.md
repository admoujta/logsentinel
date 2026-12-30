# Requirements

The intended operator is an analyst working on a local workstation with authorized
copies of security logs. Development, demos and CI use synthetic inputs exclusively.

## Functional requirements

| ID | Capability | Acceptance criterion | Delivery |
| --- | --- | --- | --- |
| F1 | Identify the installed build | The version command prints the distribution version and exits successfully | Phase 1 |
| F2 | Validate normalized events | The model preserves provenance, normalizes time to UTC and rejects malformed fields | Phase 1 |
| F3 | Import local files | Count accepted and rejected records per source and preserve the original bytes | Phase 2 |
| F4 | Detect and correlate | A synthetic multi-event scenario yields a lead with rule ID, time window, rationale and linked records | Planned |
| F5 | Identify behavioral anomalies | Display the score, baseline scope, model version and contributing observations | Planned |
| F6 | Explore a case | CLI and local dashboard agree on event counts for the same source and time interval | Planned |
| F7 | Export incident reports | A local PDF includes scope, evidence references, uncertainty and analyst review notes | Planned |

## Non-functional requirements

| ID | Constraint | Verification |
| --- | --- | --- |
| N1 | Offline operation | Run with outbound access denied. Check for zero external requests including telemetry, enrichment and remote assets |
| N2 | Confidentiality | Inspect diagnostics, repository and CI artifacts for synthetic sentinel values. Exclude raw records and secrets |
| N3 | Integrity | Compare source digests before and after import. Trace each finding to immutable record references |
| N4 | Resilience | Test invalid encodings, oversize records and interrupted imports. Bound memory with batches and flag incomplete cases |
| N5 | Reproducibility | Repeat a case with identical inputs, configuration, software versions and random seed. Compare ordered results |
| N6 | Maintainability | Run Ruff, formatting and Pytest against the installed package on Python 3.12 through 3.14 |
| N7 | Analyst control | Verify findings explicitly state uncertainty. Never initiate blocking, exploitation or other automated response |

Pipeline verification applies as components ship. Phase 2 tests exercise source
verification, bounded parsing, synthetic generation, normalization and CLI errors.
The offline design assumes local storage. Enforcement of network isolation belongs
to the operating environment. Persistence and finding-related criteria remain open.
