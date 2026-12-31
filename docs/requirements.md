# Requirements

The intended operator is an analyst working on a local workstation with authorized
copies of security logs. Development, demos and CI use synthetic inputs exclusively.

## Functional requirements

| ID | Capability | Acceptance criterion | Delivery |
| --- | --- | --- | --- |
| F1 | Identify the installed build | The version command prints the distribution version and exits successfully | Phase 1 |
| F2 | Validate normalized events | The model preserves provenance, normalizes time to UTC and rejects malformed fields | Phase 1 |
| F3 | Import local files | Count accepted and rejected records per source and preserve the original bytes | Phase 2 |
| F4 | Detect patterns in one file | Six configurable rules return deterministic leads with explanations, references, review steps and limitations | Phase 3 |
| F4a | Reject incomplete analyses | No leads escape a failed verification, interrupted replay, rejected input or exceeded budget | Phase 3 |
| F4b | Evaluate leads | Record scenario-level errors, runtime and peak resident memory on synthetic files | Phase 3 |
| F4c | Correlate incidents | Group compatible authentication leads into deterministic, explained timelines with digest and ordinal pairs | Phase 4 |
| F4d | Verify all sources | Withhold incidents on any failed analysis, integrity check or budget overrun. Count identical evidence once | Phase 4 |
| F4e | Evaluate grouping | Measure pairwise and exact membership, merges, splits and singletons on controlled and verified synthetic inputs | Phase 4 |
| F4f | Prioritize review | Rank each incident and unmatched finding once, with bounded factors, traceable references, unknown context and review steps | Phase 5 |
| F4g | Publish safely | Fail closed on incomplete evidence or resource exhaustion and retain every subject in complete JSON | Phase 5 |
| F4h | Evaluate ranking | Measure ranking errors on separate synthetic sets and verify source bytes across three trials per workload | Phase 5 |
| F5 | Identify behavioral anomalies | Fit only on supplied history and publish scores, thresholds, versioned numeric features and references after all checks | Phase 6 |
| F5a | Preserve independent review | Retain every rule trigger and unchanged Phase 5 priority alongside statistical deviations and forest alerts | Phase 6 |
| F5b | Evaluate anomaly detection | Compare four methods on separate labeled queues and verify core-only and ML installations | Phase 6 |
| F5c | Preserve a local case | Verify migrations, scoped provenance, atomic runs, pagination, audit history and recovery | Phase 7 |
| F6 | Explore a case | CLI and local dashboard agree on event counts for the same source and time interval | [Phase 8](dashboard-review.md) |
| F7 | Export investigation reports | Generate bounded, scoped PDFs with disclosure controls and verify against a detached reference | [Phase 9](reporting.md) |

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

Phase 2 tests exercise source
verification, bounded parsing, synthetic generation, normalization and CLI errors.
The offline design assumes local storage. Enforcement of network isolation belongs
to the operating environment. Phase 3 adds [detection tests and synthetic evaluation](evaluation.md).
A lead references the evidence digest and original physical positions. Phase 4 adds
[correlation checks and benchmark workloads](correlation-evaluation.md).
Phase 5 adds [explainable investigation priority](risk-methodology.md). Phase 6 adds
[behavioral evaluation](ml-evaluation.md) and [model safeguards](ml-security.md).
Phase 7 adds [local investigations](storage.md) and [persistence checks](storage-review.md).
Phase 8 adds [workstation checks](dashboard-review.md). Phase 9 covers
[report integrity](reporting-integrity.md) and [security review](security-audit.md).
