# Local ML trust boundary

Only invoke the analysis service with authorized immutable POSIX files and
a trusted local Python environment. Follow the [ingestion contract](ingestion.md)
for formats, UTC timestamps, physical ordinals and path restrictions. Keep
package installation separate from evidence analysis. No external service,
enrichment, telemetry, downloaded model, serialized estimator or automatic
response is involved. Never accept a pickle or joblib model from an analyst.
The estimator exists only in memory and is discarded on return.

Each supplied file stays open under the original descriptor-based guard.
Verified replay stages bounded observations, requires contiguous delivery,
zero rejections and matching evidence digests, and discards exact same-tick
duplicates. Repeated imports cost capacity and must verify. Identical bytes
with conflicting parsers are rejected. A digest used across roles aborts
the entire run. Nonidentical exports can overlap. Check provenance and time
quality before assigning roles. All raw rows, including ignored actions, must
respect strict bucket separation between fitting, calibration and case.

The investigation goes through the unchanged rule, correlation and risk
path in a second verified read. Compare accepted counts, digests, parser
selections and duplicate counts across both paths. Match findings by their
trigger digest and physical ordinal. Reject any unassigned trigger. After
inference recheck blocks, full digests, identities and path bindings of all
roles, then sweep bindings again after closing all descriptors. A successful
return confirms those sequential checks. They cannot produce an atomic
multi-file snapshot, authenticate acquisition or prevent changes after the
last check. Work from read-only copies. Keep configuration and the analyst's
choice of evidence under separate change control.

Treat even verified historical records as potentially poisoned. Check for
incident periods, replayed exports, maintenance bursts, stale ownership and
coverage gaps. Poisoning can normalize abuse or move the calibration cutoff.
No automatic cleaning or trust classification occurs. Use held-out evaluation
and review the rules even when no anomalies fire. Preserve original evidence
and model metadata for independent reproduction.

## Capacity

[ML TOML](../configs/ml.toml) is limited to 64 KiB. Unknown fields, invalid
types, non-finite values and out-of-range settings fail. Values below are
inclusive. Limits abort the case without sampling away results.

| Setting | Default | Range and scope |
| --- | ---: | --- |
| max_files | 12 | 1–32 imports across roles |
| max_bytes | 268435456 | 1–536870912 bytes across imports |
| max_events | 200000 | 1–400000 records before duplicate suppression |
| max_windows | 100000 | 1–200000 samples per partition |
| max_profiles | 50000 | 1–200000 keys in history and separately in any one bucket |
| max_anomalies | 50000 | 1–100000 forest alerts |
| profile_min_windows | 3 | 2–100 active buckets |
| trees | 100 | 10–256 |
| sample_size | 256 | 16–1024, capped by fit size |
| percentile | 95 | 50–99 |
| threshold | calibrated | Optional fixed cutoff from 0 to 1 |
| seed | 42 | 0–4294967295 |

[Phase 4 limits](correlation-engine.md) still apply to the distinct case
files. The most restrictive relevant budget wins. Sorting N records takes
O(N log N) time. Feature aggregation is expected linear after sorting, with
fixed-width arrays per window and a bounded key map. Forest work depends on
trees, training sample size and scored windows. Budget for all source labels,
arrays, findings, references, risk results and model allocations together.
Logical ceilings cannot guarantee an OS memory quota. A hard kill can leave
partial output without diagnostics. Discard it.
