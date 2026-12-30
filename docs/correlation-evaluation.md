# Synthetic incident grouping evaluation

Run from the root with the local environment active.

```sh
python -m pytest -qs tests/correlation/test_evaluation.py
python -m pytest -qs tests/test_evaluation.py tests/test_holdout.py
python benchmarks/correlation.py
```

## Evaluation unit

[Scenarios](../tests/correlation/scenarios.py) define deterministic JSONL rows
and manually specified finding inputs. Separate [development](../tests/fixtures/correlation/development.toml)
and [holdout](../tests/fixtures/correlation/holdout.toml) files declare intended
incident membership before matching. For example, `a1.5` is LS-001 on physical
record 5 of file a. A reference list in the controlled fixture ends in its
trigger ordinal. Byte-identical imports share a digest and use the first name.

The controlled run constructs immutable findings directly without executing
detection. The pipeline run writes temporary synthetic files and calls the
verified correlation service. Both use the same default policy and membership
labels. The [scorer](../tests/correlation/test_evaluation.py) maps predicted
IDs to the fixture inventory and fails on unexpected IDs. Absent intended
members still contribute missed pairs. Unlisted findings are separate singletons.
An approved recovery can be a valid group even when the operator is legitimate.

Score unordered pairs of distinct findings **within each case**. Pairs shared
by prediction and truth are TP. Extra pairs are FP and missing pairs are FN.
Pool counts before computing precision TP/(TP+FP), recall TP/(TP+FN) and
F1 2TP/(2TP+FP+FN). Undefined denominators yield no score. A merge counts one
predicted group spanning multiple truth groups. A split counts one truth group
spread across predictions, including singletons and missing members. Exact
matches require identical sets of at least two IDs. Uncorrelated counts include
only emitted findings left single. These measures exclude true negative pairs.

## Observations

Development covers nine cases including out-of-order records, overlapping
groups on one host, shared IPs and usernames, rotated and repeated evidence,
missing context, chaining and 256 distinct account/IP combinations. Holdout
covers ten additional cases. No holdout-specific settings are used.

| Suite and mode | Leads | TP / FP / FN | Precision | Recall | F1 | Merges | Splits | Exact / intended | Uncorrelated |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Development controlled | 277 | 10 / 0 / 1 | 100% | 90.91% | 95.24% | 0 | 1 | 6 / 7 | 263 |
| Development pipeline | 277 | 10 / 0 / 1 | 100% | 90.91% | 95.24% | 0 | 1 | 6 / 7 | 263 |
| Holdout controlled | 23 | 8 / 2 / 4 | 80% | 66.67% | 72.73% | 2 | 4 | 4 / 8 | 9 |
| Holdout pipeline | 22 | 6 / 2 / 6 | 75% | 50% | 60% | 2 | 5 | 3 / 8 | 9 |

Each row produced six incidents. Development missed the success without an
IP. Holdout merged unrelated service maintenance and chose a nearer unrelated
burst in the collision case. That choice also split the intended pair. IP
roaming, equal cross-file times and a 301-second gap explain the other three
controlled splits. The inclusive 300-second boundary matched. In the pipeline,
equal-tick duplicate suppression collapsed two intended attempts. The missing
LS-001 finding in `coarse_clock` cost two pairs and one exact match.

These are small authored examples with known intent. The holdout is separate
but unblinded. Pair counts are small and dependent within groups. The many
isolated accounts inflate singleton counts without contributing positive
pairs. No production accuracy estimate follows. The [Phase 3 evaluation](evaluation.md)
still measures rule-level detection independently, with original F1 of 80%
and holdout F1 of 56%.

## Complete CLI benchmark

Linux with Python 3.14.10, three fresh processes per workload. Measurements
include startup, source verification, replay, detection, grouping, final
checks and human output. Generation, external verification and full JSON
serialization are outside the timed region. Peak RSS is the maximum Linux
`wait4` child high-water mark across three runs. All twelve trials returned
complete status and stable counts. Every CLI digest matched independent
SHA-256 measurements before and after processing.

| Workload | Seconds across trials | Median s | Events/s | Peak MiB | Leads | Incidents | Uncorrelated | Comparisons |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10,000 seed 42 | 0.807296, 0.800854, 0.809041 | 0.807 | 12,387 | 48.31 | 3,750 | 1,250 | 1,250 | 1,250 |
| 100,000 seed 42 | 6.242178, 6.241177, 6.288406 | 6.242 | 16,020 | 126.66 | 28,504 | 8,002 | 12,498 | 8,006 |
| 12,000 in two files | 1.190220, 1.180676, 1.165031 | 1.181 | 10,164 | 56.58 | 4,000 | 2,000 | 0 | 2,000 |
| 10,000 distinct identities | 1.170004, 1.181225, 1.180338 | 1.180 | 8,472 | 63.75 | 10,000 | 0 | 10,000 | 0 |

The two-file test places five failures per identity in one file and each
off-hours success in another. The last workload uses a single timestamp and
10,000 distinct IPv6/account pairs, all successful. It exercises cardinality
without compatible bursts. Dense ambiguous candidates have separate budget
regressions. Against the supplied Phase 3 baseline of about 17,282 events/s
at 100,000 events, this run was about 7.3% slower by throughput. Hardware,
load, cache state and event mix affect comparisons across runs.

## Phase 4 publication review

Run `python -m pytest -qs tests/correlation/test_adversarial.py` to repeat the
[independent recount](../tests/correlation/test_adversarial.py). It reverses
input order, counts true pairs by summing n(n−1)/2 over intersections of
predicted and intended groups, and cross-checks the original scorer. Each
group with members outside any single counterpart counts as a merge or split.
The original development and holdout scores above were reproduced unchanged.

The separate [adversarial labels](../tests/fixtures/correlation/adversarial.toml)
cover twelve authored cases with eleven intended groups and seventeen intended
pairs. Each mode returned ten incidents. No threshold or detector changed.

| Mode | Leads | TP / FP / FN | Precision | Recall | F1 | Merges | Splits | Exact / intended | Uncorrelated |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Controlled | 31 | 11 / 3 / 6 | 78.57% | 64.71% | 70.97% | 3 | 5 | 6 / 11 | 9 |
| Pipeline | 30 | 9 / 3 / 8 | 75% | 52.94% | 62.07% | 3 | 6 | 5 / 11 | 9 |

Both modes merged unrelated service activity, chose a nearer unrelated burst
and assigned a burst to an earlier unrelated success. The latter two cases
also split intended groups. Clock skew, a missing address and overlapping
exports caused the other controlled splits. Two overlapping exports can have
distinct digests even when some observations coincide. Byte-identical copies
were counted once. Planned key rotation grouped correctly as a benign session.

The duplicate-tick and retransmission cases intentionally use identical rows
with different underlying explanations. Suppressing an exact repeat is correct
for retransmission. For two genuine attempts it loses LS-001 and two intended
pairs in the pipeline. The available log fields cannot distinguish these cases.
These small, deliberately difficult fixtures measure specific behaviors only.

### Benchmark after review fixes

The same Linux CLI harness verified all digests over twelve new trials.
Counts of findings, incidents, unmatched leads and comparisons matched the
original table for every workload.

| Workload | Seconds across trials | Median s | Events/s | Peak MiB |
| --- | --- | ---: | ---: | ---: |
| 10,000 seed 42 | 0.813892, 0.806045, 0.795442 | 0.806 | 12,406 | 48.18 |
| 100,000 seed 42 | 6.254426, 6.250959, 6.353882 | 6.254 | 15,989 | 126.31 |
| 12,000 in two files | 1.179044, 1.169192, 1.166356 | 1.169 | 10,263 | 56.65 |
| 10,000 distinct identities | 1.169870, 1.165906, 1.171401 | 1.170 | 8,548 | 63.50 |

A separate regression places 2,000 successes against four incompatible SSH
bursts under one identity. All 2,004 findings remain unmatched at exactly
8,000 comparisons. A limit of 7,999 aborts the case with empty stdout.
