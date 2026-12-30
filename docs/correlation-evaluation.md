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
