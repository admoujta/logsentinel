# Phase 3 synthetic evaluation

## Reproduce

From the repository root with the development environment active, run

```sh
python -m pytest -q -s tests/test_evaluation.py
python -m pytest -q tests/test_analysis.py::test_high_cardinality
python benchmarks/analysis.py
```

The Linux benchmark requires the installed `logsentinel` command on PATH.
For local coverage install Coverage.py separately in the development environment,
then run `python -m coverage run --branch --source=logsentinel -m pytest`
and `python -m coverage report -m`.

## Matching and ground truth

The [16 scenario fixtures](../tests/test_evaluation.py) are distinct from
unit-test boundary cases and the generator used to measure speed. They use
fixed timestamps, fictional accounts and documentation IPs. Each case is
written to its own temporary JSONL file. Only the evaluator reads the
[separate intent labels](../tests/fixtures/detection/labels.json).
The rules use the default settings. No thresholds are fitted to these cases.

The unit is one scenario paired with one enabled rule. A prediction is positive
if at least one finding with that rule ID occurs in that file. A label is
positive if the scenario calls for reviewing that behavior, even when telemetry
is incomplete. Multiple leads for the same pair count once. A lead from another
rule cannot satisfy the label. The 16 files and 6 rules give 96 decisions.

| Ground truth | Lead emitted | No lead |
| --- | ---: | ---: |
| Review warranted | 8 TP | 2 FN |
| Benign or unrelated | 2 FP | 84 TN |

Pooled precision is 8 / (8 + 2) = 0.80. Recall is 8 / (8 + 2) = 0.80.
F1 is 2 × 8 / (2 × 8 + 2 + 2) = 0.80.

| Case | Error | Explanation |
| --- | --- | --- |
| 09 | LS-004 FP | Approved weekend maintenance fell outside the schedule. |
| 10 | LS-001 FP | An authorized client's stale credentials triggered a burst. |
| 11 | LS-002 FN | Slow account rotation never reached five distinct users in five minutes. |
| 12 | LS-003 FN | Missing host information prevented a reliable match. |

These labels describe fictional intent unavailable to the engine. They do not
prove malicious activity. The small authored set contains many unrelated
negative pairs. Decisions in one file are dependent. The score does not test
localization, duplicate volume or production prevalence. A larger independent
corpus and analyst feedback are needed before drawing operational conclusions.

## Full CLI performance

Linux, Python 3.14.10, seed 42, default rules. For each size the benchmark
generates one temporary JSONL source, then runs three fresh `logsentinel analyze`
processes. Time includes startup, evidence hashing, validation, block-checked
replay, ordering, detection and the human summary. Generation, independent
post-run hashing and full JSON serialization are outside the timing. Each trial
checks the digest and accepted count. Peak RSS is the largest child high-water
mark reported by Linux wait4, including the Python runtime.

| Events | Trial times (s) | Median (s) | Events/s | Peak RSS (MiB) | Leads |
| ---: | --- | ---: | ---: | ---: | ---: |
| 10,000 | 0.747469, 0.748182, 0.747462 | 0.747 | 13,378 | 46.28 | 3,750 |
| 100,000 | 5.923956, 5.831852, 5.761888 | 5.832 | 17,147 | 114.46 | 28,504 |

All trials accepted every row and preserved the source digest. The generator
cycles through repeated logins, successes and firewall activity. Its high lead
volume is intentional workload data and has no role in precision or recall.
Results depend on machine, cache state, schedules and event mix.

The [cardinality regression](../tests/test_analysis.py) presents 2,000 unique
synthetic IPv6 sources at the same time against a global budget of 128 groups.
It requires an explicit `max_groups` failure. CLI tests separately verify that
exhaustion of each budget suppresses all findings.
