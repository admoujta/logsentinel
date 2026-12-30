# Synthetic priority evaluation

Run from the repository root in the local environment.

```sh
python -m pytest -qs tests/risk/test_evaluation.py
```

## Independent priorities

The [development](../tests/fixtures/risk/development.toml) and
[holdout](../tests/fixtures/risk/holdout.toml) manifests assign review intent
independently of the scoring formula. Grade 0 means expected or approved,
1 means routine follow-up, 2 means prompt investigation and 3 means urgent.
These are scenario judgments. For instance, an unauthorized spray warrants
urgent review even without a subsequent success. An approved key rotation
needs none even if the login sequence looks unusual.

The [evaluator](../tests/risk/test_evaluation.py) writes one temporary JSONL
queue per split with distinct contexts, fixed dates and fictional identities.
Only activity, position, split, count and hour affect the generated records.
Scenario names and grades never enter the engine. Each queue contains one
retransmitted record and is imported twice. The test checks that importing
once gives identical assessments. Physical ordinals map each assessment back
to one intended subject. A missing, extra or cross-scenario result fails the
test. In shared-service cases two operators may use the same identity and
gateway. An apparent sequence can join unrelated actions. The separate 512
identity regression tests completeness without padding ranking metrics.

Use the delivered queue including deterministic ID tie breaks. Pairwise
accuracy divides correctly ordered pairs by all pairs of unequal grade.
An inversion places a lower grade first. Precision@5 counts grades 2–3 in
the first five positions divided by five. NDCG@5 sums (2^grade − 1) divided
by log2(rank + 1), starting at rank 1, through rank 5 and normalizes by the
ideal descending-grade sum. Zero ideal gain is undefined. The tests include
hand-computed perfect, reversed and mixed rankings.

| Queue | Rows | Findings | Subjects | Correct pairs | Inversions | Precision@5 | NDCG@5 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Development | 67 | 17 | 12 | 35/51 (68.63%) | 16 | 3/5 | 0.6286 |
| Holdout | 92 | 22 | 14 | 45/69 (65.22%) | 24 | 4/5 | 0.7197 |

## Priority inversions

In development the approved service restart ranked second at 70, above six
higher-grade subjects. The confirmed password reset ranked fourth at 62,
above five. The spray ranked sixth at 42, outside the first five. Dormant
account status was absent from the evidence and that sign-in ranked tenth.

In holdout the approved SSH key rotation ranked second at 73, above seven
higher-grade cases. A benign recovery with a retransmission contributed
four more inversions. The unauthorized spray at rank seven tied the mass
outage at 42. Their observations provide no operational distinction. Missing
inventory ranked twelfth at 32, below routine retries with the same score.

Four development and five holdout pairs of unequal grade had equal scores.
ID order accounted for one and two inversions respectively. Giving half
credit to each score tie instead yields 34/51 and 44.5/69. The command above
prints every inversion and tie. Comparisons share subjects and each queue
is small. The holdout was separately authored and unblinded. Both runs used
the previously fixed defaults without tuning against holdout labels. These
tests exercise the queue and specific failure modes. They cannot estimate
production accuracy, prevalence or detection recall.

## Full CLI benchmark

Run `python benchmarks/risk.py` with the virtual environment active on macOS
or Linux. The [harness](../benchmarks/risk.py) reuses the Phase 4 generators
and starts three fresh installed CLI processes per workload. Each duration
includes startup, verification, replay, detection, grouping, prioritization,
final evidence checks and human rendering. The median determines throughput.
Peak RSS is the largest child high-water mark from wait4, converted from bytes
on macOS and KiB on Linux. Generation, external hashes and a separate full
JSON cross-check per workload are outside the timed region.

Measured on Apple M2, macOS 27.0.1 and Python 3.13.5. Counts are assessments
in LOW / MEDIUM / HIGH / CRITICAL order. All twelve timed runs completed with
stable counts and unchanged independent SHA-256 digests. All four JSON exports
matched those digests and counts, including a recount of the individual bands.

| Workload | Trial seconds | Median s | Events/s | Peak MiB | Assessments | Distribution |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| 10,000 seed 42 | 0.437406, 0.442564, 0.447259 | 0.443 | 22,596 | 55.92 | 2,500 | 1250 / 0 / 1250 / 0 |
| 100,000 seed 42 | 3.185497, 3.196038, 3.271994 | 3.196 | 31,289 | 187.39 | 20,500 | 8000 / 0 / 12500 / 0 |
| 12,000 in two files | 0.562824, 0.562291, 0.700987 | 0.563 | 21,321 | 64.19 | 2,000 | 0 / 2000 / 0 / 0 |
| 10,000 identities | 0.947922, 0.807078, 0.742784 | 0.807 | 12,390 | 83.48 | 10,000 | 10000 / 0 / 0 / 0 |

The multi-file case has five failures per identity and a later off-hours
success in a second source. The cardinality workload uses distinct IPv6 and
account pairs with simultaneous off-hours successes. Neither uses configured
asset or account matches. These repetitive inputs favor reuse of identical
factor explanations. The workloads do not exercise every band or worst-case
candidate search. Three trials are sensitive to cache state and host load.

The [published Phase 4 reference](correlation-evaluation.md) at 100,000
events was 15,989 events/s and 126.31 MiB on Linux. The different platform
precludes attributing the higher throughput here to software changes. A
same-checkout macOS control ran `correlate` in 2.767615, 2.693598 and 2.705872
seconds, with a median of 2.706 s, 36,957 events/s and 123.50 MiB peak.
Risk processed 15.3% fewer events per second and used 63.89 MiB more peak
RSS than this control. Both returned 8,002 incidents and 12,498 unmatched
findings. The risk operation retains per-subject explanations and references
while the original findings are still in memory.

## Publication review and independent recount

Run `python -m pytest -qs tests/risk/test_adversarial.py`. The
[recount](../tests/risk/test_adversarial.py) accumulates earlier lower-grade
subjects in a histogram, computes the denominator from grade frequencies
and discounts explicit gains 0, 1, 3 and 7 with natural logs. The change of
log base cancels in the normalized ratio. It checks the original evaluator
and reproduces the development and holdout results above, without modifying
their observations, grades or policy.

The [additional labels](../tests/fixtures/risk/adversarial.toml) describe
14 subjects in 74 rows across two synthetic files, including a retransmission.
There are 23 unique leads, five incidents and nine singletons. Both modes
use the same grade definitions, top-five cutoff, unequal-grade pairs and
delivered tie order as above. Reversing the input order and importing a
file again leave the assessments unchanged.

| Mode | Pairwise accuracy | Inversions | Precision@5 | NDCG@5 |
| --- | ---: | ---: | ---: | ---: |
| Verified default pipeline | 26/67 (38.81%) | 41 | 2/5 | 0.2187 |
| Controlled critical severity | 27/67 (40.30%) | 40 | 2/5 | 0.2187 |

The controlled test substitutes critical detector severity for one unmatched
spray after analysis because the standard rules emit no critical findings.
Its score moves from 42 to 52 and its rank from ninth to seventh. The bands
and weights stay fixed. This is a sensitivity check outside normal CLI operation.

The first three places went to approved rotation (78), an approved production
change (75) and shared-service maintenance (73). Each outranked all eight
higher-grade subjects, accounting for 24 inversions. A separate context check
marking the production host critical raised the approved change to 81.
Two unrelated operators sharing one identity were grouped across files (50).
A suspicious spray (42) tied an outage, and missing inventory left a burst at
32. A dormant account's success tied a backup at 13 and ranked last.
Four comparable pairs tied in the default run and three in the controlled
run. One inversion in each came from tie order. These deliberately difficult
examples isolate missing business knowledge, mistaken links and the limits of
severity alone. No threshold was selected from their outcomes.

## Publication performance audit

These repeat measurements used separate non-editable installs on the same
M2 with Python 3.13.5. For the Phase 4 column install an archive of
`2be0533` in a fresh environment and run the current harness with
`python benchmarks/risk.py --correlation-only`. For risk use the reviewed
package and run `python benchmarks/risk.py`. The controls use the same synthetic
generators and timed region. All 24 trials preserved the original digests.
All four risk JSON exports agreed with the timed counts and distributions
reported above.

| Input | Phase | Trial seconds | Median s | Events/s | Peak MiB |
| --- | --- | --- | ---: | ---: | ---: |
| 10k | 4 | 0.423252, 0.443432, 0.433438 | 0.433 | 23,071 | 47.94 |
| 10k | 5 | 0.448734, 0.438244, 0.442614 | 0.443 | 22,593 | 55.89 |
| 100k | 4 | 2.894213, 2.777607, 2.721654 | 2.778 | 36,002 | 123.11 |
| 100k | 5 | 3.311421, 3.335887, 3.322703 | 3.323 | 30,096 | 187.50 |
| Two files | 4 | 0.509066, 0.532348, 0.518920 | 0.519 | 23,125 | 56.83 |
| Two files | 5 | 0.633812, 0.598644, 0.737035 | 0.634 | 18,933 | 64.25 |
| 10k identities | 4 | 0.587585, 0.612718, 0.516443 | 0.588 | 17,019 | 61.34 |
| 10k identities | 5 | 0.752594, 0.691197, 0.705330 | 0.705 | 14,178 | 83.48 |

At 100k the throughput difference was 16.4% and peak RSS increased by 64.39
MiB, close to the initial 63.89 MiB difference. A second control using
`correlate` from the reviewed installation measured 33,976 events/s and
123.42 MiB. Three trials cannot resolve small differences in runtime.

A separate tracemalloc probe on the original Phase 5 implementation started
at entry to the private ranker after collection. It observed 69.33 MiB
retained on return and 72.10 MiB peak traced allocations, including 57.9 MiB
at Pydantic model validation. Traced Python allocations and whole-process
RSS have different baselines. The 20,500 assessments contained 70,512
references to 70,500 unique physical pairs and shared five immutable factor
breakdowns. Interning references would save at most 12 objects on this input
and require another index. Keep the bounded factor cache and validated
references. The sorted queue uses O(A log A) comparisons and linear auxiliary
space. Lower workload limits on constrained machines.

A separate 100k cross-check consumed all 28,504 original findings by ID,
reconstructed sampled references and recomputed the four contributions,
scores, bands and order for all 20,500 assessments. The score histogram
was 13 × 8,000, 65 × 4,498, 68 × 7,998, 72 × 2 and 75 × 2.
