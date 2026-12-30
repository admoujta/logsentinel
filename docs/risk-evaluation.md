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
