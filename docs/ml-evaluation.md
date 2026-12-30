# Synthetic ML evaluation

From the repository root with the ML and development extras installed, run

```sh
python -m pytest -qs tests/ml/test_evaluation.py tests/risk/test_adversarial.py
```

## Separation and matching

The [generator](../benchmarks/ml_data.py) produces distinct seeded cohorts,
using documentation IPv6 addresses and synthetic accounts and hosts. Seeds
11, 22, 33, 44 and 55 correspond to January through May 2025 respectively.
Training has 887 records in 320 windows. Calibration has 235 in 80 windows.
Both mix routine sign-ins, retries, shared clients, missing fields and occasional
denials. Each uses its own identity namespace. The three subsequent queues use
separate identities, times and scenario mixes. No names, case indices or
[grades](../tests/fixtures/ml/priority.toml) are emitted as labels into the
evidence. Behavioral motifs can recur with different business explanations.

Use one source window as the decision unit for every method. Recover its
scenario by physical ordinal and reject ambiguous or lost scenarios. The
distributed case contributes four related client windows. A repeated identical
observation in the adversarial set contributes once. Every trigger in the
window contributes to one binary rule decision. Rule and hybrid rankings
use the highest existing Phase 5 priority associated with any trigger.
The statistical and forest rankings use their respective scores. The hybrid
alerts on either a rule or the forest. For evaluation only, sort descending
by alert, corroboration, original priority and forest score in that order.
This comparison leaves all original assessments intact.

Grades 0 and 1 mean expected or routine. Grades 2 and 3 mean prompt or
urgent review and count as positives. For precision divide TP by TP + FP,
for recall divide TP by TP + FN and for F1 use 2TP / (2TP + FP + FN).
FPR and FNR divide false positives by negatives and false negatives by
positives. Average precision (AP) sums precision at each distinct descending
rank times the fraction of all positives newly included at that rank.
Pool ties before computing the increment. The tests cross-check AP against
scikit-learn. Zero denominators yield undefined metrics (`None`).

The fixed 95th percentile on calibration produced cutoffs 0.640001 for the
forest and 15.040774 for the statistical score. Both use strict exceedance.
No labels were used to select these thresholds. Measurements below used
Python 3.13.5, NumPy 2.6.0, SciPy 1.18.1 and scikit-learn 1.10.0.

## Binary results

Confusion counts are TP / FP / TN / FN. Development had 100 events, 19
windows (9 positive, 10 negative). Holdout had 124 events, 23 windows
(11 positive, 12 negative). Adversarial had 141 events, 23 windows
(12 positive, 11 negative).

| Queue | Method | Confusion | Precision | Recall | F1 | AP | FPR | FNR |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Development | Rules | 4/3/7/5 | .5714 | .4444 | .5000 | .5396 | .3000 | .5556 |
| Development | Statistical | 1/3/7/8 | .2500 | .1111 | .1538 | .5215 | .3000 | .8889 |
| Development | Forest | 0/2/8/9 | 0 | 0 | 0 | .5422 | .2000 | 1 |
| Development | Hybrid | 4/5/5/5 | .4444 | .4444 | .4444 | .5725 | .5000 | .5556 |
| Holdout | Rules | 4/4/8/7 | .5000 | .3636 | .4211 | .5559 | .3333 | .6364 |
| Holdout | Statistical | 1/3/9/10 | .2500 | .0909 | .1333 | .5408 | .2500 | .9091 |
| Holdout | Forest | 0/2/10/11 | 0 | 0 | 0 | .5103 | .1667 | 1 |
| Holdout | Hybrid | 4/5/7/7 | .4444 | .3636 | .4000 | .5354 | .4167 | .6364 |
| Adversarial | Rules | 4/6/5/8 | .4000 | .3333 | .3636 | .4923 | .5455 | .6667 |
| Adversarial | Statistical | 1/5/6/11 | .1667 | .0833 | .1111 | .4803 | .4545 | .9167 |
| Adversarial | Forest | 0/1/10/12 | 0 | 0 | 0 | .5535 | .0909 | 1 |
| Adversarial | Hybrid | 4/7/4/8 | .3636 | .3333 | .3478 | .4947 | .6364 | .6667 |

## Ranking and errors

Compare only unequal grades. A lower grade first is an inversion. Exact rank
ties preserve stable window order (bucket, then first observation in UTC,
digest and ordinal). Precision@5 is the fraction of the first five graded
2 or 3. NDCG@5 divides the sum of (2^grade − 1) / log2(position + 1) over
the first five by the ideal descending-grade sum. Undefined ideal gain or
no comparable pairs yields no corresponding score.

| Queue | Method | Correct pairs | Inversions | Precision@5 | NDCG@5 |
| --- | --- | ---: | ---: | ---: | ---: |
| Development | Rules | 57/124 (45.97%) | 67 | .60 | .4462 |
| Development | Hybrid | 70/124 (56.45%) | 54 | .60 | .4462 |
| Holdout | Rules | 99/180 (55.00%) | 81 | .60 | .5858 |
| Holdout | Hybrid | 101/180 (56.11%) | 79 | .60 | .4647 |
| Adversarial | Rules | 85/177 (48.02%) | 92 | .40 | .2322 |
| Adversarial | Hybrid | 72/177 (40.68%) | 105 | .60 | .3634 |

The unchanged [Phase 5 adversarial queue](risk-evaluation.md) reproduced
26/67 (38.81%), 41 inversions, .40 precision@5 and .2187 NDCG@5. It uses
14 subjects, a different unit and cohort. Direct comparisons use the
matched rule rows above.

The forest found no positive windows at the preset threshold. On holdout
it flagged benign shared access and routine denials, elevating the latter
to first place through corroboration. The hybrid also flagged a backup,
service activity and an outage. It missed distributed failures, slow retries,
low-volume fanout and a quiet sign-in whose dormant status was known only to
the labeler. Approved rotation and maintenance ranked first and second on
the adversarial queue. The hybrid did not improve recall or F1. The small,
interdependent, mostly cold-start windows and limited fitting diversity make
these diagnostic results unsuitable for estimating field performance.

Separate probes used a known host-account pair after more than 150 days and
an unknown counterpart. Only the established profile reported a historical
gap. Replacing every fifth fitting window with synthetic spraying changed the
forest cutoff to .630147 and changed predictions on development while keeping
two alerts and identical rule priorities. This sensitivity test provides no
general guarantee against training contamination.

## Full pipeline performance

Run `python benchmarks/ml.py` from the root with the ML environment active.
Three fresh CLI runs per workload on Apple M2, macOS 27.0.1, Python 3.13.5.
Each run fits on the same 320 windows, calibrates on 80 and scores the
investigation using 13 columns. Throughput counts only investigation events
divided by the median full duration. RSS is the maximum child high-water
mark across the three trials, converted from bytes on macOS.

| Investigation | Full seconds by trial | Median s | Events/s | Peak MiB | Windows | Rules | Forest alerts |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 10k, seed 42 | 1.86990, 1.58098, 1.53927 | 1.581 | 6,325 | 169.09 | 1,173 | 3,750 | 0 |
| 100k, seed 42 | 6.95062, 7.10502, 6.90371 | 6.951 | 14,387 | 368.14 | 11,754 | 28,504 | 0 |
| 12k in two files | 1.82537, 1.79639, 1.78175 | 1.796 | 6,680 | 178.84 | 4,000 | 4,000 | 0 |
| 10k identities | 1.99974, 2.05033, 1.93997 | 2.000 | 5,001 | 217.27 | 10,000 | 10,000 | 0 |

| Investigation | Feature median s | Fit and calibration median s | Inference median s |
| --- | ---: | ---: | ---: |
| 10k | .04744 | .05134 | .01608 |
| 100k | .20108 | .04913 | .42817 |
| Two files | .04288 | .04902 | .03332 |
| 10k identities | .08161 | .04906 | .08016 |

Feature timing covers window construction for all roles after ingestion.
Training includes preprocessing, calibration and metadata assembly.
Inference includes linking and validated window construction. The full
time also includes Python and numerical library startup, verified reads,
sorting and deduplication of inputs, a separate rule and risk pass, final
integrity checks and human rendering. Stage medians therefore do not sum
to the full median. Generation, independent hashes and full JSON recounts
are outside the timed region. The two-file workload uses split failures
and successes for 2,000 identities. The last workload uses simultaneous
successes for distinct IPv6 addresses and accounts.

All 12 timed runs preserved the input SHA-256 digests. Four additional
JSON runs confirmed the digests, event totals, rule counts, scored windows
and anomaly counts. These repeated patterns produced no forest flags at
the selected cutoff, so the timing omits heavy explanation volume. At
100k the [Phase 5 same-Mac reference](risk-evaluation.md) was 30,096 events/s
and 187.50 MiB. The complete ML path processed 52.2% fewer case events per
second and used 180.64 MiB more peak RSS. This comparison includes the
added baseline data, numerical libraries and both verification paths.

## Phase 6.1 diagnosis of zero true positives

Run `python benchmarks/ml_diagnosis.py` with the optional ML environment.
This probe uses the original training, calibration and development files.
It never reads final labels. With the versions above, four shared-client
windows with eight successful accounts occupied the top four calibration
positions. Two tied at the cutoff of 0.640001. The highest positive on
development was spraying at 0.632512. Routine denials (0.700062) and
missing identities (0.651451) exceeded the cutoff. Moving the threshold
down enough to catch spraying would also catch shared use (0.637714).

The training range ended at three failures, one source per account and
nine seconds of mean spacing. Development reached nine failures, four
sources and 65 seconds. Clipping every transformed development value to
its training range changed **no** score. Once two observations follow
the same path to a leaf, additional distance beyond the last split
cannot affect their path length. Off-hours counts were constant in
training and appeared in zero splits. A backup and an office sign-in
both scored 0.529823.

Of 320 training windows, 261 had some established history. All 80 calibration
and 19 development windows were cold. The three volume shifts and idle time
accounted for 4,804 splits but had no variation in these later samples.
Split counts describe the fitted trees and cannot attribute an individual
decision. A gap in collection, legitimate maintenance and abuse can produce
identical inputs. A threshold alone cannot resolve that ambiguity.

See the [Phase 6.1 study](ml-study.md) and [frozen comparison results](ml-results.md)
for the independent cohorts, failure-focused SVM and repeated CLI benchmarks.
