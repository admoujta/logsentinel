# Phase 6.1 measured results

[Protocol, model choices and reproduction](ml-study.md) · [Model card](ml-methodology.md) · [Historical evaluation](ml-evaluation.md)

Commit `db652b855e4faaf0421f49b2481b09b722114069` froze the experiment before
final and adversarial label review. No subsequent selection or tuning.
All 48 settings reproduced their cutoffs. Each queue has one rules baseline
and 96 standalone or hybrid comparisons. All 291 rows are reproducible
with the study runner. Keep this feature experimental and opt-in.

## Main comparisons

Each method uses its development-selected **hybrid** setting for both
the single and hybrid rows. Robust uses history at p95, forest history
at p90, LOF history at p95 and SVM behavior at p99. The additional p95
SVM row is the standalone development winner. Counts are TP/FP/TN/FN.
P and R denote precision and recall. Inv counts inversions and Pair gives
pairwise accuracy. All @5 metrics use the original graded review policy.

### Development

377 windows, 197 with established profiles, 139 findings and 30,709 comparable pairs.

| Method | Counts | P | R | F1 | AP | FPR | FNR | Inv | Pair | P@5 | NDCG@5 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rules | 37/49/243/48 | 0.4302 | 0.4353 | 0.4327 | 0.4052 | 0.1678 | 0.5647 | 12771 | 0.5841 | 0.6000 | 0.4469 |
| robust single | 68/11/281/17 | 0.8608 | 0.8000 | 0.8293 | 0.8555 | 0.0377 | 0.2000 | 4142 | 0.8651 | 1.0000 | 1.0000 |
| robust hybrid | 75/51/241/10 | 0.5952 | 0.8824 | 0.7109 | 0.5799 | 0.1747 | 0.1176 | 6378 | 0.7923 | 0.8000 | 0.6608 |
| forest single | 66/20/272/19 | 0.7674 | 0.7765 | 0.7719 | 0.7194 | 0.0685 | 0.2235 | 5055 | 0.8354 | 0.6000 | 0.2899 |
| forest hybrid | 70/55/237/15 | 0.5600 | 0.8235 | 0.6667 | 0.5545 | 0.1884 | 0.1765 | 6788 | 0.7790 | 0.6000 | 0.7227 |
| lof single | 54/11/281/31 | 0.8308 | 0.6353 | 0.7200 | 0.8283 | 0.0377 | 0.3647 | 4699 | 0.8470 | 1.0000 | 1.0000 |
| lof hybrid | 75/49/243/10 | 0.6048 | 0.8824 | 0.7177 | 0.5557 | 0.1678 | 0.1176 | 6432 | 0.7906 | 0.6000 | 0.5296 |
| svm single | 58/3/289/27 | 0.9508 | 0.6824 | 0.7945 | 0.8694 | 0.0103 | 0.3176 | 4159 | 0.8646 | 1.0000 | 1.0000 |
| svm hybrid | 76/49/243/9 | 0.6080 | 0.8941 | 0.7238 | 0.6104 | 0.1678 | 0.1059 | 5898 | 0.8079 | 0.4000 | 0.4711 |
| SVM standalone p95 | 71/13/279/14 | 0.8452 | 0.8353 | 0.8402 | 0.8694 | 0.0445 | 0.1647 | 4159 | 0.8646 | 1.0000 | 1.0000 |

### Final

632 windows, 314 with established profiles, 423 findings and 90,313 comparable pairs.

| Method | Counts | P | R | F1 | AP | FPR | FNR | Inv | Pair | P@5 | NDCG@5 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rules | 59/183/299/91 | 0.2438 | 0.3933 | 0.3010 | 0.3656 | 0.3797 | 0.6067 | 43957 | 0.5133 | 0.6000 | 0.5296 |
| robust single | 121/22/460/29 | 0.8462 | 0.8067 | 0.8259 | 0.8728 | 0.0456 | 0.1933 | 9036 | 0.8999 | 1.0000 | 1.0000 |
| robust hybrid | 137/183/299/13 | 0.4281 | 0.9133 | 0.5830 | 0.4372 | 0.3797 | 0.0867 | 25923 | 0.7130 | 0.8000 | 0.6608 |
| forest single | 92/40/442/58 | 0.6970 | 0.6133 | 0.6525 | 0.6287 | 0.0830 | 0.3867 | 16284 | 0.8197 | 0.8000 | 0.3674 |
| forest hybrid | 101/195/287/49 | 0.3412 | 0.6733 | 0.4529 | 0.4081 | 0.4046 | 0.3267 | 29909 | 0.6688 | 0.4000 | 0.4704 |
| lof single | 102/24/458/48 | 0.8095 | 0.6800 | 0.7391 | 0.7568 | 0.0498 | 0.3200 | 13206 | 0.8538 | 0.0000 | 0.0000 |
| lof hybrid | 133/188/294/17 | 0.4143 | 0.8867 | 0.5648 | 0.4275 | 0.3900 | 0.1133 | 27965 | 0.6904 | 0.6000 | 0.6164 |
| svm single | 101/6/476/49 | 0.9439 | 0.6733 | 0.7860 | 0.8741 | 0.0124 | 0.3267 | 13196 | 0.8539 | 1.0000 | 1.0000 |
| svm hybrid | 138/183/299/12 | 0.4299 | 0.9200 | 0.5860 | 0.4677 | 0.3797 | 0.0800 | 26205 | 0.7098 | 0.2000 | 0.3263 |
| SVM standalone p95 | 125/20/462/25 | 0.8621 | 0.8333 | 0.8475 | 0.8741 | 0.0415 | 0.1667 | 13196 | 0.8539 | 1.0000 | 1.0000 |

### Adversarial

416 windows, 197 with established profiles, 245 findings and 60,845 comparable pairs.

| Method | Counts | P | R | F1 | AP | FPR | FNR | Inv | Pair | P@5 | NDCG@5 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rules | 71/89/96/160 | 0.4437 | 0.3074 | 0.3632 | 0.5406 | 0.4811 | 0.6926 | 30804 | 0.4937 | 0.2000 | 0.2140 |
| robust single | 187/47/138/44 | 0.7991 | 0.8095 | 0.8043 | 0.8592 | 0.2541 | 0.1905 | 12538 | 0.7939 | 1.0000 | 1.0000 |
| robust hybrid | 204/93/92/27 | 0.6869 | 0.8831 | 0.7727 | 0.5738 | 0.5027 | 0.1169 | 23290 | 0.6172 | 0.2000 | 0.2140 |
| forest single | 141/73/112/90 | 0.6589 | 0.6104 | 0.6337 | 0.6151 | 0.3946 | 0.3896 | 22785 | 0.6255 | 0.2000 | 0.4336 |
| forest hybrid | 156/110/75/75 | 0.5865 | 0.6753 | 0.6278 | 0.5419 | 0.5946 | 0.3247 | 28552 | 0.5307 | 0.4000 | 0.4704 |
| lof single | 171/35/150/60 | 0.8301 | 0.7403 | 0.7826 | 0.8586 | 0.1892 | 0.2597 | 14065 | 0.7688 | 0.2000 | 0.1312 |
| lof hybrid | 199/91/94/32 | 0.6862 | 0.8615 | 0.7639 | 0.5796 | 0.4919 | 0.1385 | 23391 | 0.6156 | 0.6000 | 0.4469 |
| svm single | 154/8/177/77 | 0.9506 | 0.6667 | 0.7837 | 0.9141 | 0.0432 | 0.3333 | 12557 | 0.7936 | 1.0000 | 1.0000 |
| svm hybrid | 206/90/95/25 | 0.6959 | 0.8918 | 0.7818 | 0.6276 | 0.4865 | 0.1082 | 22528 | 0.6297 | 0.8000 | 0.7093 |
| SVM standalone p95 | 193/41/144/38 | 0.8248 | 0.8355 | 0.8301 | 0.9141 | 0.2216 | 0.1645 | 12557 | 0.7936 | 1.0000 | 1.0000 |

## Where the hybrid helps and fails

On development, 39 new windows were true positives. Nine quiet cases
were missed. Three outages crowded the first five. On final, the hybrid
added 47 distributed windows, 18 slow sequences and 14 with missing
context. Eight quiet windows and four sprays were missed. The 183 false
alerts comprised 79 routine office, 35 backup, 33 retry, 17 rotation,
12 outage, six shared and one denial window. The longer final schedule
included a weekend, accounting for 136 false alerts. All 183 were already
rule alerts. No inference about malicious intent follows from an anomaly.

Four benign outages and one spray occupied the first five hybrid positions
on final. Corroboration elevated events which shared failure and fanout
patterns, dropping precision@5 from .60 to .20 despite better overall
pair ordering. On adversarial the first five had one outage and four sprays.
The hybrid missed 21 quiet and four spray windows. It added one outage to
the 89 rule false alerts (29 rotations, 28 backups, 25 outages, four
denial windows, two shared and one retry). It recovered 76 distributed,
35 slow and 24 missing-context windows. The hybrid earned only a small
F1 advantage over the robust hybrid on final. These simulations do not
establish superiority on an operational population.

| Queue | Rule only | Both | SVM only | Neither | Established TP/FP/TN/FN | Cold TP/FP/TN/FN |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| Development | 64 | 22 | 39 | 252 | 46/26/119/6 | 30/23/124/3 |
| Final | 214 | 28 | 79 | 311 | 62/90/155/7 | 76/93/144/5 |
| Adversarial | 134 | 26 | 136 | 120 | 87/50/46/14 | 119/40/49/11 |

An independent run through the service used the same target rows with
support rows removed from synthetic copies. The selected features use no
history. All three score vectors matched within 1e-12, with 45 support
vectors, p99 cutoff −6.473120223142311 and unchanged finding counts.
Risk objects matched standalone assessment on the identical copies.
Removing support changes digests and physical ordinals. Never do this
to evidence in an actual investigation.

## Feature ablation and sensitivity

Each cell lists F1 at p90 / p95 / p99. S denotes standalone and H the
union with rules. Single failure counts lost information. At p99 the
original LOF cutoff exceeded 198 million amid repeated neighborhoods
and failed to recover positives on development and final. The original
SVM or p95 behavior SVM would have improved final hybrid F1, but the
preselected choice stands.

| Model | View | Dev S | Dev H | Final S | Final H | Adversarial S | Adversarial H |
| --- | --- | --- | --- | --- | --- | --- | --- |
| robust | original | 0.073 / 0.059 / 0.022 | 0.400 / 0.411 / 0.430 | 0.111 / 0.096 / 0.062 | 0.285 / 0.291 / 0.299 | 0.141 / 0.113 / 0.024 | 0.334 / 0.346 / 0.362 |
| robust | count | 0.774 / 0.420 / 0.224 | 0.653 / 0.433 / 0.433 | 0.730 / 0.354 / 0.194 | 0.483 / 0.301 / 0.301 | 0.741 / 0.243 / 0.057 | 0.691 / 0.363 / 0.363 |
| robust | behavior | 0.829 / 0.829 / 0.513 | 0.707 / 0.711 / 0.619 | 0.866 / 0.826 / 0.550 | 0.595 / 0.583 / 0.483 | 0.834 / 0.804 / 0.514 | 0.782 / 0.773 / 0.630 |
| robust | history | 0.824 / 0.829 / 0.513 | 0.704 / 0.711 / 0.619 | 0.842 / 0.826 / 0.550 | 0.586 / 0.583 / 0.483 | 0.826 / 0.804 / 0.514 | 0.775 / 0.773 / 0.630 |
| forest | original | 0.553 / 0.220 / 0.109 | 0.553 / 0.439 / 0.433 | 0.408 / 0.253 / 0.131 | 0.329 / 0.303 / 0.299 | 0.375 / 0.126 / 0.017 | 0.441 / 0.356 / 0.362 |
| forest | count | 0.774 / 0.704 / 0.224 | 0.653 / 0.640 / 0.433 | 0.730 / 0.644 / 0.194 | 0.483 / 0.458 / 0.301 | 0.741 / 0.663 / 0.057 | 0.691 / 0.667 / 0.363 |
| forest | behavior | 0.782 / 0.609 / 0.108 | 0.667 / 0.538 / 0.433 | 0.711 / 0.579 / 0.118 | 0.487 / 0.418 / 0.301 | 0.751 / 0.554 / 0.102 | 0.701 / 0.563 / 0.363 |
| forest | history | 0.772 / 0.463 / 0.186 | 0.667 / 0.494 / 0.433 | 0.652 / 0.406 / 0.201 | 0.453 / 0.337 / 0.301 | 0.634 / 0.354 / 0.115 | 0.628 / 0.446 / 0.363 |
| lof | original | 0.729 / 0.662 / 0.000 | 0.676 / 0.710 / 0.430 | 0.741 / 0.686 / 0.000 | 0.569 / 0.565 / 0.300 | 0.786 / 0.794 / 0.009 | 0.787 / 0.781 / 0.366 |
| lof | count | 0.603 / 0.603 / 0.496 | 0.574 / 0.574 / 0.574 | 0.462 / 0.462 / 0.370 | 0.368 / 0.368 / 0.368 | 0.428 / 0.428 / 0.340 | 0.519 / 0.519 / 0.519 |
| lof | behavior | 0.759 / 0.776 / 0.574 | 0.664 / 0.700 / 0.653 | 0.789 / 0.797 / 0.642 | 0.567 / 0.582 / 0.530 | 0.799 / 0.805 / 0.688 | 0.773 / 0.780 / 0.697 |
| lof | history | 0.667 / 0.720 / 0.635 | 0.664 / 0.718 / 0.693 | 0.737 / 0.739 / 0.650 | 0.547 / 0.565 / 0.549 | 0.781 / 0.783 / 0.745 | 0.765 / 0.764 / 0.745 |
| svm | original | 0.807 / 0.825 / 0.795 | 0.694 / 0.714 / 0.717 | 0.801 / 0.829 / 0.815 | 0.578 / 0.593 / 0.598 | 0.753 / 0.786 / 0.785 | 0.751 / 0.782 / 0.787 |
| svm | count | 0.400 / 0.400 / 0.224 | 0.514 / 0.514 / 0.433 | 0.439 / 0.439 / 0.194 | 0.399 / 0.399 / 0.301 | 0.420 / 0.420 / 0.057 | 0.544 / 0.544 / 0.363 |
| svm | behavior | 0.778 / 0.840 / 0.795 | 0.670 / 0.717 / 0.724 | 0.821 / 0.847 / 0.786 | 0.584 / 0.598 / 0.586 | 0.821 / 0.830 / 0.784 | 0.778 / 0.787 / 0.782 |
| svm | history | 0.834 / 0.834 / 0.816 | 0.717 / 0.717 / 0.720 | 0.838 / 0.838 / 0.795 | 0.594 / 0.594 / 0.586 | 0.817 / 0.817 / 0.774 | 0.785 / 0.785 / 0.783 |

## Cost of the selected comparisons

Fresh processes, Apple M2. Each cell gives fit including calibration in ms,
prediction in ms and process peak MiB. These single measurements include
process overhead in RSS. Use the repeated CLI runs below for capacity.

| Model | Development | Final | Adversarial |
| --- | ---: | ---: | ---: |
| Robust | 0.40 / 0.03 / 144.64 | 0.42 / 0.04 / 147.08 | 0.45 / 0.03 / 145.59 |
| Forest | 50.79 / 3.69 / 147.20 | 69.37 / 5.13 / 140.39 | 52.93 / 4.09 / 148.39 |
| LOF | 5.67 / 1.16 / 145.28 | 6.61 / 1.75 / 139.75 | 5.09 / 1.10 / 146.61 |
| SVM | 3.37 / 0.55 / 145.05 | 3.48 / 0.93 / 146.06 | 3.18 / 0.60 / 146.13 |

## Complete CLI on Apple M2

Use `python benchmarks/ml.py` for the original policy and add `--svm`
for the opt-in policy. Same macOS host, Python 3.13.5, 320 fitting and
80 calibration windows from the historical generator. Each row has three
fresh processes. The timer covers startup, verified reads, feature
extraction, fitting, calibration, the separate rule and risk pipeline,
inference, final verification and human output. Peak RSS is the largest
child high-water mark, in MiB. Stage medians are seconds. The harness
verifies all evidence SHA-256 values before and after each timed trial
and independently checks an untimed JSON export per row.

| Policy and workload | Trial seconds | Median | Events/s | Peak RSS | Features | Fit + cal | Infer | Flags / windows |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Forest 10k | 1.603, 1.547, 1.549 | 1.549 | 6,454 | 164.80 | .0467 | .0490 | .0154 | 0 / 1,173 |
| Forest 100k | 8.126, 6.655, 6.789 | 6.789 | 14,729 | 315.58 | .2091 | .0531 | .1491 | 0 / 11,754 |
| Forest 12k split | 2.467, 3.199, 2.338 | 2.467 | 4,865 | 178.52 | .0521 | .0629 | .0398 | 0 / 4,000 |
| Forest 10k identities | 2.652, 2.341, 2.059 | 2.341 | 4,272 | 213.55 | .0942 | .0576 | .0821 | 0 / 10,000 |
| SVM 10k | 1.535, 1.512, 1.500 | 1.512 | 6,612 | 163.12 | .0496 | .0023 | .0169 | 1,160 / 1,173 |
| SVM 100k | 6.736, 6.698, 6.628 | 6.698 | 14,931 | 330.23 | .2269 | .0024 | .1722 | 11,656 / 11,754 |
| SVM 12k split | 1.839, 1.790, 1.805 | 1.805 | 6,647 | 176.06 | .0530 | .0023 | .0372 | 2,000 / 4,000 |
| SVM 10k identities | 2.720, 2.289, 1.981 | 2.289 | 4,369 | 205.28 | .1021 | .0026 | .0702 | 0 / 10,000 |

The [historical 100k baseline](ml-evaluation.md) was 6.951 s, 14,387
events/s and 368.14 MiB. The starting checkout repeated at 7.383 s,
13,545 events/s and 366.75 MiB. Versus history the revised forest used
52.56 MiB less and processed 2.4% more events/s. The SVM used 37.91 MiB
less and processed 3.8% more events/s. A diagnostic count before inference
fell from 100,000 retained observations to zero after releasing the staging
list. Scored windows, references and original findings remain available.

Short trials varied considerably. The last two forest rows overlapped
other local checks. Their historical medians were 1.796 s and 2.000 s.
Additional three-trial runs without those checks gave 2.041 s and 2.191 s
for the forest, 1.853 s and 1.942 s for the SVM. The starting checkout
had measured 2.057 s and 2.286 s. Most variation occurred outside measured
feature, fit and inference stages. Process startup, repeated verification
and scheduling remain in the total. These runs cannot isolate causality.

**Alert volume is a deployment risk.** The original benchmark generator
produced 11,466 windows with more than three failures. No training or
calibration window exceeded three. Another difference was that 3,811
case windows combined failures with multiple sources per account,
compared with zero in the two historical partitions. The SVM
flagged 99.17% of 100k-workload windows. These are unlabelled workloads.
That fraction measures review volume, not a false-positive rate. The
identity workload contained successes only. No threshold was adjusted to
improve these numbers. A heavily shifted case can exhaust the anomaly
budget and must be discarded as incomplete. The independent risk command
remains available.
