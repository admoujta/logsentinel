# Phase 6.1 experimental design

All observations are synthetic. The generator and scenario rubric are
authored together. This is an unblinded simulation, with separate realized
queues and no basis for a production claim. The original [Phase 6
comparison](ml-evaluation.md) remains a separate baseline.

## Partitions

The [manifest](../benchmarks/ml_manifest.json) commits seeds and SHA-256
digests over the exact JSONL bytes and the separate compact JSON label
arrays. Generation uses exclusive local files in a temporary directory.
The runner rejects manifest drift. Roles occupy consecutive disjoint months
of 2026, starting on the first Monday. Host names, user names and addresses
use role-specific namespaces. Each scenario has distinct identities. A
random subset receives three earlier successful logins on Monday morning.
These form read-only historical covariates for that cohort. They are
excluded from fitting, scaling, calibration and evaluation samples. The
history is frozen before any target bucket. No target contributes to a
later profile. The other identities start cold. Every model uses exactly
the same target windows. Neither the estimator nor its scaler sees an
identifier, scenario number or grade.

Training and calibration independently sample normal sign-ins, retries,
backups, shared clients, approved rotation, outages and firewall denials.
Development and final independently mix these with a 22% chance per
scenario of suspicious behavior. The adversarial queue balances difficult
motifs by uniform random draws and sometimes repeats the first record.
Normal and suspicious patterns overlap deliberately. A quiet successful
sign-in can carry a suspicious label because of external business context
unavailable to the model.

One decision covers one source in a closed five-minute UTC bucket.
Distributed activity contributes two to five related windows, so these
counts cannot be treated as independent trials. Join labels to all retained
ordinals in a window, enforce one matching scenario and check full scenario
coverage. Every unique rule finding retains its original risk. A window
with at least one trigger alerts. A hybrid alerts on the union of that rule
decision and strict model threshold exceedance. No finding can be removed.
A support-period trigger or an unmatched finding aborts the experiment.

## Models and feature ablation

Use the original median and IQR scaling of log1p values, fitted on 800
training windows only. For each method and view use 400 calibration
windows and NumPy higher quantiles at 90, 95 and 99 percent. Scores are
the largest absolute scaled deviation for robust statistics, otherwise
negated score_samples. Larger scores indicate more unusual behavior.

- Isolation Forest uses 100 trees, 256 samples, seed 42 and one worker.
- Novelty LOF uses 20 neighbors, Euclidean KD-tree search and one worker.
  It measures local density relative to nearby fitting points. Duplicate
  neighborhoods can yield extreme ratios.
- One-Class SVM fits an RBF boundary with gamma set to scale, nu 0.05,
  a 32 MiB kernel cache and a 10,000-iteration ceiling. Fail on nonconvergence.
  The study caps fitting and calibration separately at 1,024 windows and
  inference at 2,048. These limits keep nonlinear comparison costs bounded.

Compare all 13 [original columns](ml-features.md), failures alone, five
behavioral columns and those five plus the three historical volume shifts
and idle time. The five are failures, failures divided by successes plus
one, and three products of failures with mean gap, distinct scoped accounts
and the positive part of maximum peer count minus one. The products express
interactions. They do not count unique failed accounts or measure elapsed
attack time. The five columns deliberately omit success-only and denial-only
variation. Keep the rules for those blind spots.

## Decisions and metrics

Grades follow the [original definitions](ml-evaluation.md). Outages and
denials receive 1, other routine cases 0. Slow, missing-context and burst
cases receive 2. Distributed, spray, recovery and quiet cases receive 3.
Grades at least 2 count as positive. Report TP, FP, TN, FN, precision,
recall, F1, FPR, FNR, pooled-tie AP checked against scikit-learn, unequal
grade pairs, inversions, pairwise accuracy, precision@5 and NDCG@5. Use
the original stable ordering, exponential gain and undefined-value rules.
Rank rules by alert and maximum existing priority, standalone candidates
by anomaly score and hybrids by alert, corroboration, maximum priority
and anomaly score, descending. Ranking is for evaluation only.

Choose by development hybrid F1, breaking ties by AP, recall, fewer false
positives, lower fit plus inference time and lower process RSS, in order.
Also identify the strongest standalone result separately. Each model/view
runs in a fresh process. Fit timing includes scaling and calibration.
Inference measures transformation and scoring. RSS includes imports,
regeneration, rules and the model. Small differences are noisy. Evaluate
all frozen comparisons on both later queues without reselection.

## Frozen development decision and reproduction

The [selection record](../benchmarks/ml_selection.json) fixes all 48
calibration cutoffs, the manifest digest, per-family hybrid picks and
both global choices. Development comprised 377 windows including 85
positives. Rules found 37 with 49 false alerts. The highest hybrid F1
was 0.723810 for the five-column SVM at percentile 99, with 76 true
and 49 false alerts. The best standalone F1 was 0.840237 for the same
projection at percentile 95. Standalone performance cannot justify
dropping rule findings. Retain the hybrid selection even if another
choice later performs better. Recompute and check cutoffs to absolute
tolerance 1e-12, then apply the exact frozen values on both later queues.
Use the recorded environment for numerical reproduction.

From the root with the ML extra installed, run each command in its own
process. Each outputs metrics for all three thresholds. Run development
alone to repeat selection. Keep the other roles for independent evaluation.

```sh
set -e
for role in development final adversarial; do
  for method in robust forest lof svm; do
    for view in original count behavior history; do
      python -m benchmarks.ml_study "$role" "$method" "$view"
    done
  done
done
```
