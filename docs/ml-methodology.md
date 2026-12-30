# Anomaly methodology and model card

## Intended use

IsolationForest/1.0 provides a second review signal on authorized, local,
historical security observations. Use a representative earlier baseline from
the same collection environment. Include legitimate shared services, shift
work and planned changes. Review known incidents, unusual gaps and collection
changes before accepting the baseline. No model is bundled or persisted.

## Fit and calibration

Use [13 behavioral features](ml-features.md). Fit on at least 32 earlier
samples. Reject negative or non-finite features and entirely constant fitting
data. Per column, subtract the training median of log(1+x) from log(1+x)
and divide by the training log-scale interquartile range floored at 0.1.
A constant column has no learned split but can still show statistical
deviation. NumPy handles these arrays without a dataframe dependency.

Fit scikit-learn Isolation Forest on these transformed samples. Defaults
are 100 trees, up to 256 fitting samples per tree, seed 42, all features,
no bootstrapping, one worker and automatic contamination. The estimator
isolates observations by random partitions. The signal is the negated
score_samples output. Higher means more easily isolated. The estimator's
own binary decision and offset are unused.

For a statistical comparator take the maximum absolute scaled deviation.
Calibrate each score separately on at least eight later samples without
labels, using the 95th percentile by default. For n ordered scores use
zero-based index ceil((n−1) × percentile / 100). Flag only strictly higher
scores. Ties can lower the observed alert rate. A configured numeric
threshold replaces only the forest cutoff. Neither cutoff is a probability
or a guarantee of false positive rate. Holdout data never selects a cutoff.

## Interpretation and limits

Inspect raw values, training medians and up to three largest nonzero signed
scaled differences. They describe marginal deviations. They cannot attribute
a prediction to a tree split, establish intent or explain causation. An
unusual combination may have no large marginal differences. A familiar
attack can score low. Investigate separately from rule priority. Never suppress
a rule or initiate an automatic action based on these results.

Record training and calibration fingerprints, schema, effective sample count,
seed, configuration, software versions and cutoffs with each run. The model
identifier hashes the serialized model card excluding the ID itself. It
identifies a recipe within the recorded environment, not a signed model
artifact. Exact floating-point reproduction across hardware, library versions
or implementations is not guaranteed. Reassess behavior after drift and
explicitly select fresh evidence before retraining.
