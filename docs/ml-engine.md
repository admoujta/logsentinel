# Offline ML engine

Install the optional extra with `python -m pip install '.[ml]'`. The base CLI
loads no ML libraries for other commands. An unavailable extra returns
`ml_dependencies_missing`. No model is automatically selected or saved.

```sh
logsentinel ml analyze --train-input data/synthetic/training.jsonl --input data/synthetic/investigation.jsonl
logsentinel ml analyze --train-input data/synthetic/training.jsonl --calibration-input data/synthetic/calibration.jsonl --input data/synthetic/investigation.jsonl --config configs/ml.toml --json
```

Repeat a flag to supply multiple files in a role. With no calibration file,
take the first floor(0.8 × bucket count) distinct training buckets for
fitting and reserve the rest for calibration. This split uses full UTC
buckets, including ignored activities. Explicit calibration must follow
training. Investigation must begin in a later bucket than either. Empty,
insufficient and overlapping histories fail. See the [model card](ml-methodology.md),
[features](ml-features.md) and [capacity and trust boundary](ml-security.md).

```python
from pathlib import Path
from logsentinel.ml.hybrid import analyze

report = analyze(
    [Path("training.jsonl")], [Path("case.jsonl")], calibration=[Path("calibration.jsonl")]
)
for window in report.windows:
    print(window.signal, window.score, window.threshold)
```

## Joining signals

Every unique rule finding remains available with its unchanged Phase 5
assessment. Each belongs to the window of its final physical trigger, even
when its preceding evidence crosses a bucket boundary. Any number of triggers
in one window count as one binary rule signal. A window above the forest
cutoff with a trigger is corroborated. Other forest alerts are ML only,
including those without a corresponding incident. A rule trigger below or
equal to the cutoff remains rule only. Neither class earns extra risk points.
Co-occurrence says nothing about independence or cause. One finding may
sample observations in other windows. Never sum priority across windows.

## Output

The human view omits labels, paths and digests. It shows rule counts and the
20 strongest anomalies, with one-based digest order and the first physical
ordinal. JSON includes the model card, sorted source manifests, counts, stage
times, full findings, unmodified risk assessments and every scored window.
The positional values use the feature order in the model card. A subject
is the local group identified by scope, file digest and first ordinal.
The anomaly ID hashes the model ID, sorted case digest and parser fingerprint,
local digest and first ordinal under the anomaly/1 namespace. Unflagged rows
have null IDs. Model identity excludes investigation evidence. Adding case
files can change peer features and population identity.

Treat JSON and any partial stdout as sensitive. Require exit 0 and a fully
parsed document ending in the true complete marker. Exit 1 means rejected
records, including rejections before valid rows. Gaps in an otherwise
accepted replay fail as partial delivery. Exit 2 covers handled input, dependency, resource and processing
errors. Never redirect onto evidence. Human review is always required.

## Optional failure-focused experiment

With the same three input roles as above, replace the configuration option
with `--config configs/ml-svm.toml`, or pass `BehaviorConfig()` from
`logsentinel.ml.config` to the Python service. This explicitly selects the
[experimental SVM](ml-methodology.md). Apply the same trigger join and
completion checks to either model. Use the returned feature order and
algorithm identifier when reading JSON. Each model has its own score scale.
