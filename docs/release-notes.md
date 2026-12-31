# LogSentinel v1.0.0 · Offline security log forensics and threat detection

*Proposed GitHub Release text for independent review. No tag or publication is implied.*

LogSentinel takes local security log copies through validation, detection,
correlation and investigation handover. Each lead carries supporting observations
and limits for human review. Runtime analysis remains offline.

## Highlights

- Follow a UTC authentication sequence across verified sources. Six configurable rules preserve physical record references. Priority breakdowns explain the order of incidents and unmatched leads.
- Retain a scoped case history with SQLite. Explore committed runs through eleven optional dashboard views on numeric loopback.
- Produce an Executive Security Report, Technical Investigation Report or Digital Forensics Report. Use redacted disclosure by default. Check a PDF against its detached SHA-256 reference using only core.
- Enable experimental behavioral analysis explicitly. ML never suppresses rule findings.

## Run the synthetic tour

Use CPython 3.12–3.14 and private POSIX storage. Local verification used
macOS on Apple Silicon. The repository CI targets Ubuntu. Windows is
unverified. From the reviewed source root, start a fresh environment.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install '.[dashboard,reporting]'
python -m pip check
logsentinel version
umask 077
mkdir -p -m 700 reports/local
tour=$(mktemp -d "$PWD/reports/local/tour.XXXXXXXX")
logsentinel dashboard-demo --directory "$tour/training"
logsentinel dashboard --db "$tour/training/demo.db" --demo --port 18537
```

Open the printed loopback URL, confirm the synthetic label and follow an
incident to its assessment. Generate a redacted executive brief, save both
files privately and [verify the pair](reporting-integrity.md). Stop with Ctrl+C.
For core only, install `.` in a separate environment.

[Installation profiles](installation.md) · [Full demonstration](demo.md) · [CLI](cli-reference.md) · [Architecture](architecture.md) · [Screenshot tour](dashboard.md#visual-field-guide)

## Quality and interpretation

The local full suite passed 601 tests. Statement coverage was 100%
and branch coverage 99.91%. Clean wheel tests passed in all 24 combinations of eight dependency
profiles and three Python versions. Hosted release checks require
separate verification.

On authored synthetic holdouts, [detection](evaluation.md) F1 was 56% and
[end-to-end correlation](correlation-evaluation.md) F1 was 60%. [Risk ranking](risk-evaluation.md)
reached 65.22% pairwise accuracy, 80% Precision@5 and 0.7197 NDCG@5.
The [experimental SVM hybrid](ml-results.md) reached 20% Precision@5.
A separate shifted workload flagged 99.17% of windows. These results cannot
establish operational accuracy. Priorities and anomalies are not probabilities.

## Before use

Use a private trusted machine, maintained SQLite and encrypted storage.
Protect plaintext case data and downloads. Loopback has no login. File
checks cannot share one transaction with SQLite. A detached digest requires
a trusted reference and supplies no digital signature or proof of acquisition.
The [security policy](../SECURITY.md) documents the outstanding Pillow
advisory and SQLite restrictions. No production certification is claimed.

[MIT license](../LICENSE) · Adam Moujtahid · EMSI Casablanca
