# Confidential investigation reports

Use reports on a private POSIX workstation with a trusted local LogSentinel
database. A report describes a single **completed** run. Results are leads
for review. Keep the database, reports, manifests and browser downloads
under the same access controls as evidence.

![Reports workspace with a generated synthetic PDF](screenshots/reporting-synthetic.png)

## Start with synthetic data

From a checkout containing Phase 9, use a new demo directory.

```sh
source .venv/bin/activate
python -m pip install -e '.[dev,dashboard,reporting,pdf-test,ml]'
python -m pip check
mkdir -p -m 700 reports/local
python benchmarks/reporting_demo.py reports/local/synthetic
logsentinel dashboard --demo --db reports/local/synthetic/training/demo.db
```

The demo uses the [seeded workstation scenario](dashboard.md) and real
import, risk and optional ML engines. It confirms detailed disclosure **only
for its own new synthetic cases**. Four example directories contain a new
ID, PDF and reference each. The script checks each pair and prints the
manifest fields. UUIDs, times, environment metadata and hashes vary.
The dashboard capture comes from a separate run of the same scenario.

| Example | Audience and scope | Actual synthetic capture |
| --- | --- | --- |
| Executive | Indicators, severity and priority bars, top three incident and standalone scores each, actions and caveats | [Summary](screenshots/executive-synthetic.png) |
| Technical | SOC evidence review, grouped detections, timeline links, contributions, ATT&CK hypotheses and experimental windows | [Scoring](screenshots/technical-synthetic.png) |
| Forensic | Technical record with source and import data, case-wide attempts and audit history, custody caveats | [Case history](screenshots/forensic-synthetic.png) |
| Redacted | Standard technical detail using report-local aliases | [Verification output](screenshots/verification-synthetic.png) |

The two detailed analyst examples use short summaries. The redacted
example retains all scoped rows in this scenario. Read the omissions list
on page two and in the manifest. A report never substitutes for raw evidence.

## Generate from an existing store

Install just `.[reporting]` for CLI rendering. The previous `reports` extra
remains available. Install dependencies before disconnecting, or use
`--no-index --find-links /trusted/wheels` with a reviewed wheelhouse.
Supply actual case and run identifiers from the same database.

```sh
mkdir -p -m 700 reports/local
logsentinel report generate --db data/local/cases.db \
  --case-id "$CASE_ID" --run-id "$RUN_ID" --type technical \
  --profile redacted --output-dir reports/local
```

* Choose `executive`, `technical` or `forensic`. The output parent must
  already exist, be owner-private and contain no symlink components.
  The command prints the new directory ID. Use one private directory per pair.
* Default disclosure withholds the title, paths, raw lines and audit actors.
  User, host and address values become report-local aliases. To include the
  title, entities and available audit actors, specify both `--profile detailed`
  and `--authorize-detailed`. Paths and raw lines remain excluded.
* Use `--summary` for ten detail rows per section instead of 120. The
  executive shortlist is fixed. Omission counts use entire run totals,
  plus case histories for forensic reports. A row too large to lay out
  fails the operation. Use the paginated investigation views for further review.
* Use `--verify-evidence` only with authorized copies. This checks the current
  registered locations for this run, independently of the dashboard root.
  Missing or changed files produce **explicit negative or indeterminate
  statuses**. A successful export can describe a failed evidence check.
  Training and calibration digests always describe stored history.
* Exit 0 means a completed command. Exit 2 means usage or operation failure.
  After interruption, check the private output and case history before retrying.

## Dashboard

Open **Reports & Exports** on the exact numeric loopback URL. Choose the
investigation and completed run, review totals, select the audience and
profile, authorize any detailed disclosure, confirm and generate. Save
**both** downloads in a fresh private folder. Verify them separately.
The dashboard only reads stored evidence metadata. It has no report path
input or browser upload. A new selection or leaving the view discards the
active pair. A saved or previously delivered copy cannot be recalled.

[Architecture](reporting-architecture.md) · [Verification](reporting-integrity.md) ·
[Security](reporting-security.md) · [Measurements](reporting-performance.md) ·
[Project audit](security-audit.md)
