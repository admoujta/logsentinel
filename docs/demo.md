# Demonstrating LogSentinel

**Can an analyst explain why a login deserves attention and hand over a checkable report?** Use only the seeded examples below. Rehearse on a private POSIX machine with the [full installation](installation.md) already active. Start in the checkout root in Bash. Run the blocks in order in the same shell. Stop on errors. No credentials, browser uploads or externally hosted services are needed.

## Investigation walkthrough · 12 minutes

### 0–2 min · Set the boundary

Show the [architecture](architecture.md). Explain that file checks start with an authorized copy. The six rules work without ML. A case persists results in SQLite and a report describes one completed run. Make a fresh private directory for every rehearsal.

```bash
umask 077
mkdir -p -m 700 reports/local
work=$(mktemp -d "$PWD/reports/local/demo.XXXXXXXX")
echo "$work"
logsentinel version
src="$work/demo.jsonl"
logsentinel generate --rows 8 --seed 42 --output "$src"
logsentinel validate --input "$src"
logsentinel ingest --input "$src"
```

Expect `LogSentinel 1.0.0`, eight accepted events and zero rejections. Point out the source fingerprint and UTC times. Validation and ingestion alone do not create a case.

### 2–4 min · Explain the lead

```bash
logsentinel analyze --input "$src" --config configs/rules.toml
logsentinel correlate --input "$src" --config configs/correlation.toml
logsentinel risk --input "$src" --config configs/risk.toml
```

Find the successful login after failures (LS-003) and off-hours successes (LS-004). Three findings yield one incident and one separate finding. Explain the HIGH 68 and LOW 13 priorities using the evidence and factor breakdown. Ask whether approved maintenance or a changed schedule would alter the decision. Never add the scores together.

### 4–6 min · Persist and retrieve

```bash
db="$work/review.db"
logsentinel db init --db "$db"
cid=$(logsentinel case create --db "$db" --title "Synthetic SSH review" --json |
  python -c 'import json,sys; print(json.load(sys.stdin)["data"]["case_id"])')
logsentinel case import "$cid" --db "$db" --input "$src"
rid=$(logsentinel case analyze "$cid" --db "$db" --json |
  python -c 'import json,sys; print(json.load(sys.stdin)["data"]["run_id"])')
logsentinel case risk "$cid" --db "$db" --run-id "$rid"
logsentinel case history "$cid" --db "$db"
```

Show two saved assessments. Distinguish the case ID, the run ID and the digest. A second complete analysis creates another run. Keep the original copy available for replay.

### 6–9 min · Explore a richer, separate case

```bash
logsentinel dashboard-demo --directory "$work/training" --with-ml
logsentinel dashboard --db "$work/training/demo.db" --demo \
  --evidence-root "$work/training" --port 18537
```

Open **http://127.0.0.1:18537**. Confirm **SYNTHETIC DATA** on Meridian access review. The seeded ML run in the review showed 4,470 events, 98 findings, 28 incidents and 54 assessments. In Incident Intelligence inspect a UTC sequence, follow a related assessment and locate the digest in Evidence Explorer. Compare [the eleven views](dashboard.md#visual-field-guide).

In ML Intelligence show the threshold and model card. This is an optional experiment. The final synthetic SVM hybrid achieved 20% Precision@5 and a shifted workload flagged 99.17% of windows. These are separate measurements from [the study](ml-results.md). The rule results remain available. Omit `--with-ml` for a deterministic demo.

In Reports & Exports select a redacted executive brief, confirm generation and show both download controls. Keep any downloads together in a fresh private folder. Stop the foreground server with Ctrl+C before continuing.

### 9–11 min · Return to the eight-event case

```bash
logsentinel report generate --db "$db" --case-id "$cid" --run-id "$rid" \
  --type forensic --verify-evidence --output-dir "$work"
logsentinel report verify --pdf "$work"/*/report.pdf \
  --manifest "$work"/*/report.manifest.json
```

Expect one new report directory and `Verified size and SHA-256` with a digest. The globs assume exactly one pair in this fresh workspace. Inspect the redacted report, evidence check status, omissions and case history. Compare the ID with its manifest. IDs, UTC generation times and hashes vary.

### 11–12 min · Close the review

Ask what would happen if someone replaced both files. Keep a trusted reference independently. The verifier cannot establish authorship, acquisition authenticity or whether a PDF is safe to open. The workstation holds plaintext and file checks cannot share an atomic transaction with SQLite. Synthetic results do not predict field performance. Leave the decision with the analyst.

## Recruiter route · 4 minutes

Prepare the full environment before presenting. Use a new directory and the same synthetic scenario. This route is independent of the longer walkthrough.

```bash
umask 077
mkdir -p -m 700 reports/local
short=$(mktemp -d "$PWD/reports/local/tour.XXXXXXXX")
logsentinel dashboard-demo --directory "$short/training" --with-ml
logsentinel dashboard --db "$short/training/demo.db" --demo --port 18537
```

1. **First minute** — Point to the synthetic badge and explain one spike on Security Overview.
2. **Second minute** — Open an incident, follow its score and explain one alternative benign cause.
3. **Third minute** — Show a redacted executive report and its separate manifest. Compare the [actual CLI verification](screenshots/verification-synthetic.png).
4. **Last minute** — Explain the need for a trusted reference, the opt-in ML limitations and the absence of automatic response. Stop with Ctrl+C.

## Recover without overwriting a run

If a command fails, stop and inspect the last exit status. For an occupied port stop only your own session or choose another unused port. For missing extras reinstall before presenting. For a partial export inspect `case history`, `case runs` and the private directory. Do not accept or repair an incomplete pair. Start a new rehearsal from the first block. See [troubleshooting](troubleshooting.md) and [report recovery](reporting-integrity.md#completion-and-recovery).
