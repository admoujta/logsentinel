<h1 align="center">LogSentinel</h1>

<p align="center">
  <strong>Offline Security Log Forensics &amp; Threat Detection</strong>
</p>

<p align="center">
  From raw security events to explainable, evidence-backed investigation priorities.
</p>

<p align="center">
  <a href="https://github.com/admoujta/logsentinel/actions/workflows/ci.yml"><img alt="Python checks on develop" src="https://github.com/admoujta/logsentinel/actions/workflows/ci.yml/badge.svg?branch=develop"></a>
  <img alt="Version 0.1.0" src="https://img.shields.io/badge/version-0.1.0-2563eb?style=flat-square">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-16a34a?style=flat-square"></a>
  <img alt="Offline by design" src="https://img.shields.io/badge/runtime-offline-0f766e?style=flat-square">
</p>

<p align="center">
  <img alt="Python 3.12 to 3.14" src="https://img.shields.io/badge/Python-3.12%E2%80%933.14-3776AB?style=for-the-badge&amp;logo=python&amp;logoColor=white">
  <img alt="Pydantic" src="https://img.shields.io/badge/Pydantic-v2-E92063?style=for-the-badge&amp;logo=pydantic&amp;logoColor=white">
  <img alt="Typer CLI" src="https://img.shields.io/badge/Typer-CLI-334155?style=for-the-badge">
  <img alt="Streamlit dashboard" src="https://img.shields.io/badge/Streamlit-Optional-0e7490?style=for-the-badge&amp;logo=streamlit&amp;logoColor=white">
  <img alt="Plotly" src="https://img.shields.io/badge/Plotly-Charts-4338ca?style=for-the-badge&amp;logo=plotly&amp;logoColor=white">
  <img alt="TOML" src="https://img.shields.io/badge/TOML-Policies-9C4121?style=for-the-badge&amp;logo=toml&amp;logoColor=white">
</p>

<p align="center">
  <img alt="Pytest" src="https://img.shields.io/badge/Pytest-Testing-0A9EDC?style=for-the-badge&amp;logo=pytest&amp;logoColor=white">
  <img alt="Ruff" src="https://img.shields.io/badge/Ruff-Lint%20%26%20Format-D7FF64?style=for-the-badge&amp;logo=ruff&amp;logoColor=111827">
  <img alt="GitHub Actions" src="https://img.shields.io/badge/GitHub_Actions-CI-2088FF?style=for-the-badge&amp;logo=githubactions&amp;logoColor=white">
  <img alt="SHA-256 evidence verification" src="https://img.shields.io/badge/SHA--256-Integrity-475569?style=for-the-badge">
</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#investigation-dashboard">Dashboard</a> ·
  <a href="#confidential-pdf-reports">Reports</a> ·
  <a href="#engineering-results">Results</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#documentation">Documentation</a>
</p>

---

## Overview

**LogSentinel** is a Python-based defensive cybersecurity project for analyzing local security logs, detecting suspicious authentication and firewall activity, correlating related findings across sources, and ranking investigation leads for human review.

Inspired by the workflows of Security Operations Centers (SOCs) and digital forensics teams, it makes every published finding traceable to its supporting evidence. The project is designed to run offline, with no external analysis service, no telemetry, and no automated offensive or response actions.

> [!NOTE]
> This is an educational security engineering project, not a production SIEM or an intrusion-prevention system. Findings are investigation hypotheses, never proof of compromise. All public demos and evaluation datasets are synthetic.

### Project snapshot

| **6** detection rules | **601** tests passed | **30,096** events/sec |
| :---: | :---: | :---: |
| Configurable, explainable rules | Full local installation | Phase 5 risk pipeline, 100k events, Apple M2 |

The full suite preserves 572 existing tests and adds 29 reporting and dashboard tests. The historical throughput figure covers analysis alone. The Phase 7.1 import, analysis and SQLite workflow measured **10,403 events/sec** across 100,000 synthetic events. See [engineering results](#engineering-results).

## Investigation dashboard

<p align="center">
  <a href="docs/dashboard.md"><img alt="Synthetic LogSentinel security overview with activity, severity and risk distributions" src="docs/screenshots/overview.png" width="100%"></a>
</p>

**One investigation, one selected run.** Trace a priority back to a correlated
sequence, its findings and their physical evidence references. The optional
workstation reads committed SQLite results. The image shows real engine
output from the included synthetic scenario.

<p align="center">
  <a href="docs/dashboard.md">Operator guide</a> ·
  <a href="docs/screenshots/risk.png">Risk analytics</a> ·
  <a href="docs/screenshots/ml.png">Experimental ML</a> ·
  <a href="docs/screenshots/tablet.png">Tablet view</a> ·
  <a href="docs/dashboard-review.md">Verification record</a>
</p>

## Confidential PDF reports

<p align="center">
  <a href="docs/reporting.md"><img alt="Local reporting workspace with synthetic data and verified PDF and manifest downloads" src="docs/screenshots/reporting-synthetic.png" width="100%"></a>
</p>

Generate a management brief, SOC investigation or forensic record from a
completed run. Reports default to redacted disclosure. Each includes a
separate SHA-256 reference, explicit scope and omissions. Protect both
files. Verification requires a trusted reference and cannot prove authorship.

<p align="center">
  <a href="docs/reporting.md">Operator guide</a> ·
  <a href="docs/screenshots/executive-synthetic.png">Executive</a> ·
  <a href="docs/screenshots/technical-synthetic.png">Technical</a> ·
  <a href="docs/screenshots/forensic-synthetic.png">Forensic</a> ·
  <a href="docs/reporting-integrity.md">Verify a pair</a>
</p>

## Core capabilities

| Capability | What LogSentinel delivers |
| --- | --- |
| **Evidence ingestion** | Bounded parsing, SHA-256 integrity checks, UTC normalization, accepted/rejected record counts |
| **Threat detection** | Six deterministic rules with explanations, severity, supporting observations and review guidance |
| **Incident correlation** | Related authentication findings grouped into timelines using compatible identities and time windows |
| **Risk prioritization** | Explainable 0–100 scores for incidents and unmatched findings, with configurable weights |
| **Forensic traceability** | Source digest and physical record ordinal, preserved through the analysis pipeline |
| **Reproducible evaluation** | Seeded synthetic generation, holdout and adversarial scenarios, performance benchmarks |
| **Local investigations** | Explicit SQLite storage, lifecycle history, indexed review, summary export and verified backup |
| **Experimental ML** | Opt-in behavioral analysis with independent rule findings and training provenance |
| **Optional dashboard** | Ten investigation views plus a scoped Reports & Exports workspace |
| **PDF reporting** | Offline A4 reports, evidence references, optional fresh checks and detached manifests |
| **Offline CLI** | Local commands with human-readable or supported JSON output, explicit resource budgets and error handling |

### Supported evidence

| Format | Supported scope |
| --- | --- |
| JSON / JSONL / NDJSON | Structured security events |
| CSV | Normalized records with a single physical line per row |
| SSH authentication | Supported OpenSSH log subset with explicit timestamps and timezones |
| Firewall | Project-specific synthetic ALLOW / DENY format |

Review the [input format contract](docs/ingestion.md) before importing files. Generic syslog, arbitrary vendor formats and live collection are not yet supported.

## Architecture

The implemented pipeline separates evidence access, validation, analysis, correlation and scoring. Typer and the optional dashboard share the same Python case services.

```mermaid
flowchart TD
    A["Local security logs"] --> B["Read-only access + SHA-256 verification"]
    B --> C["Bounded parsing + normalized UTC events"]
    C --> D{"Complete and valid?"}
    D -->|Yes| E["Six configurable detection rules"]
    E --> F["Incident correlation + unmatched findings"]
    F --> G["Explainable risk scoring"]
    G --> H{"Final integrity checks pass?"}
    H -->|Yes| I["Human / JSON investigation output"]
    D -->|No| X["Abort · withhold provisional results"]
    H -->|No| X
    H -->|Case workflow| J["Commit results and audit to SQLite"]
    J --> K["Search stored results or export summary"]
    J --> L["Streamlit dashboard on loopback"]
    J --> M["Completed case and run snapshot"]
    M --> N["Disclosure controls and local PDF rendering"]
    N --> O["Verified PDF, manifest and audit entries"]
```

- Detection windows operate within individual sources; correlation links compatible **findings**, not a combined raw stream.
- Identical evidence imports are deduplicated for correlation, with resource budgets still charged for repeated imports.
- Verification failures, rejected records and exhausted analysis budgets withhold completed findings or cases.

[Explore the detailed architecture →](docs/architecture.md)

## Detection rules

| Rule | Detection hypothesis | Default trigger | Severity |
| --- | --- | --- | --- |
| `LS-001` | Repeated authentication failures | 5 failures / 60 s | Medium |
| `LS-002` | Possible password spraying | 5 distinct accounts / 300 s | High |
| `LS-003` | Successful login after failures | 3 preceding failures / 300 s | High |
| `LS-004` | Off-hours authentication | Success outside weekday 08:00–18:00 UTC | Low |
| `LS-005` | Repeated SSH authentication failures | 5 failures / 60 s | Medium |
| `LS-006` | Excessive firewall denials | 20 denials / 60 s | Medium |

Selected rules reference MITRE ATT&CK [T1110](https://attack.mitre.org/techniques/T1110/), [T1110.003](https://attack.mitre.org/techniques/T1110/003/) and [T1078](https://attack.mitre.org/techniques/T1078/) as investigative hypotheses, not confirmed attack classifications.

Configure thresholds, schedules, evidence limits and enabled rules in [rules.toml](configs/rules.toml). See [rule semantics and limitations](docs/detection-rules.md).

## Investigation priority

An assessment combines four bounded, explainable contributions. The default policy totals 100 points.

| Factor | Maximum points | Interpretation |
| --- | ---: | --- |
| Finding severity | **40** | Highest contributing detector severity |
| Correlation quality | **25** | Strength of the observed relationship |
| Observed frequency | **20** | Distinct sampled failures or denials |
| Explicit asset / account context | **15** | Configured critical assets and sensitive accounts |

| LOW | MEDIUM | HIGH | CRITICAL |
| :---: | :---: | :---: | :---: |
| 0–29 | 30–59 | 60–79 | 80–100 |

The score is an ordinal review-priority aid, **not a probability of compromise**. Unmatched findings are retained, and unknown business context remains a limitation. A high score alone must not trigger an automated response.

[Risk methodology](docs/risk-methodology.md) · [Scoring configuration](configs/risk.toml)

## Quick start

### Installation

Use Python 3.12 or later on macOS or Linux with a trusted local POSIX filesystem. The integrated baseline lives on `develop`. Reporting requires a checkout containing Phase 9.

```bash
git clone --branch develop https://github.com/admoujta/logsentinel.git
cd logsentinel

python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'

logsentinel version
logsentinel --help
```

```text
LogSentinel 0.1.0
```

Package installation requires package access or a prepared wheelhouse. Runtime analysis and tests do not require network access. Reinstall after changing entry points or package metadata.

### Open a synthetic investigation

From the local checkout with the virtual environment active,
choose a new demo directory. The generator never overwrites an existing one.

```bash
python -m pip install -e '.[dev,dashboard]'
mkdir -p -m 700 data/local
logsentinel dashboard-demo --directory data/local/training
logsentinel dashboard --db data/local/training/demo.db --demo \
  --evidence-root data/local/training
```

Open the exact numeric loopback URL printed by the CLI. Stop with Ctrl+C.
Use `.[dev,dashboard,ml]` and add `--with-ml` to the demo generator for
experimental results. Keep real evidence separate. Loopback provides no
authentication. Use a trusted private workstation and protect plaintext
stores and backups. See the [guide](docs/dashboard.md) for evidence scope
and installation from a wheelhouse.

### Generate synthetic report examples

From the Phase 9 checkout, choose a new output directory. This demo enables
experimental ML and detailed disclosure for its own synthetic cases.

```sh
python -m pip install -e '.[dev,dashboard,reporting,pdf-test,ml]'
mkdir -p -m 700 reports/local
python benchmarks/reporting_demo.py reports/local/synthetic
```

### Run the full defensive workflow

Generate a small, fictional dataset and follow it through the entire integrated pipeline.

```bash
# 1. Generate reproducible synthetic evidence
logsentinel generate --rows 8 --seed 42 --output data/synthetic/demo.jsonl

# 2. Validate and normalize the evidence
logsentinel validate --input data/synthetic/demo.jsonl
logsentinel ingest --input data/synthetic/demo.jsonl

# 3. Detect suspicious behavior
logsentinel analyze --input data/synthetic/demo.jsonl --config configs/rules.toml

# 4. Correlate related findings
logsentinel correlate --input data/synthetic/demo.jsonl --config configs/correlation.toml

# 5. Prioritize the investigation queue
logsentinel risk --input data/synthetic/demo.jsonl --config configs/risk.toml
```

For this deterministic eight-event example, the Phase 5 integration check produced three findings, one incident, one unmatched finding, and two risk assessments.

| Review subject | Rule evidence | Score | Priority |
| --- | --- | ---: | --- |
| Correlated authentication incident | LS-003, LS-004 | 68 | HIGH |
| Unmatched finding | LS-004 | 13 | LOW |

These are demonstration results, not live attack alerts.

### Keep a local investigation

Use the synthetic file above in a checkout with the investigation commands.
Store cases on a private, trusted volume. SQLite files and backups contain sensitive plaintext.

```bash
db=data/local/logsentinel.db
logsentinel db init --db "$db"
cid=$(logsentinel case create --db "$db" --title "SSH review" --json |
    python -c 'import json,sys; print(json.load(sys.stdin)["data"]["case_id"])')
logsentinel case import "$cid" --db "$db" --input data/synthetic/demo.jsonl
logsentinel case analyze "$cid" --db "$db"
logsentinel case risk "$cid" --db "$db"
logsentinel case history "$cid" --db "$db"
```

Repeated imports of the same verified bytes and format count once per case.
Each analysis creates a distinct run. Query by `--run-id` to review a single
run. See [filters, lifecycle and recovery](docs/storage.md).

### Multi-source investigation

```bash
logsentinel generate --rows 100 --output data/synthetic/edge.firewall

logsentinel correlate \
  --input data/synthetic/demo.jsonl \
  --input data/synthetic/edge.firewall \
  --json

logsentinel risk \
  --input data/synthetic/demo.jsonl \
  --input data/synthetic/edge.firewall \
  --config configs/risk.toml
```

The generator never overwrites an existing file. Choose unused output filenames when repeating commands. The synthetic data directory is ignored by Git. Never use a source file as an output destination.

<details>
<summary><strong>CLI reference and safe output handling</strong></summary>

| Command | Purpose |
| --- | --- |
| `version` | Display the installed version |
| `generate` | Create synthetic training or test evidence |
| `validate` | Verify records and report counts / safe diagnostics |
| `ingest` | Normalize and count outcomes without saving a database |
| `analyze` | Execute configurable detection rules on a verified source |
| `correlate` | Group compatible leads across verified inputs |
| `risk` | Rank incidents and unmatched leads |
| `ml analyze` | Opt into experimental anomaly analysis |
| `db init / status / backup` | Create, validate or snapshot a private database |
| `report generate / verify` | Create a confidential PDF pair or check it against a trusted reference |
| `case` | Manage evidence, run analyses, inspect saved results and export a summary |

Validation and ingestion infer the parser from the filename; use `--format` to override it, for example:

```bash
logsentinel validate --input data/sample.log --format ssh --max-record-bytes 8192
logsentinel analyze --input data/synthetic/demo.jsonl --format jsonl --json
logsentinel risk --input data/synthetic/demo.jsonl --config configs/risk.toml --json
```

- Exit `0` signals a successfully completed run, regardless of the number of leads. Exit `1` signals rejected records and exit `2` a fatal error or incorrect usage.
- Analysis requires all records to validate. Default single-source analysis is capped at 150,000 accepted records.
- Human output is a bounded preview. JSON can include sensitive identifiers, all assessments, references and physical positions; protect stdout.
- For correlation and risk, require exit `0` and a complete, successfully parsed JSON document containing the final `"complete": true` marker. Discard any incomplete output.
- Review timezone and work schedules, then confirm identity, maintenance and business context independently.

</details>

## Technology stack

| Layer | Technology | Design role |
| --- | --- | --- |
| Language | Python 3.12–3.14 | Typed, portable domain logic; CI matrix |
| Schema validation | Pydantic v2 | Structured security-event and result contracts |
| Interface | Typer | Command-line workflows and exit codes |
| Configuration | TOML / `tomllib` | Local, version-controlled detection and risk policies |
| Evidence integrity | `hashlib` / SHA-256 | Source fingerprints and checked replay |
| Files and parsing | Python standard library | Read-only POSIX file operations, CSV and JSON support |
| Testing | Pytest | Unit, integration, synthetic evaluation and security regression tests |
| Code quality | Ruff | Linting and formatting |
| Coverage (optional) | Coverage.py | Local statement and branch coverage measurement |
| Automation | GitHub Actions | Installation and validation on three Python versions |
| Packaging | setuptools / `pyproject.toml` | Installable package and CLI entry point |
| Case storage | Python `sqlite3` | Versioned schema, scoped keys and transactional results |
| Optional dashboard | Streamlit and Plotly | Local investigation views, scoped charts and AppTest |
| Optional reporting | ReportLab | Local vector graphics and embedded fonts |
| Audit and PDF tests | Bandit, pip-audit and pypdf | Development checks only |
| Optional ML | NumPy and scikit-learn | Experimental offline fitting and scoring |

Install `.[ml]` only for experimental ML. Install `.[dashboard]` for the workstation. Install `.[reporting]` for PDF generation. Verification works in core.

## Engineering results

Evaluation is deliberately separated from unit tests and benchmark workloads. The project reports failures on challenging synthetic cases instead of using test coverage as a proxy for detection quality.

### Detection and correlation

| Evaluation | Metric | Baseline / development | Separate holdout |
| --- | --- | ---: | ---: |
| Rule-level detection | Pooled F1 | 80.00% | **56.00%** |
| End-to-end incident grouping | Pairwise F1 | 95.24% | **60.00%** |
| Investigation ranking | Precision@5 | 60.00% | **80.00%** |
| Investigation ranking | Pairwise accuracy | 68.63% | **65.22%** |

Detection and correlation use different evaluation units; ranking metrics assess ordering, not threat-detection accuracy. The additional adversarial ranking set reached 38.81% pairwise accuracy and 40% precision@5, exposing sensitivity to shared identities, approved maintenance and missing business context. All sets are small, authored, unblinded and synthetic. They cannot establish operational performance.

### Experimental ML

The SVM hybrid achieved **20% Precision@5** on the final synthetic set.
Under distribution shift it flagged **99.17%** of windows in a separate,
unlabelled 100k-event workload. Review [the study and limitations](docs/ml-results.md)
before opting in. Anomaly scores do not represent compromise probabilities.

### Performance

Phase 5 publication audit — Apple M2, macOS, Python 3.13.5, three timed fresh CLI processes per workload.

| Synthetic workload | Median time | Throughput | Peak RSS |
| --- | ---: | ---: | ---: |
| 10,000 events | 0.443 s | 22,593 events/s | 55.89 MiB |
| **100,000 events** | **3.323 s** | **30,096 events/s** | **187.50 MiB** |
| 12,000 events across two files | 0.634 s | 18,933 events/s | 64.25 MiB |
| 10,000 distinct identities | 0.705 s | 14,178 events/s | 83.48 MiB |

Timing includes CLI startup, evidence verification and replay, detection, grouping, scoring, final checks and human rendering; dataset generation and full JSON export are excluded. Independent SHA-256 checks confirmed unchanged source bytes across the audit trials.

```bash
python benchmarks/analysis.py
python benchmarks/correlation.py
python benchmarks/risk.py
python benchmarks/storage.py
```

The [Phase 7.1 persistence benchmark](docs/storage-performance.md) includes database
initialization, verified event import, deterministic analysis and the
committed result graph. At 100,000 events the median was **9.613 s**,
with **197.97 MiB** peak RSS and **280.02 MiB** on disk. Backup took
another **2.164 s** at the median. The smaller footprint applies to new
stores. Existing cases retain their page size. See the [native SQLite review](docs/sqlite-security.md).

### Dashboard verification

At 100,000 events the median server-side overview refresh was **191.839 ms**
with a **107.25 MiB** maximum process peak and **6,604 bytes** of Plotly
specifications. These timings exclude browser rendering. Reproduce with
`python benchmarks/dashboard.py`. All twelve local installation combinations
passed. [Read the benchmark, coverage and security review](docs/dashboard-review.md).

### Reporting verification

The full installation passed **601 tests**, with 100% statement and 99.91%
branch coverage. All 24 local Python and dependency combinations passed.
Across three fresh processes per mode, median reporting time on the stored
100,000-event workload was 60 ms for executive, 286 ms for standard technical
and 287 ms for standard forensic summaries. These figures cover bounded
output. See [measurements](docs/reporting-performance.md) and the
[security review including Pillow and SQLite limitations](docs/security-audit.md).

[Detection evaluation](docs/evaluation.md) · [Correlation evaluation](docs/correlation-evaluation.md) · [Risk evaluation and benchmark methodology](docs/risk-evaluation.md)

## Security and evidence integrity

| Principle | Implementation |
| --- | --- |
| Preserve original evidence | Read-only input access, source fingerprints, digest and physical record references |
| Validate before publication | Strict schema and format checks, explicit timezone handling, final source verification |
| Limit resource consumption | File, record, event, finding, group and candidate-comparison budgets |
| Fail closed | Withhold completed results when verification or analysis cannot finish successfully |
| Minimize disclosure | Local processing, safe diagnostics, no runtime external requests or default uploads |
| Human accountability | Explicit explanations and limitations, no autonomous blocking or offensive actions |

Use authorized read-only forensic copies on trusted local storage. Source checks cannot authenticate acquisition, eliminate every race or provide an atomic snapshot across independent files. Never commit real logs, credentials, private identifiers, databases or exported reports. Development and CI use fictional identities and synthetic data only.

## Repository structure

```text
logsentinel/
├── .github/workflows/     # Automated Python checks
├── benchmarks/            # Offline performance harnesses
├── configs/               # Rules, correlation and risk policies
├── docs/                  # Architecture, methodology, evaluation
├── src/logsentinel/
│   ├── cli.py             # Typer command interface
│   ├── events.py          # Normalized security-event contract
│   ├── evidence.py        # Evidence verification
│   ├── ingestion.py       # Verified local file ingestion
│   ├── detection/         # Configurable detection engine
│   ├── correlation/       # Incident grouping
│   ├── risk/              # Investigation priority engine
│   ├── ml/                # Experimental, opt-in scoring
│   ├── reporting/         # Scoped PDF reports and detached verification
│   ├── dashboard/         # Optional Streamlit workstation and local assets
│   ├── investigations/    # Case services and commands
│   └── storage/           # SQLite migrations, queries and repositories
├── tests/                 # Regression tests and synthetic fixtures
├── AGENTS.md              # Development and evidence-handling guidelines
├── pyproject.toml         # Package and development configuration
└── README.md
```

### Quality gates

```bash
python -m pip check
ruff check .
ruff format --check .
python -m pytest -q
logsentinel version
```

GitHub Actions runs the checks on Python 3.12, 3.13 and 3.14. See the [Phase 6 integration CI run](https://github.com/admoujta/logsentinel/actions/runs/52782526656) and the [current workflow](.github/workflows/ci.yml).

## Roadmap

| Phase | Deliverable | Current status |
| --- | --- | --- |
| 01 | Package foundation, CLI and event contract | Integrated |
| 02 | Verified evidence ingestion and synthetic logs | Integrated |
| 03 | Explainable threat detection | Integrated |
| 04 | Incident correlation and timelines | Integrated |
| 05 | Explainable risk scoring | Integrated |
| 06 | Behavioral anomaly detection (machine learning) | Integrated, experimental and opt-in |
| 07 | Local investigation storage (SQLite) | Integrated |
| 08 | Interactive investigation dashboard | Integrated |
| 09 | PDF reporting, hardening and security review | Implemented locally, pending review |
| 10 | Final release and portfolio demonstration | Planned |

The Phase 9 results are local measurements. Publication and integration require separate review.

## Documentation

| Area | Reference |
| --- | --- |
| System design | [Architecture](docs/architecture.md) · [Requirements](docs/requirements.md) |
| Evidence | [Event schema](docs/event-schema.md) · [Ingestion guide](docs/ingestion.md) |
| Threat detection | [Engine](docs/detection-engine.md) · [Rules](docs/detection-rules.md) · [Evaluation](docs/evaluation.md) |
| Incident correlation | [Engine](docs/correlation-engine.md) · [Strategies](docs/correlation-strategies.md) · [Evaluation](docs/correlation-evaluation.md) |
| Risk prioritization | [Engine](docs/risk-engine.md) · [Methodology](docs/risk-methodology.md) · [Evaluation](docs/risk-evaluation.md) |
| Behavioral analysis | [ML engine](docs/ml-engine.md) · [Scientific results](docs/ml-results.md) |
| Dashboard | [Setup and operator guide](docs/dashboard.md) · [Verification and security](docs/dashboard-review.md) |
| Investigations | [Workflows](docs/storage.md) · [ER diagram and dictionary](docs/storage-schema.md) · [Storage review](docs/storage-review.md) · [Capacity](docs/storage-performance.md) |
| Reporting | [Operator guide](docs/reporting.md) · [Architecture](docs/reporting-architecture.md) · [Integrity](docs/reporting-integrity.md) · [Disclosure](docs/reporting-security.md) · [Performance](docs/reporting-performance.md) · [Project audit](docs/security-audit.md) |
| Development | [Repository guidelines](AGENTS.md) · [CI workflow](.github/workflows/ci.yml) |

## Author

**Adam Moujtahid** — Computer Science & Networks student at EMSI, Casablanca.

Built as a cybersecurity portfolio project exploring defensive security engineering, log forensics, detection logic, evidence integrity, and rigorous software evaluation.

[GitHub — @admoujta](https://github.com/admoujta)

## License

Released under the [MIT License](LICENSE).

---

<p align="center">
  <strong>LogSentinel</strong> · Evidence first. Explain every finding.
</p>
