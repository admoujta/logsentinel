<p align="center">
  <img src="src/logsentinel/dashboard/assets/logo.svg" alt="LogSentinel navy shield with cyan pulse" width="144">
</p>

<h1 align="center">LogSentinel</h1>

<p align="center">
  <strong>Offline Security Log Forensics &amp; Threat Detection</strong>
</p>

<p align="center">
  <em>From raw security logs to actionable investigation intelligence.</em>
</p>

<p align="center">
  <a href="https://github.com/admoujta/logsentinel/actions/workflows/ci.yml"><img alt="Python checks on main" src="https://github.com/admoujta/logsentinel/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/admoujta/logsentinel/releases/tag/v1.0.0"><img alt="Official release v1.0.0" src="https://img.shields.io/badge/release-v1.0.0-0e7490?style=flat-square"></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-16a34a?style=flat-square"></a>
  <img alt="Offline by design" src="https://img.shields.io/badge/runtime-offline--first-0f766e?style=flat-square">
</p>

<p align="center">
  <img alt="Python 3.12–3.14" src="https://img.shields.io/badge/Python-3.12%E2%80%933.14-103144?style=flat-square&amp;logo=python&amp;logoColor=62edff">
  <img alt="Pydantic" src="https://img.shields.io/badge/Pydantic-v2-103144?style=flat-square">
  <img alt="Typer" src="https://img.shields.io/badge/Typer-CLI-103144?style=flat-square">
  <img alt="SQLite" src="https://img.shields.io/badge/SQLite-local-103144?style=flat-square">
  <img alt="SHA-256" src="https://img.shields.io/badge/SHA--256-integrity-103144?style=flat-square">
  <img alt="Pytest" src="https://img.shields.io/badge/Pytest-601%20passed-103144?style=flat-square">
  <img alt="Ruff" src="https://img.shields.io/badge/Ruff-lint%20%26%20format-103144?style=flat-square">
</p>

<p align="center">
  <img alt="scikit-learn" src="https://img.shields.io/badge/scikit--learn-experimental-0e7490?style=flat-square">
  <img alt="Streamlit" src="https://img.shields.io/badge/Streamlit-optional-0e7490?style=flat-square">
  <img alt="Plotly" src="https://img.shields.io/badge/Plotly-charts-0e7490?style=flat-square">
  <img alt="ReportLab" src="https://img.shields.io/badge/ReportLab-PDF-0e7490?style=flat-square">
</p>

<p align="center">
  <a href="https://github.com/admoujta/logsentinel/releases/tag/v1.0.0"><strong>Download v1.0.0</strong></a> ·
  <a href="#overview">Overview</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#investigation-dashboard">Dashboard</a> ·
  <a href="#confidential-pdf-reports">Reports</a> ·
  <a href="#engineering-results">Results</a> ·
  <a href="docs/demo.md">Live demo</a> ·
  <a href="#documentation">Documentation</a>
</p>

---

## Overview

<p align="center"><strong>DEFENSIVE SECURITY &nbsp; / &nbsp; DIGITAL FORENSICS &nbsp; / &nbsp; THREAT INTELLIGENCE</strong></p>

**LogSentinel** helps an analyst answer three questions about a suspicious login. What happened, which observations belong together, and what should I review first? Start with local log copies, follow a lead to the exact supporting records and hand over a scoped PDF with a separate integrity reference.

The project has three objectives. Preserve original bytes, explain each decision and keep the analyst in control. All analysis runs locally without telemetry, hosted inference or automatic response.

> [!NOTE]
> **[v1.0.0 — First Official Release](https://github.com/admoujta/logsentinel/releases/tag/v1.0.0) is published.** This educational project has no production certification. Public examples and evaluations use synthetic evidence. Findings are hypotheses that require human review.

| **6** deterministic rules | **11** dashboard views | **3** PDF formats | **601** tests passed |
| :---: | :---: | :---: | :---: |
| [Trigger conditions](#detection-rules) | [Visual tour](docs/dashboard.md#visual-field-guide) | [Disclosure and scope](#confidential-pdf-reports) | [Local results](#engineering-results) |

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

<details>
<summary><strong>Follow a synthetic investigation from intake to triage</strong></summary>

| [Investigation Center](docs/screenshots/investigation-synthetic.png) | [Evidence Explorer](docs/screenshots/evidence-synthetic.png) |
| --- | --- |
| ![Synthetic case and run selection](docs/screenshots/investigation-synthetic.png) | ![Evidence inventory and UTC events](docs/screenshots/evidence-synthetic.png) |
| **Threat Detection** | **Incident Intelligence** |
| ![Synthetic rule findings](docs/screenshots/threats-synthetic.png) | ![Correlated authentication sequence](docs/screenshots/incident-synthetic.png) |
| **Risk Analytics** | **ML Intelligence** |
| ![Synthetic priorities and factor details](docs/screenshots/risk.png) | ![Opt-in anomaly review](docs/screenshots/ml.png) |

[MITRE ATT&CK](docs/screenshots/mitre-synthetic.png) · [Audit & History](docs/screenshots/audit-synthetic.png) · [System Settings](docs/screenshots/settings-synthetic.png)

</details>

## Confidential PDF reports

<p align="center">
  <a href="docs/reporting.md"><img alt="Local reporting workspace with synthetic data and verified PDF and manifest downloads" src="docs/screenshots/reporting-synthetic.png" width="100%"></a>
</p>

| Report | Review question | Synthetic page |
| --- | --- | --- |
| **Executive Security Report** | Which priorities and actions deserve management attention? | [Executive summary](docs/screenshots/executive-synthetic.png) |
| **Technical Investigation Report** | Which findings, timelines and factors support the assessment? | [Risk contributions](docs/screenshots/technical-synthetic.png) |
| **Digital Forensics Report** | Which imports, run attempts and audit entries define scope? | [Case history](docs/screenshots/forensic-synthetic.png) |

The default **redacted** profile uses report-local aliases. **Detailed** disclosure requires explicit authorization. Reports cover one completed run, state omissions and cap detail, pages and bytes. A successful export can still disclose a failed evidence check.

Save the PDF and detached manifest together. Protect a reference independently. The core verifier checks byte length and SHA-256. Anyone who can replace both files can recompute the digest. It proves neither authorship nor evidence authenticity.

<details>
<summary><strong>See the verification output</strong></summary>

![Actual CLI verification of a synthetic pair](docs/screenshots/verification-synthetic.png)

[Generate a report](docs/reporting.md) · [Verify and recover a pair](docs/reporting-integrity.md)

</details>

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

## Incident correlation

Under the default policy, compatible authentication leads share an account, host and source IP within a bounded UTC interval. A burst followed by a success can form an incident. Two detectors can also describe the very same login. In the [eight-event rehearsal](docs/demo.md), LS-003 and LS-004 both point to record six. The earlier off-hours login stays visible separately. Shared accounts and gateways still require analyst judgment.

## Investigation priority

An assessment combines four bounded, explainable contributions. The default policy totals 100 points.

| Factor | Maximum points | Interpretation |
| --- | ---: | --- |
| Finding severity | **40** | Highest contributing detector severity |
| Correlation quality | **25** | Strength of the observed relationship |
| Observed frequency | **20** | Distinct sampled failures or denials |
| Security context | **15** | Configured critical assets, sensitive accounts and off-hours success |

| LOW | MEDIUM | HIGH | CRITICAL |
| :---: | :---: | :---: | :---: |
| 0–29 | 30–59 | 60–79 | 80–100 |

Round each contribution down and sum the four terms. Frequency uses the largest distinct sample per digest to limit overlap, which can undercount independent sources. The current detectors and empty default context lists cap the score at **78**. Configuring both business dimensions can raise that ceiling to **90**.

A priority orders the review queue. It is never a compromise probability. Do not add scores across subjects. Missing context supplies no assurance of safety.

[Risk methodology](docs/risk-methodology.md) · [Scoring configuration](configs/risk.toml)

## Investigation management

A case owns its registered copies, audit history and analysis attempts. Verified duplicate imports of the same format count once per case. Reanalysis creates a new run. Review committed results by case and run, follow the lifecycle through resolution and closure, and use a verified private backup for recovery. [Case commands and schema](docs/storage.md)

## Quick start

Use the official v1.0.0 source checkout on a trusted local POSIX workstation. Python 3.12–3.14 is tested on macOS and in the Ubuntu CI matrix. Run from the checkout root. Installation needs package access or a prepared wheelhouse. The following example uses core only.

```bash
git clone --branch v1.0.0 https://github.com/admoujta/logsentinel.git
cd logsentinel
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
logsentinel version
umask 077
mkdir -p -m 700 reports/local
work=$(mktemp -d "$PWD/reports/local/demo.XXXXXXXX")
logsentinel generate --rows 8 --seed 42 --output "$work/demo.jsonl"
logsentinel validate --input "$work/demo.jsonl"
logsentinel analyze --input "$work/demo.jsonl" --config configs/rules.toml
logsentinel correlate --input "$work/demo.jsonl" --config configs/correlation.toml
logsentinel risk --input "$work/demo.jsonl" --config configs/risk.toml
```

Expect `LogSentinel 1.0.0`, eight accepted events, three findings and two assessments. **HIGH 68** combines 30 severity, 25 correlation, 10 frequency and 3 context points. The separate LS-004 finding scores **LOW 13**.

### Open the full synthetic workspace

Keep the same shell and use the new workspace above. This example explicitly enables experimental ML. Omit `ml` and `--with-ml` to use only deterministic analysis.

```bash
python -m pip install '.[dashboard,ml,reporting]'
python -m pip check
logsentinel dashboard-demo --directory "$work/training" --with-ml
logsentinel dashboard --db "$work/training/demo.db" --demo \
  --evidence-root "$work/training" --port 18537
```

Open the printed numeric loopback URL and look for **SYNTHETIC DATA**. Stop with Ctrl+C. Loopback has no login. Use fresh directories and keep real evidence outside the checkout.

**[12-minute case walkthrough and 4-minute recruiter tour →](docs/demo.md)**

Follow every step through case creation, persistence, dashboard navigation, forensic reporting and detached verification.

[All eight installation modes](docs/installation.md) · [CLI command map](docs/cli-reference.md) · [Analyst guide](docs/user-guide.md) · [Troubleshooting](docs/troubleshooting.md)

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
| Investigation ranking | NDCG@5 | 0.6286 | **0.7197** |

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

**Deployment limits.** SQLite stores, backups and reports contain plaintext. The last evidence check and database commit cannot be atomic. Use a maintained SQLite build and review the unresolved Pillow advisory and [security policy](SECURITY.md) before use.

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

Use the [development environment](CONTRIBUTING.md) for these commands.

```bash
python -m pip check
ruff check .
ruff format --check .
python -m pytest -q
logsentinel version
```

GitHub Actions runs the checks on Python 3.12, 3.13 and 3.14. The final [release PR](https://github.com/admoujta/logsentinel/pull/15) and [main post-merge workflow](https://github.com/admoujta/logsentinel/actions/runs/52935012093) passed all 42 jobs combined. See the [current workflow](.github/workflows/ci.yml).

## Delivery history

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
| 09 | PDF reporting, hardening and security review | Integrated |
| 10 | Final release and portfolio demonstration | Published — v1.0.0 |

All ten phases are complete. The first official release is available on [GitHub Releases](https://github.com/admoujta/logsentinel/releases/tag/v1.0.0). Installation from the tagged source is supported; no PyPI publication is claimed.

## Documentation

**Release resources:** [Official release](https://github.com/admoujta/logsentinel/releases/tag/v1.0.0) · [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [Release checklist](docs/release-checklist.md).

| Area | Reference |
| --- | --- |
| Get started | [Installation](docs/installation.md) · [Demo](docs/demo.md) · [Operator guide](docs/user-guide.md) · [CLI](docs/cli-reference.md) · [Troubleshooting](docs/troubleshooting.md) |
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

## Contribution and security reporting

Read [the contribution guide](CONTRIBUTING.md) before proposing changes. Use only synthetic reproductions. For sensitive findings follow [the security policy](SECURITY.md) and keep technical details out of public issues.

## Author

**Adam Moujtahid** — Computer Science & Networks student at EMSI Casablanca.

Built as a cybersecurity portfolio project exploring defensive security engineering, log forensics, detection logic, evidence integrity, and rigorous software evaluation.

[GitHub — @admoujta](https://github.com/admoujta)

## License

Licensed under the [MIT License](LICENSE).

---

<p align="center">
  <strong>LogSentinel</strong> · Evidence first. Explain every finding.
</p>
