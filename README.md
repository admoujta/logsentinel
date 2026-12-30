# LogSentinel

LogSentinel is an offline security log forensics project. The goal is to help analysts
trace suspicious activity across sources and review explainable investigation leads.

Phase 4 groups related authentication findings from one or more verified files.
The CLI produces investigation leads for human review. Risk scoring, machine
learning, persistent storage, reports and the dashboard remain future work.

## Development setup

Use Python 3.12 or later. From the repository root on a POSIX system, run

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
logsentinel --help
logsentinel version
ruff check .
ruff format --check .
python -m pytest
```

The version command should print `LogSentinel 0.1.0`. Reinstall after changing
entry points or package metadata. Installation needs package access or a prepared
wheelhouse. Runtime and tests require no network. The optional extras `analysis`,
`dashboard` and `reports` reserve dependencies for later work.

Use synthetic data only. Keep evidence, databases and exports outside the checkout.
Treat findings as leads requiring independent review.

## Try the offline CLI

Use a local POSIX filesystem with no symlinks in the path. The generator makes
missing directories and refuses to overwrite files. Use a fresh output name
when repeating this example. The repository ignores the synthetic data directory.

```sh
logsentinel generate --rows 10000 --seed 42 --output data/synthetic/events.jsonl
logsentinel validate --input data/synthetic/events.jsonl
logsentinel ingest --input data/synthetic/events.jsonl
```

Validation checks every record and reports a digest, counts and safe diagnostics.
Ingestion also counts normalized outcomes in memory. Neither command prints raw
events or saves a database. Exit 0 means all records passed, 1 means some were
rejected, and 2 indicates a fatal error or incorrect usage.

Choose a supported extension for CSV, JSON, JSONL, NDJSON, SSH or synthetic
firewall logs. For a different input filename, specify an explicit format.

```sh
logsentinel validate --input data/sample.log --format ssh --max-record-bytes 8192
```

## Analyze a verified source

After generating the synthetic file above, try the defaults or a local TOML file.

```sh
logsentinel analyze --input data/synthetic/events.jsonl
logsentinel analyze --input data/synthetic/events.jsonl --config configs/rules.toml
logsentinel analyze --input data/synthetic/events.jsonl --format jsonl --json
```

The default view shows counts by severity and up to 20 explanations. The JSON
view includes all findings and sensitive identifiers. Protect stdout and never
redirect it onto the input. The command does not create a report file.

Analyze requires every input record to validate. A rejected record (exit 1),
invalid configuration, integrity failure or resource limit (exit 2) withholds
all findings. Read the JSON error on stderr. A successful run exits 0 regardless
of the number of leads. Review the local timezone and working hours before use.
The default cap is 150,000 accepted records per analysis.

## Correlate investigation leads

Use the file generated above, then add an independent local input. Repeat
`--input` once per source. File extensions select parsers automatically.

```sh
logsentinel correlate --input data/synthetic/events.jsonl
logsentinel generate --rows 100 --output data/synthetic/edge.firewall
logsentinel correlate --input data/synthetic/events.jsonl --input data/synthetic/edge.firewall
logsentinel correlate --input data/synthetic/events.jsonl --config configs/correlation.toml --json
```

The default policy requires a compatible authentication sequence within five
minutes and exact account, host and IP matches. Firewall and spray leads remain
uncorrelated. The human view omits account, host and IP values and shows up to
20 timelines. Protect the digests and timestamps too. JSON includes sensitive
identifiers, all incident members and uncorrelated finding IDs. Consume only
a complete JSON document with `complete: true` and exit code 0. Discard all
output on failure. Every import must pass verification, including repeated files.

## Project guide

- [Incident correlation, configuration and limits](docs/correlation-engine.md)
- [Matching strategies and explanations](docs/correlation-strategies.md)
- [Grouping evaluation, errors and benchmarks](docs/correlation-evaluation.md)

- [Detection engine and configuration](docs/detection-engine.md)
- [Detection rules and ATT&CK rationale](docs/detection-rules.md)
- [Synthetic evaluation and benchmarks](docs/evaluation.md)

- [Requirements and acceptance criteria](docs/requirements.md)
- [System architecture and pipeline](docs/architecture.md)
- [Ingestion formats, API and limitations](docs/ingestion.md)
- [Normalized security events](docs/event-schema.md)
- [Development guidelines](AGENTS.md)

Licensed under the [MIT License](LICENSE).
