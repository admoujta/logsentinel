# LogSentinel

LogSentinel is an offline security log forensics project. The goal is to help analysts
trace suspicious activity across sources and review explainable investigation leads.

Phase 2 adds streaming ingestion, SHA-256 evidence verification and a synthetic
log generator. Detection, correlation, machine learning, persistent storage,
reports and the dashboard are future work.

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
Treat any future findings as leads requiring independent review.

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

## Project guide

- [Requirements and acceptance criteria](docs/requirements.md)
- [System architecture and pipeline](docs/architecture.md)
- [Ingestion formats, API and limitations](docs/ingestion.md)
- [Normalized security events](docs/event-schema.md)
- [Development guidelines](AGENTS.md)

Licensed under the [MIT License](LICENSE).
