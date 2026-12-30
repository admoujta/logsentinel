# LogSentinel

LogSentinel is an offline security log forensics project. The goal is to help analysts
trace suspicious activity across sources and review explainable investigation leads.

Phase 1 provides a version command and a validated Python event model. File analysis,
detection, anomaly scoring, reports and the local dashboard are planned.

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

## Project guide

- [Requirements and acceptance criteria](docs/requirements.md)
- [System architecture and pipeline](docs/architecture.md)
- [Normalized security events](docs/event-schema.md)
- [Development guidelines](AGENTS.md)

Licensed under the [MIT License](LICENSE).
