# Contributing

Read [AGENTS.md](AGENTS.md), the [architecture](docs/architecture.md) and the contract for the affected module. Report vulnerabilities using [the private process](SECURITY.md).

## Local development

Branch from the reviewed `develop` commit. Use the [supported environments](docs/installation.md). Work from the checkout root with the installed package and no import-path overrides.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev,dashboard,ml,reporting,pdf-test]' coverage
python -m pip check
ruff check .
ruff format --check .
python -m coverage run --branch --source=src/logsentinel -m pytest -q
python -m coverage report -m
logsentinel version
```

Use a separate clean environment for `python -m pip install '.[dev]'` and `python -m pytest -q` to check optional dependency isolation. The [CI matrix](.github/workflows/ci.yml) exercises all eight profiles. Keep tests independent of external services, ordering, user settings and real evidence.

## Review expectations

- Reproduce a defect before fixing it. Keep behavior changes small, add meaningful regression tests and update affected guides. Preserve provenance, resource budgets, deterministic ordering and fail-closed publication.
- Use deterministic synthetic fixtures and temporary directories. Keep generation seeds, labels and scientific splits intact. Report negative results. Never select a model on holdout data.
- Inspect staged changes and `git diff --cached --check`. Exclude private identifiers, secrets, environment files, case data, generated reports and local build outputs. Check screenshots manually.
- Use atomic English Conventional Commits. Describe the behavior, tests, risks and remaining limits for review. Obtain approval before pushing. Do not rewrite published history or merge into protected branches without authorization.
