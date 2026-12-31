# Installation

Use a private workstation and local POSIX storage. The reviewed range is
CPython 3.12–3.14. Local release checks use Apple Silicon macOS. The
[CI workflow](../.github/workflows/ci.yml) targets Ubuntu. Windows, network
mounts and multi-user deployments are outside this validation.

## Choose an environment

Start at the root of a reviewed source checkout. Use a maintained Python
build with patched SQLite. A successful package install alone cannot verify
the native library. Check the [SQLite policy](sqlite-security.md).

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade 'pip>=26.2'
python -m pip install '.[dashboard,ml,reporting]'
python -m pip check
python -c 'import sqlite3,sys; print(sys.version, sqlite3.sqlite_version)'
logsentinel version
```

Expect `LogSentinel 1.0.0` for the prepared source. Replace the install
target above to select a smaller profile. A fresh environment is required
to test absence of optional packages.

| Profile | pip install target | Added capability |
| --- | --- | --- |
| Core | `.` | CLI, file analysis, cases, backups and report verification |
| ML | `.[ml]` | Experimental fitting and inference |
| Dashboard | `.[dashboard]` | Local Streamlit and Plotly interface |
| Dashboard + ML | `.[dashboard,ml]` | Seeded behavioral walkthrough |
| Reporting | `.[reporting]` | PDF creation with ReportLab |
| Reporting + ML | `.[reporting,ml]` | Generate reports on experimental runs |
| Dashboard + reporting | `.[dashboard,reporting]` | Local report generation and downloads |
| Full | `.[dashboard,ml,reporting]` | All three optional paths |

Use the canonical extras above. The older `analysis` and `reports` groups
remain in package metadata for compatibility. Installing ML never turns
it on automatically. Development adds `dev` and PDF tests add `pdf-test`.
See the [development checks](../CONTRIBUTING.md).

## Artifacts and disconnected installation

Use an independently verified local wheel, for example
`python -m pip install './dist/logsentinel-1.0.0-py3-none-any.whl[dashboard,ml,reporting]'`.
For a source archive use `python -m pip install ./dist/logsentinel-1.0.0.tar.gz`.
These examples assume local artifacts. No public index release is required.

Prepare and review a complete wheelhouse on a connected machine with
matching Python, architecture and OS. Include pip if upgrading it, and
build requirements if building source. On the disconnected host use
`python -m pip install --no-index --find-links /trusted/wheels 'logsentinel[dashboard,ml,reporting]==1.0.0'`.
Recheck versions and dependencies. The wheel installs example policies under
`share/logsentinel/configs` within the environment. ReportLab supplies the
local Vera fonts. Tests, benchmark commands and relative `configs/` examples
in this guide assume a source checkout. Runtime analysis needs no download.

Continue with [the walkthrough](demo.md) or [operator guide](user-guide.md).
