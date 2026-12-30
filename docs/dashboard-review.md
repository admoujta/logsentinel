# Phase 8 verification record

**Local review · 30 December 2026 · Apple M2 · macOS 27.0.1**

The [workstation guide](dashboard.md) covers all ten modules and includes
actual synthetic browser captures. The reviewed application and workflow
are at `fc75a3bc61c9831db8fd1163a7c7650f9e4c8520`. Later documentation and
screenshots do not change the runtime. This is a local engineering review.
Hosted Actions, publication and integration are pending.

## Installation and correctness

Each cell used a separate clean archive and fresh virtual environment,
non-editable installation, pip check, Ruff check, Ruff format check, installed
version command and Pytest. The dev extra supplies test tools in all modes.
Checks confirmed site-packages imports and the presence or absence of
Streamlit, Plotly and scikit-learn. Counts are **passed / skipped**. The test
runner skips optional modules during collection, so denominators differ.

| Python | Linked SQLite | Core | ML | Dashboard | Dashboard + ML |
| --- | --- | ---: | ---: | ---: | ---: |
| 3.12.13 | 3.54.1 | 511 / 14 | 559 / 1 | 518 / 14 | 567 / 0 |
| 3.13.5 | 3.49.1 | 511 / 14 | 559 / 1 | 518 / 14 | 567 / 0 |
| 3.14.6 | 3.54.1 | 511 / 14 | 559 / 1 | 518 / 14 | 567 / 0 |

Clean full installs resolved LogSentinel 0.1.0, Pydantic 2.14.4, Typer
0.34.0, Streamlit 1.69.0, Plotly 6.9.0, NumPy 2.6.0, scikit-learn 1.10.0,
SciPy 1.18.1, Pytest 9.2.0 and Ruff 0.17.8. Streamlit also installed
Pandas 3.1.2 and PyArrow 26.0.1. The app uses narrow SQLite rows and
Plotly directly. No DataFrame of case history is constructed. The existing
development environment used Typer 0.31.1.

For example, run these commands from the repository root in a clean environment
for each interpreter and installation mode. Substitute `dev`, `dev,ml` or
`dev,dashboard` for the full extras as needed.

```sh
python -m pip install '.[dev,dashboard,ml]'
python -m pip check
ruff check .
ruff format --check .
python -m pytest -q
logsentinel version
```

Measure coverage separately from an editable full install with Coverage.py 7.18.1.
Use the source directory to include Streamlit's script executed as `__main__`.

```sh
python -m pip install -e '.[dev,dashboard,ml]' coverage
python -m coverage run --branch --source=src/logsentinel -m pytest -q
python -m coverage json -o -
```

The original 554 tests remain unchanged. Baseline coverage was 2,868/2,868
statements and 805/806 branches. The full suite passed 567 tests with
3,674/3,674 statements and 995/996 branches (99.90%). The dashboard covered
792/792 statements and 188/188 branches. No exclusions. The inherited
`correlation/strategies.py` edge 53 → 55 remains uncovered.

### Data checks

- Recomputed each of the three demo cases independently using `analyze`,
  `correlate` and `assess`. Compared both deterministic and ML Meridian runs
  against the same evidence. Event counts, rule and severity counts, incident
  counts, unmatched findings, priority frequencies and bands agreed. Meridian
  had 4,470 events, 98 findings, 28 incidents, 26 unmatched findings and 54
  priorities (28 high and 26 medium). The ML run stored 19 flagged windows
  linked to 21 findings. Counts are never summed across runs.
- Integration tests check database counts, foreign case/run pairs, manifest
  mismatch, repeated imports, retries, failed attempts, older selections,
  two sessions, lifecycle and reopen, filtering, chart counts, no alerts,
  unlinked anomalies, stored ML with fitting disabled, and verified backup.
- Existing migrations, checksums, evaluation data, policies and detection
  algorithms are unchanged. The service accepts an optional evidence root.
  The query allowlist adds title substring, finding ID, run state and audit
  outcome filters. No SQL runs in the page renderers. Relationships use
  bounded joins or stored snapshots.

## Benchmarks

Run `python benchmarks/dashboard.py` in the full environment. The driver
reuses [Phase 7.1 inputs](storage-performance.md), including the two-file
case and distinct-identity generator. It creates one private temporary
store per workload and performs one deterministic analysis outside timing.
The independent SHA-256 before registration matched the registered digest
and the hashes before and after every trial. Three new Python processes
per workload read the store. No engine reruns are needed to render it.

Medians in **milliseconds** on Python 3.13.5. Start includes imports in
the trial function through AppTest's first populated overview. It excludes
interpreter startup, HTTP server boot and browser work. Connect includes
schema validation. Overview includes its connection and timeline. Timeline
alone uses an open connection. Render includes rereading data, layout and
chart serialization on refresh. Switch selects another case without a run.
Query timings use seven repetitions per process, refresh uses three, and
startup and switching use one. RSS is the largest process peak. Bytes sum
the four uncompressed Plotly JSON specifications. The columns overlap.

| Workload | Start | Connect | Overview | Timeline | Render | Switch | Peak MiB | Chart bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10k | 481.266 | 0.626 | 14.365 | 6.914 | 42.521 | 7.799 | 101.88 | 6,518 |
| 100k | 647.594 | 0.531 | 156.944 | 67.616 | 191.839 | 7.538 | 107.25 | 6,604 |
| 12k, two files | 415.277 | 0.519 | 14.848 | 8.500 | 41.415 | 6.973 | 102.39 | 3,929 |
| 10k identities | 425.387 | 0.543 | 18.689 | 5.464 | 44.769 | 6.945 | 101.88 | 3,557 |

The same storage probes as Phase 7.1 use LS-004 with a 20-row limit and
a ranked risk page at offset 500 or the last available page. These are
case-level comparisons with a single run. Interactive views additionally
bind the selected run and display 15 records. Incident detail retrieves
one stored snapshot by case, run and ID. The identity workload had zero
incidents. No retrieval time is imputed.

| Workload | Finding ms (7.1 → 8) | Risk ms (7.1 → 8) | Incident ms | Three server refresh trials, ms |
| --- | ---: | ---: | ---: | --- |
| 10k | 0.82 → 0.788 | 0.87 → 0.947 | 0.639 | 42.673, 41.287, 42.521 |
| 100k | 0.87 → 0.871 | 0.89 → 0.887 | 0.638 | 299.639, 191.839, 179.924 |
| 12k, two files | 0.76 → 0.741 | 0.84 → 0.878 | 0.677 | 46.043, 41.415, 40.489 |
| 10k identities | 0.75 → 0.737 | 0.81 → 0.784 | — | 44.145, 44.769, 46.901 |

A preliminary 100k run before session hardening measured 152.767 ms for
the query and 184.594 ms for refresh. The repeat measured 156.944 and
191.839 ms. The spread exceeds the median difference. The 10k and two-file
risk probes also rose slightly versus 7.1. No speedup or cause is established.
Timeline grouping scans the selected population even though output is bounded.
Server timings exclude browser rendering and network transfers.

## Security review

| Exposure | Assessment and controls |
| --- | --- |
| Unauthorized exposure | The launcher isolates settings, strips inherited Streamlit options and fixes 127.0.0.1. Agent API, telemetry, static serving and data exports are off. CORS and XSRF remain enabled. Streamlit checks the WebSocket host and origin. The application additionally requires the exact printed origin. This is a single-user workstation. A local client can forge headers. |
| Path scope | An import-only check would leave earlier CLI locators outside the authorized root available to replay. The corrected service checks the actual source manifest plus training and calibration paths inside the write transaction. Descriptor-relative walks refuse symlinks. A source substitution or verification failure aborts publication. Only trusted, private, immutable copies are supported. |
| Stale or repeated actions | Controls use session-local scope, a changing submission key and explicit confirmation. No globally cached case data or connection. Refresh reads new state. Missing or replaced database files invalidate an established session. A second deliberate submission can create another analysis. Concurrent editing has no collaborative conflict resolution. Use one operator. |
| Disclosure and injection | Fixed SQL and bound values, escaped text cells, validated identifiers and static chart templates. No raw evidence widget, arbitrary SQL, executable model, external enrichment or upload. Browser-visible case metadata and IDs remain sensitive. Error messages omit paths and validation data. |
| Resource pressure | 15-row pages, 4 MiB query payload guard, 48 timeline buckets, 20 anomaly bins, 101 possible scores, bounded incident graphs and existing workload limits. Streamlit messages are capped at 12 MiB. Multiple sessions and expensive fits share host resources. Long writes can block readers. Repeated runs grow the store up to its 2 GiB limit. |
| Integrity and confidentiality | Database transactions cannot atomically snapshot multiple external files. Backups and the database are plaintext. Use restricted volumes and independent retention. The local audit is mutable outside the API. No physical power-loss test, multi-tenant security assessment or production certification. |

**Dependencies.** pip-audit 2.10.1 checked the resolved third-party package
lists of all 12 installs using `--disable-pip --no-deps -r pins.txt` after
capturing every installed direct and transitive dependency except the local
project. Six environments without the dashboard had no reported advisories.
All six dashboard environments returned a nonzero audit status for Pillow
13.0.0, [CVE-2026-137940](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9).
The moderate availability issue requires specific ImageMath arithmetic.
LogSentinel neither decodes uploaded images nor uses ImageMath. No applicable
high or critical issue was identified. No fixed version was listed by the
audit. Track upstream and repeat before publication. The scan does not
establish safety of bundled JavaScript, native libraries or unknown issues.
Prefer maintained SQLite 3.54.1+ or verified vendor fixes. Restrict older
3.49.1 to trusted stores and review the [native policy](sqlite-security.md).

### Browser and offline verification

Chrome 159.0.8154.113 ran headless with a temporary profile against the
launcher. DevTools Network events tracked requests and WebSockets. Fetch
interception allowed only the printed loopback origin for HTTP(S) assets
and blocked other destinations. All ten modules loaded with the server
under macOS `sandbox-exec` denying outbound networking. The walkthrough
observed **61 distinct local URLs and zero external requests**, including
no external fonts, images, telemetry, scripts, map tiles or APIs.
This observation concerns the tested tab and workflows. Installation and
advisory lookup used the network separately.

A controlled synthetic case title containing an image element was displayed
as literal text when the directory expanded. No injected image, script
effect or outbound request was observed. The only observed localStorage key
was a Streamlit theme preference. WebSocket probes with an unrelated Origin
or an invalid Host were rejected with HTTP 403. The health response set a
SameSite=Strict XSRF cookie. No claim of universal CSRF protection follows
from these checks.

Tab navigation reached both selectors and the navigation buttons. Focus
outlines, severity text and charts were checked at 1440 × 1000 and 1024 × 900.
Document widths matched the viewport. Actual captures are in the
[guide](dashboard.md). This was a Chromium spot check, without a screen-reader
audit, full WCAG certification, cross-browser testing or browser latency study.

**Recommendation — PASS for local Phase 8 review.** Keep ML explicitly
experimental. Recheck advisories and obtain publication approval before
pushing. Hosted CI and independent integration review remain separate gates.
