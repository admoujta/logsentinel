# Phase 9 defensive review

Local review on 2026-12-31, Apple M2 arm64, macOS 27.0.1. Compared with
`cb670840ed734e379be488a5bdac6ba677856f18`. This is an engineering assessment
of a trusted private workstation. It provides no production, custody or
legal certification. No applicable critical or high defect was confirmed
within that boundary. A high-impact dependency issue with a reachable path
would block publication. No finding was suppressed to make a scanner pass.

## Findings and dispositions

| Severity | Finding and reproduction | Action and residual risk |
| --- | --- | --- |
| Moderate, dependency | pip-audit found [CVE-2026-137940](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) on Pillow 13.0.0 in all three full installations. Upstream lists versions through 13.0.0 with no patched release at review | The advisory concerns ImageMath integer division or modulo on crafted signed pixels. No client image inputs, TIFF processing or ImageMath calls occur in the supported workflows. PDF charts and shield are vectors. Keep image import out of scope, monitor and update. The dependency remains affected |
| Potentially high outside the supported boundary | Python 3.13.5 links SQLite 3.49.1. Check the linked version in Python. Several later SQLite fixes concern memory safety under attacker SQL or a crafted database | Retain trusted stores only. No arbitrary SQL, extension loading, views, triggers or full-text search. Use patched Python builds with maintained SQLite 3.54.1 or later, or verified vendor backports. Do not accept third-party stores. [Native review](sqlite-security.md) and [upstream register](https://sqlite.org/cves.html) |
| Moderate, confidentiality | Read a generated pair as the owner. Plaintext metadata, timing, digest and relationship information remain linkable even under default disclosure | Private directory and files, minimized projection, explicit detailed consent and no public URLs. Require encrypted storage, local access controls and manual release review |
| Moderate, integrity | A replacement pair can be rehashed. File visibility, evidence reads and SQLite commits cannot share a transaction | Detached trusted reference, checks of names, bytes and bindings, request and completion history, cleanup on handled failure. Reconcile after crashes. Same-UID replacement and mutable audits remain possible |
| Moderate, availability | Large payloads and concurrent local sessions can exceed workstation capacity | Bounded queries, capped PDF size and pages, one retained pair, fixed charts and short summaries. No global scheduler or physical memory guarantee |
| Low, presentation, corrected | Render the short forensic demo. The disclaimer could occupy a final page by itself and the incident heading could precede its table by a page | Reserve space at section boundaries, place custody guidance before the audit table and test page-level extraction. The regenerated forensic example uses ten pages |

[SQLite 3.54.1 release notes](https://www.sqlite.org/releaselog/3_54_1.html)
and the native applicability table were reviewed again. Python 3.12.13
and 3.14.6 link 3.54.1 here. Exact vendor backports for 3.49.1 were not
established. Python package audits cannot validate native library builds.

## Manual review and evidence

| Surface | Reviewed behavior and limits |
| --- | --- |
| Ingestion | Component walk and no-follow descriptors, regular file checks, bounded block fingerprints, record framing and JSON depth, verified replay and final binding. Rejections are counted. Analysis with invalid evidence fails. A file can change after its last check |
| Detection and correlation | Bounded event, active group, reference and comparison budgets, normalized UTC, typed labels, ordinal and digest identities, verified import deduplication and final source checks. Same account, host and IP can denote shared infrastructure. Independent sources lack atomic snapshots |
| Risk | Strict policy types, ordered thresholds, point ceilings, one subject per partition, derived scores and policy fingerprint. Sampled overlapping evidence and missing business context limit interpretation. Scores cannot be added across subjects |
| ML | Historical fitting, chronological calibration, configured ceilings, finite scores and thresholds, separate rule output and data-only persisted model cards. No executable model loader. Training contamination and distribution shift remain possible |
| SQLite | Bound values, scoped composite keys and foreign keys, packaged migration checksums, defensive connection flags, rollback on failure, guarded file modes and staged backup validation. DDL and ledger checks do not authenticate data. No existing SQL migration changed |
| Dashboard | Escaped labels, fixed chart vocabulary, validated selection and root, session isolation and invalidation, numeric loopback host and exact Origin, CORS and XSRF retained. No remote assets, uploads or telemetry added. No authentication or protection against hostile local users |
| Reporting | [Threat model and tests](reporting-security.md). Scope, reference validation, private staging, interruption, disclosure controls, transport and stale selections were checked. The Chrome generation and two downloads used only 127.0.0.1 in the observed page requests. The downloaded pair passed the CLI verifier. Host-wide traffic was outside this measurement |

## Scanner record

Bandit 1.9.4 returned nonzero. In runtime code it found seven medium B608
alerts. The five in dashboard queries interpolate fixed table or column
choices and placeholder counts. The two in storage queries use a fixed
view dictionary and allowed filter names. Values stay bound. Four low
alerts cover two seeded synthetic generators (B311), the subprocess import
(B404) and a fixed argument-vector Streamlit launcher (B603). The launcher
runs the current interpreter in isolated mode without a shell.

A second run across src, benchmarks and tests returned 846 B101, 15 B608,
9 B404, 9 B603, 5 B311, 2 B607 and 1 B104. The additional SQL sites use
fixture or profiling table names. The extra subprocess uses are development
harnesses with trusted tools and PATH. B104 is the adverse address passed
to a launcher-isolation test. Assertions belong to tests or diagnostic
code. There were no high alerts or scan errors. No scanner exclusions were added.

pip-audit 2.10.1 returned nonzero on each 58-package full-environment list.
The advisory counts above cover resolved pins, not a lockfile, downloaded
binary provenance, browser security, OS CVEs or unknown vulnerabilities.
Retest on deployment. Reproduce from the repository root with the chosen
full environment and a separate tools environment.

```sh
python -m pip check
mkdir -p -m 700 reports/local
python -m pip freeze --all | grep -vi '^logsentinel' > reports/local/dependencies.txt
python -m venv .venv-audit
.venv-audit/bin/python -m pip install '.[audit]'
.venv-audit/bin/bandit -r src
.venv-audit/bin/bandit -r src benchmarks tests
.venv-audit/bin/pip-audit --disable-pip --no-deps -r reports/local/dependencies.txt
```

## Compatibility and historical checks

Each cell gives passed / skipped in a separate non-editable wheel environment.
Each final job passed pip check, Ruff lint and format, entry point and imports.
All 24 jobs had zero failures. Test-only dependencies include dev in every
mode and pdf-test for reporting. Skipping a module at collection time can
change the number of collected tests.

| Optional runtime extras | Python 3.12 | Python 3.13 | Python 3.14 |
| --- | --- | --- | --- |
| None | 519 / 17 | 519 / 17 | 519 / 17 |
| ML | 567 / 4 | 567 / 4 | 567 / 4 |
| Dashboard | 530 / 19 | 530 / 19 | 530 / 19 |
| Dashboard + ML | 581 / 3 | 581 / 3 | 581 / 3 |
| Reporting | 537 / 16 | 537 / 16 | 537 / 16 |
| Reporting + ML | 586 / 2 | 586 / 2 | 586 / 2 |
| Dashboard + reporting | 549 / 17 | 549 / 17 | 549 / 17 |
| Full | 601 / 0 | 601 / 0 | 601 / 0 |

Baseline 572 passed, 3,688/3,688 statements and 1,001/1,002 branches.
Final full coverage reached 4,346/4,346 statements and 1,137/1,138 branches
(99.91%). Reporting and dashboard code reached 100% for both. The inherited
correlation strategy edge 53 to 55 remains uncovered. No exclusions added.
An interim dashboard test exposed a stale confirmation counter on refused
detailed disclosure. Rejection now triggers a clean rerun. Seven interim
wheel jobs ran the new pagination test against the previous renderer and
failed it. A rebuilt wheel with the pagination correction passed all 24
configurations. Hosted CI requires separate publication approval.

The 27-test historical subset passed. Detection holdout counts 7/6/5
(TP/FP/FN) reproduce F1 56%. End-to-end correlation 6/2/6 gives 60%.
Risk holdout pair order 45/69 gives 65.22%, Precision@5 80% and NDCG@5
0.7197. The frozen SVM behavior p99 hybrid rerun on 632 final windows gave
138 TP, 183 FP, 299 TN and 12 FN, F1 0.5860 and Precision@5 20%.
The separate unlabelled 100,000-event shift rerun flagged 11,656/11,754
windows (99.17%). Keep ML experimental and opt-in. No prior policy,
evaluation set or label changed. See [study limitations](ml-results.md).
