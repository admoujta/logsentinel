# Security policy

LogSentinel is an offline investigation tool for a trusted, private POSIX workstation. It has no production certification or guarantee of forensic admissibility. Report concerns against the exact version and commit you tested.

## Reporting privately

Check the repository **Security** tab for a private reporting option. At release preparation that option was disabled. If unavailable, ask [Adam Moujtahid](https://github.com/admoujta) for a private contact channel through a generic issue titled “Private contact requested”. Include no details of the defect in that issue. Wait for a verified private channel before sharing technical details.

Privately provide the affected version, OS, Python and SQLite versions, enabled extras, impact, expected behavior and minimal synthetic reproduction. Never send real logs, case stores, personally identifying data, credentials or investigation reports. Avoid public reproductions while a fix is pending.

## Deployment boundary

- Use private encrypted local storage. Preserve originals and work on stable authorized copies. Follow [ingestion constraints](docs/ingestion.md). Never trust a third-party SQLite file. Databases, backups, journals, terminal output, PDFs and browser downloads are plaintext.
- Keep the dashboard on `127.0.0.1`. There is no login or isolation from hostile local users. No proxy, port forwarding or shared-host deployment. Install dependencies separately and enforce network isolation at the OS level when required.
- Use the smallest disclosure profile. Detailed reporting requires explicit consent. Redaction still permits linkage through times, IDs and digests. Retain the detached reference separately. SHA-256 offers no signature, acquisition proof or assurance that a document is safe to open.
- Protect audit history. File reads, publication and SQL commits cannot share an atomic boundary. Reconcile interrupted operations before retrying. Independent inputs have no simultaneous snapshot. See [report recovery](docs/reporting-integrity.md).
- Keep ML opt-in and experimental. Synthetic evaluations, ranking and model outputs cannot establish compromise or authorize automated action.

## Dependency review · 2026-12-31

The local audit retained an unresolved moderate [Pillow advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) on 13.0.0. The advisory lists no patched version at review. The affected integer ImageMath path has no identified caller in the supported workflows. These workflows accept no analyst-supplied images. Keep that restriction and reassess before adding image processing.

Check `python -c 'import sqlite3; print(sqlite3.sqlite_version)'`. The reviewed Python 3.13.5 linked SQLite 3.49.1. Later [SQLite fixes](https://sqlite.org/cves.html) include memory-safety issues. Backports for that build were unverified. Prefer a maintained patched build such as 3.54.1 or later, or verified vendor backports. Bound queries and schema checks do not secure arbitrary SQL or attacker-controlled databases. See the [native review](docs/sqlite-security.md).

Review the [audit record](docs/security-audit.md), [reporting controls](docs/reporting-security.md) and [ML risks](docs/ml-security.md). Repeat dependency checks on each target. Python scanners cannot certify the OS, browser, native libraries or future resolutions. A reachable, unresolved critical or high-severity issue blocks release.
