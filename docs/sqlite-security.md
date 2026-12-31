# SQLite trust boundary and native advisory review

Review date 2026-12-30. Scope covers the three local arm64 Python builds
and the fixed queries, DDL, backups and input paths of investigation storage.
It excludes third-party SQLite viewers, arbitrary SQL clients, untrusted
database interchange and administrator control of the host.

## Deployment policy

* The storage command requires SQLite 3.31.0 or newer. This is the
  [release that added trusted_schema](https://www.sqlite.org/releaselog/3_31_0.html).
  It is a capability floor. Require a maintained Python distribution and
  native library with the defensive controls, foreign keys and local locking.
  The development matrix covers Python 3.12.13 and 3.14.6 on SQLite 3.54.1,
  plus Python 3.13.5 on SQLite 3.49.1. No supported Python minor was dropped.
* Prefer a maintained SQLite 3.54.1 or later build with current security
  fixes, or documented vendor backports, for sensitive deployments. The
  [3.54.1 fixes](https://www.sqlite.org/releaselog/3_54_1.html) include
  a problem affecting some 32-bit builds of 3.54.0. These tests used a
  64-bit host. For the older 3.13 build use trusted stores only and plan
  a patched distribution. Recheck the linked library after every runtime
  update. The sqlite3 shell can be linked to a different version.
* Review [upstream SQLite advisories](https://www.sqlite.org/cves.html)
  and vendor patch evidence before deployment. Treat an unmitigated
  reachable high-impact path as a release blocker. Untrusted database
  inspection requires separate isolation and is outside this application.

```sh
for py in python3.12 python3.13 python3.14; do
  "$py" -c 'import platform,sqlite3; print(platform.python_version(), sqlite3.sqlite_version)'
done
```

## Applicability matrix

The upstream register above is the source of the fix levels. The range
column is a conservative **screen** for builds earlier than the first
listed fixed release that include the affected feature. Exact introduction
revisions and vendor backports are not established by this screen. Both
3.54.1 builds clear the listed core fix levels. Screen 3.49.1 against
every later fix. Severity describes potential impact if prerequisites
are available. The last column gives practical exposure and controls
in LogSentinel. A missing exposure does not certify the underlying library.

| CVE | Range screened and fixed release | Impact and prerequisites | Application disposition |
| --- | --- | --- | --- |
| 2026-119371 | <3.54.0 → 3.54.0 | Medium, stack exhaustion during complex query expansion | No caller SQL or views. Only trusted schema files |
| 2026-119372 | <3.54.0 → 3.54.0 | High, memory safety in optional FTS3/4 snippet processing | No FTS schema, snippet or search-expression execution |
| 2026-119373 | <3.54.0 → 3.54.0 | High, FTS5 prefix index processing | No full-text indexes or MATCH queries |
| 2026-119374 | <3.54.0 → 3.54.0 | High, special FTS5 deletion on damaged index | No FTS5 or destructive case interface |
| 2026-119375 | <3.54.0 → 3.54.0 | Medium, disclosure with hostile WAL data | DELETE journals only. Refuse existing WAL and SHM paths. Trust the directory owner |
| 2026-119376 | <3.54.0 → 3.54.0 | Medium, query parser recursion in collation handling | No user-defined SQL or ordering. Views off |
| 2026-119377 | <3.54.0 → 3.54.0 | High where column authorization relies on affected joins | No SQL-based privilege separation or affected outer joins. Same local owner for all cases |
| 2026-119378 | <3.54.0 → 3.54.0 | High, memory safety in R-Tree writes on hostile structures | No R-Tree, no triggers or external databases |
| 2026-119379 | <3.54.0 → 3.54.0 | High, applying untrusted session changesets | No session changeset API |
| 2026-119591 | <3.54.0 → 3.54.0 | Medium, recursion during view counting | No incoming SQL or views. Schema identity checked |
| 2026-11822, 2026-11824 | <3.53.2 → 3.53.2 | High, FTS5 with unrestricted SQL and defensive mode disabled | Defensive mode on, no FTS5 use or SQL prompt |
| 2025-70873 | zipfile extension before 3.52.0 → 3.52.0 | Medium, memory read when a malformed archive is opened | No archive extension or dynamic loading |
| 2025-7709 | <3.50.3 → 3.50.3 | High, memory safety on corrupt FTS5 content | No FTS5 tables, trusted database origin required |
| [2025-6965](https://nvd.nist.gov/vuln/detail/cve-2025-6965) | <3.50.2 → 3.50.2 | High, unsafe aggregate query shape | Fixed, small aggregate projections only. No SQL from logs, filters or metadata |
| 2025-3277, 2025-29087 | <3.49.1 → 3.49.1 | High, memory safety with large concatenation inputs | Fixed on all tested builds. No concat_ws |
| 2025-29088, 2025-52099 | <3.49.1 → 3.49.1 | Medium, invalid native allocator configuration | Fixed on tested builds. No application control over lookaside allocation |
| 2026-119586 | SQLite command shell only | High if shell recovery output is executed as commands | No shell recovery. Use the native backup API and a new destination |

The register classifies CVE-2026-51296, 51297, 51300, 51302, 51303 and
51304 as unconfirmed SQLite issues. No affected version was assigned
here. Earlier fixes at or below 3.49.1 are already present in both
tested version lines. The [WAL reset defect](https://www.sqlite.org/releaselog/3_51_3.html)
also warrants attention for older builds, but the application refuses WAL.
The matrix is an applicability review of the cited register. It cannot
rule out unknown flaws, altered binaries or newly issued advisories.

## Security controls

Use only application-created stores and trusted backups. Evidence files
are read as data. A database filename is converted to an escaped absolute
file URI with a fixed mode=rw suffix, after restrictive POSIX path checks.
A literal question mark or fragment in a filename stays part of the path.
The caller cannot choose URI options or a VFS. SQLite opens the file before
application identity and schema comparisons. A forged database can engage
native parsing before validation. Follow the
[SQLite security guidance](https://www.sqlite.org/security.html).

Every storage handle sets defensive mode, disables extension loading,
views, triggers and trusted schema, blocks attachments and verifies foreign
key activation. Limits cover SQL length, row bytes, lock waiting and database
growth. Only shipped migrations and fixed application queries execute.
Migrations use an isolated in-memory reference schema with no external
inputs. The profiler's separate read-only dbstat helper is exclusively
for freshly generated trusted synthetic fixtures.

The database, backup, journal, CLI JSON and any redirected exports can
contain sensitive identifiers. Use a private account on encrypted local
storage, restricted backup custody and umask 077. Never supply secrets in
CLI arguments. Actor labels are unauthenticated. Audit writes are additive
in supported interfaces. An operator with direct SQL or filesystem access
can rewrite both rows and history. Git ignore patterns reduce accidental
staging only in covered paths and do not block forced adds.

Python package checks use pip check and pip-audit separately. They do
not inspect linked SQLite or verify system patch levels. No host binary
attestation, external penetration test or physical power-loss qualification
was performed. Runtime analysis does not contact advisory services.
