# Reporting threat model

Protect case confidentiality, stable linkage to stored evidence and an
operator's ability to distinguish complete exports from partial output.
Run only on an access-controlled workstation with trusted software, fonts,
database and directory ancestors. File content, event labels, CLI choices and
browser inputs are untrusted. A malicious database owner, local process with
the same UID or privileged administrator can bypass these controls.

## Disclosure review

The default substitutes a generic title and uses one typed alias map per
report for users, hosts and source addresses. Identical strings get the same
alias **within an entity class**. An account label alone cannot establish
identity across hosts or privilege. The report withholds raw lines, parsed
event bodies, locators, notes, descriptions and analyst metadata. Detailed
mode requires confirmation and includes selected entity labels, the case
title and, in the forensic history, recorded actors. These are application
labels, never verified attribution.

The redacted report deliberately retains case/run and result IDs, exact
digest references, physical ordinals, times, rule relationships, scores
and frequency patterns. Audit action strings include opaque report IDs and
PDF digests. These can identify an incident when combined with outside
information. Even a disclosed title or alias can coincidentally equal another
field. Pseudonymization provides no anonymity guarantee. Review every release
and do not post these artifacts publicly.

Only the explicit projection enters PDF text. Charts have fixed categories.
The renderer draws literal strings and never parses source content as XML,
HTML, images, scripts, attachments or links. Static metadata identifies the
product, audience and disclosure. File names use a random ID and fixed names.
A viewer may independently linkify text. Do not follow links inferred from
detailed evidence. Neither the PDF nor the reference is encrypted.

## Controls and checks

* **Incorrect scope** — validated IDs, a completed run in its owning case,
  bound queries, current case/run selection and a request audit. No global
  database, result cache or download directory. The browser has no arbitrary
  file access. Context changes evict stale data. Form confirmation is scoped
  to the active selection and a submission counter.
* **Markup and leakage** — tests render non-ASCII text, URL and element
  syntax literally, check extracted text, metadata, raw bytes, decompressed
  content streams and the absence of active PDF objects. The synthetic
  redacted example was checked for the case title, host, usernames, addresses,
  local path and actor. This is a fixture-specific check, not a proof for
  every possible string.
* **Substitution or partial writes** — private descriptor-relative staging,
  exclusive links, verification against the in-memory reference and inode
  checks. Tests cover ENOSPC, access denial, interruption, an identical-byte
  inode swap, a changed manifest, changed PDF, directory substitution and
  failed completion logging. See [recovery semantics](reporting-integrity.md).
* **Exhaustion** — [fixed limits](reporting-architecture.md) on text, detail,
  layout and output. Full totals and ordering can still scan many rows. The
  PDF ceiling is checked after rendering. Temporary memory includes fonts,
  SQL sort state, decoded payloads and browser transfer buffers. One pair
  can occupy about 4 MiB plus a 32 KiB manifest per session, with roughly
  one-third expansion during base64 transport. There is no hard process
  memory or simultaneous-session quota.
* **Offline use** — package installation, advisory checks and CI are separate
  from reporting. The component registers constant local code. Only typed
  byte data reaches the Blob builder. A rerun does not recreate the report.
  Browser extensions, downloads, history, swap and OS caches remain outside
  application control. Use a dedicated browser profile and encrypted media.

Run `python -m pytest -q tests/reporting tests/dashboard` with the full
[development installation](reporting.md). Review the [project audit](security-audit.md)
before relying on the local SQLite or browser deployment.
