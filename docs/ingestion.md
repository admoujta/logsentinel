# Offline ingestion reference

## Inputs and limits

Specify one regular file on local POSIX storage. The filename selects a parser.
Use `--format csv|json|jsonl|ndjson|ssh|firewall` on validate or ingest to override
the filename. The CLI accepts positive byte counts for both limits.

| Option | Default | Behavior |
| --- | ---: | --- |
| `--max-file-bytes` | 268435456 | Refuse larger files before hashing |
| `--max-record-bytes` | 65536 | Drain oversized records, count a rejection and continue when framing permits |

Use UTF-8 without a BOM. Line formats use LF or CRLF and permit an unterminated
last line. The record limit excludes line delimiters. Blank lines count as bad
records. The CSV header has the same byte limit. For JSON arrays the limit
starts at the first non-whitespace byte of each value and includes whitespace
up to the next separator. The array itself can exceed the record limit.

### CSV, JSON and newline-delimited JSON

Use the [v1 field names](event-schema.md). Supply `timestamp` and `action`.
Missing outcome defaults to `unknown`. Missing host, user and source IP default
to null. Unknown fields and duplicate keys are errors. Use plain IPv4 or IPv6
addresses without scope IDs. Each timestamp must include the date, seconds
and explicit timezone. Accepted forms use `YYYY-MM-DDTHH:MM:SS`, optionally
one to six fractional digits, then `Z`, `±HH:MM` or `±HHMM`. Structured fields
may use a space instead of T. Normalization yields UTC.

- **.csv** uses a unique comma-separated header, double-quote escaping and one
  physical line per row. Empty host, user and source IP cells represent null.
  Use 1–20 decimal digits for a positive record number. A malformed header
  aborts the file. Multiline quoted fields are unsupported. Each physical line
  is parsed independently. Python's CSV field size limit also applies.
- **.json** accepts a single object or an array of objects, including pretty
  printing. Nesting inside one value is limited to 64 containers. Invalid
  structure that prevents reliable framing aborts the scan. A framed value
  that fails JSON decoding or validation is a record rejection.
- **.jsonl** and **.ndjson** use one JSON object per physical line with the same
  64-container depth limit. Excessive nesting rejects that line.

```csv
timestamp,action,outcome,user,source_ip
2026-01-01T01:00:00+01:00,login,failure,demo-user-1,192.0.2.5
```

```json
{"timestamp":"2026-01-01T00:00:00Z","action":"login","outcome":"success"}
```

### Linux SSH authentication

Use `.ssh`, `auth.log`, `secure` or an explicit format. The supported OpenSSH
subset uses single spaces, an offset-bearing timestamp and this exact layout.

```text
2026-01-01T00:00:00Z demo-host sshd[42]: Failed password for invalid user demo-user-1 from 192.0.2.5 port 12345 ssh2
2026-01-01T00:00:01Z demo-host sshd[42]: Accepted publickey for demo-user-2 from 2001:db8::1 port 22 ssh2
```

Accepted and Failed map to success and failure. The method maps to
`ssh_password` or `ssh_publickey`. Port must be 1–65535. PID, port, protocol
and the optional invalid-user marker have no v1 fields. The summary counts each
omission in `skipped_fields`. Other messages, extra suffixes and classic syslog
dates missing a year or timezone are rejected. No local clock values are inferred.

### Synthetic firewall

Use `.firewall` or an explicit format. This project-specific grammar accepts
exactly five space-separated tokens, with uppercase ALLOW or DENY.

```text
2026-01-01T00:00:00Z demo-host firewall ALLOW SRC=192.0.2.5
2026-01-01T00:00:01Z demo-host firewall DENY SRC=2001:db8::1
```

The action is `firewall_allow` or `firewall_deny`. Outcome remains unknown
because a policy decision alone cannot establish a connection result.

## Traceability and results

The physical ordinal starts at one, including rejected records, excluding the
CSV header. It counts array elements for JSON and lines for other formats.
For absent fields only, the importer derives `source_id` as `sha256:<hex>` from
the complete original file and `record_number` from this ordinal. Explicit
identifiers remain untrusted source assertions. They may repeat. Use the digest,
parser format and physical ordinal to relocate an observation.

A complete scan writes one JSON summary to stdout. Inspect `accepted`, `rejected`,
`reasons`, and `examples` (first 20 rejected ordinals and codes). Counts include
all records. Ingest also reports `outcomes`. Exit 1 indicates rejections even if
no record passed. Exit 0 requires at least one record and no rejections. Fatal
processing errors produce a fixed code on stderr and exit 2. Examples include
`empty_source`, `file_too_large`, `source_changed` and `source_io_error`.
CLI usage errors have separate Typer messages. Treat hashes and counts as
potentially sensitive metadata.

Python consumers can process events without storing a list.

```python
from collections import Counter
from pathlib import Path

from logsentinel.events import SecurityEvent
from logsentinel.ingestion import ingest

counts = Counter()


def count(ordinal: int, event: SecurityEvent) -> None:
    counts[event.outcome] += 1


summary = ingest(Path("data/synthetic/events.jsonl"), on_event=count)
print(summary.accepted, summary.rejected, counts)
```

The CLI computes counters privately and only releases them after both passes
and final source checks succeed. Python callbacks require an additional read.
Delivery starts only after a complete verified scan. The importer checks the
reopened file identity and verifies every replay block against the initial
SHA-256 block digests before parsing it. No plaintext spool is created.

If the file changes during replay, a consumer may already have received a
verified prefix. Only a successful return confirms delivery of the full scan.
Keep callback effects reversible and discard partial aggregates on failure or
interruption. Never interpret labels as commands, markup or formulas.

## Generator and security boundaries

- Generate 1–1,000,000 rows (default 10,000, seed 42). The extension chooses
  the format. Structured files repeat an eight-row scenario with successful and
  repeated failed logins, SSH and firewall decisions. SSH and firewall files
  contain only their respective events. The synthetic clock starts at midnight
  UTC on 2026-01-01. All identities are fictional and IPs use 192.0.2.0/24.
- Use trusted directories. The tool refuses parent traversal, URI-style names,
  symlink components and special input files. It opens evidence read-only.
  Exclusive generation creates private files and missing directories. An
  interrupted generation can leave a partial file. Choose a fresh name to retry.
- File operations require POSIX descriptor-relative access and no-follow flags.
  The operator selects a trusted local filesystem. The tool cannot distinguish
  every network mount, virtual filesystem or hard link. Use an isolated host
  for controlled evidence work. The application performs no network requests.
- The first pass computes SHA-256. The second hashes the bytes being parsed.
  Checks compare digests, byte counts, device, inode, size, mtime and ctime,
  including a final path lookup. Reads can update filesystem access time.
  Use read-only forensic copies. These checks cannot authenticate acquisition,
  prevent all races or detect every transient change on hostile filesystems.
- Processing retains bounded chunks, a record buffer, decoded values, counters
  and one 32-byte digest per 64 KiB block (128 KiB of digest bytes
  at the default maximum file size, plus Python object overhead). Larger limits
  increase resource use. This phase offers
  no case store, deduplication, permanent manifest or incident classification.
