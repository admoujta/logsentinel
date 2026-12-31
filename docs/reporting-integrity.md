# Check a detached report pair

Keep the original basenames together. Reference paths are supplied by the
operator. The manifest contains no filename to follow.

```sh
bundle="reports/local/$REPORT_ID"
logsentinel report verify --pdf "$bundle/report.pdf" \
  --manifest "$bundle/report.manifest.json"
```

![Browser capture of the actual CLI result on a synthetic pair](screenshots/verification-synthetic.png)

The core verifier reads bounded regular files with no symlinks, verifies
their bindings, validates schema version 1, requires canonical re-encoding,
checks the PDF envelope, byte length and SHA-256. Whitespace changes,
duplicate keys, extra fields, invalid values and unsupported versions
fail. Save downloads under the expected names in a fresh directory.
A standalone verification has no database authority and writes no audit event.

The UTF-8 JSON reference uses sorted keys, ASCII escapes and compact
separators, without a trailing newline. It carries a random report ID, UTC
generation time, package version, case/run IDs, audience, disclosure and
verification choices, template and row-budget configuration fingerprint,
PDF byte count, pages, digest, registered evidence statuses, historical
ML references, scope and omitted row counts. The PDF contains the report
ID. Its whole-file digest lives outside the PDF.

**Trust the reference independently.** SHA-256 detects byte differences
relative to a trusted manifest. Anyone who can replace both files can
recompute the hash. No digital signature, author authentication, content
validation, safe-to-open verdict, timestamp authority or evidence
authenticity follows. Verification does not parse the PDF to attest its
page count or compare its semantics with the database. Protect a reference
copy separately and confirm its report ID and scope with the intended run.

## Completion and recovery

1. Require a complete run and commit a request audit. No generation starts
   if this fails. Actor `reporting` identifies software. The action contains
   the event, ID, type and profile. Successful verification and completion
   also record the PDF hash. The source foreign key retains its original meaning.
2. Validate the in-memory pair. For disk output reserve a new 0700 directory,
   stage each file privately with exclusive creation and 0600 mode, flush,
   fsync and link under its final name without replacement. Link the manifest
   last, sync the directory, reread the pair and check directory and file identities.
3. Commit the scoped verification and completion entries together. Return
   success only after this commit. Dashboard generation uses the validated
   in-memory pair and audits before delivery. Completion cannot certify
   that either browser download was saved.
4. A handled failure attempts to remove owned files by inode and records
   failure in a separate best-effort transaction. Unknown replacements stay
   untouched. A failure to write audit history can leave a request alone.
   If a terminal or browser disconnects after commit, check history first.

There is no cross-resource atomic transaction. A crash can leave a staging
file, an empty directory, a PDF alone or a matching pair without an audit.
Contain these as incomplete, even when a pair independently verifies.
Reconcile IDs, acceptance status and hashes against protected records.
Regenerate in a fresh directory if uncertain. No automatic deletion of
unknown leftovers or claim of physical power-loss durability is made.
