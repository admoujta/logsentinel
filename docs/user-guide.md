# Analyst guide

Start with the [synthetic rehearsal](demo.md). For authorized investigations,
keep working files, reports and backups on private encrypted local storage
outside the checkout. Protect the terminal and browser download directory.

## From source to decision

1. **Record acquisition separately.** Preserve originals. Work with a stable
   authorized copy. Compare its digest against a trusted acquisition record.
   Check the [format](ingestion.md) and [event contract](event-schema.md).
2. **Validate before analysis.** Review accepted and rejected counts. Confirm
   timezone offsets, host and account scope, schedules and the selected
   policy. Do not silently remove invalid records. Keep any transformation
   and its provenance separate.
3. **Choose the workflow.** Use standalone commands for one-off analysis.
   For a retained investigation, initialize a private database, create a
   case and import each verified copy. Analyze all registered sources.
   Record the case ID and completed run ID. See [storage](storage.md).
4. **Follow one lead.** Look up its rule, UTC timeline and physical ordinals.
   A digest identifies bytes. A record number in the payload can be wrong.
   Check unmatched leads too. A shared host or account can link unrelated
   observations. Compare [grouping strategies](correlation-strategies.md)
   and [priority factors](risk-methodology.md).
5. **Challenge the interpretation.** Seek maintenance windows, account
   ownership and independent authentication records. Missing context is
   unknown. No rule, ATT&CK mapping or optional [anomaly](ml-results.md)
   decides whether compromise occurred.
6. **Prepare handover.** Select a completed run. Prefer a redacted summary,
   inspect omissions, historical evidence statuses and identifiers. Save both
   files privately and verify against a separately protected reference.
   Review [disclosure](reporting-security.md) before distributing anything.
7. **Close and retain.** Progress from OPEN through IN_PROGRESS and RESOLVED
   to CLOSED. Reopen into IN_PROGRESS when appropriate. Verify backups and
   reconcile failed attempts before retrying. Apply your retention policy to
   every plaintext copy, including downloads and journals.

Use [CLI commands](cli-reference.md) or the [loopback dashboard](dashboard.md).
See [recovery guidance](troubleshooting.md) if a step fails.
