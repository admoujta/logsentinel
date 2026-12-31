# Troubleshooting

| Symptom | Safe next action |
| --- | --- |
| Unexpected version or missing command | Compare `command -v logsentinel`, `python -m pip show logsentinel` and `logsentinel version`. Activate the intended environment and reinstall after metadata changes |
| Missing optional imports | Install the matching [profile](installation.md) in the same environment and run `python -m pip check`. Prepare dependencies before going offline |
| File refused or records rejected | Use a regular file, no symlink components and a supported [format](ingestion.md). Check encoding, timezone, line size, permissions and counts. Preserve the original |
| Digest or locator mismatch | Stop analysis. Reconcile the acquisition record with the copy and its path. Keep changed bytes separate and document any reimport |
| No priority or ML records | Confirm the selected case and complete run, reset filters and return to the first page. A deterministic run has no model. Check historical time separation before opting in |
| Database locked, unsafe or incompatible | Stop competing writers and check ownership and private directory modes. Run `logsentinel db status --db "$db"` on your trusted store. Never remove journals manually. See [backup and recovery](storage.md) |
| Dashboard unreachable | Use the exact numeric loopback address printed by the CLI. Check the chosen port. Do not expose the server or disable origin protections |
| Export missing or interrupted | Check scope, permissions, space, hard-link support, row limits and history. Preserve partial output privately. Retry into a new directory only after [reconciliation](reporting-integrity.md) |
| Verification failed | Keep both files unchanged, check basenames and independently retrieve the original trusted manifest. Never regenerate a reference to make verification pass |

For a rehearsal create a new private workspace using the [demo](demo.md).
Use the [security policy](../SECURITY.md) for suspected defects.
