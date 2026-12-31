# LogSentinel investigation workstation

## Architecture and trust boundary

The optional Streamlit interface runs on one trusted analyst workstation.
The CLI owns the listening address, database, evidence root and backup
directory. The browser may select an investigation and run, never a database
or arbitrary filesystem root. Loopback provides no login
or authorization. Do not use a shared host, reverse proxy or port forwarding.

```mermaid
flowchart LR
  L[Typer launcher] --> S[Local Streamlit session]
  S --> V[Validated selectors and forms]
  V --> Q[Bounded SQL projections]
  V --> C[Existing case services]
  C --> E[Verified file replay and analysis]
  E --> D[(Case SQLite)]
  Q --> D
  Q --> P[Local Plotly and redacted tables]
```

Each session owns its selection and filters. No connection, investigation
payload or analyst input belongs in a global cache. Views read committed
results. Counts distinguish case evidence from the selected complete run.
Failure records remain reviewable without publishing provisional results.
Changes go through confirmed service calls. Treat logs, metadata and all
browser inputs as untrusted. Keep sensitive values out of HTML, Markdown,
chart labels and error messages. Explicit local imports retain original
file provenance. Browser uploads and arbitrary filesystem browsing are
out of scope. There are no new rules, risk weights or model formats.

## Start a local session

Use a private POSIX workstation with Python 3.12–3.14 and an existing virtual
environment. Installation normally contacts the package index. For disconnected
installation, stage an approved wheelhouse for the exact platform first,
including build requirements. Use `--no-index --find-links /trusted/wheels`.
No external service or network dataset is required after installation.

```sh
source .venv/bin/activate
python -m pip install -e '.[dev,dashboard]'
python -m pip check
mkdir -p -m 700 data/local
logsentinel dashboard --db data/local/cases.db --port 8501
```

Open the exact printed **http://127.0.0.1:8501** address. A missing file
requires confirmation in **System Settings**. Use a private, owner-controlled
directory. Keep evidence separate from the database, backups and working tree.
To enable imports and replay, add `--evidence-root /trusted/verified-copies`
with an existing, explicitly authorized directory. Without this option you
can still manage case metadata, read results and create backups. This mode
permits database writes. Stop the foreground server with Ctrl+C.

### Reproduce the screenshots

```sh
python -m pip install -e '.[dev,dashboard,ml]'
mkdir -p -m 700 data/local
logsentinel dashboard-demo --directory data/local/training --with-ml
logsentinel dashboard --db data/local/training/demo.db \
  --evidence-root data/local/training --demo
```

Omit `--with-ml` for the rules-only demonstration. Each invocation requires a
**new** leaf directory. Failed initialization may leave a partial private
directory for inspection. Do not reuse it or mix training and real evidence.
The demo generates six JSONL sources in half-day segments using seeds
`81 + day + start` (March 16–18, 2026 UTC, start 0 or 24 half-hour slots).
Optional January history uses 12,000 events and seed 81. The demo registers
each file and calls the real services. Creation times, UUIDs and environment
metadata vary. The synthetic badge follows the recorded demo creator, even
after a rename. It is a label, not a guarantee of origin. The explicit
`--demo` shortcut opens the latest matching synthetic Meridian case and
its newest attempt. Normal startup makes no selection.

![Synthetic security overview in Chrome](screenshots/overview.png)

## Reports and exports

The [reporting workspace](reporting.md) adds an eleventh view. Install
`.[dashboard,reporting]` to enable generation. Select a completed run,
review disclosure and scope and save the PDF and manifest together.
Use the [integrity guide](reporting-integrity.md) to verify the downloads.

## Investigation workflow

1. **Investigation Center** lists the latest cases in the sidebar. Search the
   paginated directory by title (SQLite ASCII case folding) or status to
   activate older cases. Create a case with a title and optional analyst and
   description. Edit active metadata and priority, or confirm a permitted
   transition. Open cases move to in progress, then resolved. Resolved cases
   may close or resume. Closed cases reopen into progress. The storage layer
   checks the state again inside the write transaction.
2. **Evidence Explorer** accepts a relative path such as `edge/shift.jsonl`.
   Use authorized local copies only. URLs, absolute paths, traversal, control
   characters and symbolic links are refused. No file picker, upload or
   browser staging exists. The service reads original bytes, verifies replay,
   and registers the digest. Identical reimports update the verified locator
   without multiplying events. A digest prefix labels each source. Select it
   for its full SHA-256, associated runs and normalized records. Hostnames,
   users, addresses, locators and original lines stay out of the event table.
3. **Start analysis** in Investigation Center requires confirmation. Every
   registered path must still be under the authorized root. The default
   deterministic policies apply. Existing CLI runs with different policies
   remain separate. Each successful submission selects its new run. A spinner
   means work is underway. Refresh and check history before attempting a retry.
   Import verification and later run verification refer to different times.
   Partial imports roll back, so a completed manifest normally has zero rejected
   records. Rejected inputs do not contribute to its totals.
4. **Security Overview** uses one completed manifest. The accepted event count
   and verification count belong to that run. New case imports appear in the
   inventory without retroactively changing old results. Hover for UTC counts.
   Orange bars use the right axis and place incidents at their last observation.
   The case summary counts all currently registered evidence.
5. **Threat Detection** filters on the active run, severity, rule, digest,
   finding ID and the last observation in a UTC interval. Start is inclusive
   and end is exclusive. Use full lowercase hex IDs for exact filters. Inspect
   the stored rule version, threshold explanation, physical record ordinals,
   mappings, limitations and review steps. Physical references can be sampled.
6. **Incident Intelligence** groups compatible findings as hypotheses. Select a
   member to open the corresponding finding or the incident assessment. The
   diagram labels up to three members with up to four digest/ordinal samples
   each. The references panel gives the stored provenance. Shared identifiers
   and timing alone cannot prove causation.
7. **Risk Analytics** shows the entire run above a filtered ranked list.
   Score, band and incident filters apply to the list. Inspect points, budgets,
   missing context, recommendations, subject and policy fingerprint below.
   Priority measures review order. Unknown context remains unknown. Do not add
   overlapping assessments or use a score as a compromise probability.

![Ranked synthetic assessments and classification](screenshots/risk.png)

8. **ML Intelligence** works from stored model cards and flagged windows.
   To execute, install the ML extra, authorize the root and explicitly confirm
   experimental analysis. Supply earlier training history and optionally
   separate calibration history. A blank calibration field uses a chronological
   split. New dashboard fits use Isolation Forest. No executable model is
   loaded or saved. The histogram covers flagged windows alone. One window can
   corroborate multiple findings. The linked and rule-only counts partition
   deterministic findings. Feature deviations describe observations relative
   to training data. They do not establish cause. The [historical synthetic
   study](ml-results.md) measured **20% final hybrid Precision@5** and **99.17%
   anomalies under distribution shift**. Production effectiveness is unproven.
   Rule findings, severities and risk scores remain independent.
   If a page is empty but the run still has flagged windows, use **Previous**
   to return to a populated page. No window details appear on an empty page.

![Experimental ML window review with limitations](screenshots/ml.png)

9. **MITRE ATT&CK** uses the local [rule v1.0 guidance](detection-rules.md).
   Technique totals count distinct related incidents and matching findings
   across mapped rules. Choose a rule for its links and evidence limits.
   Neither off-hours activity alone nor firewall denials receive a mapping.
   The bundled identifiers and short names reference [Brute Force v2.8](https://attack.mitre.org/techniques/T1110/),
   [Password Spraying v1.8](https://attack.mitre.org/techniques/T1110/003/)
   and [Valid Accounts v3.0](https://attack.mitre.org/techniques/T1078/).
   The application downloads no ATT&CK content. MITRE ATT&CK® is a registered
   trademark of The MITRE Corporation. [MITRE license and terms](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
   © 2026 The MITRE Corporation. This work is reproduced and distributed with
   the permission of The MITRE Corporation.
10. **Audit & History** separates completed and failed attempts. Filter the
    case ledger by outcome, digest or active run. Scroll horizontally for full
    identifiers. Actors are local labels. The API appends entries, but a local
    administrator can change a database. Failure auditing is best effort
    after rollback and may be unavailable during a lock or resource failure.
11. **System Settings** reports runtime and storage limits. Confirm initialization
    only for an absent database. Confirm backup to create a verified exclusive
    file under `backups/` beside the database. A snapshot does not contain
    the original source files. See [storage recovery](storage.md) before
    restoring separately. No SQL console or destructive reset
    is available in the browser.

## Operation and troubleshooting

- Use **Refresh** after external changes. Sidebar shortcuts cover 50 recent
  cases or attempts, with older selections available from the directory or
  history. If a selected case or run disappears, the sidebar warns you and
  clears that selection. Choose another entry to resume review.
  Each paginated browser table has at most 15 rows plus a lookahead. Source inventory is
  capped at the 32-source case limit. Run history exposes full IDs. Clear filters
  after changing scope if a view is empty.
- Use Tab and Shift+Tab to move focus, Enter or Space to activate controls,
  and arrow keys for selections. Tables scroll on narrower displays. Severity
  and classification always include text. Use the sidebar toggle to reclaim
  width. [Tablet capture](screenshots/tablet.png) at 1024 × 900.
- For a blank session, use the printed numeric loopback URL, check the
  selected environment and confirm that the port is free. Launch with the
  CLI so private runtime settings apply. A blocked origin needs a fresh tab
  at the configured address. Direct `streamlit run` is unsupported.
- For a busy or inaccessible store, wait for the writer, verify owner access
  and check [journal recovery](sqlite-security.md). Never remove a journal to
  bypass a lock. Replacing or removing the selected database invalidates the
  session. Close it and verify the new workspace. For failed analysis inspect
  history, source identity, format, capacity and time ordering. Re-register a
  verified copy only after investigating any unexpected change.
- The local application has no authentication, encrypted storage or multi-user
  isolation. Use a trusted browser profile, restrict extensions, secure volumes
  and backups, and close tabs when done. Case metadata, digests and identifiers
  are visible to the browser. The indicator describes configuration only.
  See the [verification record and residual risks](dashboard-review.md).

## Visual field guide

Follow a single synthetic case through the eleven views. These are application
captures from separate runs of the seeded scenario above. Run IDs, dates and
installed versions vary. Open a view at full size to inspect the details.

| View | Question to ask |
| --- | --- |
| [Security Overview](screenshots/overview.png) | What changed during this run? |
| [Investigation Center](screenshots/investigation-synthetic.png) | Which case, lifecycle state and attempt are active? |
| [Evidence Explorer](screenshots/evidence-synthetic.png) | Which digest and physical record support this observation? |
| [Threat Detection](screenshots/threats-synthetic.png) | Which detector fired and what could explain it? |
| [Incident Intelligence](screenshots/incident-synthetic.png) | In what UTC order did related findings occur? |
| [Risk Analytics](screenshots/risk.png) | Why did this subject rank ahead of others? |
| [ML Intelligence](screenshots/ml.png) | Which windows exceed the experimental threshold? |
| [MITRE ATT&CK](screenshots/mitre-synthetic.png) | Which hypotheses warrant investigation? |
| [Audit & History](screenshots/audit-synthetic.png) | Which operations completed or failed? |
| [Reports & Exports](screenshots/reporting-synthetic.png) | What scope and disclosure will leave the session? |
| [System Settings](screenshots/settings-synthetic.png) | Which capabilities and library versions are available? |

Compare the [tablet layout](screenshots/tablet.png) and the
[detached verification result](screenshots/verification-synthetic.png).
