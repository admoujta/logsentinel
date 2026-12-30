# LogSentinel investigation workstation

## Architecture and trust boundary

The optional Streamlit interface runs on one trusted analyst workstation.
The CLI owns the listening address, database, evidence root and backup
directory. The browser may select an investigation and run, never a database
or arbitrary filesystem root. Loopback is a network restriction, not login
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
