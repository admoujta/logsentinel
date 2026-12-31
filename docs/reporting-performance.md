# Reporting measurements

Apple M2 arm64, macOS 27.0.1, Python 3.13.5, SQLite 3.49.1,
ReportLab 4.5.1 and Streamlit 1.69.0. Run from a full checkout.

```sh
mkdir -p -m 700 reports/local
python benchmarks/reporting.py > reports/local/trials.jsonl
```

Each of 22 combinations ran in three fresh processes. The parent imports
and analyzes synthetic evidence once per workload. Each child starts
from a private copy of the same closed SQLite store. The child separately
hashes all JSONL files before and after the operation, compares the digest
set with the manifest and verifies the published files again. All 66
iterations matched. Each output line records raw timings, process peak,
sizes, page count, digests and precise omissions. UUIDs and compression
change sizes slightly.

* **small / large** use 10,000 / 100,000 generated events with seed 42.
  **pair** uses 12,000 events across two files. **identities** uses 10,000
  distinct identities. Inputs follow the storage benchmark.
* All 60 primary trials are redacted **bounded summaries**. Top selects
  three subjects per kind. Standard and short cap each detail section at
  120 and 10 rows respectively. No full 100,000-event dump was attempted.
  The separate eight-event control exercises all scoped rows in standard
  mode. Executive reports intentionally summarize.
* Times are medians in milliseconds. Total includes the service call,
  request logging, read transaction, PDF, manifest, secure publication,
  internal checks and completion logging. Imports, process startup, store
  creation, copying, independent source checks and the two post-return
  timings are excluded. Verify is an additional read of the published pair.
  Prep runs the actual browser transport encoder without browser or network
  timing. PDF and JSON are median byte sizes. RSS is the **largest**
  process high-water mark in MiB including dashboard imports.
* The run uses stored digests, deterministic analysis and no optional
  evidence rereads. These timings exclude fitting and reanalysis.
  Full-run grouping and ordering still scale with result count. On the
  largest store technical rendering fell from 231 to 36 ms with the
  shorter detail budget. Snapshot time stayed near 47 ms. The trade-off
  is fewer individually traceable rows on paper. No earlier PDF baseline
  exists for a regression comparison.

| Input | Report | Mode | Snapshot | Render | Total | Verify | Prep | PDF | JSON | Pages | RSS |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| small | executive | top | 10.16 | 16.38 | 34.53 | 0.62 | 0.05 | 47676 | 709 | 3 | 97.98 |
| small | technical | standard | 11.38 | 230.38 | 249.76 | 0.82 | 0.14 | 153455 | 711 | 44 | 103.67 |
| small | technical | short | 8.39 | 35.06 | 50.50 | 0.64 | 0.05 | 58030 | 708 | 7 | 98.27 |
| small | forensic | standard | 11.15 | 229.81 | 248.74 | 0.87 | 0.14 | 153962 | 710 | 44 | 103.42 |
| small | forensic | short | 7.72 | 36.38 | 51.38 | 0.62 | 0.06 | 58376 | 707 | 7 | 98.34 |
| large | executive | top | 35.21 | 16.72 | 60.01 | 0.63 | 0.05 | 47896 | 711 | 3 | 98.75 |
| large | technical | standard | 46.01 | 231.42 | 285.89 | 0.87 | 0.15 | 154040 | 713 | 44 | 104.53 |
| large | technical | short | 47.37 | 36.39 | 91.33 | 0.61 | 0.05 | 58304 | 710 | 7 | 99.17 |
| large | forensic | standard | 48.34 | 229.54 | 286.71 | 0.85 | 0.14 | 154446 | 712 | 44 | 104.45 |
| large | forensic | short | 47.07 | 36.62 | 91.58 | 0.61 | 0.06 | 58550 | 709 | 7 | 99.09 |
| pair | executive | top | 5.54 | 14.85 | 27.63 | 0.62 | 0.05 | 47304 | 790 | 3 | 97.92 |
| pair | technical | standard | 10.35 | 237.47 | 255.62 | 0.86 | 0.14 | 153781 | 792 | 44 | 103.70 |
| pair | technical | short | 7.57 | 36.31 | 51.42 | 0.65 | 0.06 | 58178 | 789 | 7 | 98.27 |
| pair | forensic | standard | 10.78 | 239.27 | 258.14 | 0.84 | 0.14 | 155332 | 791 | 45 | 103.52 |
| pair | forensic | short | 7.60 | 38.01 | 52.91 | 0.61 | 0.06 | 59617 | 788 | 8 | 98.33 |
| identities | executive | top | 14.12 | 14.20 | 35.49 | 0.62 | 0.05 | 46937 | 693 | 3 | 97.95 |
| identities | technical | standard | 14.54 | 112.19 | 134.39 | 0.75 | 0.09 | 93682 | 693 | 20 | 100.47 |
| identities | technical | short | 14.18 | 24.94 | 46.27 | 0.64 | 0.05 | 52539 | 691 | 5 | 98.08 |
| identities | forensic | standard | 15.06 | 113.34 | 137.06 | 0.70 | 0.09 | 94265 | 692 | 20 | 100.55 |
| identities | forensic | short | 14.25 | 26.40 | 47.84 | 0.64 | 0.05 | 53051 | 690 | 5 | 98.14 |
| control | technical | full | 1.11 | 19.03 | 26.97 | 0.61 | 0.05 | 49832 | 658 | 4 | 94.58 |
| control | forensic | full | 1.16 | 20.15 | 28.17 | 0.61 | 0.05 | 50187 | 657 | 4 | 94.56 |
