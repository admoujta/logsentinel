# Detection engine

Analysis runs offline on a single local source. The supported entry point is
`logsentinel.detection.engine.analyze`. Use the returned result only after the
call completes. Catch `IngestionError` and `IncompleteAnalysis` at the boundary
of an application and discard a failed run. Do not use the internal rule
accumulator as a publication API.

## From evidence to leads

1. Read optional TOML through the same verified file interface, limited to 64 KiB.
   The default configuration requires no file. Read the
   [source format and integrity contract](ingestion.md) before analysis.
2. Ingestion hashes the original bytes and verifies the full parse. During a
   third, block-checked replay the engine stages normalized timestamps, actions,
   outcomes, IPs, accounts, hosts and physical ordinals in private memory.
   No detection runs inside the callback. Embedded source IDs and record numbers
   are untrusted and never enter the observation buffer.
3. Require the replay to return successfully, zero rejected records and exactly
   one staged row per accepted record in contiguous physical ordinal order. Abort on interruption or mismatch. A
   changed source cannot publish a partial summary. The buffer is cleared on exit.
4. Sort by UTC instant and physical ordinal. At each instant keep the earliest
   ordinal for each identical action, outcome, normalized IP, user and host.
   Count other copies in `duplicates`. Two genuinely independent identical
   observations within one timestamp tick may collapse. Equal-time events with
   different fields follow physical order. Clock accuracy remains a source assumption.
5. Process the ordered observations with a new detector. Each timed rule maintains
   a FIFO expiry queue and a map of active groups. Advance all queues before each
   observation. Per-group deques allow constant-time front removal. Distinct
   account tracking retains the latest observation per account, so expiry of an
   earlier retry cannot remove a still-active user.
6. Return the immutable result after the last observation. A limit reached in
   any rule invalidates the entire run. There is no persistence, automatic action,
   risk score or merging of separate leads.

## Configuration and capacity

Copy [configs/rules.toml](../configs/rules.toml) into a private local file and
override just the needed keys. Unknown keys, duplicate tables, invalid types,
out-of-range values and unavailable timezone keys fail with `invalid_config`.
Do not put credentials in configuration.

```toml
max_references = 4

[LS-001]
threshold = 8
window_seconds = 120
severity = "high"

[LS-004]
timezone = "Africa/Casablanca"
start = "22:00"
end = "06:00"
weekends_working = false

[LS-006]
enabled = false
```

| Key | Default | Allowed values and effect |
| --- | ---: | --- |
| max_events | 150000 | 1–1000000 accepted rows, before duplicate removal |
| max_groups | 20000 | 1–200000 current rule and grouping key pairs across all windows |
| max_findings | 50000 | 1–100000 findings across the source |
| max_references | 10 | 1–100 sampled ordinals per finding, always including the trigger |
| enabled | true | Boolean for each rule |
| severity | Per rule | low, medium, high, critical |
| threshold | Per rule | 2–100000 on timed rules |
| window_seconds | Per rule | 1–604800 on timed rules |

LS-004 uses a single success and a local schedule in place of a count window.
The clock format is HH:MM with distinct start and end. UTC works without timezone files. Named zones use installed IANA
timezone data resolved at validation. Host-specific localtime and posixrules
aliases and the posix/ and right/ trees are rejected. Record its version and the settings alongside the application
version when reproducibility across hosts matters. All rules may be disabled.

File and record byte limits also apply. These are logical limits, not an OS
memory quota. Budget conservatively for long labels and many simultaneous
groups. The reference limit deliberately samples evidence, leaving counts
intact. The same sampling bounds displayed usernames, IPs and hosts. For
LS-002 the sample selects recent representatives of distinct accounts.
The first and last times cover all contributing observations.

## Identity and output

Each frozen Pydantic `SecurityFinding` includes rule metadata, observed count,
threshold, window or schedule explanation, references, review recommendations
and caveats. The final reference is the trigger. The finding ID is a SHA-256
of the slash-separated rule ID, rule version, original evidence digest and
trigger ordinal. A trigger emits at most one finding per rule. Severity and
sample-size changes leave identity stable. The ID does not fingerprint the
entire configuration. Compare settings separately across runs.

For a fixed input, parser, timezone database and configuration the findings
are deterministic. Elapsed seconds vary. A JSON result includes the parser
format and source digest. Use both with each physical ordinal to locate the
record. Protect machine output as sensitive data. JSON escaping does not make
labels safe for HTML, shell commands or spreadsheets. Read the entire JSON
document and check the exit status before importing it. The success marker is
written last. Truncated output is invalid and must be discarded. Recoverable
allocation failures during detection report `memory_exhausted`. OS termination
can prevent diagnostics entirely.

Exit 0 indicates a completed analysis. On exit 1 the source had rejected
records and the error includes accepted and rejected counts. Exit 2 covers
limits, configuration and evidence errors. Processing errors use fixed codes
on stderr. A limit error names the exceeded budget. Typer usage errors have
their own diagnostics. No failed analysis publishes findings.

## Complexity

Let B be input bytes, N accepted rows, G active groups, F leads and K the
reference cap. Ingestion and replay scan O(B) bytes. Sorting takes O(N log N)
worst case. For the fixed six rules each observation enters and leaves each
relevant queue at most once. Hash operations are expected O(1). Sampling and
sorting bounded identifier sets adds O(F K log(K+1)) time. The total working
space is O(N + G + F K + B/65536) plus bounded parser buffers and labels.
The last term represents the integrity digest per 64 KiB block. Expired
sequences consumed by a success may retain queue entries until their timeout.
