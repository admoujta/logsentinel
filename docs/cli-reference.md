# CLI command map

Start with `logsentinel --help`. Use `--help` after a group or subcommand
for the installed options, for example `logsentinel case analyze --help`.
The [worked demo](demo.md) includes shell-safe ID extraction for synthetic data.

| After `logsentinel` | Input and purpose |
| --- | --- |
| `version` | Print installed distribution version |
| `generate` | New `--output`, `--rows` and `--seed` for synthetic evidence |
| `validate`, `ingest` | One `--input`, optional `--format`, [limits and outcomes](ingestion.md) |
| `analyze` | One source, optional [rule policy](../configs/rules.toml) via `--config` |
| `correlate` | Repeat `--input` to group findings under a [correlation policy](../configs/correlation.toml) |
| `risk` | Repeat `--input` to rank subjects with a [risk policy](../configs/risk.toml) |
| `ml analyze` | Explicit historical and case sources for [experimental ML](ml-engine.md) |
| `db init`, `db status`, `db backup` | Create, check or snapshot a private `--db` |
| `case create`, `list`, `show`, `update`, `status` | Case lifecycle, all under `case` |
| `case import`, `case analyze`, `case ml` | Register a copy or start a new deterministic or experimental run |
| `case sources`, `events`, `runs`, `history` | Inventory, normalized evidence, attempts and audit under `case` |
| `case findings`, `incidents`, `risk`, `models`, `anomalies` | Scoped queries under `case`. Use `--run-id` to isolate an attempt |
| `case export` | Audited minimal JSON summary on stdout |
| `dashboard-demo`, `dashboard` | Populate a new synthetic directory or launch a [local session](dashboard.md) |
| `report generate` | `--db`, `--case-id`, `--run-id`, `--type` and private `--output-dir` |
| `report verify` | `--pdf` and `--manifest`, available in core |

Most case commands take a positional case ID plus `--db`. Use `--limit`
and `--offset` on lists. See [all case filters](storage.md) and
[report options](reporting.md). A configuration belongs to its command.
Keep real identifiers and sensitive paths out of shared shell history.

## Automation contract

Require success and a fully parsed result. Exit 0 can include zero leads.
Validation or import rejections can return 1. Fatal errors and invalid
usage return 2. Check command-specific semantics. Treat interrupted output
as incomplete. For correlation and risk JSON require the final
`"complete": true` field. Machine output can contain sensitive fields.
Check stored history before retrying a write after an output failure.
A successful PDF command can record a negative evidence check. Inspect the
manifest independently of the command exit status.
