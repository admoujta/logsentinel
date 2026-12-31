"""Project stored engine results onto an explicit set of printable fields."""

import json

from logsentinel.detection.rules import GUIDANCE
from logsentinel.reporting.layout import RENDER_LOCK, TEAL, Document
from logsentinel.reporting.models import ReportError
from logsentinel.reporting.snapshots import Snapshot


def _time(stamp):
    return stamp[:19].replace("T", " ")


def _summary(d: Document):
    s = d.s
    r = s.run
    d.heading("Executive summary" if s.request.type == "executive" else "Investigation scope")
    d.note(s.title, TEAL)
    d.note(
        f"The analysis covered {r['events']:,} records in {len(s.sources)} sources. "
        f"Rules produced {r['findings']:,} findings. Correlation grouped related leads into "
        f"{r['incidents']:,} incidents. Analysts have {r['assessments']:,} priorities to review."
    )
    if s.omitted:
        d.note(
            "Bounded summary. Detail rows omitted from this report by section (totals above "
            "cover the run): "
            + ", ".join(f"{k} {n}" for k, n in s.omitted.items())
            + ". Consult the stored run for the remaining records.",
            "#92400E",
        )
    d.chart()
    d.heading("Observed patterns")
    d.table(
        ["Rule", "Severity", "Pattern", "Count", "ATT&CK"],
        [15, 16, 41, 11, 17],
        [
            (
                g["rule_id"],
                g["severity"].upper(),
                GUIDANCE[g["rule_id"]].title,
                g["n"],
                ", ".join(GUIDANCE[g["rule_id"]].mitre) or "-",
            )
            for g in s.groups
        ],
    )
    d.note(
        "ATT&CK mappings are hypotheses. A match does not establish compromise. "
        "Priority scores rank leads for human review. They are neither probabilities nor "
        "additive measures of exposure."
    )
    statuses = ", ".join(sorted({x["verification"] for x in s.sources}))
    d.note(
        "Evidence checks: " + statuses + ". Stored digests describe prior imports. "
        "Only a match at read records a fresh check of the registered copy."
    )
    if s.request.profile == "redacted":
        d.note(
            "Report-local aliases reduce disclosure. Identifiers, times and hashes can still "
            "link records. Pseudonymization cannot guarantee anonymity."
        )


def _review(d):
    d.heading("Analyst actions and alternative explanations")
    d.table(
        ["Rule", "Check next", "Benign explanation or limit"],
        [14, 41, 45],
        [
            (g["rule_id"], GUIDANCE[g["rule_id"]].recommendation, GUIDANCE[g["rule_id"]].limitation)
            for g in d.s.groups
        ],
    )
    d.note(
        "Check source coverage, maintenance schedules and account ownership. "
        "Missing business context leaves uncertainty. Escalate only after corroboration."
    )


def _executive(d, data):
    d.heading("First leads to review")
    d.note(
        "Up to three highest scores each for incidents and standalone findings. "
        "Use the subject ID in the selected run to inspect the underlying observations."
    )
    d.table(
        ["Priority", "Subject and identifier", "Rules"],
        [16, 58, 26],
        [
            (
                f"{a['score']} / 100\n{a['classification']}",
                a["subject_type"].title() + "\n" + a["subject_id"],
                ", ".join(a["rule_ids"]),
            )
            for a in data["assessments"]
        ],
    )
    _review(d)


def _inventory(d):
    r = d.s.run
    d.space(235)
    d.heading("Analysis and evidence inventory")
    d.note(
        f"LogSentinel {r['engine']}   /   {_time(r['started'])} to {_time(r['finished'])} UTC"
        f"\nRun configuration SHA-256\n{r['config_id']}"
    )
    d.table(
        ["Key", "Format / rows", "Imported UTC and source SHA-256", "Read status"],
        [10, 17, 51, 22],
        [
            (
                f"S{i}",
                f"{s['format']}\n{s['accepted']:,}",
                _time(s["imported"]) + "\n" + s["digest"],
                s["verification"],
            )
            for i, s in enumerate(d.s.sources, 1)
        ],
    )
    d.note(
        "Import time refers to registration. A verified duplicate may update the locator. "
        "No acquisition time, origin authenticity, transfer record or certified chain of "
        "custody is established. Independent files have no atomic read boundary."
    )


def _findings(d, items, keys):
    aliases = {}

    def identity(f):
        values = []
        for key, prefix in (("usernames", "User"), ("hosts", "Host"), ("source_ips", "IP")):
            for value in f[key]:
                name = aliases.setdefault((prefix, value), f"{prefix}-{len(aliases) + 1}")
                values.append(name if d.s.request.profile == "redacted" else f"{prefix} {value}")
        return "\n".join(values) or "Unknown"

    d.heading("Deterministic findings")
    d.note(
        "Grouped by severity and rule. Physical ordinals refer to the source key above. "
        "The engine may sample support. Compare ordinals with the observed count."
    )
    rows = []
    for f in items:
        refs = ", ".join(map(str, f["record_references"]))
        rule = f"{f['severity'].upper()}\n{f['rule_id']} v{f['rule_version']}"
        ref = f"{keys[f['evidence_sha256']]} / {f['observed_count']} observed\n{refs}"
        data = _time(f["last_observed"]) + "\n" + f["finding_id"]
        rows.append((rule, data, identity(f), ref))
    d.table(
        ["Rule", "Last UTC / finding ID", "Entities", "Source / ordinals"], [17, 40, 20, 23], rows
    )


def _incidents(d, items):
    d.space(320)
    d.heading("Correlated incident timelines")
    d.note(
        "Times mark rule triggers in UTC. Each sequence is an investigative hypothesis. "
        "A shared account or gateway can link independent activity."
    )
    d.table(
        ["Incident ID", "UTC / member ID", "Correlation basis"],
        [25, 34, 41],
        [
            (
                i["incident_id"],
                "\n".join(
                    _time(f["last_observed"]) + "\n" + f["rule_id"] + " / " + f["finding_id"]
                    for f in i["timeline"]
                ),
                "\n".join(link["reason"] for link in i["links"]),
            )
            for i in items
        ],
    )


def _priority(d, items):
    d.heading("Risk contributions")
    if items:
        a = items[0]
        d.note(
            f"Scoring engine {a['engine_version']}   /   Policy SHA-256\n{a['policy_id']}\n"
            "Points earned / maximum. Context depends on explicit policy and observations."
        )
    rows = []
    for a in items:
        factors = [a["factors"][k] for k in ("severity", "correlation", "frequency", "context")]
        if sum(c["points"] for c in factors) != a["score"]:
            raise ReportError("score_mismatch")
        points = [f"{c['points']} / {c['maximum']}" for c in factors]
        rows.append(
            (
                a["subject_type"] + " / " + a["subject_id"],
                *points,
                f"{a['score']}\n{a['classification']}",
            )
        )
    d.table(
        ["Subject and ID", "Severity", "Links", "Frequency", "Context", "Priority"],
        [36, 13, 11, 15, 12, 13],
        rows,
    )


def _ml(d, items, keys):
    d.heading("Experimental ML", "#6D28D9")
    model = d.s.run["model"]
    if not model:
        d.note("No ML model was run. The deterministic results stand independently.")
        return
    d.note(
        f"{model['algorithm']}   /   {d.s.run['anomalies']} flagged windows"
        f"\nModel ID   {model['model_id']}\n"
        "Atypical activity may be benign. Historical synthetic hybrid Precision@5 was 20%. "
        "Under distribution shift 99.17% of windows were flagged. These study results "
        "do not measure this run. Anomaly scores are not probabilities."
    )
    d.note(
        "Historical ML inputs (stored only). With no separate calibration file, "
        "calibration uses later history buckets."
    )
    d.table(
        ["Role", "Historical SHA-256"],
        [20, 80],
        [(role, sha) for role, entries in model["history"].items() for sha in entries],
    )
    d.table(
        ["Window UTC", "Score / cutoff", "Signal", "Source / window ordinals"],
        [23, 22, 17, 38],
        [
            (
                _time(a["start"]),
                f"{a['score']:.6g} / {a['threshold']:.6g}",
                a["signal"],
                keys[a["sha256"]] + " / " + ", ".join(map(str, a["ordinals"])),
            )
            for a in items
        ],
    )


def _history(d):
    d.heading("Case analysis history")
    d.table(
        ["Finished UTC", "Run", "Mode", "State"],
        [24, 43, 12, 21],
        [
            (_time(r["finished"]), r["run_id"], r["kind"], r["status"])
            for r in d.s.details["history"]
        ],
    )
    d.space(240)
    d.heading("Case audit history")
    d.note(
        "Newest first, through the reporting snapshot. Audit entries are editable by a "
        "database owner. Actor labels are application metadata. They cannot verify identity."
    )
    d.note(
        "No legal admissibility or forensic certification is implied. Preserve original "
        "copies and document custody separately."
    )
    rows = []
    for r in d.s.details["audit"]:
        who = r["actor"] if d.s.request.profile == "detailed" else "Withheld"
        rows.append(
            (
                _time(r["at"]),
                r["action"],
                who + "\n" + r["outcome"],
                r["run_id"] or r["digest"] or "-",
            )
        )
    d.table(["UTC", "Action", "Actor / result", "Run or source digest"], [22, 38, 17, 23], rows)


def render(s: Snapshot, uid: str, stamp: str) -> tuple[bytes, int]:
    data = {
        k: [json.loads(row["payload"]) for row in rows]
        for k, rows in s.details.items()
        if k in ("assessments", "findings", "incidents", "anomalies")
    }
    with RENDER_LOCK:
        d = Document(s, uid, stamp)
        _summary(d)
        if s.request.type == "executive":
            _executive(d, data)
        else:
            keys = {r["digest"]: f"S{i}" for i, r in enumerate(s.sources, 1)}
            _inventory(d)
            _findings(d, data["findings"], keys)
            _incidents(d, data["incidents"])
            _priority(d, data["assessments"])
            _ml(d, data["anomalies"], keys)
            if s.request.type == "forensic":
                _history(d)
            else:
                _review(d)
        return d.finish()
