"""Deterministic datasets using fictional labels and documentation addresses."""

import csv
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from random import Random

from logsentinel.evidence import IngestionError, new_file
from logsentinel.parsers import Format

MAX_ROWS = 1_000_000
_START = datetime(2026, 1, 1, tzinfo=UTC)
_COLUMNS = ("timestamp", "host", "action", "outcome", "user", "source_ip")


def _rows(count: int, seed: int, fmt: Format) -> Iterator[dict[str, str | None]]:
    rng = Random(seed)
    for index in range(count):
        slot = index % 8
        if slot == 0:
            user = f"demo-user-{rng.randrange(100)}"
            address = f"192.0.2.{rng.randint(1, 254)}"
        action = "login"
        outcome = "success" if slot in (0, 5) else "failure"
        if fmt == Format.FIREWALL or (fmt != Format.SSH and slot >= 6):
            action = "firewall_allow" if slot % 2 == 0 else "firewall_deny"
            outcome = "unknown"
        elif fmt == Format.SSH or slot >= 4:
            action = "ssh_password"
        yield {
            "timestamp": (_START + timedelta(seconds=index)).isoformat(),
            "host": "demo-host",
            "action": action,
            "outcome": outcome,
            "user": None if action.startswith("firewall") else user,
            "source_ip": address,
        }


def _render(rows: int, seed: int, fmt: Format) -> Iterator[str]:
    if fmt == Format.JSON:
        yield "["
    if fmt == Format.CSV:
        yield ",".join(_COLUMNS) + "\n"
    for index, item in enumerate(_rows(rows, seed, fmt)):
        if fmt == Format.SSH:
            result = "Accepted" if item["outcome"] == "success" else "Failed"
            yield (
                f"{item['timestamp']} {item['host']} sshd[42]: {result} password "
                f"for {item['user']} from {item['source_ip']} port 12345 ssh2\n"
            )
        elif fmt == Format.FIREWALL:
            decision = "ALLOW" if item["action"] == "firewall_allow" else "DENY"
            yield (
                f"{item['timestamp']} {item['host']} firewall {decision} SRC={item['source_ip']}\n"
            )
        elif fmt == Format.CSV:
            line = StringIO()
            csv.DictWriter(line, fieldnames=_COLUMNS, lineterminator="\n").writerow(item)
            yield line.getvalue()
        else:
            if fmt == Format.JSON and index:
                yield ","
            yield json.dumps(item, separators=(",", ":")) + "\n"
    if fmt == Format.JSON:
        yield "]\n"


def generate(path: Path, rows: int, seed: int = 42) -> None:
    if not 1 <= rows <= MAX_ROWS:
        raise IngestionError("invalid_rows")
    fmt = Format.infer(path)
    with new_file(path) as output:
        for part in _render(rows, seed, fmt):
            output.write(part.encode("utf-8"))
