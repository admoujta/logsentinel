"""Decode one bounded record at a time and validate the existing v1 contract."""

import csv
import json
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from pydantic import ValidationError

from logsentinel.events import SecurityEvent
from logsentinel.evidence import IngestionError
from logsentinel.framing import MAX_JSON_DEPTH, json_records


class Format(StrEnum):
    CSV = "csv"
    JSON = "json"
    JSONL = "jsonl"
    SSH = "ssh"
    FIREWALL = "firewall"

    @classmethod
    def infer(cls, path: Path) -> "Format":
        suffix = path.suffix.lower().lstrip(".")
        if suffix == "ndjson":
            return cls.JSONL
        if path.name in {"auth.log", "secure"}:
            return cls.SSH
        try:
            return cls(suffix)
        except ValueError:
            raise IngestionError("unsupported_format") from None


class RecordError(Exception):
    """Recoverable rejection with a fixed, non-sensitive reason."""


def decode(raw: bytes | None) -> str:
    if raw is None:
        raise RecordError("record_too_large")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise RecordError("invalid_utf8") from None


def _row(text: str) -> list[str]:
    try:
        return next(csv.reader([text], strict=True))
    except csv.Error:
        raise RecordError("invalid_csv") from None


def csv_header(raw: bytes | None) -> tuple[str, ...]:
    try:
        header = _row(decode(raw))
    except RecordError as exc:
        raise IngestionError(f"header_{exc}") from None
    names = set(header)
    if len(header) != len(names) or not {"timestamp", "action"} <= names:
        raise IngestionError("invalid_csv_header")
    if names.difference(SecurityEvent.model_fields):
        raise IngestionError("unknown_csv_field")
    return tuple(header)


def _csv(text: str, header: tuple[str, ...]) -> dict[str, object]:
    values = _row(text)
    if len(values) != len(header):
        raise RecordError("csv_column_count")
    fields: dict[str, object] = dict(zip(header, values, strict=True))
    for name in ("host", "user", "source_ip"):
        if fields.get(name) == "":
            fields[name] = None
    if "record_number" in fields:
        number = str(fields["record_number"])
        if not re.fullmatch(r"[0-9]{1,20}", number):
            raise RecordError("invalid_record_number")
        fields["record_number"] = int(number)
    return fields


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise RecordError("duplicate_key")
    return result


def _json(text: str) -> dict[str, object]:
    try:
        fields = json.loads(text, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise RecordError("invalid_json") from None
    if not isinstance(fields, dict):
        raise RecordError("expected_object")
    if fields.keys() - SecurityEvent.model_fields.keys():
        raise RecordError("unknown_field")
    return fields


# datetime.fromisoformat can roll invalid offset minutes into hours and truncate
# excess fractional digits. Reject both before handing values to SecurityEvent.
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9])"
)
_SSH = re.compile(
    r"(?P<timestamp>\S+) (?P<host>\S+) sshd\[[0-9]+\]: "
    r"(?P<result>Accepted|Failed) (?P<method>password|publickey) for "
    r"(?P<invalid>invalid user )?(?P<user>\S+) from (?P<source_ip>\S+) "
    r"port (?P<port>[0-9]{1,5}) ssh2"
)
_FIREWALL = re.compile(
    r"(?P<timestamp>\S+) (?P<host>\S+) firewall (?P<decision>ALLOW|DENY) SRC=(?P<source_ip>\S+)"
)


@dataclass(frozen=True)
class Parsed:
    event: SecurityEvent
    skipped: tuple[str, ...] = ()


def parse_record(
    raw: bytes | None,
    fmt: Format,
    source_id: str,
    ordinal: int,
    header: tuple[str, ...] = (),
) -> Parsed:
    text = decode(raw)
    skipped = ()
    if fmt == Format.CSV:
        fields = _csv(text, header)
    elif fmt in (Format.JSON, Format.JSONL):
        # Line framing alone does not limit nesting. Check unusually dense
        # objects before the recursive decoder, ignoring brackets in strings.
        if (
            fmt == Format.JSONL
            and raw is not None
            and raw.count(b"{") + raw.count(b"[") > MAX_JSON_DEPTH
        ):
            try:
                next(json_records([b"[", raw, b"]"], len(raw)), None)
            except IngestionError as exc:
                raise RecordError(str(exc)) from None
        fields = _json(text)
    elif fmt == Format.SSH:
        match = _SSH.fullmatch(text)
        if not match or not 1 <= int(match["port"]) <= 65535:
            raise RecordError("invalid_ssh")
        fields = {name: match[name] for name in ("timestamp", "host", "user", "source_ip")}
        fields["action"] = "ssh_" + match["method"]
        fields["outcome"] = "success" if match["result"] == "Accepted" else "failure"
        skipped = ("pid", "port", "protocol")
        if match["invalid"]:
            skipped += ("invalid_user_marker",)
    elif fmt == Format.FIREWALL:
        match = _FIREWALL.fullmatch(text)
        if not match:
            raise RecordError("invalid_firewall")
        fields = {name: match[name] for name in ("timestamp", "host", "source_ip")}
        fields["action"] = "firewall_" + match["decision"].lower()
    else:
        raise IngestionError("unsupported_format")
    timestamp = fields.get("timestamp")
    if not isinstance(timestamp, str) or not _TIMESTAMP.fullmatch(timestamp):
        raise RecordError("invalid_timestamp")
    address = fields.get("source_ip")
    if isinstance(address, str) and "%" in address:
        raise RecordError("invalid_source_ip")
    fields.setdefault("source_id", source_id)
    fields.setdefault("record_number", ordinal)
    try:
        return Parsed(SecurityEvent.model_validate(fields), skipped)
    except ValidationError as exc:
        location = exc.errors(include_input=False, include_context=False)[0]["loc"]
        if location and location[0] in SecurityEvent.model_fields:
            raise RecordError(f"invalid_{location[0]}") from None
        raise RecordError("invalid_event") from None
    except (OverflowError, UnicodeError):
        raise RecordError("invalid_event") from None
