"""Stream record boundaries before decoding. None marks an oversized record."""

from collections.abc import Iterable, Iterator

from logsentinel.evidence import IngestionError

MAX_JSON_DEPTH = 64


def lines(chunks: Iterable[bytes], limit: int) -> Iterator[bytes | None]:
    """Split LF or CRLF lines, draining oversized lines without retaining them."""
    buf = bytearray()
    for chunk in chunks:
        parts = chunk.split(b"\n")
        for index, part in enumerate(parts):
            if index:
                if buf.endswith(b"\r"):
                    buf.pop()
                yield bytes(buf) if len(buf) <= limit else None
                buf.clear()
            if len(buf) <= limit + 1:
                buf.extend(part[: limit + 2 - len(buf)])
    if buf:
        yield bytes(buf) if len(buf) <= limit else None


def json_records(chunks: Iterable[bytes], limit: int) -> Iterator[bytes | None]:
    """Frame a single object or array elements. Leave syntax validation to json.loads."""
    buf = bytearray()
    stack: list[int] = []
    state = "start"
    quoted = escaped = False
    for chunk in chunks:
        for byte in chunk:
            if state not in {"value", "single"}:
                if byte in b" \t\n\r":
                    continue
                if state == "start":
                    if byte == ord("["):
                        state = "array"
                        continue
                    if byte != ord("{"):
                        raise IngestionError("invalid_json_document")
                    state = "single"
                elif state == "array" and byte == ord("]"):
                    state = "end"
                    continue
                elif state == "end":
                    raise IngestionError("invalid_json_document")
                else:
                    state = "value"

            if quoted:
                if escaped:
                    escaped = False
                elif byte == ord("\\"):
                    escaped = True
                elif byte == ord('"'):
                    quoted = False
            elif byte == ord('"'):
                quoted = True
            elif byte in b"[{":
                if len(stack) >= MAX_JSON_DEPTH:
                    raise IngestionError("json_depth_limit")
                stack.append(ord("}") if byte == ord("{") else ord("]"))
            elif not stack and byte in b",]":
                if not buf:
                    raise IngestionError("invalid_json_document")
                yield bytes(buf) if len(buf) <= limit else None
                buf.clear()
                state = "end" if byte == ord("]") else "next"
                continue
            elif byte in b"]}" and (not stack or stack.pop() != byte):
                raise IngestionError("invalid_json_document")
            if len(buf) <= limit:
                buf.append(byte)
            if state == "single" and not stack:
                yield bytes(buf) if len(buf) <= limit else None
                state = "end"
    if state not in {"start", "end"}:
        raise IngestionError("invalid_json_document")
