"""Descriptor-relative local file access and bounded evidence verification."""

import hashlib
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

BLOCK = 64 * 1024


class IngestionError(Exception):
    """Only fixed diagnostic codes may cross the CLI boundary."""


@dataclass(frozen=True)
class Limits:
    file_bytes: int = 256 * 1024 * 1024
    record_bytes: int = 64 * 1024

    def __post_init__(self) -> None:
        if any(type(n) is not int or n < 1 for n in (self.file_bytes, self.record_bytes)):
            raise IngestionError("invalid_limits")


@contextmanager
def _parent(path: Path, *, create: bool = False) -> Iterator[int]:
    """Walk from a trusted root or cwd, refusing links at every component."""
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise IngestionError("unsupported_platform")
    if (
        not path.name
        or ".." in path.parts
        or path.anchor == "//"
        or "\0" in str(path)
        or re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*:", str(path))
    ):
        raise IngestionError("unsafe_path")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open(path.anchor or ".", flags)
    try:
        parts = path.parent.parts
        for part in parts[1:] if path.anchor else parts:
            if create:
                with suppress(FileExistsError):
                    os.mkdir(part, 0o700, dir_fd=fd)
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def new_file(path: Path) -> Iterator[BinaryIO]:
    """Create a private synthetic output, never overwrite an existing entry."""
    try:
        with _parent(path, create=True) as parent:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(path.name, flags, 0o600, dir_fd=parent), "wb") as out:
                yield out
    except FileExistsError:
        raise IngestionError("output_exists") from None
    except OSError:
        raise IngestionError("output_io_error") from None


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _blocks(stream: BinaryIO, size: int) -> Iterator[bytes]:
    remaining = size
    while remaining:
        block = stream.read(min(remaining, BLOCK))
        if not block:
            raise IngestionError("source_changed")
        remaining -= len(block)
        yield block
    if stream.read(1):
        raise IngestionError("source_changed")


@dataclass(frozen=True)
class Evidence:
    sha256: str
    size: int
    chunks: Iterator[bytes]


@contextmanager
def evidence(path: Path, limits: Limits) -> Iterator[Evidence]:
    """A result is provisional until the context exits successfully."""
    try:
        with _parent(path) as parent:
            info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise IngestionError("not_regular_file")
            if info.st_size > limits.file_bytes:
                raise IngestionError("file_too_large")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open(path.name, flags, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            initial = _identity(info)
            if _identity(os.fstat(fd)) != initial:
                raise IngestionError("source_changed")
            original = hashlib.sha256()
            for block in _blocks(stream, info.st_size):
                original.update(block)
            stream.seek(0)
            parsed = hashlib.sha256()

            def chunks() -> Iterator[bytes]:
                for block in _blocks(stream, info.st_size):
                    parsed.update(block)
                    yield block

            yield Evidence(original.hexdigest(), info.st_size, chunks())
            if parsed.digest() != original.digest() or _identity(os.fstat(fd)) != initial:
                raise IngestionError("source_changed")
            with _parent(path) as parent:
                current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
                if _identity(current) != initial:
                    raise IngestionError("source_changed")
    except OSError:
        raise IngestionError("source_io_error") from None
