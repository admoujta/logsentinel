"""Check locally built distributions against a clean, reviewed checkout."""

import hashlib
import stat
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path


def expected_files(stem: str) -> tuple[dict[str, Path], dict[str, Path]]:
    """Map archive names to reviewed source files, including non-Python resources."""
    names = subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0")
    source = {}
    wheel = {}
    for name in names:
        path = Path(name)
        if name.startswith("src/logsentinel/") and path.suffix in {
            ".py",
            ".toml",
            ".sql",
            ".svg",
            ".css",
        }:
            wheel[name.removeprefix("src/")] = path
        elif name.startswith("configs/") and path.suffix == ".toml":
            wheel[f"{stem}.data/data/share/logsentinel/{name}"] = path
        elif name == "LICENSE":
            wheel[f"{stem}.dist-info/licenses/LICENSE"] = path
        elif name not in {"README.md", "pyproject.toml", "MANIFEST.in"} and not (
            name.startswith(("benchmarks/", "tests/")) and path.suffix in {".py", ".toml", ".json"}
        ):
            continue
        source[f"{stem}/{name}"] = path
    return source, wheel


def verify(
    files: dict[str, bytes],
    expected: dict[str, Path],
    metadata: str,
    generated: set[str],
    version: str,
) -> None:
    difference = set(files) ^ (expected.keys() | generated | {metadata})
    if difference:
        raise ValueError(f"Unexpected or missing archive entries: {sorted(difference)!r}")
    for name, path in expected.items():
        if files[name] != path.read_bytes():
            raise ValueError(f"Content mismatch: {name!r}")
    info = BytesParser().parsebytes(files[metadata], headersonly=True)
    if info["Name"] != "logsentinel" or info["Version"] != version:
        raise ValueError("Package identity mismatch")
    if info["License-Expression"] != "MIT" or info["License-File"] != "LICENSE":
        raise ValueError("License metadata mismatch")


def main(directory: Path) -> None:
    version = tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]
    stem = f"logsentinel-{version}"
    source, wheel = expected_files(stem)
    archive = directory / f"{stem}.tar.gz"
    binary = directory / f"{stem}-py3-none-any.whl"
    directories = {str(p) for name in source for p in Path(name).parents if p != Path(".")}
    directories.add(f"{stem}/src/logsentinel.egg-info")
    files = {}
    with tarfile.open(archive) as tar:
        for entry in tar:
            if entry.isdir() and entry.name in directories:
                continue
            if not entry.isfile() or entry.name in files:
                raise ValueError(f"Invalid source entry: {entry.name!r}")
            files[entry.name] = tar.extractfile(entry).read()
    egg = {
        "PKG-INFO",
        "SOURCES.txt",
        "dependency_links.txt",
        "entry_points.txt",
        "requires.txt",
        "top_level.txt",
    }
    generated = {f"{stem}/src/logsentinel.egg-info/{name}" for name in egg}
    verify(files, source, f"{stem}/PKG-INFO", generated | {f"{stem}/setup.cfg"}, version)
    files.clear()
    with zipfile.ZipFile(binary) as z:
        for member in z.infolist():
            if member.filename in files or stat.S_ISLNK(member.external_attr >> 16):
                raise ValueError(f"Invalid wheel entry: {member.filename!r}")
            files[member.filename] = z.read(member)
    metadata = {"WHEEL", "RECORD", "entry_points.txt", "top_level.txt"}
    generated = {f"{stem}.dist-info/{name}" for name in metadata}
    verify(files, wheel, f"{stem}.dist-info/METADATA", generated, version)
    for path in (archive, binary):
        print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name)
    print(f"Matched {len(source)} source and {len(wheel)} wheel payload files")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "dist"))
