"""CLI-owned options. Never import the optional renderer from the core CLI."""

import os
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated

import typer
from pydantic import BaseModel, ConfigDict

from logsentinel.evidence import IngestionError, _parent
from logsentinel.storage.connection import StoreError, _directory, connect

PACKAGE = Path(__file__).parent
SETTINGS = "LOGSENTINEL_WORKSPACE"


class Workspace(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    db: Path
    root: Path | None = None
    demo: bool = False
    port: int | None = None

    def source(self, value: str) -> Path:
        if (
            self.root is None
            or not 1 <= len(value) <= 512
            or not value.isprintable()
            or ":" in value
            or "\\" in value
            or any(s in ("", ".", "..") for s in value.split("/"))
        ):
            raise StoreError("unsafe_source")
        path = self.root / value
        with _parent(path):
            if path.is_symlink():
                raise StoreError("unsafe_source")
        return path


def available(*names: str) -> bool:
    return all(find_spec(name) is not None for name in names)


def serve(work: Workspace, port: int) -> int:
    with _directory(work.db, False):
        if os.path.lexists(work.db):
            with connect(work.db):
                pass
    if work.root:
        with _parent(work.root / "probe"):
            pass
    with TemporaryDirectory() as folder:
        cwd = Path(folder).resolve()
        cfg = cwd / ".streamlit"
        cfg.mkdir(mode=0o700)
        (cfg / "config.toml").write_bytes((PACKAGE / "assets/config.toml").read_bytes())
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("STREAMLIT_")}
        env.update(HOME=str(cwd), USERPROFILE=str(cwd))
        env[SETTINGS] = work.model_copy(update={"port": port}).model_dump_json()
        typer.echo(f"LogSentinel  http://127.0.0.1:{port}  ·  Ctrl+C to stop")
        return subprocess.run(
            [
                sys.executable,
                "-I",
                "-m",
                "streamlit",
                "run",
                str(PACKAGE / "app.py"),
                "--server.port",
                str(port),
                "--browser.serverPort",
                str(port),
            ],
            cwd=cwd,
            env=env,
            check=False,
        ).returncode


def dashboard(
    db: Annotated[Path, typer.Option("--db")],
    evidence_root: Annotated[Path | None, typer.Option("--evidence-root")] = None,
    port: Annotated[int, typer.Option(min=1024, max=65535)] = 8501,
    demo: Annotated[bool, typer.Option("--demo", help="Open the synthetic access case.")] = False,
):
    """Launch the optional dashboard on 127.0.0.1 only."""
    if not available("streamlit", "plotly"):
        typer.echo("Install LogSentinel with the dashboard extra.", err=True)
        raise typer.Exit(2)
    try:
        code = serve(
            Workspace(
                db=db.absolute(),
                root=evidence_root.absolute() if evidence_root else None,
                demo=demo,
            ),
            port,
        )
    except KeyboardInterrupt:
        return
    except (StoreError, IngestionError, OSError, ValueError):
        typer.echo(
            "Check the private database directory, evidence root and file permissions.", err=True
        )
        raise typer.Exit(2) from None
    if code:
        raise typer.Exit(2)
