import pytest

from logsentinel.investigations.models import Details
from logsentinel.investigations.service import Cases
from logsentinel.reporting.models import Request
from logsentinel.storage.connection import status
from logsentinel.synthetic import generate


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "case.db"
    status(path, initialize=True)
    svc = Cases(path)
    cid = svc.create(Details(title='Privé <a href="https://secret.invalid">東京</a>')).case_id
    source = tmp_path / "private.jsonl"
    generate(source, 8, 42)
    svc.import_source(cid, source)
    run = svc.analyze(cid)
    return path, Request(case_id=cid, run_id=run["run_id"], type="technical"), source
