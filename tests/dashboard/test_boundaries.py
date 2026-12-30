import pytest

from logsentinel.investigations.models import Details
from logsentinel.investigations.service import Cases
from logsentinel.storage.connection import StoreError, status
from logsentinel.storage.queries import Query
from logsentinel.synthetic import generate


def test_replay_rechecks_registered_paths(tmp_path):
    db = tmp_path / "test.db"
    status(db, initialize=True)
    svc = Cases(db)
    cid = svc.create(Details(title="Review %")).case_id
    restricted = Cases(db, root=tmp_path / "inputs")
    source = tmp_path / "old.jsonl"
    generate(source, 20)
    for p in (source, tmp_path / "inputs/../old.jsonl"):
        with pytest.raises(StoreError, match="outside_root"):
            restricted.import_source(cid, p)
    svc.import_source(cid, source)
    with pytest.raises(StoreError, match="outside_root"):
        restricted.analyze(cid)
    assert restricted.search(Query(view="runs", case_id=cid, run_state="FAILED"))
    assert not restricted.search(Query(view="cases", title_search="' OR 1=1 --"))
    assert restricted.search(Query(view="cases", title_search="REVIEW %"))
    assert len(restricted.search(Query(view="history", case_id=cid, outcome="FAILED"))) == 3
    with pytest.raises(StoreError):
        restricted.search(Query(view="events", case_id=cid, finding_id="0" * 64))
