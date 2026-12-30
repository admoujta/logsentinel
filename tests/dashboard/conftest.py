import pytest

from logsentinel.dashboard import demo


@pytest.fixture(scope="module")
def seeded(tmp_path_factory):
    folder = tmp_path_factory.mktemp("workspace") / "soc"
    demo.seed(folder, demo.available("sklearn"))
    return folder
