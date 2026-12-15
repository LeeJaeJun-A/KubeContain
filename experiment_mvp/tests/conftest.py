import os
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATASET = os.path.join(ROOT, "datasets", "kubecontain_mock_v0.1.json")


@pytest.fixture(scope="session")
def dataset_path(tmp_path_factory):
    from kubecontain.scenarios import dump
    p = tmp_path_factory.mktemp("ds") / "ds.json"
    dump(str(p))
    return str(p)
