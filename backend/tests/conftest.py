import pathlib, sys
import pytest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from app.config import Settings
from app.hub import Hub
from app.store import Store

T0 = 1_700_000_000.0


@pytest.fixture
def hub(tmp_path):
    import shutil
    rules = tmp_path / "rules.yml"                      # never let a test rewrite the shipped rules file
    shutil.copy(pathlib.Path(__file__).resolve().parents[1] / "rules" / "default.yml", rules)
    return Hub(Store(tmp_path / "t.db"), Settings(), tmp_path, rules)


def feed(hub, frames_):
    for ts, buf in sorted(frames_, key=lambda x: x[0]):
        hub.ingest_frame(ts, buf)
    return hub


def names(hub):
    return {a["name"] for a in hub.alerts.values()}


def by_name(hub, needle):
    return [a for a in hub.alerts.values() if needle.lower() in a["name"].lower()]
