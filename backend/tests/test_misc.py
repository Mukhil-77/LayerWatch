import sqlite3, subprocess, random
import pytest
from app import response
from app.schemas import Flow
from app.store import Store, check_pw, hash_pw


def test_password_hashing():
    h = hash_pw("s3cret")
    assert check_pw("s3cret", h) and not check_pw("S3cret", h) and "s3cret" not in h


def test_store_uses_wal(tmp_path):
    Store(tmp_path / "x.db")
    assert sqlite3.connect(tmp_path / "x.db").execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_block_plan_validation():
    assert response.plan_block("45.155.205.9", ["10.0.0.1"])
    for bad in ("10.0.0.1", "127.0.0.1", "224.0.0.1", "0.0.0.0", "1.1.1.1; reboot", "$(id)", ""):
        with pytest.raises(response.ResponseError):
            response.plan_block(bad, ["10.0.0.1"])


def test_commands_never_use_a_shell(monkeypatch):
    seen = {}
    monkeypatch.setattr(subprocess, "run", lambda c, **k: seen.update(cmd=c, **k) or subprocess.CompletedProcess(c, 0, "", ""))
    response.execute(response.plan_block("45.155.205.9", []))
    assert seen["shell"] is False and isinstance(seen["cmd"], list)


def test_isolation_forest_flags_outliers_and_explains(hub):
    pytest.importorskip("sklearn")
    from app.ml.anomaly import FlowAnomaly
    r = random.Random(1)
    ml = FlowAnomaly(min_train=300); hub.ml = ml
    mk = lambda i, pk, by, d, dp: Flow(id=f"1:{i}", src="10.0.0.9", dst="1.1.1.1", sport=5000, dport=dp, proto="TCP", packets=pk, bytes=by, first=0, last=d)
    for i in range(300):
        ml.observe(mk(i, r.randint(8, 14), r.randint(2000, 6000), r.uniform(.2, 2), 443), hub)
    assert ml.trained
    assert ml.observe(mk(1000, 9, 5000, 1, 443), hub) is None                   # normal
    top = ml.observe(mk(1001, 90000, 9e8, 3000, 31337), hub)                     # huge, long, odd port
    assert top and len(top) == 3
    a = [a for a in hub.alerts.values() if a["detector"] == "ML anomaly"]
    assert a and a[0]["evidence"]["top_features"][0]["z"] != 0


def test_supervised_trainer_on_synthetic_csv(tmp_path):
    pd = pytest.importorskip("pandas")
    import numpy as np
    from app.ml.train import train
    r = np.random.default_rng(0)
    n = 600
    df = pd.DataFrame({"Flow Duration": np.r_[r.normal(1, .3, n), r.normal(5, 1, n)], "Fwd Packets": np.r_[r.poisson(10, n), r.poisson(80, n)],
                       "Label": ["BENIGN"] * n + ["DoS"] * n})
    df.to_csv(tmp_path / "f.csv", index=False)
    m = train(str(tmp_path / "f.csv"), out=str(tmp_path / "m.json"))
    assert m["roc_auc"] > 0.95 and len(m["confusion"]) == 2 and (tmp_path / "m.json").exists()
