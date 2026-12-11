"""Unsupervised flow anomaly detection (Isolation Forest) with per-alert top contributing features.

Trains on the first `min_train` expired flows seen by this sensor (its own baseline), then scores every
expired flow. Supervised training on CIC-IDS2017 / UNSW-NB15 / NSL-KDD CSVs is in ml/train.py.
"""
import math
from ..schemas import Finding

FEATURES = ["log packets", "log bytes", "duration", "bytes per packet", "destination port"]


def features(f) -> list[float]:
    d = max(0.0, f.last - f.first)
    return [math.log1p(f.packets), math.log1p(f.bytes), math.log1p(d), f.bytes / max(1, f.packets), math.log1p(f.dport or 0)]


class FlowAnomaly:
    def __init__(self, min_train: int = 300, contamination: float = 0.01):
        self.min_train, self.cont = min_train, contamination
        self.buf, self.model, self.mu, self.sd = [], None, None, None
        self.scored = self.flagged = 0

    @property
    def trained(self):
        return self.model is not None

    def fit(self):
        import numpy as np
        from sklearn.ensemble import IsolationForest
        X = np.array(self.buf)
        self.mu, self.sd = X.mean(0), X.std(0) + 1e-9
        self.model = IsolationForest(n_estimators=100, contamination=self.cont, random_state=7).fit(X)

    def explain(self, x) -> list[tuple[str, float]]:
        z = [(FEATURES[i], round(float((x[i] - self.mu[i]) / self.sd[i]), 1)) for i in range(len(x))]
        return sorted(z, key=lambda t: -abs(t[1]))[:3]

    def observe(self, flow, hub):
        x = features(flow)
        if self.model is None:
            self.buf.append(x)
            if len(self.buf) >= self.min_train:
                self.fit()
            return None
        self.scored += 1
        import numpy as np
        if self.model.predict(np.array([x]))[0] == -1 and hub.ctx.internal(flow.src):
            self.flagged += 1
            top = self.explain(x)
            hub.finding(Finding(detector="ML anomaly", name="Unusual flow (ML baseline)", severity="low", mitre="",
                                src=flow.src, dst=flow.dst, ts=flow.last, incremental=True, confidence=0.5,
                                community_id=flow.id,
                                evidence={"top_features": [{"feature": n, "z": z} for n, z in top], "model": "IsolationForest"}))
            return top
        return None

    def status(self):
        return {"trained": self.trained, "training_samples": len(self.buf) if not self.trained else self.min_train,
                "scored": self.scored, "flagged": self.flagged, "features": FEATURES}
