"""Documented alert scoring.

score = base(severity) x asset_criticality x intel_multiplier x (0.5 + 0.5 x confidence)

  base:       critical 90, high 70, medium 50, low 30, info 10
  asset:      1.0 default, up to 1.5 for hosts listed as critical in Settings
  intel:      1.25 when either endpoint is on a threat-intel list, else 1.0
  confidence: 0..1 reported by the detector (statistical detectors < 1)

The result is capped at 100 and mapped back to a band:
  >= 85 critical, >= 65 high, >= 40 medium, >= 20 low, else info.
"""
BASE = {"crit": 90, "high": 70, "med": 50, "low": 30, "info": 10}
def score(sev: str, asset: float = 1.0, intel: float = 1.0, confidence: float = 1.0) -> tuple[int, str]:
    s = round(min(100.0, BASE[sev] * asset * intel * (0.5 + 0.5 * max(0.0, min(1.0, confidence)))))
    band = "crit" if s >= 85 else "high" if s >= 65 else "med" if s >= 40 else "low" if s >= 20 else "info"
    return s, band
