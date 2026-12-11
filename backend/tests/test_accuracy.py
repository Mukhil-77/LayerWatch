"""Pins the measured accuracy (eval/evaluate.py) so the numbers in docs/ACCURACY.md cannot silently drift."""
import pathlib, sys
import pytest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "eval"))
import evaluate as E

BY_ID = {s["id"]: s for s in E.SCN}
HEAVY = {"B1", "B5", "B11"}                         # minutes of traffic; covered by the full eval run, not by pytest

PLAIN = [s["id"] for s in E.SCN if s["label"] == "attack" and not s["desc"].startswith("EVASIVE")]
CAUGHT_EVASIONS = ["R3", "C2", "C3", "N2", "W3", "W4", "W8", "W12"]
MISSED_EVASIONS = ["R4", "R6", "D3", "N3", "E2", "E4", "W13"]          # documented limits, see docs/ACCURACY.md
QUIET = ["B2", "B8", "B9", "B12", "B13", "B14", "B19"]
NEEDS_TUNING = ["B3", "B4", "B6", "B7", "B10", "B16", "B17"]


@pytest.mark.parametrize("sid", PLAIN)
def test_every_plain_attack_scenario_is_detected(sid):
    r = E.run(BY_ID[sid])
    assert r["detected"], BY_ID[sid]["desc"]


@pytest.mark.parametrize("sid", CAUGHT_EVASIONS)
def test_evasions_the_detectors_were_hardened_against(sid):
    assert E.run(BY_ID[sid])["detected"], BY_ID[sid]["desc"]


@pytest.mark.parametrize("sid", MISSED_EVASIONS)
def test_documented_limitations_still_hold(sid):
    """If one of these starts being detected, that is good news: move it to CAUGHT_EVASIONS and update docs/ACCURACY.md."""
    assert not E.run(BY_ID[sid])["detected"], f"{BY_ID[sid]['desc']} is now detected; update the docs"


@pytest.mark.parametrize("sid", QUIET)
def test_benign_scenarios_stay_quiet_by_default(sid):
    assert E.run(BY_ID[sid])["false_alerts"] == [], BY_ID[sid]["desc"]


def test_flash_crowd_is_a_low_severity_note_not_a_critical_flood():
    r = E.run(BY_ID["B15"])
    assert r["serious"] == [] and any("flash crowd" in n for n in r["false_alerts"])


@pytest.mark.parametrize("sid", NEEDS_TUNING)
def test_known_good_systems_alert_by_default_and_are_silenced_by_one_setting(sid):
    assert E.run(BY_ID[sid])["serious"], f"{BY_ID[sid]['desc']} no longer alerts by default; update the docs"
    assert E.run(BY_ID[sid], tuned=True)["serious"] == [], BY_ID[sid]["desc"]
