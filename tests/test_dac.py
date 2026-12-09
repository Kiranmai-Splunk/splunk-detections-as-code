from pathlib import Path

import yaml

from dac.build import coverage_markdown, savedsearches
from dac.cli import main
from dac.model import Detection, load_detections, validate

ROOT = Path(__file__).resolve().parents[1]
DETS = ROOT / "detections"


def _base():
    return yaml.safe_load((DETS / "new_local_admin.yml").read_text())


def test_all_shipped_detections_valid():
    dets = load_detections(DETS)
    assert len(dets) >= 6
    assert {d.data["id"]: d.errors for d in dets if d.errors} == {}


def test_savedsearches_has_es_actions():
    conf = savedsearches(load_detections(DETS))
    assert "[Threat - Encoded PowerShell Command Line - Rule]" in conf
    assert "action.correlationsearch.enabled = 1" in conf
    assert "action.risk.param._risk" in conf
    assert '"mitre_attack": ["T1059.001", "T1027"]' in conf


def test_multiline_search_uses_continuations():
    conf = savedsearches(load_detections(DETS))
    stanza = conf.split("[Threat - User Added")[1]
    search_line = [l for l in stanza.splitlines() if l.startswith("search =")][0]
    assert search_line.endswith("\\")


def test_coverage_lists_techniques():
    md = coverage_markdown(load_detections(DETS))
    assert "T1110" in md and "attack.mitre.org/techniques/T1059/001/" in md


def _errors(**override):
    d = _base(); d.update(override)
    return validate(Detection(Path("x.yml"), d)).errors


def test_rejects_bad_mitre_and_cron_and_severity():
    assert any("MITRE" in e for e in _errors(mitre_attack=["T99"]))
    assert any("cron" in e for e in _errors(schedule="every 5 min"))
    assert any("severity" in e for e in _errors(severity="urgent"))


def test_rejects_index_star_and_writing_commands():
    assert any("index=*" in e for e in _errors(search="index=* EventCode=4625 | stats count by user"))
    assert any("writes or sends" in e for e in _errors(search="index=wineventlog | outputlookup x.csv"))


def test_missing_fields():
    assert any("missing 'search'" in e for e in _errors(search=""))


def test_cli_build(tmp_path):
    assert main(["validate", str(DETS)]) == 0
    assert main(["build", str(DETS), "--out", str(tmp_path / "app")]) == 0
    assert (tmp_path / "app" / "default" / "savedsearches.conf").exists()
