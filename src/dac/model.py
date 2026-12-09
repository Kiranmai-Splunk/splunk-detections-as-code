"""Detection schema and validation."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

import yaml

REQUIRED = ["id", "name", "description", "author", "status", "severity", "risk_score",
            "risk_object_field", "risk_object_type", "mitre_attack", "data_model",
            "schedule", "earliest", "latest", "search"]
SEVERITIES = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"experimental", "test", "production", "deprecated"}
RISK_OBJECT_TYPES = {"user", "system", "other"}
DATA_MODELS = {"Authentication", "Change", "Endpoint", "Network_Traffic", "Network_Resolution",
               "Web", "Email", "Intrusion_Detection", "Malware", "Vulnerabilities", "none"}
MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
ID_RE = re.compile(r"^[A-Z]{2,5}-\d{3}$")
CRON_FIELD_RE = re.compile(r"^(\*|\d+)(-\d+)?(/\d+)?(,(\*|\d+)(-\d+)?(/\d+)?)*$")
TIME_RE = re.compile(r"^(now|-?\d+[smhdwMy](@[smhdwMy]\d?)?|@[smhdwMy]|0)$")


@dataclass
class Detection:
    path: Path
    data: dict
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def __getattr__(self, item):
        try:
            return self.data[item]
        except KeyError as e:
            raise AttributeError(item) from e


def _valid_cron(expr: str) -> bool:
    parts = str(expr).split()
    return len(parts) == 5 and all(CRON_FIELD_RE.match(p) for p in parts)


def validate(det: Detection) -> Detection:
    d, e, w = det.data, det.errors, det.warnings
    for k in REQUIRED:
        if k not in d or d[k] in (None, "", []):
            e.append(f"missing '{k}'")
    if e:
        return det
    if not ID_RE.match(str(d["id"])):
        e.append(f"id '{d['id']}' must look like ABC-123")
    if d["severity"] not in SEVERITIES:
        e.append(f"severity must be one of {sorted(SEVERITIES)}")
    if d["status"] not in STATUSES:
        e.append(f"status must be one of {sorted(STATUSES)}")
    if d["risk_object_type"] not in RISK_OBJECT_TYPES:
        e.append(f"risk_object_type must be one of {sorted(RISK_OBJECT_TYPES)}")
    if d["data_model"] not in DATA_MODELS:
        e.append(f"unknown CIM data model '{d['data_model']}'")
    if not isinstance(d["risk_score"], int) or not 0 <= d["risk_score"] <= 100:
        e.append("risk_score must be an integer 0-100")
    for t in d["mitre_attack"]:
        if not MITRE_RE.match(str(t)):
            e.append(f"invalid MITRE ATT&CK technique id '{t}'")
    if not _valid_cron(d["schedule"]):
        e.append(f"invalid cron schedule '{d['schedule']}'")
    for k in ("earliest", "latest"):
        if not TIME_RE.match(str(d[k])):
            e.append(f"invalid {k} time modifier '{d[k]}'")

    spl = d["search"].strip()
    is_tstats = spl.startswith("| tstats")
    if not (is_tstats or spl.startswith("index=") or spl.startswith("| inputlookup")):
        e.append("search must start with 'index=', '| tstats' or '| inputlookup'")
    if not is_tstats and re.search(r"\bindex=\*", spl):
        e.append("raw search uses index=*; name the index explicitly")
    if d["data_model"] != "none" and is_tstats and f"datamodel={d['data_model']}" not in spl:
        w.append(f"data_model is {d['data_model']} but the tstats search does not reference it")
    if d["data_model"] != "none" and is_tstats and "summariesonly=true" not in spl:
        w.append("tstats without summariesonly=true searches raw data and can be slow")
    if d["risk_object_field"] not in spl:
        w.append(f"risk_object_field '{d['risk_object_field']}' does not appear in the search")
    if re.search(r"\|\s*(delete|collect|outputlookup|sendemail)\b", spl):
        e.append("search contains a command that writes or sends data")
    if "false_positives" not in d:
        w.append("document known false positives")
    return det


def load_detections(folder: str | Path) -> List[Detection]:
    dets = []
    for p in sorted(Path(folder).glob("*.y*ml")):
        with open(p, encoding="utf-8") as fh:
            dets.append(validate(Detection(p, yaml.safe_load(fh) or {})))
    ids = [x.data.get("id") for x in dets]
    for x in dets:
        if ids.count(x.data.get("id")) > 1:
            x.errors.append(f"duplicate id {x.data.get('id')}")
    return dets
