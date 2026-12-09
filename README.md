# splunk-detections-as-code

[![CI](https://github.com/Kiranmai-Splunk/splunk-detections-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/Kiranmai-Splunk/splunk-detections-as-code/actions/workflows/ci.yml)

Splunk Enterprise Security correlation searches kept as YAML in Git, validated in CI, mapped to MITRE ATT&CK, and compiled into a deployable `savedsearches.conf` with notable-event and risk-based alerting (RBA) actions.

> Representative portfolio project. Detections, field names and data are written independently for demonstration; nothing here comes from an employer or client environment.

## Business problem

When correlation searches are edited directly in the ES UI, there is no review, no history and no way to tell which ATT&CK techniques are actually covered. Treating detections as code gives the SOC peer review, rollback, consistent risk scoring and a coverage report that auditors and leadership can read.

## Workflow

```
detections/*.yml ──► dac validate ──► dac build ──► DA-ess-…/default/savedsearches.conf ──► deployer → ES search head cluster
                          │
                          └──► dac coverage ──► COVERAGE.md (ATT&CK map)
```

CI runs all three on every pull request and uploads the built app as an artifact.

## Detections included

See [COVERAGE.md](COVERAGE.md). Six examples across identity, Windows, network, endpoint, AWS and ingestion health:

| ID | Detection | ATT&CK |
|---|---|---|
| AUTH-001 | Brute force followed by successful login (CIM Authentication, `tstats`) | T1110, T1078 |
| WIN-002 | User added to local Administrators (EventCode 4732) | T1098 |
| NET-003 | Horizontal port scan from external source (CIM Network_Traffic) | T1046 |
| END-004 | Encoded PowerShell command line (CIM Endpoint) | T1059.001, T1027 |
| AWS-005 | CloudTrail logging stopped or deleted | T1562.008 |
| OPS-006 | Critical data source stopped reporting (lookup-driven SLA) | T1562.001 |

OPS-006 is deliberately operational: a detection program is only as good as the data feeding it, so silent sources are treated as a security finding.

## Validation rules

`dac validate` fails the build when a detection:

- is missing a required field (id, severity, risk score, ATT&CK ids, schedule, time range, search, …)
- uses an invalid ATT&CK technique id, cron expression, time modifier, severity or CIM data model
- runs a raw search over `index=*`
- contains `delete`, `collect`, `outputlookup` or `sendemail` (detections must be read-only)

and warns when a `tstats` search omits `summariesonly=true`, does not reference its declared data model, or never mentions its risk-object field.

## Quick start

```bash
git clone https://github.com/Kiranmai-Splunk/splunk-detections-as-code.git
cd splunk-detections-as-code
pip install -e ".[dev]"
dac validate
dac build --out build/DA-ess-portfolio-detections
dac coverage --out COVERAGE.md
pytest -q
```

## Detection format

```yaml
id: WIN-002
name: User Added to Local Administrators Group
severity: medium            # informational | low | medium | high | critical
risk_score: 40              # 0–100, written to action.risk.param._risk
risk_object_field: dest
risk_object_type: system    # user | system | other
mitre_attack: [T1098]
data_model: Change
schedule: "*/30 * * * *"
earliest: -35m@m
latest: now
search: |
  index=wineventlog sourcetype="XmlWinEventLog:Security" EventCode=4732 ...
false_positives: Approved change tickets for server builds.
```

## Tech stack

Splunk Enterprise Security (correlation searches, notables, RBA), SPL, CIM data models, `tstats`, MITRE ATT&CK, Python 3, PyYAML, pytest, GitHub Actions.

## Security considerations

- Generated searches are read-only; write and send commands are blocked by validation.
- No credentials, hostnames or real indexes from any organisation are included.
- Throttling (`alert.suppress`) is set per risk object to limit notable storms.

## Limitations

- `savedsearches.conf` keys follow the commonly documented ES correlation-search settings; confirm them against your ES version before deploying.
- Validation is static. It does not execute SPL; test new detections against a lab or a sampled index before promoting to `production`.

## Roadmap

- Attack-data replay tests using synthetic events in a containerised Splunk instance
- Export ATT&CK Navigator layer JSON
- Lookup-based allow-lists per detection

## License

MIT — see [LICENSE](LICENSE).
