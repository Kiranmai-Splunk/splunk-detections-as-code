# Detection coverage

| ID | Name | Severity | Data model | Status |
|---|---|---|---|---|
| AUTH-001 | Brute Force Followed by Successful Login | high | Authentication | production |
| AWS-005 | AWS CloudTrail Logging Stopped or Deleted | critical | Change | production |
| END-004 | Encoded PowerShell Command Line | high | Endpoint | production |
| NET-003 | Horizontal Port Scan from External Source | medium | Network_Traffic | production |
| OPS-006 | Critical Data Source Stopped Reporting | high | none | production |
| WIN-002 | User Added to Local Administrators Group | medium | Change | production |

## MITRE ATT&CK

| ATT&CK technique | Detections |
|---|---|
| [T1027](https://attack.mitre.org/techniques/T1027/) | END-004 |
| [T1046](https://attack.mitre.org/techniques/T1046/) | NET-003 |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | END-004 |
| [T1078](https://attack.mitre.org/techniques/T1078/) | AUTH-001 |
| [T1098](https://attack.mitre.org/techniques/T1098/) | WIN-002 |
| [T1110](https://attack.mitre.org/techniques/T1110/) | AUTH-001 |
| [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | OPS-006 |
| [T1562.008](https://attack.mitre.org/techniques/T1562/008/) | AWS-005 |
