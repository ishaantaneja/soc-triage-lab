# Vulnerability tracking

Use one row per finding from a vulnerability scan (for example Tenable Nessus or an equivalent scanner). Record facts from the scanner and from remediation work. Do not invent plugin output or validation dates.

| Field | Description |
| --- | --- |
| Finding ID | Scanner plugin or internal ID |
| Title | Short name of the finding |
| CVE / plugin | CVE IDs and scanner plugin number |
| Severity / risk | Critical / High / Medium / Low / Info, plus any risk score the scanner provides |
| Affected asset | Hostname, IP, and where relevant the service or port |
| Owner | Person responsible for remediation |
| Status | Open / In progress / Remediated / Accepted / False positive |
| Discovered | Date the finding was first seen (Asia/Calcutta) |
| Remediation | Patch, config change, or other fix planned or applied |
| Validation date | Date the fix was re-scanned or otherwise confirmed (Asia/Calcutta) |
| Notes | Evidence of validation, exceptions, or residual risk |

| Finding ID | Title | CVE / plugin | Severity / risk | Affected asset | Owner | Status | Discovered | Remediation | Validation date | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| | | | | | | | | | | |
| | | | | | | | | | | |
