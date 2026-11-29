# Security ticket

Use a new copy of this template for each investigation. Fill in facts from the SIEM, endpoint, identity and mail evidence. Do not invent values.

| Field | Value |
| --- | --- |
| Ticket ID | |
| Date opened (Asia/Calcutta) | |
| Analyst | |
| Alert source and title | Wazuh / Sentinel / user report / other — rule or alert name |
| Severity | Low / Medium / High / Critical |
| Status | Open / Contained / Escalated / Closed |
| Verdict | True positive / False positive / Benign true positive / Inconclusive |
| Related playbook | Brute force / Malware execution / Phishing / Other |
| ATT&CK technique(s) | |

## Summary

<!-- One short paragraph: what fired, on which user or asset, and the current verdict. -->

## Affected user / asset

| User / host / IP / mailbox | Role | Notes |
| --- | --- | --- |
| | | |

## Evidence collected

- Alerts / rule IDs:
- Log sources reviewed (Wazuh, SecurityEvent, SigninLogs, Sysmon / WindowsEvent, Syslog, EmailEvents / UrlClickEvents):
- IOCs (IPs, domains, hashes, URLs) and enrichment (`scripts/ioc_enrich.py`):
- Files / artefacts preserved (path, hash, where stored):
- Message headers or authentication results (if phishing):

## Initial timeline

| Time (Asia/Calcutta) | Event | Source (Wazuh rule, Sentinel rule, Event ID, KQL table) |
| --- | --- | --- |
| | | |

## Actions taken

<!-- Containment, account resets, session revocation, mailbox or host actions, and when they were done. -->

## Current state

<!-- Open, contained, escalated or closed, and what remains outstanding. -->

## Escalation rationale

<!-- Who was notified, when, and why, or why the case was not escalated. -->

## Next steps

<!-- Follow-up work, validation, or monitoring after this shift. -->

## Lessons learned

<!-- One knowledge-article line: detection, control or user-guidance change. -->
