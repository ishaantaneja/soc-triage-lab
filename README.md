# SOC Home Lab: Alert Triage, Investigation & Ticketing

SOC lab administering Wazuh (SIEM), Sysmon (EDR telemetry) and Microsoft Sentinel on an Azure free-tier workspace, using KQL and SIEM searches to monitor, validate and triage endpoint, identity and phishing alerts across Windows and Linux hosts.

## Architecture

```mermaid
flowchart LR
    Kali[Kali + Atomic Red Team] -->|attacks| Win[Windows + Sysmon]
    Kali -->|attacks| Ubu[Ubuntu]
    Win -->|Windows Event, Sysmon| Wazuh[Wazuh manager]
    Ubu -->|Linux auth logs| Wazuh
    Win -->|AMA + DCR| LAW[Log Analytics / Sentinel]
    Ubu -->|Syslog via AMA| LAW
    Entra[Entra ID] -->|Sign-in logs| LAW
    M365[M365 / Defender connectors] -.->|where licensed| LAW
    Wazuh --> WDash[Wazuh dashboard]
    LAW --> KQL[KQL hunts and analytics rules]
```

## Stack

- Wazuh SIEM 4.14.11 (Docker single-node)
- Sysmon on Windows
- Ubuntu endpoint (auth logs)
- Microsoft Sentinel (Azure free-tier Log Analytics workspace)
- Azure Monitor Agent and DCR (Windows Security, Sysmon, Linux syslog)
- Entra ID sign-in logs
- Microsoft 365 / Defender connectors where the subscription allows
- Kali Linux and Atomic Red Team
- Python IOC enrichment (VirusTotal, AbuseIPDB)

## Attack scenarios

Eight ATT&CK-mapped scenarios covering the L1 case types used in this lab: phishing, suspicious authentication, endpoint alerts, and network discovery. Atomic test numbers are from [redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team). Rows without an Atomic test are driven from Kali or from a lab mailbox / identity event.

| Scenario | ATT&CK | Atomic Red Team / source |
| --- | --- | --- |
| User-reported phishing (malicious link) | [T1566.002](https://attack.mitre.org/techniques/T1566/002/), [T1204.001](https://attack.mitre.org/techniques/T1204/001/) | Lab mailbox / user report |
| Phishing with a malicious attachment | [T1566.001](https://attack.mitre.org/techniques/T1566/001/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | Lab mailbox / user report |
| Credential-harvesting email | [T1566.002](https://attack.mitre.org/techniques/T1566/002/), [T1078](https://attack.mitre.org/techniques/T1078/) | Lab mailbox / user report, then SigninLogs if credentials are used |
| SSH / RDP brute force | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1021.001](https://attack.mitre.org/techniques/T1021/001/) | Kali (Hydra). T1110.001 has no SSH- or RDP-specific Atomic test. |
| Suspicious authentication (unusual or geographically improbable sign-in) | [T1078](https://attack.mitre.org/techniques/T1078/), [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Entra ID SigninLogs / Windows Security |
| Encoded / malicious PowerShell | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | T1059.001 Atomic Test #15 (EncodedCommand parameter variations) |
| Persistence: Registry Run key | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | T1547.001 Atomic Test #1 (Reg Key Run) |
| Nmap scan | [T1046](https://attack.mitre.org/techniques/T1046/) | T1046 Atomic Test #2 (Port Scan Nmap) |

IOC enrichment for IPs, domains and hashes: `scripts/ioc_enrich.py`. Investigations are documented with [templates/security-ticket.md](templates/security-ticket.md).

## Repository

| Path | Contents |
| --- | --- |
| [sentinel/data-connectors.md](sentinel/data-connectors.md) | Log Analytics, AMA + DCR, Entra ID and M365 / Defender connector setup |
| [sentinel/analytics-rules/](sentinel/analytics-rules/) | Scheduled analytics rules (YAML and a deployable ARM template) |
| [kql/](kql/) | Hunting queries for endpoint, identity and phishing triage |
| [docker/](docker/) | Pointer to the official Wazuh 4.14.11 single-node Compose stack |
| [wazuh/](wazuh/) | Agent `ossec.conf` snippets and custom rules |
| [sysmon/sysmonconfig.xml](sysmon/sysmonconfig.xml) | Lab Sysmon configuration |
| [scripts/ioc_enrich.py](scripts/ioc_enrich.py) | VirusTotal and AbuseIPDB enrichment |
| [playbooks/](playbooks/) | Brute force (including identity / M365), malware execution and phishing |
| [templates/security-ticket.md](templates/security-ticket.md) | Security ticket (evidence, timeline, actions, state, escalation, next steps) |
| [templates/vuln-tracking.md](templates/vuln-tracking.md) | Vulnerability tracking table |

Wazuh stack: set `vm.max_map_count=262144`, then follow [docker/README.md](docker/README.md). Merge the snippets under [wazuh/](wazuh/) into the manager or agent `ossec.conf` as noted in each file.

Sentinel rules: `az deployment group create --resource-group <rg> --template-file sentinel/analytics-rules/azuredeploy.json --parameters workspaceName=<log-analytics-workspace>`.

MIT License.
