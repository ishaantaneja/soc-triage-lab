# Microsoft Sentinel data connectors

Lab setup for a Microsoft Sentinel workspace on an Azure free-tier or trial subscription. The goal is a small set of Windows, Linux and identity logs that the KQL hunts and analytics rules can query. Do not commit workspace keys, agent keys or tenant secrets.

## 1. Log Analytics workspace and Sentinel

1. In an Azure subscription, create a Log Analytics workspace in a region you will keep using for the lab.
2. Enable Microsoft Sentinel on that workspace (Microsoft Sentinel > Add, then select the workspace).
3. Note the workspace name, resource group and workspace ID. The Azure Monitor Agent (AMA) and diagnostic settings both target this workspace.

Free-tier and trial subscriptions are enough for a low-volume home lab. This is not a paid production Sentinel deployment, and it is not SC-200 exam lab work.

## 2. Windows Security and Sysmon via AMA and a DCR

Install the Azure Monitor Agent on the Windows lab host, then attach a Data Collection Rule (DCR).

**Windows Security events** (4624, 4625, and related logon events):

- Use the **Windows Security Events via AMA** connector in Sentinel, or a DCR that collects the Security channel and sends it to the `SecurityEvent` table.
- Confirm events with a hunt against `SecurityEvent` (`kql/identity.kql`).

**Sysmon Operational**:

- Install Sysmon with [`sysmon/sysmonconfig.xml`](../sysmon/sysmonconfig.xml).
- In the same or a second DCR, add the event log `Microsoft-Windows-Sysmon/Operational`.
- Custom event logs collected through AMA land in the `WindowsEvent` table (columns include `TimeGenerated`, `Computer`, `EventID`, `Channel`, and a dynamic `EventData` bag). The endpoint hunts and analytics rules in this repo query `WindowsEvent` with `Channel == "Microsoft-Windows-Sysmon/Operational"`.
- If a workspace still uses the legacy `Event` table, `kql/endpoint.kql` also has an `Event`-table variant.

A typical DCR uses the `Microsoft-Windows-Security-Auditing` provider (or the Security channel) plus `Microsoft-Windows-Sysmon/Operational`. Apply the DCR to the Windows host after AMA is healthy.

## 3. Linux authentication logs via Syslog and AMA

1. Install AMA on the Ubuntu endpoint.
2. Enable the **Syslog** connector in Sentinel (AMA).
3. In the DCR, collect at least the `auth` and `authpriv` facilities (sshd, sudo, su). On Ubuntu these are written to `/var/log/auth.log` and forwarded by the local syslog service into AMA.
4. Confirm rows in the `Syslog` table (`ProcessName`, `SyslogMessage`, `Facility`, `Computer`). Failed SSH attempts are used by the brute-force analytics rule and by `kql/identity.kql`.

The same host should also run the Wazuh agent with [`wazuh/ossec-agent-ubuntu.conf`](../wazuh/ossec-agent-ubuntu.conf) so the local SIEM sees the same auth log.

## 4. Entra ID sign-in logs

1. In Microsoft Entra admin centre, open **Diagnostic settings** for the directory used with this Azure subscription.
2. Send **SignInLogs** to the same Log Analytics workspace. Audit logs are optional for this lab.
3. Confirm rows in the `SigninLogs` table (`UserPrincipalName`, `IPAddress`, `ResultType`, `LocationDetails`, `AppDisplayName`). `ResultType == 0` is a successful sign-in.
4. The suspicious-sign-in / impossible-travel rule and the identity hunts query this table.

This uses the Entra ID diagnostic pipeline, not a claim of Microsoft Defender for Identity.

## 5. Microsoft 365 and Defender connectors (where licensed)

On a free-tier or trial tenant these connectors are available only when the tenant already has the matching workload licence. Enable them when they are present; the phishing analytics rule and `kql/phishing.kql` are written against the real table names and can sit unused until the tables exist.

| Connector | Tables used here | Notes |
| --- | --- | --- |
| Microsoft Defender XDR (Microsoft 365 Defender) | `EmailEvents`, `UrlClickEvents` | Defender for Office 365 / Defender XDR hunting tables, ingested into Sentinel |
| Microsoft 365 (Office 365) | Office activity logs | Useful for mailbox and admin operations; not required for the KQL in this repo |

Do not invent sample mail or click events to stand in for these tables. If the connector is not licensed, triage phishing from the message itself (headers, URL and hash enrichment) and from endpoint telemetry, as in the [phishing playbook](../playbooks/phishing.md).

This lab does not include Microsoft Defender for Endpoint, Sophos, or Tenable product connectors. Vulnerability follow-up, when a scanner is used, is tracked in [`templates/vuln-tracking.md`](../templates/vuln-tracking.md).

## 6. Deploy analytics rules

Scheduled rules live in [`analytics-rules/`](analytics-rules/). Each YAML file is in the Microsoft Sentinel content format (query, severity, ATT&CK tactics and techniques, entity mappings). The same rules are in the ARM template `analytics-rules/azuredeploy.json`.

```bash
az deployment group create \
  --resource-group <resource-group> \
  --template-file sentinel/analytics-rules/azuredeploy.json \
  --parameters workspaceName=<log-analytics-workspace>
```

Alternatively, create a scheduled rule in the Sentinel UI and paste the `query` from the matching YAML file.

Rules:

| Rule | Primary table | ATT&CK |
| --- | --- | --- |
| Brute force (Windows logon and SSH) | `SecurityEvent`, `Syslog` | T1110.001, T1021.001 |
| Suspicious sign-in / impossible travel | `SigninLogs` | T1078, T1078.004 |
| Encoded PowerShell | `WindowsEvent` (Sysmon EID 1) | T1059.001 |
| Registry Run key persistence | `WindowsEvent` (Sysmon EID 13) | T1547.001 |
| Phishing URL click | `UrlClickEvents` | T1566.002, T1204.001 |

A scheduled rule errors if its primary table has not been created in the workspace yet. Enable each rule after the corresponding connector is sending data. The brute-force rule uses `union isfuzzy=true` so it still runs if only one of `SecurityEvent` or `Syslog` is present.
