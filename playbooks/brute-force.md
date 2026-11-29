# Playbook: Brute Force and Suspicious Authentication

Use this playbook when failed logon volume, lockouts, a custom or built-in brute-force rule, or an unusual / geographically improbable sign-in fires against SSH, RDP, Windows logon, or a Microsoft 365 / Entra ID account. Mapped to T1110.001, T1021.001 (RDP) and, for cloud identity, T1078 / T1078.004.

## Severity

| Severity | When to assign |
| --- | --- |
| Low | Isolated failures, known typo, or scanner noise already marked as a false positive |
| Medium | Repeated failures from one source against one host or account, no successful logon |
| High | Failures followed by a successful logon, activity against a privileged account, unusual location or client, or the same source hitting more than one host |
| Critical | Successful logon after brute force or password spray, plus new persistence, mailbox changes, lateral movement or data access |

## Triage

1. Confirm the alert is authentication failure, a correlated brute-force rule, or a suspicious successful sign-in — not a single mistyped password.
2. Note the target host or account, source IP, protocol or client app (SSH, RDP, Entra ID), window of activity, and failure count.
3. Classify:
   - **False positive** — scheduled job, management jump host, expected travel or VPN, or the account owner confirming a typo, with no success and no further suspicious activity.
   - **True positive** — unauthorised guessing, password spray, or a successful logon from an unexpected source, against a real or privileged account.
4. Enrich the source IP with `scripts/ioc_enrich.py` (VirusTotal and AbuseIPDB) and record the results in the ticket.
5. On the endpoint or SIEM, check for a successful logon from the same source immediately after the failures (Windows 4624 / 4625, Linux `sshd` accepted password or publickey). Use the identity hunts in `kql/identity.kql`.
6. For RDP (T1021.001), review logon type 10 events, source workstation name, and any new process activity after the session opens.

## Identity and Microsoft 365

When the alert is an Entra ID or Microsoft 365 sign-in (SigninLogs, unusual location, impossible travel, legacy protocol, or risk flag):

1. Review the sign-in: user, IP, city / country, app, client app, authentication requirement, MFA result, and success vs failure (`ResultType == 0` is success).
2. Look for password spray or brute force against the same account, then a success from the same or a new IP.
3. If credential use is possible, check recent mailbox activity (inbox rules, forwarding, unusual sent items) and Entra sign-in history for additional IPs or apps.
4. Containment for a suspected identity compromise:
   - Reset the password and require MFA re-registration if MFA may have been bypassed or newly registered.
   - Revoke active sessions and refresh tokens for the account.
   - Disable unexpected inbox rules or forwarding.
   - Review app consents and disable any unrecognised application.
5. Follow the [phishing playbook](phishing.md) as well if the credentials were likely harvested from an email lure.

## Containment

- Block or restrict the source IP at the host firewall or lab gateway if the activity is unauthorised.
- Disable or reset the targeted account if a successful logon is confirmed or a privileged account was targeted.
- Disable the exposed SSH or RDP listener if the service is not required on that host.

## Escalation

Escalate to L2 / incident lead when any of the following is true:

- A successful logon follows the brute-force or spray attempts
- A privileged, shared or service account is targeted
- More than one host or mailbox is targeted from the same source
- Entra ID / Microsoft 365 session revocation or mailbox recovery cannot be completed with L1 access
- Containment cannot be completed with L1 access

Document the timeline, evidence, actions taken, current state, escalation rationale and next steps in the [security ticket](../templates/security-ticket.md). After close-out, add one knowledge-article line: what you would change in detection, access controls or user guidance.
