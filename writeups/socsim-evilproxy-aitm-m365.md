# EvilProxy AiTM: job-themed phishing to Microsoft 365 session-cookie replay

*Scenario from SOCSimulator (CTF). Analysis by Surya Pradipta.*

**Difficulty:** Medium/Intermediate
**Event date (UTC):** 2026-04-22
**Tools:** Built-in SIEM, XDR, threat intel, query tools

---

## Summary

A logistics executive clicked a job-themed link that abused a recruiting platform's open redirect and led to an EvilProxy adversary-in-the-middle (AiTM) page. The page proxied the real Microsoft 365 sign-in, so the victim completed MFA against the attacker's proxy. The attacker then reused the post-MFA session cookie, created an inbox rule to hide invoice emails, and configured exfiltration channels.

## Scenario

Calderwood Logistics Group enforces MFA for every user. An executive's account showed a sign-in that passed MFA from outside the corporate network, and mailbox changes followed minutes later. The investigation reconstructs how the attacker rode the user's authenticated session.

## Investigation

### 1. Initial triage

I started in the SIEM and filtered for low through critical alerts. The phishing email came from 185.173.150.11 with the subject "Your shortlisted profile: confirm to view the Director role brief." It failed SPF and DMARC, so the sending server was not authorized to send for the claimed domain. That pointed to a whaling attempt.

### 2. Analysis

The victim, Mason Ackerley, clicked the link and was redirected to 185.173.41.18, which acted as a reverse proxy. The alert showed the landing site was a newly registered lookalike domain (Imo.fenamragroup.com.au), with a background DNS query to Imo.brightlede.com at 13:44:00.

The victim entered credentials on the proxied page. The proxy relayed them to the real Microsoft 365 sign-in, so the attacker received the session cookie after MFA. The sign-in succeeded from an external IP outside the corporate network, and the session resumed later without an MFA re-challenge.

The attacker then created an inbox rule that moved messages containing "invoice" into RSS Feeds, a folder employees rarely check, and configured exfiltration channels to relay mail to infrastructure they controlled.

![Email headers showing SPF and DMARC failure](./images/evilproxy-email-headers.png)

![Sign-in log showing external IP and resumed session](./images/evilproxy-signin-log.png)

### 3. Findings

- **2026-04-22 13:31:00 UTC:** Whaling email delivered; SPF and DMARC failed.
- **13:43:00:** Newly registered lookalike domain observed.
- **13:43:20:** Proxy backend returned 444 (no response) to limit scanner visibility.
- **13:44:00:** Background DNS queries to Imo.brightlede.com.
- **13:44:30:** Sign-in succeeded from an external IP hosting a reverse proxy.
- **14:09:00:** Session resumed with a reused cookie; MFA not re-challenged.
- **14:18:00:** Inbox rule created to move "invoice" messages to RSS Feeds.

## Timeline

| Time (UTC) | Event | Tactic |
| --- | --- | --- |
| 13:31 | Phishing email delivered | Initial Access |
| 13:44:30 | Credentials relayed through the proxy; sign-in succeeds | Credential Access |
| 14:09 | Session cookie reused without MFA | Initial Access |
| 14:18 | Inbox rule hides invoice emails | Defense Evasion |

## MITRE ATT&CK

| Tactic | Technique | ID |
| --- | --- | --- |
| Initial Access | Phishing: Spearphishing Link | T1566.002 |
| Credential Access | Adversary-in-the-Middle | T1557 |
| Credential Access | Steal Web Session Cookie | T1539 |
| Defense Evasion | Hide Artifacts: Email Hiding Rules | T1564.008 |

## Response and recommendations

**Containment and remediation**

- Revoke sessions and reset the password for the affected user.
- Block the proxy IPs and the lookalike domain.
- Search for other recipients who clicked the link.
- Remove the malicious inbox rule and review the RSS Feeds folder for exfiltrated mail.
- If exfiltration is confirmed, escalate to legal and incident response.

**Prevention**

- Phishing-resistant MFA, such as FIDO2 security keys, which bind authentication to the legitimate domain.
- Conditional Access that requires compliant devices or trusted locations for sensitive apps.
- Remove open redirects from trusted sites, including recruiting platforms.
- Shorter token lifetimes and continuous access evaluation.
- Phishing awareness training that covers link inspection and reporting.

**Analyst takeaway**
- Passing MFA does not prove a session is trustworthy — a stolen session cookie skips MFA entirely. Correlate email authentication failures (SPF/DMARC) with sign-in location and later mailbox changes to make the attack clear.
- Check every MITRE ATT&CK ID against the official site before publishing; my first draft had wrong tactic/technique IDs.

## Detection rule

```yaml
title: Azure AD Session Cookie Reused From Adversary-in-the-Middle Proxy IP
id: c7b3e1a0-4f8d-4a11-b92c-88e441f71a9b
status: production
description: Detects a cloud authentication session being resumed or verified using a session cookie originating from known EvilProxy infrastructure backend network addresses.
author: xav
date: 2026/11/01
logsource:
    product: azure
    service: signinlogs
detection:
    selection_event_type:
        AuthenticationMethod: 'Session Resumed'
    selection_malicious_ips:
        # Field tracking the source connection location.
        # Hint: Put the two malicious proxy IPs from your incident logs as a list here.
        IPAddress:
            - '185.173.41.18'
            - '185.173.02.9'
    condition: selection_event_type and selection_malicious_ips
falsepositives:
    - None known, as these IP addresses are confirmed malicious infrastructure nodes.
level: critical
```

## Lessons learned

- Passing MFA does not prove a session is trustworthy. A stolen session cookie skips MFA entirely.
- Correlating email authentication failures with sign-in location and later mailbox changes made the attack clear.
- My first draft had wrong MITRE IDs (the tactic ID for Initial Access and the sub-technique for phishing). Check every ID against the ATT&CK site before publishing.

## Skills demonstrated

Log analysis · Threat hunting · Detection engineering · ATT&CK mapping · Incident documentation
