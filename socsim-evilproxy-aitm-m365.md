# EvilProxy AiTM: job-themed phishing to Microsoft 365 session-cookie replay

*Scenario from SOCSimulator (CTF). Analysis by Surya Pradipta.*

**Difficulty:** Medium/Intermediate
**Event date (UTC):** 2026-04-22 [confirm]
**Tools:** Built-in SIEM, XDR, threat intel, query tools

---

## Summary

A logistics executive clicked a job-themed link that abused a recruiting platform's open redirect and led to an EvilProxy adversary-in-the-middle (AiTM) page. The page proxied the real Microsoft 365 sign-in, so the victim completed MFA against the attacker's proxy. The attacker then reused the post-MFA session cookie, created an inbox rule to hide invoice emails, and set up exfiltration.

## Scenario

Calderwood Logistics Group enforces MFA for every user. An executive's account showed a sign-in that passed MFA from outside the corporate network, and mailbox changes followed minutes later. The investigation reconstructs how the attacker rode the user's authenticated session.

## Investigation

### 1. Initial triage

I started in the SIEM and filtered for low through critical alerts. The phishing email came from 185.173.150.11 with the subject "Your shortlisted profile: confirm to view the Director role brief." It failed SPF and DMARC, so the sending server was not authorized to send for the claimed domain. That pointed to a whaling attempt.

### 2. Analysis

The victim, Mason Ackerley, clicked the link and was redirected to 185.173.41.18, which acted as a reverse proxy. The alert showed the landing site was a newly registered lookalike domain. [confirm domain: the analysis names Imo.fenamragroup.com.au, while the background-query finding names Imo.brightlede.com]

The victim entered credentials on the proxied page. The proxy relayed them to the real Microsoft 365 sign-in, so the attacker received the session cookie after MFA. The sign-in succeeded from an external IP outside the corporate network, and the session resumed later without an MFA re-challenge.

The attacker then created an inbox rule that moved messages containing "invoice" into RSS Feeds, a folder employees rarely check, and relayed mail to infrastructure they controlled. [confirm the exfiltration evidence before publishing]

[Screenshot 1: email headers showing SPF and DMARC failure]
[Screenshot 2: sign-in log showing the external IP and the resumed session]

### 3. Findings

- **2026-04-22 13:31:00 UTC:** Whaling email delivered; SPF and DMARC failed.
- **13:43:00:** Newly registered lookalike domain observed.
- **13:43:20:** Proxy backend returned 444 (no response) to limit scanner visibility.
- **13:44:00:** Background requests to the proxy domain. [confirm domain]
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
| Initial Access | Phishing: Spearphishing Link | T1566.002 [confirm] |
| Credential Access | Adversary-in-the-Middle | T1557 |
| Credential Access | Steal Web Session Cookie | T1539 |
| Defense Evasion | Hide Artifacts: Email Hiding Rules | T1564.008 |

## Detection rule (draft)

```yaml
title: Entra ID Sign-in From Known AiTM Proxy Infrastructure
status: experimental
description: Flags Entra ID sign-ins from IP addresses tied to this EvilProxy campaign.
logsource:
    product: azure
    service: signinlogs
detection:
    selection_malicious_ips:
        IPAddress:
            - '185.173.41.18'
            # Add other confirmed proxy IPs as valid IPv4 addresses.
    # TODO: confirm the session-reuse field name in your Azure sign-in schema
    # before adding it as a second condition.
    condition: selection_malicious_ips
falsepositives:
    - Unlikely for confirmed attacker infrastructure; validate before blocking.
level: critical
```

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

## Lessons learned

- Passing MFA does not prove a session is trustworthy. A stolen session cookie skips MFA entirely.
- Correlating email authentication failures with sign-in location and later mailbox changes made the attack clear.
- My first draft had wrong MITRE IDs (the tactic ID for Initial Access and the sub-technique for phishing). Check every ID against the ATT&CK site before publishing.

## Skills demonstrated

Log analysis · Threat hunting · Detection engineering · ATT&CK mapping · Incident documentation
