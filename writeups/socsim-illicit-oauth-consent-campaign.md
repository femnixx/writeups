# Illicit OAuth consent campaign: Entra ID impersonation and durable persistence

*Scenario from SOCSimulator (CTF). Analysis by Surya Pradipta.*

**Difficulty:** Medium
**Event date (UTC):** 2026-05-12
**Tools:** Built-in threat intel and cloud monitoring

---

## Summary

A mass illicit OAuth consent campaign targeted a maritime logistics tenant. The operators registered multitenant Entra apps that impersonated trusted SaaS brands (iLSMART, Adobe, DocuSign, OneDrive-2025) and sent brand-themed consent lures from compromised supplier accounts. Victims who clicked were routed through an adversary-in-the-middle relay that proxied the real Entra sign-in. The attacker received user-level consent for the impersonation apps, read mailboxes over Microsoft Graph, and registered a new MFA method to keep access after a password reset.

No malware ran. The intrusion happened entirely in the identity and mailbox layer.

## Scenario

Nordkliff Maritime Logistics runs its mail and identity on Microsoft 365. Over one working day, the SOC collected low-priority signals that nobody connected: a chartering analyst who clicked through a permissions prompt for an "RFQ," a sign-in from abroad, and later a procurement officer whose account gained a new authenticator.

## Investigation

### 1. Initial triage

I filtered alerts from low to critical. Apart from informational events, I found two failed sign-ins that pointed to one location in Madrid. After one victim entered credentials on the fake page, Microsoft held the sign-in as incomplete and waited for MFA. Shortly after, an alert fired for a consent grant that allowed offline access and email access. A second victim later showed a new MFA method, which gave durable access even after a password reset.

### 2. Analysis

The first sign-in attempts came from outside the established egress range, from an unmanaged device, without satisfying MFA. The sign-in attempts were most likely automated, using the credentials the victim had just typed into the fake page. MFA blocked them. [confirm: the logs show the failed attempts, not the phishing click itself]
![Failed sign-in attempts from an unmanaged device](./images/oauth-failed-signin.png)

The victim then completed the sign-in through the relay and approved the consent prompt. The grant gave the impersonation app read access to email, including offline access. The attacker used that access to read mail, which likely included internal and corporate documents.

![Consent grant with offline mail access](./images/oauth-consent-grant.png)

About four hours after the first compromise, a second employee was targeted with the same method and consented to a second app. After that consent, the attacker registered a new MFA method on the account. Both the attacker and the victim then had access to the account's codes, so the attacker kept access even after a password reset.

![New MFA method registration on the second account](./images/oauth-mfa-registration.png)

### 3. Findings

- **2026-05-12 09:18:07–09:18:21 UTC:** Two sign-in attempts blocked after the first victim entered credentials on the fake page. The victim was Ingvild Brattheim, and the sign-in IP was 82.152.132.24, geolocated to Spain. [confirm whether this IP belongs to the attacker or the victim]
- **09:23:12:** The iLSMART impersonation app was granted offline email access.
- **09:41:28:** The app read mailboxes through Microsoft Graph and enumerated chartering and freight-invoice threads.
- **13:46:31:** Second compromise: Rasmus Kvalheim, from the same IP, consented to several permissions.
- **14:02:18:** New MFA method registered using the stolen session.

## Timeline

| Time (UTC) | Event | Tactic |
| --- | --- | --- |
| 09:18 | Credentials entered on the fake page; sign-ins blocked pending MFA | Initial Access |
| 09:23:10 | Consent grant for the impersonation app | Persistence |
| 09:41:28 | Mailboxes read through Microsoft Graph | Exfiltration |
| 13:46:31 | Second victim consents | Initial Access |
| 14:02:18 | Attacker registers a new MFA method | Persistence |

## MITRE ATT&CK

| Tactic | Technique | ID |
| --- | --- | --- |
| Initial Access | Phishing: Spearphishing Link | T1566.002 |
| Credential Access | Adversary-in-the-Middle | T1557 |
| Persistence | Steal Application Access Token (OAuth consent) | T1528 |
| Persistence | Account Manipulation: Device Registration | T1098.005 |
| Exfiltration | Exfiltration Over Web Service | T1567 |

## Response and recommendations

**Containment and remediation**

- Reset passwords for both affected accounts.
- Revoke active sessions and tokens for both users.
- Review and remove the unauthorized OAuth grants and the impersonation apps.
- Remove the MFA methods the attacker added, and confirm each one with the user.
- Search for other users who consented to the same apps.

**Prevention**

- Admin consent workflow for apps that request mail permissions.
- Restrict user consent to verified publishers.
- Phishing-resistant MFA and authentication-method registration only from trusted locations.

**Analyst takeaway**
- Consent prompts are a credential-free way in — the attacker needed a user's approval, not a password.
- Persistence through a new MFA method can outlast a password reset; check authentication methods during every account containment.
- T1539 is session-cookie theft; AiTM is T1557 — verify technique IDs before publishing.

## Detection rule [TODO: add your KQL or Sigma rule for new OAuth consent grants to mail scopes, and for new MFA registrations shortly after an unusual sign-in]

## Lessons learned

- Consent prompts are a credential-free way in. The attacker needed a user's approval, not a password.
- Persistence through a new MFA method can outlast a password reset. Check authentication methods during every account containment.
- My first draft had the wrong technique ID for the AiTM step (T1539 is session-cookie theft; AiTM is T1557).

## Skills demonstrated

Cloud identity triage · OAuth consent analysis · Threat hunting · ATT&CK mapping · Incident documentation
