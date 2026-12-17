# Path traversal to NTDS: Check Point VPN gateway to Active Directory database theft

*Scenario from SOCSimulator (CTF). Analysis by Surya Pradipta.*

**Difficulty:** Medium
**Event date (UTC):** 2024-06-11
**Tools:** Built-in SIEM

---

## Summary

An internet-facing Check Point Quantum security gateway was exploited through CVE-2024-24919, an unauthenticated path traversal that reads arbitrary files. The attacker read the local password-hash file and a VPN/LDAP configuration file, recovered the gateway's Active Directory bind credential, and logged in over the VPN as that service account. From there, the attacker copied the Active Directory database (ntds.dit) from a volume shadow copy on the domain controller. No malware ran on the gateway.

## Scenario

Aldermere Logistics Group, a freight and logistics firm, terminates its remote-access VPN on a Check Point Quantum security gateway that sits in the DMZ and authenticates staff against Active Directory (aldermere.local). On the day in question the SOC saw a scatter of low-priority events that nobody tied together: unfamiliar requests to the public VPN portal in the morning, a successful VPN login by an account that no human owns in the evening, and, late at night, directory-tooling activity on the domain controller. By the time anyone looked closely, a copy of the Active Directory database had been staged for theft.

## Investigation

### 1. Initial triage

I searched the SIEM for unauthorized VPN logons, starting at low severity. Low severity returned nothing. Medium severity returned two events: 186.215.107.189 enumerated the VPN portal at 09:14:33, then probed client endpoints. This looked like reconnaissance for exposed endpoints and vulnerabilities.

### 2. Analysis

At critical severity, I found a path traversal request that returned 200 OK. It came from a different IP, 103.243.24.124, which suggests the attacker rotated IPs while gathering information about the platform before attempting access.

![SIEM alert for the path traversal request](./images/pathtraversal-traversal-alert.png)

![Server response containing /etc/shadow](./images/pathtraversal-shadow-read.png)

The same IP then read /etc/shadow, a local password-hash file, at 11:31:16. About 13 minutes later, at 11:44:52, it read the VPN/LDAP configuration file (vpn_ldap.conf), which most likely held the service account's password in plaintext or encrypted form.

![VPN/LDAP configuration file read](./images/pathtraversal-vpn-ldap-read.png)

At 18:02:27, the attacker logged in through the Mobile Access portal as svc-vpnldap, a service account rather than a person, from a different IP, 125.20.210.182. The session received VPN pool address 10.186.20.50. At 19:38:09, the account logged on to the domain controller over the network (logon type 3).

Between 20:54 and 21:09, the attacker created a volume shadow copy of the C drive on the domain controller, used a built-in Windows tool to export a copy of the database, and placed the extracted ntds.dit file in a temp folder. Using built-in tools this way is living off the land, so no malware was needed.

![Volume shadow copy creation event](./images/pathtraversal-shadow-copy.png)

### 3. Findings

- **09:14:33 UTC:** Portal banner and Mobile Access endpoints enumerated from 186.215.107.189.
- **09:39:02:** Client endpoints probed from the same IP.
- **11:26:48:** Path traversal from 103.243.24.124 in the request body, reading /etc/shadow (CVE-2024-24919).
- **11:31:16:** Gateway returned the contents of /etc/shadow.
- **11:44:52:** vpn_ldap.conf read from the same IP.
- **18:02:27:** svc-vpnldap logged in from 125.20.210.182, assigned 10.186.20.50.
- **19:38:09:** svc-vpnldap logged on to the domain controller (logon type 3).
- **20:54:31:** Volume shadow copy process created on ald-dc-01.
- **21:02:17:** Database export run with ntdsutil.
- **21:09:44:** ntds.dit extracted to a temp folder.

## Timeline

| Time (UTC) | Event | Tactic |
| --- | --- | --- |
| 09:14 | Portal enumerated | Reconnaissance |
| 09:39 | Client endpoints probed | Reconnaissance |
| 11:26 | Path traversal exploits gateway | Initial Access |
| 11:31 | /etc/shadow read | Credential Access |
| 11:44 | VPN/LDAP config read | Credential Access |
| 18:02 | svc-vpnldap logs in over VPN | Initial Access |
| 19:38 | Logon to domain controller | Lateral Movement |
| 20:54 | Shadow copy created | Credential Access |
| 21:02 | ntdsutil export | Defense Evasion (living off the land) |
| 21:09 | ntds.dit extracted | Collection |

## MITRE ATT&CK

| Tactic | Technique | ID |
| --- | --- | --- |
| Reconnaissance | Active Scanning | T1595 |
| Initial Access | Exploit Public-Facing Application | T1190 |
| Initial Access / Defense Evasion | Valid Accounts | T1078 |
| Credential Access | OS Credential Dumping: /etc/passwd and /etc/shadow | T1003.008 |
| Credential Access | OS Credential Dumping: NTDS | T1003.003 |
| Collection | Data from Local System | T1005 |

## Response and recommendations

**Containment and remediation**

- Revoke all sessions for svc-vpnldap, rotate its password, and block interactive logon for the account.
- Terminate active VPN sessions from 125.20.210.182 and the assigned address 10.186.20.50.
- Quarantine and securely delete the extracted ntds.dit copy after preserving it as evidence.
- Treat every credential on the gateway and in the VPN configuration as compromised, and rotate them.
- Patch CVE-2024-24919 and check the gateway for webshells or added accounts.

**Prevention**

- Patch the gateway and reduce its exposure. Remove software banners and version details from responses.
- Return a generic error for unauthenticated requests, so attackers cannot confirm which endpoints exist.
- Canonicalize and validate file paths before use, and reject traversal sequences.
- Restrict who can run backup and shadow-copy tools on domain controllers.
- Encrypt backups and protect volume shadow copies with access controls.
- Alert on VPN logons by service accounts, which should not log in interactively.

**Analyst takeaway**
- A single exposed file read can expose a service account, and that account can become a path into the domain.
- Living-off-the-land tools such as ntdsutil leave little malware to detect — detection has to rely on process and account behavior.
- Check the CVE and exact log field before writing a rule; my draft missed that the traversal sat in the request body, not the URL.

## Detection rule

```yaml
title: Path Traversal Detection and Auto-Remediation
id: 5b8823f6-4977-4b78-bd88-51829e1db5c0
status: experimental
description: |
  Detects directory traversal exploitation attempts targeting the Check Point public VPN portal web services (CVE-2024-24919).
  Triggers high-priority detection for automated response actions like IP blocking.
author: SP
date: 2026/11/04
references:
    - https://socsimulator.com
logsource:
    product: checkpoint
    service: webserver
detection:
    selection_attack_pattern:
        url|contains: '..'
    password_exfiltration_pattern:
        url|contains:
            - 'etc/shadow'
            - 'vpn_ldap.conf'
    authorized_ips:
        src_ip:
            - '192.168.1.10'
            - '10.25.0.4'
    condition: selection_attack_pattern and password_exfiltration_pattern and not authorized_ips
falsepositives:
    - Automated penetration testing or vulnerability scanning by authorized administrator assets.
level: critical
```

## Lessons learned

- Version banners and error responses help attackers map a target before they exploit it.
- A single exposed file read can expose a service account, and that account can become a path into the domain.
- Living-off-the-land tools such as ntdsutil leave little malware to detect, so detection has to rely on process and account behavior.
- Check the CVE and the exact log field before writing a rule. My draft missed that the traversal sat in the request body.

## Skills demonstrated

Log analysis · Threat hunting · ATT&CK mapping · Detection engineering · Incident documentation
