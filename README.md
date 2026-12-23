# Surya Pradipta — Blue Team / SOC Analyst Portfolio

Computer Science student (Universitas Brawijaya) building hands-on blue team skills in network forensics, malware analysis, and SIEM monitoring, with a software development background.

📍 Malang, Indonesia | 📧 femnitality@gmail.com | 🔗 [github.com/femnixx](https://github.com/femnixx)

---

## About

I'm building toward a SOC Analyst / blue team role through daily hands-on investigation practice — network forensics, malware traffic analysis, and incident reconstruction — documented below. My background is in full-stack development, which carries over directly into reading obfuscated code, scripting, and working through technical evidence methodically.

---

## Investigations

Each write-up below is a real incident investigation, worked from raw evidence (pcap, logs) to a documented conclusion, including what I looked for and what I'd do as an analyst in response.

### 🔍 JetBrains TeamCity — Full Attack Chain Reconstruction
**Source:** CyberDefenders | **Category:** Network Forensics / Web Attack

Reconstructed a complete compromise of a TeamCity CI/CD server: identified the attacker's IP through behavioral analysis (not just "external = bad"), recovered the server version from a build-number lookup when no version banner was present, matched it to a known CVE (CVE-2024-27198, TeamCity auth bypass), traced the webshell upload and command execution, and followed the attacker through to a Docker container escape and credential file tampering. Mapped the full kill chain to MITRE ATT&CK (T1190, T1505.003, T1611, T1565.001).

**Key skills demonstrated:** service fingerprinting without a version banner, CVE correlation, TCP stream analysis, MITRE ATT&CK mapping, distinguishing attacker behavior from legitimate admin activity.

[Read the full write-up →](./writeups/teamcity-attack-chain.md)

---

### 🔍 FTP Brute Force to Rootkit
**Source:** TryHackMe (h4cked) | **Category:** Full Incident Reconstruction

Traced a complete intrusion from initial access to persistence: an FTP brute-force attack (Hydra) succeeding on weak credentials, a PHP webshell upload, reverse shell execution, TTY stabilization, privilege escalation to root, and installation of the Reptile Linux rootkit for long-term stealthy access.

**Key skills demonstrated:** distinguishing transport-layer noise (TCP) from application-layer signal, TCP stream analysis for credential discovery, recognizing standard post-exploitation technique patterns (shell stabilization, privesc, persistence).

[Read the full write-up →](./writeups/ftp-brute-force-rootkit.md)

---

### 🔍 Obfuscated PowerShell / Emotet Malware Analysis
**Source:** Blue Team Labs Online | **Category:** Malware Analysis | **Difficulty:** Medium

Deobfuscated a malicious PowerShell script using CyberChef, diagnosing why a standard Base64 decode produced garbled output (PowerShell's `-EncodedCommand` requires UTF-16LE, not UTF-8) and manually reconstructing variable-splitting obfuscation to recover the full C2 domain, dropped payload, and execution method. Identified the malware family (Emotet) via TTP pattern recognition — PowerShell dropper → DLL payload → `rundll32` execution.

**Key skills demonstrated:** PowerShell encoding/obfuscation analysis, CyberChef recipe building, malware family identification via behavioral TTPs rather than explicit labeling.

[Read the full write-up →](./writeups/obfuscated-powershell-emotet.md)

---

### 🔍 Dridex / Ursnif Infection Chain
**Source:** Blue Team Labs Online | **Category:** Network Analysis — Malware Compromise | **Difficulty:** Medium

Investigated a macro-document-delivered infection chain (Ursnif → Dridex), identifying the infected host, the retrieved malware binary, the malicious domain serving follow-up payloads, and Dridex's post-infection C2 IP — while correcting an overly broad containment plan (learned not to block an entire /8 CIDR range on a single confirmed malicious IP).

[Read the full write-up →](./writeups/dridex-ursnif.md)

---

### 🔍 Lumma Stealer Identification
**Source:** CyberDefenders | **Category:** Network Forensics

Identified an infected Windows client and the Lumma Stealer C2 domain that triggered the alert, using traffic-volume analysis to flag the suspect host before confirming via Kerberos (hostname/username) and HTTP object exports (dominant malicious domain in traffic).

[Read the full write-up →](./writeups/lumma-stealer.md)

---

### 🔍 Retailbreach — XSS Session Token Theft
**Source:** CyberDefenders | **Category:** Web Application Attack

Investigated a stored XSS attack against a retail web application: recovered the exact injection payload, the exploited script, the stolen session token, the attacker's reconnaissance tool (gobuster), and the timestamp of first admin exposure to the malicious script.

[Read the full write-up →](./writeups/retailbreach-xss.md)

---

### 🔍 Easy as 123 — Infected Host Identification
**Source:** MalwareTrafficAnalysis.net | **Category:** Network Forensics

Pivoted from a known-malicious external IP backward through the traffic to identify the infected internal host, its MAC address, hostname, and the compromised user account — using Kerberos authentication traffic to recover username and full name.

[Read the full write-up →](./writeups/easy-as-123.md)

---

### 🔍 Kongtuke Rebuke — Infected Host Identification (Behavioral)
**Source:** MalwareTrafficAnalysis.net | **Category:** Network Forensics

A step up from pivoting off a pre-identified bad IP: flagged the infected host by recognizing a **beaconing pattern** (short, repeated communication intervals to an external host) rather than being handed the malicious IP directly, then confirmed identity details via Ethernet II and Kerberos.

[Read the full write-up →](./writeups/kongtuke-rebuke.md)

---

### 🔍 First to Last — Infected Host Identification
**Source:** MalwareTrafficAnalysis.net | **Category:** Network Forensics

Same investigative approach as above, applied in a more structured, repeatable sequence — a sign the identification process (suspect host → MAC → Kerberos identity → deduced full name) is becoming a consistent method rather than something re-derived each time.

[Read the full write-up →](./writeups/first-to-last.md)

---

### 🔍 It's a Trap! — Infected Host in an Active Directory Environment
**Source:** MalwareTrafficAnalysis.net | **Category:** Network Forensics

Narrowed two IP candidates by behavior rather than address alone (confirmed the domain controller by its role, not its low IP number), traced the infected host's DHCP handshake to anchor its identity at the moment it joined the network, and pulled the hostname, MAC, and username via Ethernet II and Kerberos traffic to the DC.

[Read the full write-up →](./writeups/its-a-trap.md)

---

### 🔍 Shiba Insider — Steganography & Credential Recovery
**Source:** Blue Team Labs Online | **Category:** Digital Forensics

Recovered Base64-encoded credentials from a pcap, then used ExifTool and Steghide to extract a hidden payload from an image file. Noted honestly: I knew steganography was involved but needed pointers on which tools to reach for — the actual extraction and reasoning from there was my own.

[Read the full write-up →](./writeups/shiba-insider.md)

---

### 🔍 AWS CloudTrail Analysis — Cloud Compromise
**Source:** CyberDefenders | **Category:** Cloud Forensics / Log Auditing

Investigated an AWS credential compromise using Splunk against CloudTrail logs — my first time with SPL, so I reasoned through what event type should correspond to each stage of the attack (initial login, data access, public exposure attempt, persistence via a rogue admin account) and asked for correct query syntax as I went.

[Read the full write-up →](./writeups/aws-cloudtrail.md)

---

### 🚧 Lockdown Lab (in progress)
**Source:** CyberDefenders | **Category:** Network Forensics / Web Attack

Currently working through this one. Solved so far: identified the reconnaissance source IP (flooding an IIS host with rapid-fire probes) and the enumeration tool in use (nmap, identified via HTTP request headers). Remaining questions — SMB Tree Connect UNC paths, the uploaded malicious file, and the reverse shell's listening port — are still open.

---

### 🔍 EvilProxy AiTM: Microsoft 365 Session-Cookie Replay
**Source:** SOCSimulator | **Category:** Cloud Identity / Phishing | **Difficulty:** Medium/Intermediate

Traced a job-themed phishing link that abused an open redirect to an EvilProxy adversary-in-the-middle page proxying the real Microsoft 365 sign-in. The attacker reused the post-MFA session cookie, created an inbox rule to hide invoice emails, and set up exfiltration.

**Key skills demonstrated:** log analysis, threat hunting, detection engineering, ATT&CK mapping, incident documentation.

[Read the full write-up →](./writeups/socsim-evilproxy-aitm-m365.md)

---

### 🔍 Illicit OAuth Consent Campaign: Entra ID Impersonation
**Source:** SOCSimulator | **Category:** Cloud Identity / OAuth | **Difficulty:** Medium

Investigated a mass illicit OAuth consent campaign targeting a maritime logistics tenant. The operators registered multitenant Entra apps impersonating trusted SaaS brands, proxied sign-ins through an AiTM relay, read mailboxes over Microsoft Graph, and registered a new MFA method to persist after a password reset.

**Key skills demonstrated:** cloud identity triage, OAuth consent analysis, threat hunting, ATT&CK mapping, incident documentation.

[Read the full write-up →](./writeups/socsim-illicit-oauth-consent-campaign.md)

---

### 🔍 Path Traversal to NTDS: Check Point VPN to Active Directory Theft
**Source:** SOCSimulator | **Category:** Network Intrusion / VPN Attack | **Difficulty:** Medium

Reconstructed exploitation of CVE-2024-24919, an unauthenticated path traversal on a Check Point VPN gateway. The attacker read /etc/shadow and a VPN/LDAP config to recover a service-account credential, logged in over the VPN, and extracted the Active Directory database (ntds.dit) from a volume shadow copy using living-off-the-land tools.

**Key skills demonstrated:** log analysis, threat hunting, ATT&CK mapping, detection engineering, incident documentation.

[Read the full write-up →](./writeups/socsim-path-traversal-ntds-checkpoint-vpn.md)

---

## Guided Lab Sessions

These are real investigations on real lab evidence, using each platform's own tools and hints — but on topics I had little or no prior exposure to, so I leaned much more heavily on real-time explanation than in the investigations above. Labeling this honestly since the process looked different, even though the underlying lab work is genuine.

### 🔐 Credentials Poisoning — CyberDefenders
**Category:** Network Forensics / Active Directory Attack

Investigated an LLMNR poisoning and NTLM relay attack — my first exposure to this class of legacy-protocol attack. Traced a mistyped network path to a broadcast fallback, a rogue internal machine spoofing the response to steal a user's credentials, and the subsequent lateral movement to a second machine via SMB. Got the two-phase structure of the attack wrong on my first attempt (confusing the fake identity used to steal credentials with the real machine later accessed using them) before working out the distinction.

[Read the write-up →](./writeups/credentials-poisoning.md) · [Read the lessons-learned notes →](./writeups/credentials-poisoning-lessons-learned.md)

---

## Skills

**Analysis tools:** Wireshark (display filters, Follow TCP Stream, Statistics/Endpoints, Export HTTP Objects), CyberChef (encoding/decoding, obfuscation recovery)

**Concepts:** Network forensics, IOC extraction and pivoting, PowerShell deobfuscation, MITRE ATT&CK mapping, CVE correlation, CIDR notation and network fundamentals, Kerberos/SMB/HTTP protocol analysis, incident containment planning

**Platforms practiced on:** CyberDefenders, Blue Team Labs Online, MalwareTrafficAnalysis.net, TryHackMe, SOCSimulator

**Programming/scripting:** Python, JavaScript, PHP — used for reading and reasoning about obfuscated/malicious code

---

## Homelab & Detection Rules

### Sigma rules

Both rules are written in Sigma format and live under `writeups/sigma/`. They target Windows Sysmon event logs (Event ID 1 for process creation, Event ID 13 for registry value set) and convert cleanly through `sigmac` to Wazuh-native XML rules.

| Rule | File | MITRE | Level |
|------|------|-------|-------|
| Malicious Hidden PowerShell Instance Creation | `writeups/sigma/powershell-encoded-from-script-host.yml` | T1027.010 / T1059.001 | high |
| Registry Run Key Persistence | `writeups/sigma/registry-run-key-persistence.yml` | T1547.001 | medium |

#### 1. Malicious Hidden PowerShell Instance Creation

```yaml
title: Malicious Hidden PowerShell Instance Creation
id: 7b3f9a1c-4d2e-4f8a-9c5b-1e6d8a2f3c4b
status: test
description: Detects an encoded powershell instance spawned from a parent script host — common living-off-the-land attack chain for obfuscated payload delivery.
author: femnixx
date: 2026/12/17
references:
    - https://attack.mitre.org/techniques/T1027/010/
    - https://attack.mitre.org/techniques/T1059/001/
tags:
    - attack.T1027.010
    - attack.T1059.001
    - attack.execution
    - attack.defense_evasion
logsource:
    product: windows
    service: sysmon
    definition: 'Event ID 1 (process creation)'
detection:
    selection:
        ParentImage|endswith:
            - '\wscript.exe'
            - '\cscript.exe'
            - '\cmd.exe'
            - '\winword.exe'
            - '\excel.exe'
            - '\powerpnt.exe'
        CommandLine|contains:
            - '-EncodedCommand'
        Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
    condition: selection
falsepositives:
    - Legitimate admin automation using encoded PowerShell via script hosts or Office macros
level: high
```

**Why this rule:** Wscript/cscript spawning encoded PowerShell is a classic script-based attack chain used to deliver and execute obfuscated payloads while evading signature-based detection. The rule correlates three signals — script host parent, encoded PowerShell flag, and PowerShell image — to reduce false positives while catching the technique.

#### 2. Registry Run Key Persistence

```yaml
title: Registry Run Key Persistence
id: b64d4161-009f-4009-ab74-cd4471503f0e
status: test
description: Detects registry persistence through setting a value in the Run key.
author: femnixx
date: 2026/12/17
references:
    - https://attack.mitre.org/techniques/T1547/001/
tags:
    - attack.execution
    - attack.T1547.001
logsource:
    product: windows
    service: sysmon
    definition: 'Event ID 13 (registry value set)'
detection:
    selection:
        Image|endswith: '\System32\reg.exe'
        TargetObject|contains: '\CurrentVersion\Run'
    filter_msi:
        ParentImage|endswith: '\msiexec.exe'
    condition: selection and not filter_msi
falsepositives:
    - Legitimate admin or software installer adding a registry key under Run
level: medium
```

**Why this rule:** Modifying the `Run` registry key under `CurrentVersion` is a well-known persistence mechanism (MITRE T1547.001). The rule triggers when `reg.exe` writes to the Run key, but excludes installations launched via `msiexec.exe` to reduce noise from legitimate software installers.

---

### Wazuh native rules

> **Wazuh 4.x (Legacy XML):** 4.x doesn't evaluate Sigma natively — convert via `sigmac -t wazuh` or deploy the equivalent native XML rules below under `writeups/wazuh/` into `/var/ossec/etc/rules/local/` on the manager and restart it.

> **Wazuh 5.0 (Current):** 5.0 evaluates Sigma YAML natively against the Wazuh Common Schema (WCS) and orchestrates containment through Active Response Monitors (Monitor → Trigger → Action) — no `sigmac`/XML conversion or manager restart required. See the **SOAR & Automated Containment Lab** below for the 5.0-native pipeline.

| Rule | File | MITRE | Level |
|------|------|-------|-------|
| Malicious Hidden PowerShell Instance Creation | `writeups/wazuh/wazuh-rule-0001-powershell-encoded.xml` | T1027.010 / T1059.001 | 10 |
| Registry Run Key Persistence | `writeups/wazuh/wazuh-rule-0002-registry-run-key.xml` | T1547.001 | 7 |

**Deployment notes:**
- These rules expect Windows events forwarded to Wazuh via the Wazuh agent (Sysmon channel or Security channel).
- Rule IDs `100001` and `100002` are in the custom local range — change if they conflict with your existing local rules.
- Sysmon must be installed and configured on the Windows endpoints for Event IDs 1 and 13 to fire.
- Test in `status: test` mode first, then promote to production once false positives are tuned in your environment.

---

### SOAR & Automated Containment Lab

- **Simulation:** Recreates MITRE ATT&CK T1105 (Ingress Tool Transfer) by abusing `certutil.exe -urlcache -split -f` from `cmd.exe` to pull a staged payload from a mock C2.
- **Detection:** A custom, rename-resistant Sigma rule requires both the `certutil.exe` path and the PE `process.pe.original_file_name` ("CertUtil.exe"), scoped to suspicious parents and filtered against legitimate service contexts.
- **Containment:** High-severity findings drive a Wazuh 5.0 Active Response chain (Monitor → Trigger → Action) that force-terminates the malicious process and deletes the staged payload on the endpoint.

[Read the full lab →](./wazuh-sysmon-soar-lab/)

---

## Background

Alongside this security practice, I have professional and independent software development experience (full-stack web and mobile development — see [resume](./resume.pdf) for details), which directly supports reading technical evidence, working with APIs and system logs, and scripting for analysis tasks.

---

## Notes

Every investigation above was worked independently from evidence to conclusion. Where I needed outside help (a walkthrough, an AI assistant to explain unfamiliar terminology) on a specific sub-question, it's noted transparently in the individual write-up rather than glossed over — I think that's more useful to a reader than pretending everything was solved cold.
