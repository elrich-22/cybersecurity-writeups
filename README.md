# Cybersecurity Lab Writeups

Hands-on cybersecurity lab exercises in a **purple-team** style: each attack is executed against intentionally vulnerable machines, then analyzed from the defender's side.

Each writeup documents an attack executed in a controlled, isolated home lab: the technique, the captured traffic analyzed with Wireshark, the indicators it leaves behind, the mapping to MITRE ATT&CK, and detection logic derived from the evidence.

> All work in this repository is performed in a personal lab environment — either an isolated VM lab with intentionally vulnerable machines, or against the analyst's own authorized home network and hardware. No production systems, external networks, or third parties are involved.

---

## Writeups

| Writeup | Focus | Key skills demonstrated |
|---|---|---|
| [Mutillidae II — SQL Injection and Reflected XSS, Automated with sqlmap](./mutillidae-user-lookup-injection-writeup.md) | Two injection classes found on the same parameter: manual error-based and boolean-based SQL injection, then automated exploitation with sqlmap (privilege/user discovery, schema enumeration, full table dump), plus a reflected XSS via an unclosed HTML span | Web application injection testing, Burp Suite (Proxy/Decoder), automated SQLi tooling (sqlmap), privilege-context analysis, MITRE ATT&CK mapping, detection logic |
| [WPA2 Handshake Capture, Cracking — Deauth DoS](./wifi-wpa2-deauth-handshake-cracking-writeup.md) | Forcing a WPA2 4-way handshake via deauth spoofing, offline PSK cracking with rockyou, and a standalone deauth-flood DoS; includes the real diagnostic story of a first capture that lacked a complete handshake | 802.11 protocol-level attack reasoning, capture-timing diagnosis, offline password attack methodology, MITRE ATT&CK mapping, detection logic |
| [Windows RDP BlueKeep — CVE-2019-0708](./bluekeep-cve-2019-0708-writeup.md) | Kernel use-after-free RCE via RDP; reproducible-crash diagnosis, GROOMBASE/GROOMSIZE tuning via live kernel debugging, and packet-level root-causing of a silent TCP backpressure failure | Kernel crash-dump analysis (WinDbg), exploit parameter tuning under negative results, packet-level diagnosis of exploitation failure, MITRE ATT&CK mapping, detection logic |
| [ProFTPD mod_copy — CVE-2015-3306](./proftpd-modcopy-cve-2015-3306-writeup.md) | Unauthenticated FTP file copy chained into web-shell RCE; two-service trace and orphaned reverse-shell lineage | Packet analysis across FTP and HTTP, cross-service correlation, host artifact hunting, MITRE ATT&CK mapping, detection logic |
| [UnrealIRCd Backdoor — CVE-2010-2075](./unrealircd-cve-2010-2075-writeup.md) | RCE via IRC service backdoor; timing behavior of the exploit and why it matters for detection | Controlled single-variable testing, traffic and timing analysis, process-lineage evidence, detection logic, MITRE ATT&CK mapping |
| [Nessus Host Discovery — Recon Footprint](./nessus-host-discovery-recon-writeup.md) | Active reconnaissance: ARP sweep, port probing, SNMP and banner disclosure | Traffic analysis, scanner fingerprinting, IOC extraction, MITRE ATT&CK mapping, detection logic design |

> **Note on evidence.** Captures and tool output used in each writeup are included in this repository. Detection logic inside a writeup is marked there as verified against a capture or as untested. No IDS, SIEM or firewall rules exist in this lab, so rules are proposed, not deployed.

---

## Lab environment

| Component | Detail |
|---|---|
| Hypervisor | VMware Workstation Pro |
| Attacker | Kali Linux |
| Targets | Metasploitable2 / Metasploitable3 |
| Tooling | Nmap, Nessus, Metasploit Framework, Wireshark |
| Focus area | Offensive exercises with defender-side analysis — IOCs, detection logic, incident analysis |

---

## About

I'm transitioning into cybersecurity with a focus on **SOC Level 1 / Blue Team** roles, complemented by hands-on offensive lab work. My background includes bilingual (English/Spanish) technical customer support for U.S. clients, which I'm applying to security operations: incident triage, communication, and structured analysis.

This repository is where I document my hands-on lab work: executing attacks in a controlled lab and analyzing them from the defender's side to build detection and response skills.

**LinkedIn:** [linkedin.com/in/gerber-estrada](https://linkedin.com/in/gerber-estrada)
