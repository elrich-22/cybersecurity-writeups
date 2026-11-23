# Cybersecurity Lab Writeups

Hands-on cybersecurity lab exercises with a focus on **detection and response (SOC L1 / Blue Team)**.

Each writeup documents an attack executed in a controlled, isolated home lab, then analyzes it from a **defender's perspective** — reconstructing the attack chain, extracting indicators of compromise, mapping to MITRE ATT&CK, analyzing the captured traffic with Wireshark, and proposing detection logic (rules written in Suricata and Sigma syntax, never deployed or run in this lab).

> All work in this repository is performed in a personal, network-isolated lab using intentionally vulnerable machines. No production systems, external networks, or third parties are involved.

---

## Writeups

| Writeup | Focus | Key skills demonstrated |
|---|---|---|
| [UnrealIRCd Backdoor — CVE-2010-2075](./unrealircd-cve-2010-2075-writeup.md) | RCE via IRC service backdoor; timing behavior of the exploit and why it matters for detection | Controlled single-variable testing, traffic and timing analysis, process-lineage evidence, detection logic, MITRE ATT&CK mapping |
| [Nessus Host Discovery — Recon Footprint](./nessus-host-discovery-recon-writeup.md) | Active reconnaissance: ARP sweep, port probing, SNMP and banner disclosure | Traffic analysis, scanner fingerprinting, IOC extraction, MITRE ATT&CK mapping, detection logic design |

> **Status of detection content.** No IDS or SIEM is deployed in this lab, and the targets have no firewall or detection rules. Wireshark filters are verified against the captures in this repository. Rules in Suricata and Sigma syntax are **written but never run**, because no such tooling exists in this lab, unless a writeup states otherwise.

---

## Lab environment

| Component | Detail |
|---|---|
| Hypervisor | VMware Workstation Pro |
| Attacker | Kali Linux |
| Targets | Metasploitable2 / Metasploitable3 |
| Analysis tooling | Wireshark, Nmap, Nessus, Metasploit Framework |
| Detection tooling | None deployed — manual analysis with Wireshark |
| Focus area | Blue Team / SOC Level 1 — detection, IOCs, incident analysis |

---

## About

I'm transitioning into cybersecurity with a focus on **SOC Level 1 / Blue Team** roles. My background includes bilingual (English/Spanish) technical customer support for U.S. clients, which I'm applying to security operations: incident triage, communication, and structured analysis.

This repository is where I document my hands-on lab work as I build detection and response skills.

**LinkedIn:** [linkedin.com/in/gerber-estrada](https://linkedin.com/in/gerber-estrada)
