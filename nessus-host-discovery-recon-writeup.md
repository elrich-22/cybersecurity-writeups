# Recon Writeup — Nessus Host Discovery Scan: Network Footprint Analysis and Detection

**Analyst:** Gerber Estrada
**Role:** SOC Level 1 / Blue Team (practice lab)
**Exercise date:** November 22, 2026
**Classification:** Lab exercise — isolated, controlled environment
**Vector:** Active reconnaissance — host and service discovery (no exploitation)

---

> **Scope disclaimer.** All work documented here was performed inside a personal, network-isolated lab (VMware Workstation) using intentionally vulnerable machines (Metasploitable3). No production system, external network, or third party was involved. The purpose of this exercise is strictly educational: to understand the attack chain in order to build **detection and response** capabilities.

---

## 1. Executive summary

A **Nessus host-discovery scan** was run from a Kali Linux machine against the `192.168.6.0/24` lab segment while the traffic was captured with Wireshark. The goal was twofold: to document the first phase of an attack chain (reconnaissance), and to study what that phase looks like **from the defender's side of the wire**.

Nessus itself reported **no vulnerabilities**: every host shows 0 Critical / High / Medium / Low findings and only two informational plugins (`19506` Nessus Scan Information, `10180` Ping the remote host). This is the expected result of a discovery-only policy, and it is the least interesting part of the exercise.

The most significant finding from a defensive standpoint is the gap between the **scanner's report and the network capture**. The Nessus report is identical for all five hosts and carries no service data. The packet capture, however, shows that the scan exposed an **operating-system build** (via SNMP with the default community string), **service versions** (ProFTPD 1.3.5, Apache 2.4.7, IIS 7.5, CUPS 1.7) and the **open-port map** of both targets, all without a single vulnerability check. A discovery scan is therefore not harmless: it hands an attacker the inputs for the next phase (CVE lookup against known versions).

The lab conditions amplify this disclosure. Neither target has firewall or detection rules configured and no IDS or SIEM was running, so every probe was answered and nothing generated an alert. The results describe a **best case for the attacker**, not what a hardened network would reveal.

Outcome: two live targets profiled (`192.168.6.140` Windows, `192.168.6.141` Ubuntu), two infrastructure hosts identified, and a set of scanner-specific indicators and detection rules derived from the capture.

---

## 2. Lab environment

| Component | Detail |
|---|---|
| Hypervisor | VMware Workstation Pro |
| Scanner / analyst machine | Kali Linux — `192.168.6.142` (MAC `00:0c:29:ac:e7:e2`) |
| Target 1 | Metasploitable3 (Windows) — `192.168.6.140` |
| Target 2 | Metasploitable3 (Ubuntu) — `192.168.6.141` |
| Infrastructure hosts | `192.168.6.1` and `192.168.6.254` (VMware virtual network devices, OUI `00:50:56`) — in the scan range, not targets |
| Network segment | `192.168.6.0/24` (VMware virtual network, isolated) |
| Scanner | Tenable Nessus Essentials, policy `reconocimiento` (host discovery) |
| Analyst tooling | Nessus, Wireshark (Metasploit Framework is part of the lab but was not used in this phase) |
| Defensive controls | None. No firewall or detection rules on either target, and no IDS/IPS or SIEM in the lab; detection in this exercise is manual, with Wireshark |
| Evidence files | `Reconocimiento.pcapng` (3,533 packets, 177 s), `reconocimiento.html` (Nessus report export) |

> **Note on addressing.** The Ubuntu target now answers on `.141`; in the UnrealIRCd writeup it was `.137`. DHCP assignments change between sessions, so IPs in different writeups should not be assumed to refer to the same VM without checking the MAC address.

> **Note on clocks.** The Kali VM clock is UTC−5 (Nessus labels it `EST`), while the host PC is UTC−6. All times below use the **Kali/Nessus clock**. Capture timestamps stored in the `.pcapng` are in UTC (add −5 h to obtain Kali time). Mixing clocks is the most common way to mis-correlate a capture with a scanner report.

---

## 3. Technique description

Host discovery is the first step of network reconnaissance: it answers *"what is alive, and what is it listening on?"* without attempting to exploit anything. The Nessus discovery policy combines several probe types in a single run:

| Probe type | Purpose | Layer |
|---|---|---|
| ARP sweep | Find live hosts on the local segment | L2 |
| TCP SYN probes to a fixed port list | Find open services | L4 |
| UDP probes (SNMP, ICS protocols) | Find UDP services | L4 |
| Banner / protocol interrogation | Identify service and version | L7 |

| Attribute | Value |
|---|---|
| Scan duration | ~3 minutes (19:58:59 – 20:01:57, Kali clock) |
| Traffic volume | 3,533 packets in the capture; 1,829 (52%) sent by the scanner |
| Authentication used | None observed in the discovery traffic analyzed |
| Impact | Information disclosure (OS, service versions, open ports) |

---

## 4. Scan timeline

| Time (Kali clock) | Scanner action | Defensive observable |
|---|---|---|
| 19:59:04 | ARP sweep of `192.168.6.0/24` begins | Burst of ARP *who-has* requests from one host, ~4 per address |
| 19:59:10 | TCP SYN probes start against `.141`, then `.254`, `.140` | Same 35-port list sent to every live host |
| 19:59:10 – 19:59:17 | `GET /` on port 80 of both targets | HTTP requests with a legacy `MSIE 8.0` User-Agent |
| 19:59:14 | SMB / NetBIOS exchange with both targets (445/139), first with `.141` | Protocol negotiation traffic on the file-sharing ports |
| 19:59:14 / 19:59:17 | SNMP `public` probes to `.141` (no answer) and `.140` (answered) | UDP/161 with default community; ICMP port-unreachable from `.141` |
| 19:59:22 / 19:59:26 | FTP connection to `.140` and `.141` | FTP banners returned to the scanner |
| 20:00:06 / 20:00:17 | Port probing of `.141` / `.140` completes | RST bursts from both targets end |
| 20:01:04 | DNS lookups from Kali (Firefox captive-portal checks) | Background noise, unrelated to the scan (see 5.6) |
| 20:01:44 / 20:01:52 | Probes to `.254` / `.1` time out | Probes with no reply (silent drop) |
| 20:01:57 | Capture ends; Nessus report timestamped 20:01:53 | — |

---

## 5. Technical analysis

### 5.1 Layer-2 sweep (ARP)

The scanner sent **1,035 ARP requests** covering all 254 addresses of the `/24` (249 of them exactly four times each), plus a handful to link-local `169.254.x.x` addresses. Only five hosts answered:

| IP | MAC | Role |
|---|---|---|
| `192.168.6.1` | `00:50:56:c0:00:01` | VMware virtual adapter of the host PC |
| `192.168.6.140` | `00:0c:29:ff:19:87` | Target — Windows |
| `192.168.6.141` | `00:0c:29:62:b2:f5` | Target — Ubuntu |
| `192.168.6.142` | `00:0c:29:ac:e7:e2` | Scanner (Kali) |
| `192.168.6.254` | `00:50:56:fa:63:23` | VMware virtual network service |

This five-host result matches the five hosts listed in the Nessus report.

### 5.2 TCP port probing

The same fixed list of **35 ports** was probed against each of the four non-scanner hosts (140 host/port pairs):

```
21, 23, 79, 80, 81, 102, 111, 135, 139, 280, 389, 443, 445, 502, 631, 636, 789,
2002, 2148, 2810, 3268, 3269, 7627, 8009, 8045, 9000, 9100, 9200, 9600, 10000,
10001, 12397, 20000, 20222, 44818
```

Note that the list includes ports of **industrial-control protocols** (`102` S7comm, `502` Modbus, `20000` DNP3, `44818` EtherNet/IP, `9600` OMRON FINS). A scan on an IT network that touches these ports is itself a distinctive signature.

Responses observed:

| Host | Open (SYN/ACK) | Ports that answered RST | Behavior |
|---|---|---|---|
| `192.168.6.140` | 21, 80, 135, 139, 445, 8009, 9200 | 29 | 132 RST packets; probing finished at 20:00:17 |
| `192.168.6.141` | 21, 80, 111, 139, 445, 631 | 29 | 126 RST packets; probing finished at 20:00:06 |
| `192.168.6.1` | none | — | Silent: no SYN/ACK, no RST; probing lasted until 20:01:52 |
| `192.168.6.254` | none | — | Silent: no SYN/ACK, no RST; probing lasted until 20:01:44 |

> The difference in duration is itself informative: hosts that **reset** closed ports finish in about a minute, while hosts that **silently drop** packets force the scanner to wait out timeouts and retries (about 2.5 minutes). The silent `.254` drew 629 packets from the scanner, against 308 and 202 for the two responding targets, because unanswered probes are retransmitted. Port `8009` (default AJP port) and `9200` (default Elasticsearch port) on `.140` are identified by default port assignment only; no application data was exchanged on them in the capture.

### 5.3 UDP probing and SNMP

The scanner also sent UDP probes to ports `161` (SNMP), `47808` (BACnet), `44818` (EtherNet/IP), `9600` (OMRON FINS), `9101`, `8611`, `111` and `67`. Closed UDP ports on both targets answered with **ICMP Type 3 / Code 3 (port unreachable)**: 8 packets from `.141` and 4 from `.140`.

SNMP is the exception that matters. The scanner sent 17 SNMP GET requests with the community string `public`, and **`192.168.6.140` answered**, returning:

```
Hardware: Intel64 Family 6 Model 186 Stepping 2 AT/AT COMPATIBLE -
Software: Windows Version 6.1 (Build 7601 Multiprocessor Free)
```

Windows version 6.1 build 7601 corresponds to the Windows 7 / Server 2008 R2 SP1 family, which is out of support. This was obtained **without credentials**, because the default community string was left in place.

### 5.4 Service interrogation and fingerprinting

After the port map, the scanner connected to the open services and read their identification data:

| Host | Port | Observed in the capture |
|---|---|---|
| `.140` | 21/TCP | `220 Microsoft FTP Service` |
| `.140` | 80/TCP | `Server: Microsoft-IIS/7.5`, `X-Powered-By: ASP.NET` |
| `.140` | 135/TCP | DCE/RPC exchange with the endpoint mapper (13 payload packets) |
| `.140` | 445/139 | SMB / NetBIOS payload exchanged (contents not decoded for this writeup) |
| `.140` | 161/UDP | SNMP `public` answered (see 5.3) |
| `.141` | 21/TCP | `220 ProFTPD 1.3.5 Server (ProFTPD Default Installation)` |
| `.141` | 80/TCP | `Server: Apache/2.4.7 (Ubuntu)` |
| `.141` | 111/TCP | rpcbind reply |
| `.141` | 445/139 | SMB negotiation (SMB1 negotiate request answered with an SMB2 response) and a NetBIOS session request |
| `.141` | 631/TCP | `Server: CUPS/1.7 IPP/2.1` |

The HTTP requests carried the User-Agent `Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 5.1; Trident/4.0)`: an Internet Explorer 8 on Windows XP identity coming from a Kali host, consistent with the default User-Agent of Nessus web plugins.

### 5.5 What the Nessus report did and did not show

The exported report lists the same result for all five hosts:

| Severity | Count per host |
|---|---|
| Critical / High / Medium / Low | 0 |
| Info | 2 (plugins `19506` and `10180`) |

No operating system, no open ports and no banners appear in that export, even though the capture proves that all of that information crossed the wire. For incident analysis, **the packet capture is the richer artifact**: it records what an observer (or an attacker with the same view) could learn, while the scanner report only records what the scanner chose to summarize.

### 5.6 Traffic that is not part of the scan

The capture contains background traffic that should be excluded before drawing conclusions:

| Traffic | Source | Why it is noise |
|---|---|---|
| 60 DNS queries for `example.org`, `ipv4only.arpa`, `detectportal.firefox.com` | Kali (`.142`) to `192.168.6.1:53` at 20:01:04 | Firefox captive-portal checks while the Nessus web UI was open |
| ~128 ARP requests from `192.168.177.138` to `192.168.177.2` / `.254` | A host on a different subnet | Outside the lab segment; likely another VMware network seen by the capture interface |
| SSDP (`239.255.255.250:1900`), mDNS and UDP/57621 broadcasts | `192.168.6.1` | Background chatter from the host PC |

### 5.7 Effect of the lab conditions

The lab is an idealized environment, and that shapes every result above:

| Lab condition | Effect on the evidence |
|---|---|
| No firewall rules on the targets | Open ports completed the handshake and closed ports answered RST, so the full port map was obtained in about a minute per host. A host firewall that drops unsolicited packets would behave like `.1` and `.254`: no replies, a slower scan and far less information |
| No filtering of banners and SNMP | FTP, HTTP and SNMP answered anyone who asked, which is why versions and the OS build were disclosed |
| No IDS/IPS or SIEM | About 3,500 packets crossed the segment without a single alert. The capture was the only evidence of the scan, which is why it is analyzed in detail here |

The findings should therefore be read as an **upper bound** of what this reconnaissance can reveal about these hosts, not as a prediction for a production network.

---

## 6. Indicators of Compromise / Indicators of Activity (IOCs)

This phase involves no compromise, so the indicators describe **scanner activity** rather than a breach.

| Type | Indicator | Description |
|---|---|---|
| Source host | `192.168.6.142` / `00:0c:29:ac:e7:e2` | Origin of every probe |
| L2 behavior | ~1,000 ARP *who-has* requests from one host in ~3 minutes, ~4 per address across the whole `/24` | Subnet sweep |
| TCP pattern | SYN to the same 35-port list on every live host, including ports 102, 502, 20000, 44818 | Scanner-style port list with ICS ports |
| UDP pattern | Probes to 47808, 44818, 9600 | BACnet, EtherNet/IP, OMRON FINS discovery |
| SNMP | GET with community `public` to several hosts in seconds | Default-credential probing |
| HTTP | `User-Agent: Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 5.1; Trident/4.0)` | Legacy browser identity from a Linux host |
| Response pattern | Bursts of RST (closed ports) and ICMP type 3 / code 3 from targets toward a single IP | Side effect visible on the target's own logs |

> **Note on evasion:** every one of these artifacts is tool-default behavior. The port list, the User-Agent and the probe order can be changed in a few clicks, so none of them should be the **only** basis of a detection. The durable signal is the **shape** of the traffic: one source touching many hosts and many ports in a short window.

---

## 7. MITRE ATT&CK mapping

| Tactic | Technique | ID | Evidence in this exercise |
|---|---|---|---|
| Discovery | Remote System Discovery | T1018 | ARP sweep of the `/24`; five hosts identified |
| Discovery | Network Service Discovery | T1046 | SYN/UDP probes of 35 ports per host; open ports mapped |
| Reconnaissance | Active Scanning: Scanning IP Blocks | T1595.001 | Systematic probing of an address block (the external-adversary equivalent of this internal scan) |
| Reconnaissance | Gather Victim Host Information: Software | T1592.002 | OS build via SNMP; service versions via FTP, HTTP banners |

---

## 8. Detection

No detection tooling (IDS/IPS, SIEM, EDR) was deployed in this lab, and neither target has firewall or detection rules configured. The only observation point was Wireshark, so detection in this exercise was **manual and retrospective**. This section has two parts: what was verified against the capture (8.1), and detection logic proposed for a monitored environment, which was **not deployed and not tested** here (8.2 and 8.3).

### 8.1 What the analyst could see with Wireshark (verified)

For investigation over `Reconocimiento.pcapng`:

| Objective | Display filter |
|---|---|
| ARP sweep from the scanner | `arp.opcode == 1 && arp.src.proto_ipv4 == 192.168.6.142` |
| SYN probes (scan attempts) | `tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == 192.168.6.142` |
| Open ports (SYN/ACK replies) | `tcp.flags.syn == 1 && tcp.flags.ack == 1` |
| Closed ports (resets) | `tcp.flags.reset == 1` |
| UDP probes to ICS ports | `udp.dstport in {47808 44818 9600}` |
| ICMP port unreachable | `icmp.type == 3 && icmp.code == 3` |
| SNMP traffic | `snmp` |
| Scanner User-Agent | `http.user_agent contains "MSIE 8.0"` |
| FTP banners | `ftp.response.code == 220` |

*Statistics → Conversations* shows the scanner (`192.168.6.142`) as the origin of the busiest conversations, and *Statistics → Endpoints* separates it from the background noise listed in 5.6. In an unmonitored lab this manual review is the only way the scan can be identified.

### 8.2 Detection logic for a monitored environment (proposed, not deployed)

Single-packet signatures cannot express *breadth*, which is what characterizes a scan. A sensor or SIEM would need aggregations such as:

| Condition | Meaning |
|---|---|
| One source sends ARP *who-has* for ≥ 100 distinct addresses within 60 s | Subnet sweep |
| One source sends SYN to ≥ 20 distinct ports on one host, or to ≥ 3 hosts, within 60 s | Port scan / host sweep |
| One target returns ≥ 20 RST packets to the same source within 60 s | Scan seen from the victim's side |
| Any SNMP request with community `public` from a non-management host | Default-credential probing |

Correlating two independent sources (a network sensor and host firewall logs) would raise confidence. Sanctioned vulnerability scanners would need to be allow-listed by source IP and schedule to avoid false positives. The thresholds above are starting values derived from this capture, not tuned values.

### 8.3 Illustrative rule logic (Suricata syntax, untested)

The rules below were written from the indicators in section 6. They were **never loaded or run** in this lab. They are a starting point to validate (for example with `suricata -r Reconocimiento.pcapng`), not verified detections.

High SYN rate from a single source (the threshold counts SYN packets, not distinct ports, so it approximates a scan):

```
alert tcp any any -> $HOME_NET any (
    msg:"Possible TCP SYN scan - high SYN rate from single source";
    flow:stateless; flags:S,12;
    threshold:type both, track by_src, count 30, seconds 60;
    classtype:attempted-recon;
    sid:1000010; rev:1;
)
```

Legacy User-Agent observed in this capture:

```
alert http any any -> $HOME_NET any (
    msg:"Legacy MSIE 8.0 / Windows NT 5.1 User-Agent (default Nessus web-plugin identity)";
    flow:established,to_server;
    http.user_agent; content:"MSIE 8.0|3b| Windows NT 5.1|3b| Trident/4.0";
    classtype:attempted-recon;
    sid:1000011; rev:1;
)
```

SNMP request using the default community string (requires the Suricata SNMP app-layer parser):

```
alert snmp any any -> $HOME_NET any (
    msg:"SNMP request using default community string 'public'";
    snmp.community; content:"public";
    classtype:attempted-recon;
    sid:1000012; rev:1;
)
```

Probes to industrial-protocol ports on an IT segment, which should essentially never occur legitimately:

```
alert udp any any -> $HOME_NET [47808,44818,9600] (
    msg:"ICS/OT protocol probe (BACnet / EtherNet-IP / OMRON FINS) on IT segment";
    classtype:attempted-recon;
    sid:1000013; rev:1;
)
```

---

## 9. Mitigation recommendations

1. **Remove default SNMP credentials.** Disable SNMP on `192.168.6.140` if it is not needed; otherwise move to SNMPv3 and restrict it by source address. This one change removes the OS-build disclosure.
2. **Reduce banner and version disclosure.** Suppress version strings in the FTP, HTTP and IPP services (for example `ServerTokens Prod` in Apache, `ServerIdent off` in ProFTPD, removing `X-Powered-By` in IIS). It does not stop a determined attacker, but it removes free fingerprinting.
3. **Patch or retire outdated software.** Windows 6.1 build 7601, IIS 7.5, Apache 2.4.7 and ProFTPD 1.3.5 are all old releases; the exact exposure of each should be validated with a vulnerability scan rather than assumed.
4. **Close unnecessary services.** Services such as CUPS (631), rpcbind (111) and the AJP and Elasticsearch default ports should not be reachable from the whole segment.
5. **Segment the network and enable host firewalls.** The targets had no rules at all. Restrict which hosts can reach management and OT-type ports; the hosts that silently dropped probes (`.1`, `.254`) are the model to follow.
6. **Deploy scan detection.** Implement the rules and aggregations in section 8 and allow-list the sanctioned scanner by IP and schedule.
7. **Maintain an asset inventory.** Knowing which five hosts should exist on the segment turns "an ARP sweep found five hosts" from a discovery into a verification.

---

## 10. Lessons learned (Blue Team perspective)

- **"Discovery only" is not "harmless".** The scan reported zero vulnerabilities, yet the traffic disclosed an out-of-support Windows build and the exact versions of five services. An attacker needs nothing more to start looking up known CVEs.
- **The scanner report and the wire tell different stories.** Nessus showed the same two informational lines for every host, while the capture contained the OS, banners and open ports. Packet analysis recovers what summaries leave out.
- **Detection of scanning is about breadth, not content.** Each probe is individually benign. What identifies the activity is one source touching many hosts and many ports in a short window, so single-packet signatures are weak and aggregation is strong.
- **Tool defaults are useful but fragile indicators.** The 35-port list and the `MSIE 8.0` User-Agent identified this scanner immediately, but both are trivially changed. They are good enrichment, not a foundation, the same conclusion reached in the UnrealIRCd writeup about literal signatures.
- **An ideal lab is a best case.** With no firewall rules and no detection tooling, every probe was answered and nothing alerted. The same scan against a filtered, monitored network would return less data and leave a different trail, so conclusions drawn here should state that limit.
- **Clean evidence matters.** The capture contained unrelated DNS, ARP from another subnet and host broadcasts, and the VM clocks were an hour apart from the host. Documenting noise and clock offsets is part of producing evidence that someone else can verify.

---

## 11. References

- Tenable Nessus — plugin `19506` (Nessus Scan Information) and `10180` (Ping the remote host)
- Tenable Nessus — host discovery scan template
- MITRE ATT&CK — https://attack.mitre.org/
- Suricata documentation — rules, thresholds, SNMP and HTTP keywords
- Wireshark documentation — display filter reference

---

*This document was produced as part of a security operations (SOC) training lab exercise. Isolated environment, with no impact on production systems.*
