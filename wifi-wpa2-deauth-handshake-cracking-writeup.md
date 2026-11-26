# Incident Writeup — WPA2 Handshake Capture, Offline Cracking, and Deauthentication DoS Against a Home Wi-Fi AP

**Analyst:** Gerber Estrada
**Role:** Offensive security / wireless pentesting (practice lab) — detection, mitigation and MITRE ATT&CK mapping (sections 6-10) written from a SOC Level 1 / Blue Team perspective
**Exercise date:** November 25, 2026
**Classification:** Lab exercise — personal hardware, own network segment, full authorization
**Vector:** 802.11 management-frame spoofing (deauthentication) to force a WPA2 4-way handshake, followed by offline dictionary cracking of the PSK; a separate extended deauthentication flood demonstrating denial-of-service impact at the link layer
**AI disclosure:** Claude (Anthropic) was used as a diagnostic aid to review the capture/crack sequence, help identify why the first crack attempt failed, and to review the evidence (screenshots) for information that needed to be redacted before publication. Every command was run by the analyst on his own hardware; no step was performed by the assistant.

---

> **Scope disclaimer.** All work documented here was performed against the analyst's own home router, using his own Kali Linux machine and his own client device, on a dedicated 2.4 GHz guest network segment created specifically for this exercise (the monitor-mode adapter used is older hardware and does not support 5 GHz). No third party, neighboring network, or production system was targeted. The PSK used on the test network was set intentionally weak (a top-of-list `rockyou.txt` entry) so the crack would succeed, and it was rotated immediately after the exercise. The extended deauthentication flood (section 5.3) was time-boxed to a few seconds to demonstrate impact without causing extended disruption. BSSID and client MAC address are redacted throughout this document and in every screenshot — only the generic SSID placeholder `LAB-AP_WPA2` is used in their place, since the AP's real SSID follows its vendor's default naming convention and encodes part of the real BSSID.

---

## 1. Executive summary

This exercise chained two related wireless attack techniques against the analyst's own AP: (1) capturing a WPA2 4-way handshake by forcing a client to re-associate via spoofed deauthentication frames, then cracking the PSK offline with `aircrack-ng` and the `rockyou.txt` wordlist; and (2) a separate, longer deauthentication flood (`-0 200`) demonstrating that the same spoofing primitive is independently useful as a denial-of-service technique, with no dependency on password strength at all.

The handshake-crack chain did not succeed on the first attempt. The first targeted capture (`captura-01.cap`) was stopped before it contained a complete 4-way handshake, and `aircrack-ng` correctly refused to crack it (`No matching network found — check your bssid`) rather than silently producing a false result. A second, correctly-timed capture (`captura_guest-01.cap`, started with `airodump-ng -w captura_guest`) captured the full handshake after the deauth-forced reconnection, and the PSK was recovered in well under a second of search time — because it was near the top of the wordlist, not because of any cryptographic weakness in WPA2 itself.

Four points worth carrying into detection work:
- **Deauthentication frames are unauthenticated by design in WPA2.** Any device can forge them for any BSSID/client pair it can see, with no credentials required. This is the actual root cause being exploited here, not a flaw specific to this router.
- **A failed crack with the right error message is not a failed exercise.** `aircrack-ng`'s refusal to proceed without a complete handshake is a correctness check, not a bug — and it is a useful signal that capture timing, not password strength, was the blocker.
- **The crack succeeding quickly says nothing about WPA2's strength.** It says the password was weak. A strong, long passphrase makes this entire chain computationally impractical even with a perfect handshake capture.
- **The DoS variant needs no PSK at all.** An attacker who never intends to join the network can still knock every client off it indefinitely, for as long as they keep transmitting deauth frames. This is a pure availability attack, independent from the confidentiality attack above.

## 2. Lab environment

| Component | Detail |
|---|---|
| Attacker machine | Kali Linux (`kali@kali`), wireless adapter in monitor mode (`wlan0mon`) |
| Monitor-mode adapter | Epson ELPAP07 (WN7512BEP) USB Wi-Fi adapter — 2.4 GHz only, no 5 GHz support |
| Target AP | Analyst's own home router, dedicated 2.4 GHz **guest** SSID created specifically for this exercise (so the older, 2.4 GHz-only adapter could reach it) |
| Target SSID (redacted) | Shown as `LAB-AP_WPA2` throughout this document; fully redacted (black box) in every screenshot |
| Target BSSID / client MAC | Fully redacted (black box) in every screenshot; not reproduced in this text |
| Derived key material | `aircrack-ng`'s Master Key (PMK), Transient Key (PTK) and EAPOL HMAC are redacted in the screenshot: the PMK is derived from the PSK *and the SSID*, so publishing it next to the cracked PSK would allow the real SSID to be recovered offline |
| Channel | 9 |
| Encryption | WPA2-PSK, CCMP |
| PSK used for the exercise | `password123` — intentionally weak, chosen to be near the top of `rockyou.txt`; rotated immediately after the exercise |
| Wordlist | `/usr/share/wordlists/rockyou.txt` (stock Kali wordlist, gunzip'd before use) |
| Capture files | `captura-01.cap` (6,188 packets — incomplete handshake, failed crack); `captura_guest-01.cap` (135,064 packets — complete handshake, successful crack) |

**Note on evidence scope.** Raw `.cap`/`.pcap` capture files are intentionally **not** included in the evidence folder. Unlike a screenshot, a raw 802.11 capture carries the real BSSID and client MAC in every frame header in machine-parseable form — redacting a screenshot does nothing for the underlying binary. Only the redacted screenshots are published.

## 3. Technique description

This is not a CVE-scoped vulnerability; it is two well-documented weaknesses in 802.11/WPA2 design:

| Technique | Mechanism |
|---|---|
| Deauthentication spoofing | IEEE 802.11 management frames (including deauth/disassoc) are **not authenticated or encrypted** under WPA2 — only data frames are. Any station that can see the BSSID can forge a deauth frame claiming to be the AP (or the client), and the recipient has no way to verify it. This is fixed only under 802.11w (Protected Management Frames) and WPA3, neither of which this AP had enabled. |
| WPA2 4-way handshake capture | The PSK itself is never sent over the air. Instead, the AP and client derive a session key from the PSK during a 4-message EAPOL exchange at association time. An attacker who captures all 4 messages has enough material (an EAPOL MIC) to test password guesses **offline**, with no further interaction with the AP needed. |
| Offline dictionary attack | Because the check is offline and local to the attacker's hardware, there is no lockout, no rate limit, and no logging on the AP side. Success depends entirely on whether the real PSK is in the attacker's wordlist (or guessable via rules/masks) — WPA2's cryptography is not what's being attacked here, the PSK's entropy is. |

Deauth is the forcing function for the first technique (it is *optional* — a patient attacker can simply wait for a natural reconnection — but it makes handshake capture fast and deterministic) and is, independently, the entire DoS technique on its own.

## 4. Attack timeline

| Time (approx., local) | Action | Result |
|---|---|---|
| T+0 | `airmon-ng check kill` + `airmon-ng start wlan0` | `wlan0mon` created in monitor mode |
| T+1 | `airodump-ng wlan0mon` (open scan) | Target BSSID and channel 9 identified |
| T+2 | `airodump-ng -c 9 --bssid <BSSID> -w captura wlan0mon` | First targeted capture started → `captura-01.cap` |
| T+3 | `aireplay-ng -0 3 -a <BSSID> -c <STATION> wlan0mon` | 3 directed deauth bursts sent; client forced to reconnect |
| T+4 | First capture stopped before the full handshake was observed to complete | `captura-01.cap` saved with 6,188 packets, **no complete EAPOL set** |
| T+5 | `aircrack-ng captura-01.cap` → `aircrack-ng -w rockyou.txt -b <BSSID> captura-01.cap` | `1 potential targets` without `-b`; `0 potential targets — No matching network found` with `-b` + `-w` → **crack attempt correctly refused** |
| T+6 | `airodump-ng -c 9 --bssid <BSSID> -w captura_guest wlan0mon` (second, correctly-timed capture) | `captura_guest-01.cap` created |
| 23:24:xx | `aireplay-ng -0 3 -a <BSSID> -c <STATION> wlan0mon` (repeat deauth) | 3 bursts, 5–11 ACKs each — client re-associated, full 4-way handshake observed this time (`WPA handshake: <BSSID>` shown in `airodump-ng`) |
| T+7 | `aircrack-ng -w rockyou.txt -b <BSSID> captura_guest-01.cap` | 135,064 packets read, `1 potential targets`, **`KEY FOUND! [ password123 ]`** |
| 23:24:46–23:24:54 | `aireplay-ng -0 200 -a <BSSID> -c <STATION> wlan0mon` (separate DoS run) | 14 directed deauth bursts logged in ~8 seconds, 0–11 ACKs per burst, client continuously disconnected |

## 5. Technical analysis

### 5.1 Why the first crack attempt correctly failed

Running `aircrack-ng captura-01.cap` without `-b` listed the network and prompted for a dictionary (`1 potential targets`) — this first-pass listing only requires *some* data for a BSSID, not a complete handshake. Running it again with the real filter (`-b <BSSID> -w rockyou.txt`) returned:

```
0 potential targets
No matching network found - check your bssid.
```

This message is misleading if read literally (the BSSID *was* correct — confirmed against the live `airodump-ng` listing), but it is the correct behavior: `aircrack-ng` requires a BSSID entry in its internal network table that is backed by a usable handshake, and `captura-01.cap` was stopped before the deauth-forced reconnection produced one. The capture simply predates the handshake it needed. This is a useful distinction to internalize: **"no matching network" from aircrack-ng about a confirmed-correct BSSID is a handshake-completeness problem, not a targeting problem** — worth checking with `aircrack-ng <file>` (no `-b`/`-w`) first, which will show `0 data` / no WPA handshake note in the network listing if the handshake is genuinely absent.

### 5.2 The fix: re-timing the capture

A second capture (`airodump-ng -w captura_guest`, 135,064 packets vs. the first file's 6,188) run across a fresh deauth cycle produced a complete handshake, visible directly in `airodump-ng`'s live header (`WPA handshake: <BSSID>`) before the capture was stopped. Cracking this file succeeded immediately:

```
1 potential targets
Aircrack-ng 1.7
[00:00:00] 1158/10303727 keys tested (4914.16 k/s)
KEY FOUND! [ password123 ]
```

1,158 keys tested out of a 10.3-million-entry wordlist, in well under a second — consistent with a password near the top of `rockyou.txt` (it is, in fact, one of the most common leaked passwords in that list), not with any weakness in the handshake-cracking math itself. A 12+ character passphrase not derived from a dictionary would have made this computationally impractical regardless of handshake quality.

### 5.3 The deauth-flood DoS variant

Independent of the crack above, `aireplay-ng -0 200 -a <BSSID> -c <STATION> wlan0mon` was run as a distinct exercise. In the ~8-second window captured, 14 directed deauth bursts (64 frames each, per `aireplay-ng`'s default) were sent, each followed by 0–11 ACKs from the targeted client — confirming the client was receiving and acting on the forged frames each time. This requires no knowledge of the PSK whatsoever: an attacker who can see the BSSID and an associated client's MAC can keep that client disconnected indefinitely, for as long as the flood continues, purely by abusing the fact that 802.11 management frames are unauthenticated under plain WPA2.

### 5.4 What this exercise does not establish

- This was tested against a single consumer router on a single adapter/driver combination; injection behavior and timing can vary across hardware.
- No 802.11w (Protected Management Frames) or WPA3-SAE comparison was run on the same AP — both are the actual mitigations for the deauth primitive and were out of scope here.
- The crack's speed is a property of the chosen password, not of WPA2-PSK in general; this result should not be read as "WPA2 is fast to crack."
- No attempt was made to measure how long a real client takes to notice and alert on repeated deauths (no EDR/WIDS was present on the test network — see section 8).

## 6. Indicators of Compromise (IOCs)

| Indicator | Where observed | Notes |
|---|---|---|
| Burst of directed deauthentication frames to a single client MAC | `aireplay-ng` sender output / over-the-air capture | Normal networks see occasional deauths (roaming, driver resets); a tight burst (3–200+ in seconds) to the same STMAC is the anomaly |
| Repeated `EAPOL Handshake decoder state` resets during an `aircrack-ng` run | Tool console output only — not a network-visible artifact | Indicates the capture contains multiple overlapping or partial handshake attempts, consistent with repeated forced reconnections |
| A capture file with "0 potential targets" against a BSSID known to be correct | Analyst-side tooling, not detectable on the wire | Diagnostic signal for the analyst, not something a defender would see |
| Monitor-mode adapter actively associating/scanning without ever completing a data session | Would require a WIDS; not observable from the AP's own logs on consumer hardware | Most home routers log nothing useful here at all (see section 8) |
| Client repeatedly dropping and re-associating in a short window, each drop preceded by no user action | Client-side OS Wi-Fi logs, if checked | The one artifact a non-technical user might actually notice ("Wi-Fi keeps dropping") |

## 7. MITRE ATT&CK mapping

| Tactic | Technique | Notes |
|---|---|---|
| Credential Access | T1040 — Network Sniffing | Passive capture of the 4-way handshake over the air |
| Credential Access | T1110.002 — Brute Force: Password Cracking | Offline dictionary attack against the captured EAPOL MIC |
| Impact | T1498 — Network Denial of Service | Closest Enterprise ATT&CK analogue for the deauth flood; ATT&CK does not have a dedicated 802.11 link-layer DoS technique, so this mapping is approximate, not exact |
| Initial Access (if chained further) | T1078 — Valid Accounts | A successfully cracked PSK functions as a credential for subsequent LAN access — not performed in this exercise, noted as the logical next step an attacker would take |

## 8. Detection

### 8.1 What would actually be verifiable from this lab (verified against the evidence above)

- The deauth bursts and their ACK counts, timestamps, and target MAC are directly visible in `aireplay-ng`'s own console output (sender-side) — this is attacker-side visibility, not defender-side, and is included only as ground truth for what happened.
- `airodump-ng`'s `WPA handshake: <BSSID>` banner is the direct, verifiable marker of handshake completion used to time the second, successful capture.

### 8.2 Defender-side detection (proposed, untested — no WIDS/IPS was present on this network)

- A Wireless Intrusion Detection System (WIDS) — e.g., Kismet in IDS mode, or an enterprise AP controller's built-in rogue/deauth detection — is the realistic place to catch this, by alerting on a deauth frame rate to a single client that exceeds a baseline (e.g., >5 deauth frames/second sustained, or any deauth burst not immediately followed by the AP's own normal disassociation logic).
- 802.11w (Protected Management Frames), where supported by both AP and client, cryptographically authenticates deauth/disassoc frames and makes this entire class of attack fail outright rather than need detecting. This is a mitigation, not a detection, but is the single highest-leverage fix available (see section 9).
- On the client side, an unusually high rate of Wi-Fi disconnect/reconnect events in the OS's own connectivity log, with no corresponding user action (sleep/wake, roaming between APs), is a weak but real signal worth correlating if a WIDS is not available.

### 8.3 Illustrative rule (untested)

```yaml
title: Excessive 802.11 Deauthentication Frames to Single Client
status: experimental
description: Detects a burst of deauthentication frames targeting one client MAC within a short window, consistent with a forced-reconnection or DoS attack against a WPA2 network.
logsource:
  category: wireless
  product: wids
detection:
  selection:
    frame.type: deauthentication
  timeframe: 10s
  condition: selection | count(by=client_mac) > 10
falsepositives:
  - Legitimate AP-initiated load balancing or band steering
  - Driver/firmware resets on a misbehaving client
level: medium
```

## 9. Mitigation recommendations

1. **Enable 802.11w (Protected Management Frames)** on the AP, in "required" mode if all clients support it. This is the direct fix — it makes forged deauth/disassoc frames fail cryptographic verification rather than relying on detection after the fact.
2. **Move to WPA3-SAE** where AP and client hardware support it; SAE removes the offline-dictionary-attack surface against the handshake entirely (it is resistant to offline guessing even against a weak password, unlike WPA2-PSK).
3. **Use a long, non-dictionary passphrase** regardless of WPA2 vs. WPA3 — this exercise's crack succeeded in under a second specifically because the password was deliberately weak; a random 16+ character passphrase makes this computationally infeasible even with a perfect handshake capture.
4. **Segment guest networks from trusted devices** (already done here, coincidentally, for hardware reasons) — a compromised guest PSK should never grant access to anything beyond internet egress.
5. **Treat "Wi-Fi keeps dropping" reports as a possible deauth-flood symptom**, not just a hardware/interference issue, especially if it correlates across multiple devices on the same AP at the same time.
6. **Consider a WIDS** (even a lightweight one, like Kismet on a spare Pi) for any network where availability matters, since consumer AP firmware generally logs nothing useful about deauth floods.

## 10. Lessons learned (Blue Team perspective)

- A tool's refusal to produce a result (`aircrack-ng`'s "No matching network found") is itself diagnostic information, not just an obstacle — it correctly distinguished "wrong BSSID" from "right BSSID, incomplete handshake," and reading the message literally versus correctly required cross-checking against the live capture state, not just the error text.
- Deauthentication-based attacks (both the crack-enabling version and the pure DoS version) require zero credentials and zero prior access — they are purely a consequence of unauthenticated management frames, which is a protocol-level gap closed only by 802.11w/WPA3, not by a stronger password.
- A fast crack result says nothing about the protocol's strength and everything about the password's entropy; conflating the two is a common misreading of exercises like this one.
- This was tested on real consumer hardware in a real RF environment rather than an isolated VM lab — the authorization boundary (own devices, own network, own consent) is what made it legitimate, not the presence or absence of virtualization.

## 11. References

- IEEE 802.11-2020, Clause 12 (management frame protection / 802.11w)
- Aircrack-ng project documentation — https://www.aircrack-ng.org/documentation.html
- Aircrack-ng wiki, "Deauthentication" — https://wiki.aircrack-ng.org/doku.php?id=deauthentication
- Wi-Fi Alliance, WPA3 Specification — https://www.wi-fi.org/discover-wi-fi/security
- MITRE ATT&CK, T1110.002 (Password Cracking) — https://attack.mitre.org/techniques/T1110/002/
- MITRE ATT&CK, T1498 (Network Denial of Service) — https://attack.mitre.org/techniques/T1498/
- Companion writeups in this repository: BlueKeep (CVE-2019-0708), ProFTPD mod_copy (CVE-2015-3306), UnrealIRCd (CVE-2010-2075)

---

*This document was produced as part of a security operations (SOC) training lab exercise. Own hardware, own network, no impact on third parties.*
