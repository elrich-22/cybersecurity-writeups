# Incident Writeup — Injection Flaws in Mutillidae II "User Lookup (SQL)": SQLi and Reflected XSS

**Analyst:** Gerber Estrada
**Role:** Offensive security / web application pentesting (practice lab) — detection, mitigation and MITRE ATT&CK mapping written from a SOC Level 1 / Blue Team perspective
**Exercise date:** December 16, 2026
**Classification:** Lab exercise — personal home lab, intentionally vulnerable application
**Vector:** Two distinct injection vulnerabilities on the same page and the same `username` parameter — SQL Injection (manual error-based detection and boolean-based dump, then automated exploitation with sqlmap) and reflected Cross-Site Scripting
**AI disclosure:** Claude (Anthropic) was used to help structure this writeup and to review evidence screenshots for information that needed to be redacted before publication. All requests, payload crafting, and browser/tool verification were performed by the analyst.

---

> **Scope disclaimer.** This exercise targeted OWASP Mutillidae II running on the analyst's own home lab VM (`192.168.6.152`), an application built and distributed specifically to be exploited for training. No production system, external network, or third party was involved. The lab's own "Logged In User" field, login credentials, and any occurrence of the analyst's real Mutillidae username in captured requests, sqlmap payloads, or the account dump are redacted in the screenshots. This writeup is a living document: it now covers manual discovery plus automated exploitation with sqlmap; further phases may be appended as the exercise continues.

---

## 1. Executive summary

OWASP's "User Lookup (SQL)" page (`user-info.php`) turned out to be vulnerable in two unrelated ways through the exact same entry point — the `username` GET parameter — which is a useful reminder that one injectable field is rarely only injectable for one class of bug. Both OWASP Top 10 2021 files these under the same umbrella category (A03:2021-Injection), and testing them back-to-back on the same parameter in the same session illustrates why: the underlying failure in both cases is the same (user input reaches a sensitive sink — a SQL query, and separately an HTML response — without being treated as untrusted data), only the sink differs.

**SQL Injection (manual).** A single `'` in the `username` field broke the backend query and surfaced a raw MySQL syntax error naming the exact file, line number, and query shape (`SELECT * FROM accounts WHERE username='...' AND password='...'`). That error alone confirmed the injection point before any exploitation was attempted. A follow-up `' OR 1=1 -- ` payload turned the intended single-record lookup into a full table dump: 41 account records, including plaintext passwords and OAuth-style client secrets, were returned from a single unauthenticated request.

**SQL Injection (automated, sqlmap).** The same `username` parameter was then handed to sqlmap via a captured Burp request. sqlmap independently confirmed boolean-based blind and time-based blind SQLi (and flagged the parameter as possibly XSS-vulnerable too, corroborating the manual finding), fingerprinted the backend as MySQL 8 on Apache 2.4.66/Ubuntu, recovered the database's own connection identity (`root@localhost`) and its password hash, enumerated all 5 databases and the 13 tables inside `mutillidae`, and finally dumped the full 41-row `accounts` table — including a dictionary-cracking pass against the captured hashes, which found no crackable plaintext for the strong `root` account hash (`no clear password(s) found`) while the weak, Mutillidae-seeded account passwords in the dumped table were already in cleartext by design.

**Reflected XSS.** The same parameter, when it contains a value that does *not* break the SQL query, is echoed back into the page inside an unclosed `<span style="color:#770000;">` with no output encoding. A `</span><script>alert("alerta xss")</script>` payload closed the span and executed arbitrary JavaScript in the browser, confirmed both by the resulting `alert()` dialog and by inspecting the injected `<script>` tag directly in the page source.

Four points worth carrying forward:
- **One injectable parameter, two vulnerability classes.** Test every behavior a parameter triggers (does it reach a query? does it reach the page body?) rather than stopping at the first confirmed bug.
- **Error-based detection needs nothing but one character.** The single quote alone — no boolean logic, no timing, no automation — was enough to prove SQLi was present, because the application leaked its own stack trace and query text back to the client.
- **Boolean-based SQLi here required zero authentication.** `' OR 1=1 -- ` against an *unauthenticated* lookup form returned every account's plaintext password — there was no login to bypass first; the exposure was direct.
- **Automation confirmed and extended the manual finding, it didn't replace it.** sqlmap reached the same conclusion (injectable, boolean-based) and then went further — DBMS fingerprinting, user/privilege identification, schema enumeration, and a full dump with threaded extraction — in a fraction of the time manual testing would take, which is exactly why rate-limiting and WAF detection matter as much as fixing the query itself.

## 2. Lab environment

| Component | Detail |
|---|---|
| Target application | OWASP Mutillidae II v2.12.8 |
| Target host | `192.168.6.152` (analyst's own home lab VM) |
| Backend | PHP 8.5.4, MySQL (via `MySQLHandler.php` / `SQLQueryHandler.php`) |
| Security Level | 0 ("Hosed") — Mutillidae's fully-insecure mode, no input filtering |
| Attacker tooling | Burp Suite Community Edition v2026.10.1 (Proxy/Intercept, Decoder), Firefox 153.0 |
| Vulnerable page | `/mutillidae/src/index.php?page=user-info.php` ("User Lookup (SQL)") |
| Injection point (both findings) | `username` GET parameter |
| SQLi probe payload (manual) | `'` (error confirmation), then `' OR 1=1 -- ` (full dump) |
| XSS payload | `</span><script>alert("alerta xss")</script>` |
| Automated SQLi tooling | sqlmap v1.10 #stable, fed a Burp-captured POST login request (`sqlmap -r requestburp.txt ...`) |

## 3. Vulnerability descriptions

| Finding | CWE | OWASP Top 10 (2021) | Root cause |
|---|---|---|---|
| SQL Injection | CWE-89 — Improper Neutralization of Special Elements used in an SQL Command | A03:2021 — Injection | `username` and `password` are concatenated directly into the query string (`SELECT * FROM accounts WHERE username='$username' AND password='$password'`) with no parameterization and no escaping |
| Reflected XSS | CWE-79 — Improper Neutralization of Input During Web Page Generation | A03:2021 — Injection | `username` is written into the response inside `<span style="color:#770000;">USERNAME</span>` with no HTML-entity encoding |

Both findings share one root failure mode: **the application trusts that `username` will only ever contain a plausible username**, and uses it unmodified wherever it's needed — once as SQL syntax, once as HTML markup — instead of encoding it correctly for each context it's placed into.

## 4. Attack timeline

| Phase | Step | Action | Observation |
|---|---|---|---|
| **SQLi — detection** | 1 | Submitted `username=` containing a single `'` | Raw PHP/MySQL error returned to the client: `MySQLHandler.php` line 229, `You have an error in your SQL syntax ... near '''  AND password=''`, full stack trace (`MySQLHandler::doExecuteQuery()` → `SQLQueryHandler::executeQuery()` → `getUserAccount()`), confirming the parameter reaches an unparameterized query |
| **SQLi — exploitation** | 2 | Submitted `username=' OR 1=1 -- ` | `Results for "' OR 1=1 -- ". 41 records found.` — every row in the `accounts` table returned, including First/Last Name, Username, **plaintext Password**, Signature, Client ID, and Client Secret for each account |
| **XSS — detection** | 3 | Intercepted a login attempt (`username=canary`) in Burp Proxy | Raw response showed `canary` reflected unescaped inside `<span style="color:#770000;">canary</span>` — confirmed the value lands inside markup, not a safely-encoded text node |
| **XSS — payload build** | 4 | Built `</span><script>alert("alerta xss")</script>` and URL-encoded it in Burp's Decoder | Confirmed encoded form before submission |
| **XSS — exploitation** | 5 | Submitted the request with the encoded payload as `username` | Browser rendered `alert("alerta xss")` — execution confirmed |
| **XSS — confirmation** | 6 | Inspected the resulting page source | `<span style="color:#770000;"></span><script>alert("alerta xss")</script></span>` found verbatim in the DOM |
| **Automation — capture** | 7 | Logged into Mutillidae with a throwaway test account, intercepted the POST login request in Burp, saved it to a text file | Request reused as sqlmap's input via `-r` so sqlmap replays the exact same headers/cookies/body sqlmap needs, instead of having to reconstruct the request by hand |
| **Automation — detection** | 8 | Ran `sqlmap --flush-session -r requestburp.txt`, letting it test every parameter in the request | sqlmap's own heuristics independently flagged `username` as both possibly SQL injectable (MySQL) and possibly XSS-vulnerable; `redirectPage` was ruled out as not injectable. Full testing confirmed `username` as `AND boolean-based blind`, `MySQL ≥ 5.1 AND error-based`, and `MySQL ≥ 5.0.12 AND time-based blind` |
| **Automation — current user** | 9 | `sqlmap -r requestburp.txt --technique=B -p username --current-user` | Retrieved the database connection's own identity: `root@localhost` — confirming the application connects to MySQL with full administrative privileges rather than a scoped service account |
| **Automation — credential access** | 10 | `sqlmap -r requestburp.txt --technique=B -p username -U root@localhost --passwords` | Retrieved the `root` account's password hash (`mysql_sha2_passwd` format); a dictionary-cracking pass against it later reported `no clear password(s) found` |
| **Automation — database enumeration** | 11 | `sqlmap -r requestburp.txt --dbs -v 3` | Enumerated via blind boolean + `EXTRACTVALUE` error-based payloads: 5 databases (`information_schema`, `mutillidae`, `mysql`, `performance_schema`, `sys`) |
| **Automation — table enumeration** | 12 | `sqlmap -r requestburp.txt -p username --technique=B --batch -D mutillidae --tables` | Enumerated 13 tables in `mutillidae`, including `accounts`, `credit_cards`, `captured_data`, `hitlog`, `pen_test_tools` |
| **Automation — full dump** | 13 | `sqlmap -r requestburp.txt -p username --technique=B --batch -D mutillidae -T accounts --dump --threads=5` | Dumped all 41 rows of `accounts` with threaded extraction — same end result as the manual `' OR 1=1 -- ` dump, reached without constructing a single payload by hand |

## 5. Technical analysis

### 5.1 SQL Injection — error-based confirmation

A bare `'` as the entire `username` value is the lowest-effort SQLi probe there is: it does not attempt to extract anything, it only tests whether the character survives into the query unescaped. Here it did, and because Mutillidae (at Security Level 0) does not suppress PHP/database errors, the response handed back everything needed to understand the query shape without any guessing: the exact file and line (`MySQLHandler.php:229` / construction at line 348), the raw query text with the injected quote visible in place, and the full call stack down to `user-info.php`'s own `getUserAccount()` call. This is as close to a "vulnerability confirmed" signal as error-based detection gets, and it required no automation.

### 5.2 SQL Injection — boolean-based full dump

`' OR 1=1 -- ` works by changing the query's `WHERE` clause from "match this specific username" to "match this username, **or** always-true" — the trailing `-- ` comments out whatever the application appended after the injected value (here, the `AND password='...'` check), so the password clause never even executes. The result: a query that was designed to return at most one account, scoped by a username the caller must already know, instead returns **all 41 accounts unconditionally**, with no authentication of any kind. The dump included plaintext passwords (`adminpass`, `somepassword`, `tortoise`, ...) and what appear to be OAuth-style client ID/secret pairs for every account — a second-order finding on top of the injection itself: **passwords are stored in plaintext**, so any future breach of the database directly exposes every account's real password with no cracking required.

### 5.3 Reflected XSS

Covered in full in section 5 of the original XSS-only analysis: the `username` value lands inside an already-open `<span>` with no encoding, so `</span>` closes it and anything that follows is parsed as new markup — here, a `<script>` element that executes on load. See the companion evidence for the Decoder-based payload construction and the dual runtime/static confirmation.

### 5.4 Why the same parameter yields two different bug classes

`username` is used in at least two different contexts downstream: once concatenated into a SQL string, and separately (for display/echo purposes, e.g. confirming what was searched) written into HTML. Each context has its own escaping requirement — SQL needs the value escaped or parameterized for SQL syntax, HTML needs it entity-encoded for HTML syntax — and the application does neither. This is why probing a single field with several different "poison" characters (`'`, `<`, `>`, `"`) is worth doing even after the first one lands: a fix for one sink says nothing about the others.

### 5.5 Automated exploitation with sqlmap — what it added over the manual findings

The manual phase already proved the injection existed and that it could dump data. Running sqlmap against the same parameter was not about re-discovering the bug; it was about measuring how much further an attacker gets once they stop crafting payloads by hand:

- **Technique breadth.** sqlmap confirmed three distinct exploitable techniques on one parameter — boolean-based blind, error-based (`EXTRACTVALUE`), and time-based blind (`SLEEP`) — any one of which would have been enough to exploit the application even if the verbose MySQL errors from section 5.1 had been suppressed. This matters operationally: fixing only the error-message leak (section 9, mitigation #2) would **not** have closed this hole, because the boolean- and time-based techniques need no error output at all to work.
- **Privilege context.** `--current-user` returning `root@localhost` establishes that the web application's database account has full MySQL privileges rather than a least-privilege service account scoped to just the `mutillidae` schema — a second, independent finding (see mitigation #6) that the manual error-based test alone never surfaced.
- **Blast radius beyond the current database.** `--dbs` enumerated all 5 databases on the server, not just `mutillidae` — including the server's own `mysql` system database, meaning a sufficiently invasive follow-up could target MySQL's own user/privilege tables, not only the Mutillidae application's data.
- **Credential material at two layers.** The manual dump (section 5.2) exposed application-level account passwords in plaintext. sqlmap's `--passwords` run against the database layer went one level deeper, pulling the `root` MySQL account's own password hash directly from `mysql.user`. The hash resisted sqlmap's built-in dictionary cracking (`no clear password(s) found`) — a useful contrast with the application accounts, whose passwords needed no cracking at all because they were stored unhashed.
- **Speed and reproducibility.** Every step above (`--current-user`, `--passwords`, `--dbs`, `--tables`, `--dump --threads=5`) is a single reusable command against a saved request file — the kind of repeatable, scriptable exploitation path that turns a one-off manual finding into something that can be re-run in seconds against every similarly-vulnerable parameter in an application.

### 5.6 Why sqlmap's own heuristic also flagged XSS

sqlmap's initial heuristic pass noted `username` as "might be vulnerable to cross-site scripting (XSS) attacks" before any SQLi-specific testing began. This is sqlmap doing exactly what section 5.4 describes manually: probing a parameter with multiple classes of "poison" characters and judging from the raw reflection behavior, not from the SQL results, that unescaped markup injection was also plausible. It is independent corroboration — from a different tool, testing for a different bug class — of the same root cause already identified in section 5.4.

### 5.7 What this exercise does not establish

- `sqlmap --dump` was run only against the `accounts` table; the other 12 tables in `mutillidae` (including `credit_cards`, `captured_data`, `hitlog`, `pen_test_tools`) were enumerated but not dumped, and the other 4 databases (including MySQL's own `mysql` system schema) were not explored beyond their names.
- No attempt was made to use the dumped admin credentials, or the privileged `root@localhost` database context, to pivot elsewhere in the lab (e.g. via `--os-shell` or file read/write primitives sqlmap also supports against a DBA-privileged MySQL account).
- The `root` MySQL account's password hash was not successfully cracked within this session; a stronger wordlist, rule set, or GPU-based cracking was not attempted.
- The XSS proof-of-concept was limited to `alert()`; no session-cookie exfiltration or forced-action payload was attempted.

## 6. Indicators of Compromise (IOCs)

| Indicator | Where observed | Notes |
|---|---|---|
| Raw database error (file path, line number, query text) returned in an HTTP response | Application response body | Should never reach a client in any non-debug environment; by itself is strong evidence of unsanitized input reaching a query |
| SQL metacharacters (`'`, `--`, `OR 1=1`, `UNION SELECT`) in a GET/POST parameter | Web server / WAF access logs | Classic SQLi probe signature; `' OR 1=1 --` specifically is one of the most common auth-bypass/dump payloads and should be an auto-block/alert pattern on any WAF |
| A single request returning an anomalously large result set from a lookup endpoint designed to return one record | Application logs / response size monitoring | The dump here (41 records from a single-identity lookup form) is the kind of anomaly that response-size-based anomaly detection is built to catch |
| `<script>`, `javascript:`, `onerror=`, or similar tokens in a URL query string, especially URL-encoded | Web server access logs | XSS attempt signature, as documented in the companion finding |
| Plaintext passwords present in a data dump or database export | Any exposed data | A password storage design flaw, not an attack signature, but confirms the blast radius of this SQLi is total account compromise, not just data disclosure |
| `sqlmap`-default `User-Agent` string, or a rapid burst of requests with systematically varying parameter values and consistent timing deltas (`SLEEP(5)` and multiples) against the same endpoint | Web server access logs | Classic automated-SQLi-tool fingerprint; sqlmap's default User-Agent is trivially blockable, though a competent attacker will always override it — timing/volume-based detection is the more durable signal |
| A database connection identified as `root@localhost` (or any DBA-privileged account) serving ordinary application queries | Database audit logs / `--current-user`-equivalent monitoring | Confirms the application is not following least-privilege database access, independent of whether an injection is ever found |

## 7. MITRE ATT&CK mapping

| Tactic | Technique | Applies to |
|---|---|---|
| Initial Access | T1190 — Exploit Public-Facing Application | SQLi against the unauthenticated lookup form, manual and automated alike |
| Credential Access | T1552 — Unsecured Credentials | Plaintext application passwords recovered directly from the SQLi dump, no cracking needed |
| Credential Access | T1110.002 — Password Cracking | sqlmap's dictionary-based cracking attempt against the recovered `root` MySQL password hash (unsuccessful here) |
| Discovery | T1082 / T1083 (approximate) — System/File and Directory Discovery equivalents for a database context | sqlmap's `--dbs` and `--tables` enumeration of databases and schema, the closest ATT&CK analogue for database-layer reconnaissance via SQLi |
| Privilege Escalation (context, not exploited) | — (no single clean technique ID) | The web application's database account itself already running as `root@localhost` is a standing privilege-escalation *precondition* rather than an escalation technique performed in this exercise |
| Initial Access | T1189 — Drive-by Compromise | Reflected XSS, if a victim were to load a crafted URL |
| Initial Access (delivery) | T1566.002 — Spearphishing Link | Realistic delivery mechanism for the reflected XSS, since it requires a victim to submit the malicious request |
| Credential Access / Collection | T1539 — Steal Web Session Cookie | Logical next step from the XSS (not performed here) |

## 8. Detection

### 8.1 Verified against this evidence

- The raw SQL error, including the injected `'`, is visible verbatim in the HTTP response — any logging of response bodies or error rates for this host would surface the same string.
- The `' OR 1=1 -- ` payload and the resulting "41 records found" are both directly visible in the request/response pair.
- sqlmap's own terminal output is itself a complete evidence trail: every payload it sent, the confirmed injection techniques, the recovered `current user`, the password hash, and the enumerated databases/tables/rows are all visible verbatim in its logs — equivalent to what a WAF or reverse proxy access log would capture had this traffic passed through one.

### 8.2 Proposed, untested (no WAF/IDS/SIEM present on this lab)

- A WAF rule flagging SQL metacharacters and boolean-injection idioms (`' OR `, `-- `, `UNION SELECT`) in query parameters would catch both payloads used here, though — as with the XSS finding — a signature list is never a substitute for parameterized queries.
- Alerting on HTTP 500 responses (or any response containing a stack trace / file path) from a public-facing endpoint is a cheap, high-value detection: a correctly configured production app should never leak this, so any instance of it appearing is itself an incident-worthy signal, independent of whether it was an attack or a bug.
- Response-size anomaly detection on lookup/search endpoints (alerting when a single-record-lookup endpoint returns an unusually large result set) would have caught the boolean-based dump even without recognizing the payload itself.
- Request-timing anomaly detection (a burst of otherwise-identical requests each delayed by a growing, deliberate multiple of a fixed interval) would catch time-based blind SQLi specifically — the one technique here that leaves no distinctive content in either the request or the response, only timing.
- Database-side auditing of which account an application connects as (alerting if it is ever `root` or another DBA-privileged account rather than a scoped service account) is a detection independent of the web layer entirely, and would have flagged this application's configuration before any injection was ever attempted.

### 8.3 Illustrative rules (untested)

```yaml
title: SQL Error Disclosure in HTTP Response
status: experimental
description: Detects a database error (stack trace, file path, or SQL syntax error text) reflected back in an HTTP response body, consistent with unhandled SQLi probing.
logsource:
  category: webserver
detection:
  selection:
    http_response_body|contains:
      - 'You have an error in your SQL syntax'
      - 'mysqli_sql_exception'
      - '.php on line'
  condition: selection
level: high
```

```yaml
title: Boolean-Based SQLi Auth Bypass Pattern
status: experimental
description: Detects classic boolean-based SQL injection / auth bypass payloads in request parameters.
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - "' OR 1=1"
      - "' OR '1'='1"
      - '--+'
      - 'UNION SELECT'
  condition: selection
falsepositives:
  - Authorized security testing
level: high
```

```yaml
title: Database Connection Using a Privileged Account for Application Traffic
status: experimental
description: Detects an application-tier database connection authenticating as root or another administrative account, which should never serve ordinary application queries.
logsource:
  category: database
detection:
  selection:
    db_user:
      - 'root'
      - 'admin'
      - 'sa'
  condition: selection
falsepositives:
  - Intentional administrative maintenance connections (should be rare and short-lived)
level: medium
```

## 9. Mitigation recommendations

1. **Parameterized queries / prepared statements** are the actual fix for the SQLi — string concatenation into SQL should never be used for user-controlled input, regardless of any validation layered on top.
2. **Never return raw database errors or stack traces to the client.** Log them server-side; show the user a generic error. This alone would have hidden the exact query shape that made exploitation trivial here.
3. **Hash passwords** (bcrypt/argon2, never plaintext or fast unsalted hashes) so that a future data exposure — from this SQLi or any other cause — does not hand over usable credentials directly.
4. **Context-aware output encoding** for the XSS: HTML-entity-encode any user-controlled value placed into HTML markup.
5. **Content Security Policy (CSP)** without `'unsafe-inline'` would stop the injected `<script>` from executing even if encoding is missed elsewhere.
6. **Least-privilege database account** for the application's own DB connection limits how much a successful SQLi can see or do, independent of fixing the injection itself. This exercise found the application connecting as `root@localhost` — the single highest-value fix on this list, since it alone would have turned the sqlmap dump from "every database on the server" into "the one schema this application actually needs."
7. **Rate-limiting and WAF/IDS deployment** in front of the application would not fix the underlying bug, but would materially slow or block the kind of fast, automated, high-volume exploitation sqlmap demonstrated here — buying detection and response time that a purely signature-based or purely architectural fix does not by itself provide.

## 10. Lessons learned (Blue Team perspective)

- Treat one injectable parameter as a candidate for *every* injection class relevant to how it's used downstream, not just the first one confirmed — the same field here was independently vulnerable to SQLi and XSS for unrelated reasons.
- A verbose database error is not just an availability nuisance; it is reconnaissance handed to the attacker for free, and its presence should be treated as a finding in its own right even before anything is exploited with it.
- Boolean-based SQLi against an unauthenticated endpoint can be a full data-exposure event with zero prior access — there is no "bypass the login first" step when the vulnerable form never required a valid session to begin with.
- Plaintext password storage turns any future data exposure (SQLi, backup leak, insider access) into full account compromise instead of a secondary cracking problem — it is a standing amplifier for every other finding in this application.
- Automated tooling (sqlmap) reaches the same conclusion as careful manual testing, then keeps going — fingerprinting, privilege discovery, schema mapping, and threaded extraction, all from one captured request. The defensive takeaway is not "automation makes attacks worse" so much as "assume whatever a human attacker finds manually, a scripted follow-up will extract completely and quickly" — detection and mitigation both need to account for that gap in speed and depth, not just for the initial finding.
- A database account's own privilege level is a finding independent of any specific vulnerability. `root@localhost` serving application traffic would have been worth flagging in a configuration review even before any injection was ever tested.

## 11. References

- MITRE CWE-89 — https://cwe.mitre.org/data/definitions/89.html
- MITRE CWE-79 — https://cwe.mitre.org/data/definitions/79.html
- OWASP Top 10:2021 A03 — Injection — https://owasp.org/Top10/A03_2021-Injection/
- OWASP, SQL Injection — https://owasp.org/www-community/attacks/SQL_Injection
- OWASP, Cross-Site Scripting (XSS) — https://owasp.org/www-community/attacks/xss/
- OWASP Mutillidae II project — https://github.com/webpwnized/mutillidae
- sqlmap project and usage documentation — https://sqlmap.org
- MITRE ATT&CK, T1190 (Exploit Public-Facing Application) — https://attack.mitre.org/techniques/T1190/
- MITRE ATT&CK, T1552 (Unsecured Credentials) — https://attack.mitre.org/techniques/T1552/
- MITRE ATT&CK, T1110.002 (Password Cracking) — https://attack.mitre.org/techniques/T1110/002/
- MITRE ATT&CK, T1189 (Drive-by Compromise) — https://attack.mitre.org/techniques/T1189/
- MITRE ATT&CK, T1566.002 (Spearphishing Link) — https://attack.mitre.org/techniques/T1566/002/
- MITRE ATT&CK, T1539 (Steal Web Session Cookie) — https://attack.mitre.org/techniques/T1539/
- Companion writeups in this repository: BlueKeep (CVE-2019-0708), ProFTPD mod_copy (CVE-2015-3306), UnrealIRCd (CVE-2010-2075), WPA2 handshake capture/crack + deauth DoS

---

*This document was produced as part of a security operations (SOC) training lab exercise. Own hardware, intentionally vulnerable practice application, no impact on third parties. This version adds the automated sqlmap exploitation phase to the original manual SQLi/XSS findings; further phases may be appended as the exercise continues.*
