# Invoke-WinHealthCheck

[![CI](https://github.com/cybercom0101/Invoke-WinHealthCheck/actions/workflows/ci.yml/badge.svg)](https://github.com/cybercom0101/Invoke-WinHealthCheck/actions/workflows/ci.yml)
[![PowerShell](https://img.shields.io/badge/PowerShell-4.0%2B-blue.svg)](https://learn.microsoft.com/powershell/)
[![Read-only](https://img.shields.io/badge/mode-read--only-brightgreen.svg)](#what-it-does-and-does-not-do-to-your-machine)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**A read-only Windows health and security check that maps its findings to UAE regulatory frameworks.**

Run one PowerShell script on a Windows PC or server and get a single HTML report: what is wrong, what to fix first, and which controls in the **UAE IA Standard, CBUAE, DFSA, ADHICS and ISO 27001** each finding affects.

It is built for IT teams at UAE banks, exchange houses, healthcare providers and DIFC firms who need to show auditors technical evidence, and for consultants who want a fast first look at a host before an engagement.

![Sample report](docs/report-screenshot.png)

> **This is not a compliance audit.** It collects technical evidence from one host. Policies, processes and governance requirements must be assessed separately. See [Limitations](#limitations).

---

## Contents

- [Quick start](#quick-start)
- [What it checks](#what-it-checks)
- [Frameworks and sources](#frameworks-and-sources)
- [The report](#the-report)
- [Parameters](#parameters)
- [What it does and does not do to your machine](#what-it-does-and-does-not-do-to-your-machine)
- [Limitations](#limitations)
- [Tested on](#tested-on)
- [Contributing](#contributing)
- [Author](#author)
- [License](#license)

---

## Quick start

1. Download `Invoke-WinHealthCheck.ps1`.
2. Open PowerShell **as Administrator** (right-click, *Run as administrator*).
3. Run:

```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-WinHealthCheck.ps1
```

The report is saved to your Desktop as `HealthCheck_<HOSTNAME>_<date>.html` and opens in your browser. A full scan takes around 20–30 seconds, plus a few minutes for the Windows Update scan.

Show only the frameworks that apply to you:

```powershell
.\Invoke-WinHealthCheck.ps1 -Framework CBUAE,UAEIA     # exchange houses and banks
.\Invoke-WinHealthCheck.ps1 -Framework ADHICS,UAEIA    # Abu Dhabi healthcare
.\Invoke-WinHealthCheck.ps1 -Framework DFSA            # DIFC firms
```

Faster run without the Windows Update scan, with a CSV copy of the results:

```powershell
.\Invoke-WinHealthCheck.ps1 -SkipUpdateScan -ExportCsv
```

It runs without administrator rights too, but the BitLocker, Secure Boot and Security event log checks will be skipped.

---

## What it checks

38 checks in nine areas. Every result is **Pass**, **Warning**, **Fail** or **Info**, with a plain-language fix for anything that isn't a pass.

| Area | Checks |
|---|---|
| **System** | Windows version still supported, uptime, pending reboot, disk space per drive, memory, CPU, automatic services that have stopped |
| **Patching** | Date of the last installed update, missing updates from Windows Update |
| **Protection** | Antivirus status and signature age (Defender or third-party), EDR/AV agents present (CrowdStrike, SentinelOne, Sophos, Sangfor, Trend Micro, ESET and others), Windows Firewall on every profile, BitLocker on the system drive, Secure Boot |
| **Hardening** | User Account Control, SMBv1, SMB signing, Remote Desktop and Network Level Authentication, PowerShell script block logging, AutoRun, automatic screen lock, time synchronisation |
| **Credentials** | WDigest cleartext passwords, LSA protection, LLMNR, NetBIOS over TCP/IP |
| **Accounts** | Local Administrators members, LAPS, Guest and built-in Administrator accounts, accounts with no password required, non-expiring passwords, stale accounts, password length and lockout policy |
| **Network** | Listening ports with the owning process, risky services (FTP, Telnet, VNC, Redis, MongoDB, PostgreSQL, BitTorrent and others), DNS servers, outbound HTTPS |
| **Persistence** | Startup programs and non-Microsoft scheduled tasks. Entries are flagged when they run from temp folders, use encoded PowerShell or download commands, or run an **unsigned** program from a user folder. Signed apps such as Teams or Zoom are not flagged. |
| **Event logs** | Failed logons with top accounts and source IPs, Security log cleared in the last 30 days, system errors (routine Schannel TLS alerts are counted separately), unexpected shutdowns |

The credential and network checks reflect what attackers actually use on internal networks: LLMNR and NetBIOS poisoning, missing SMB signing (NTLM relay), cleartext credentials in LSASS, and shared local admin passwords.

---

## Frameworks and sources

Every control reference was taken from the official published text, not from secondary summaries.

| Switch | Framework | Version | Source |
|---|---|---|---|
| `UAEIA` | UAE Information Assurance Standard | v2.1, November 2025 | UAE Cyber Security Council (csc.gov.ae) |
| `CBUAE` | Operational Risk Management Regulation, Article 8 *ICT and Cybersecurity Management* | C 1/2026, in force 14 September 2026 | CBUAE Rulebook (rulebook.centralbank.ae) |
| `DFSA` | DFSA Rulebook GEN 5.5 *Cyber Risk Management* | Current rulebook | dfsaen.thomsonreuters.com |
| `ADHICS` | Abu Dhabi Healthcare Information and Cyber Security Standard | v2, effective August 2024 | Department of Health Abu Dhabi (doh.gov.ae) |
| `ISO27001` | ISO/IEC 27001:2022 Annex A | 2022 (Amd 1:2024 does not change Annex A) | Control numbers and titles only |

Some examples of how checks map to controls:

| Check | UAE IA | CBUAE | DFSA | ADHICS | ISO 27001 |
|---|---|---|---|---|---|
| Missing updates | T3.3.2 | 8.6.6 | GEN 5.5.11 | CO 8.1 | A.8.8 |
| Windows Firewall | T4.1.1 | 8.6.3 | GEN 5.5.7 | CO 12.1 | A.8.20 |
| BitLocker | T3.4.2, T1.5.1 | 8.3 | GEN 5.5.12 | SA 3.1 | A.8.24 |
| AutoRun disabled | T3.1.6, T1.4.1 | 8.6.3 | GEN 5.5.6 | AM 4.2 | A.7.10 |
| LAPS | T5.2.3 | 8.6.3 | GEN 5.5.8 | AC 2.3 | A.8.2 |
| Unsupported Windows version | T3.3.2 | 8.8 | GEN 5.5.11 | CO 8.1 | A.8.8 |

The full mapping is a single table near the top of the script (`$ControlMap`), so you can review it or adapt it to your own audit scope.

**Not included:** DESC ISR v3.1 (Dubai government entities), because its full text is not publicly available, and ADGM FSRA cyber rules. Both can be added.

---

## The report

One self-contained HTML file. It loads nothing from the internet, works offline, and prints cleanly to PDF.

- **Score and verdict.** A score out of 100 and one sentence on where the host stands. Warnings count as half a point; Info items are not scored.
- **Controls at a glance.** A row of tiles for each framework, one tile per control, coloured *Not met*, *Partly met*, *Met* or *Not assessed*. Hover over a tile to see its evidence, or click it to jump to the detail.
- **Fix first.** Failures, then warnings, in priority order. Each says what was found, how to fix it, and which controls it affects.
- **All findings.** Every check grouped by area, with a filter for Fail, Warning, Pass or Info.
- **Compliance detail.** For each framework, every control with its status and the checks that support it.
- **This host.** OS, model, serial number, IP addresses, who ran the scan and when.
- **References.** The source and version of every framework.

**How a control is rated:** *Not met* if any mapped check failed, *Partly met* if any raised a warning, *Met* if all scored checks passed, and *Not assessed* if every mapped check was informational only.

Statuses use colour, a symbol (✕ ! ✓ i) and a word, so the report remains readable for colourblind readers and in black-and-white print.

---

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `-Framework` | `All` | One or more of `All`, `UAEIA`, `CBUAE`, `DFSA`, `ADHICS`, `ISO27001`. Comma-separated. |
| `-OutputPath` | Desktop | Full path for the HTML report. Falls back to `%TEMP%` if there is no Desktop (for example, when running as SYSTEM). |
| `-SkipUpdateScan` | off | Skips the online Windows Update scan for missing patches. Much faster. |
| `-EventHours` | `24` | How many hours of event logs to review (1–720). |
| `-ExportCsv` | off | Also saves the results, including control references, as a CSV next to the report. |
| `-NoOpen` | off | Does not open the report in the browser when finished. |

At the end of each run the console shows the score, every failure, and the three slowest checks.

---

## What it does and does not do to your machine

**It changes nothing.** Every check only reads settings, registry values, event logs and service state. No setting is modified, nothing is installed, and no files are written apart from the report (and the CSV, if requested).

**Network activity:**
- The Windows Update scan contacts Windows Update or your WSUS server. Use `-SkipUpdateScan` to avoid this.
- The connectivity check opens one HTTPS connection to `www.microsoft.com`.
- No results are sent anywhere. The report stays on the machine.

**Treat the report as confidential.** It contains the hostname, serial number, IP addresses, local account names, listening services and security weaknesses of the host.

---

## Limitations

Read these before relying on the results:

- **It is technical evidence for one host, not a compliance audit.** A *Met* control means the technical settings checked here are in place on this machine. It does not mean the organisation complies with that control.
- **The control mappings are judgement calls.** They were built from the official texts by a practitioner, but auditors may map some checks differently. Review `$ControlMap` against your audit scope.
- **Local password policy only.** On domain-joined machines, the domain policy and any fine-grained password policies apply to domain accounts. The report notes this but does not read them.
- **English Windows only for two checks.** The password policy and time sync checks read text output from `net accounts` and `w32tm`. On other display languages they report *Could not check* rather than a wrong result.
- **The screen lock check** reads the machine inactivity limit and the current user's screen saver policy only.
- **EDR detection is by service name.** An agent not on the list will not be named, although the antivirus check still uses Windows Security Center.
- **One machine at a time.** For many endpoints, deploy it through GPO, Intune or a remote session and collect the reports or CSVs.
- **The script is not code-signed.** Environments that block unsigned scripts will need `-ExecutionPolicy Bypass` for the run, or to sign it with an internal certificate.

---

## Tested on

| Environment | Status |
|---|---|
| Windows 11 Pro (workgroup), Windows PowerShell 5.1, run as Administrator | Tested |
| Domain-joined Windows 10/11 | Not yet tested |
| Windows Server 2016 / 2019 / 2022, including domain controllers | Not yet tested |
| PowerShell 7 | Parses and runs; Windows checks not yet tested |

Results from other environments are very welcome. Please open an issue with the console output.

---

## Contributing

Issues and pull requests are welcome, especially:

- test results from domain-joined machines and Windows Server
- corrections to control mappings, with a reference to the official text
- additional frameworks (ADGM FSRA, DESC ISR, NCA ECC, PCI DSS)
- detection rules for EDR and AV agents not yet on the list

Please keep the script **read-only** and **pure ASCII**, because Windows PowerShell 5.1 misreads non-ASCII characters in files saved without a byte-order mark.

---

## Author

**Mohammed Fahad**, Offensive Security Consultant, Dubai, UAE

- LinkedIn: [mohammed-fahad-cybercom](https://www.linkedin.com/in/mohammed-fahad-cybercom)
- GitHub: [cybercom0101](https://github.com/cybercom0101)
- Medium: *Breaking the Web* series

---

## License

Released under the [MIT License](LICENSE). The framework names and control references belong to their respective issuers: the UAE Cyber Security Council, the Central Bank of the UAE, the DFSA, the Department of Health Abu Dhabi and ISO. This project is not affiliated with or endorsed by any of them.
