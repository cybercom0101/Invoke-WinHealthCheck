# Changelog

Notable changes to Invoke-WinHealthCheck. Format follows
[Keep a Changelog](https://keepachangelog.com/); versioning is
[Semantic](https://semver.org/).

## [1.0.0] - 2026-11-30

First stable release. Validated by running on Windows Server 2016, Server
2012 R2, Windows 10 and Windows 11 / Server 2025.

### Added
- Read-only Windows health and security check producing a single self-contained
  HTML report: findings, a fix-first order, and the regulatory control each
  finding affects.
- Control mapping to UAE IA v2.1, CBUAE C 1/2026, DFSA GEN 5.5, ADHICS v2 and
  ISO/IEC 27001:2022, with a "Controls at a glance" view.
- `-Framework` selection, `-EventHours`, CSV export and other parameters.
- GitHub Actions CI: PowerShell parse validation on Windows plus
  PSScriptAnalyzer.

### Fixed
- `-Framework` parsing on older PowerShell hosts (Windows Server 2012 R2 /
  Windows PowerShell 4.0): a comma-joined value is now normalized and
  positional binding no longer mis-binds a stray token.
