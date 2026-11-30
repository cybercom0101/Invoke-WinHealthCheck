# Contributing

Fixes and new checks are welcome. The goal is a single, dependency-free,
read-only script that any Windows admin can run and trust.

## Ground rules

- **One script, no dependencies.** Everything lives in
  `Invoke-WinHealthCheck.ps1`. No modules to install, no network calls.
- **Read-only.** The script must never change the host it inspects. It only
  reads configuration and writes its HTML report to the output path.
- **Compatible down to Windows PowerShell 4.0 / Server 2012 R2.** Avoid syntax
  and cmdlets that only exist in newer hosts; test positional and comma-joined
  parameter values.

## Before opening a PR

- The script must parse cleanly:

  ```powershell
  $e=$null
  [System.Management.Automation.Language.Parser]::ParseFile(
    "$PWD/Invoke-WinHealthCheck.ps1",[ref]$null,[ref]$e) | Out-Null
  $e
  ```

- Run `Invoke-ScriptAnalyzer` and address any new warnings you introduce.
- If you add a check, map it to the relevant control(s) in the frameworks the
  report already covers, and note the change in `CHANGELOG.md`.

CI runs the parse check and PSScriptAnalyzer on every push.
