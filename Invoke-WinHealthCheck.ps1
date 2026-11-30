<#
.SYNOPSIS
    Windows Health & Security Check (UAE Compliance Edition) - one-page HTML report for IT staff.

.DESCRIPTION
    Runs ~40 read-only checks across system health, patching, endpoint protection,
    hardening, credential protection, accounts, network exposure and event logs.
    Every check gets a PASS / WARN / FAIL / INFO status and a fix tip, and the
    results are written to a self-contained HTML report with an overall score.

    Each check is mapped to the controls it provides technical evidence for in:
      - UAE IA Standard v2.1 (UAE Cyber Security Council, November 2025)
      - CBUAE Operational Risk Management Regulation C 1/2026, Article 8
      - DFSA Rulebook GEN 5.5 (Cyber Risk Management)
      - ADHICS v2 (Department of Health Abu Dhabi, August 2024)
      - ISO/IEC 27001:2022 Annex A
    The report adds a per-framework compliance view. This is technical evidence for
    one host only - it is NOT a full compliance audit (policies, processes and
    governance controls still need to be assessed separately).

    The script makes NO changes to the machine.
    Run it as Administrator for full coverage (BitLocker, Secure Boot, Security log).

.PARAMETER Framework
    Which framework(s) to show in the compliance view: All (default), UAEIA, CBUAE,
    DFSA, ADHICS, ISO27001. Several can be given: -Framework UAEIA,CBUAE

.PARAMETER OutputPath
    Where to save the HTML report. Default: Desktop (or %TEMP%) \ HealthCheck_<HOST>_<date>.html

.PARAMETER SkipUpdateScan
    Skip the online Windows Update scan for missing patches (it can take a few minutes).

.PARAMETER EventHours
    How far back to look in the event logs. Default: 24 hours.

.PARAMETER ExportCsv
    Also save the results as a CSV next to the HTML report.

.PARAMETER NoOpen
    Don't open the report in the browser when finished.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Invoke-WinHealthCheck.ps1

.EXAMPLE
    .\Invoke-WinHealthCheck.ps1 -SkipUpdateScan -ExportCsv -OutputPath C:\Reports\pc01.html

.EXAMPLE
    .\Invoke-WinHealthCheck.ps1 -Framework CBUAE,UAEIA      # exchange house / bank
    .\Invoke-WinHealthCheck.ps1 -Framework ADHICS,UAEIA     # Abu Dhabi healthcare
    .\Invoke-WinHealthCheck.ps1 -Framework DFSA             # DIFC firm

.NOTES
    Author : Mohammed Fahad (cybercom0101)
    Version: 3.0
    Works on Windows 10/11 and Windows Server 2016+ with Windows PowerShell 5.1 or PowerShell 7.
    Control mappings were built from the official published texts (see the report's
    References section). Validate them against your own audit scope before relying on them.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string[]]$Framework = @('All'),
    [string]$OutputPath,
    [switch]$SkipUpdateScan,
    [ValidateRange(1, 720)][int]$EventHours = 24,
    [switch]$ExportCsv,
    [switch]$NoOpen
)

# Normalize -Framework. powershell.exe -File on older hosts (e.g. Server 2012)
# can split a comma-joined value into separate tokens; PositionalBinding=$false
# above stops a stray token binding to the wrong parameter, and this splits any
# comma-joined element so "UAEIA,CBUAE", 'UAEIA','CBUAE' and UAEIA,CBUAE all work.
$Framework = @($Framework | ForEach-Object { $_ -split ',' } |
    ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not $Framework) { $Framework = @('All') }

$ScriptVersion = '3.0'
$StartTime     = Get-Date

# ----------------------------------------------------------------------------
#  Compliance frameworks and control mapping
#  Sources (official texts):
#   UAE IA v2.1  - csc.gov.ae  "UAE INFORMATION ASSURANCE STANDARD.pdf" (Nov 2025, Classification: Open)
#   CBUAE        - rulebook.centralbank.ae  Operational Risk Management Regulation C 1/2026, Art. 8
#   DFSA         - dfsaen.thomsonreuters.com  GEN 5.5 Cyber risk management
#   ADHICS v2    - doh.gov.ae  DOH/SD/ICSO/ADHICS/V2/2024 (effective Aug 2024)
#   ISO 27001    - ISO/IEC 27001:2022 Annex A control numbers
# ----------------------------------------------------------------------------
$Frameworks = [ordered]@{
    UAEIA    = @{ Name = 'UAE IA Standard v2.1';            Source = 'UAE Cyber Security Council, UAE Information Assurance Standard, Version 2.1 (November 2025) - csc.gov.ae' }
    CBUAE    = @{ Name = 'CBUAE C 1/2026 (Art. 8)';         Source = 'Central Bank of the UAE, Operational Risk Management Regulation C 1/2026, Article 8 ICT and Cybersecurity Management (in force 14 Sep 2026) - rulebook.centralbank.ae' }
    DFSA     = @{ Name = 'DFSA GEN 5.5';                    Source = 'DFSA Rulebook, General Module GEN 5.5 Cyber Risk Management - dfsaen.thomsonreuters.com' }
    ADHICS   = @{ Name = 'ADHICS v2';                       Source = 'Department of Health Abu Dhabi, ADHICS Version 2, DOH/SD/ICSO/ADHICS/V2/2024 (effective August 2024) - doh.gov.ae' }
    ISO27001 = @{ Name = 'ISO/IEC 27001:2022';              Source = 'ISO/IEC 27001:2022 Annex A (control references only)' }
}
# Accept -Framework UAEIA,CBUAE both as an array and as one comma-separated string (powershell -File)
$fwReq = @($Framework | ForEach-Object { $_ -split '[,;\s]+' } | Where-Object { $_ })
$bad   = @($fwReq | Where-Object { $_ -ne 'All' -and -not $Frameworks.Contains($_) })
if ($bad) {
    Write-Host ("  Unknown framework(s): {0}. Use: All, {1}" -f ($bad -join ', '), ($Frameworks.Keys -join ', ')) -ForegroundColor Red
    exit 1
}
$SelectedFw = if (-not $fwReq -or $fwReq -contains 'All') { @($Frameworks.Keys) } else { @($Frameworks.Keys | Where-Object { $fwReq -contains $_ }) }

# Pattern (matched against the check name with -like) -> control references
$ControlMap = @(
    @{ P = 'Operating system support';              UAEIA = 'T3.3.2';         CBUAE = '8.8';   DFSA = 'GEN 5.5.11'; ADHICS = 'CO 8.1';  ISO27001 = 'A.8.8' }
    @{ P = 'Uptime';                                UAEIA = 'T3.3.2';         CBUAE = '8.6.6'; DFSA = 'GEN 5.5.11'; ADHICS = 'CO 8.1';  ISO27001 = 'A.8.8' }
    @{ P = 'Pending reboot';                        UAEIA = 'T3.3.2';         CBUAE = '8.6.6'; DFSA = 'GEN 5.5.11'; ADHICS = 'CO 8.1';  ISO27001 = 'A.8.8' }
    @{ P = 'Last update installed';                 UAEIA = 'T3.3.2';         CBUAE = '8.6.6'; DFSA = 'GEN 5.5.11'; ADHICS = 'CO 8.1';  ISO27001 = 'A.8.8' }
    @{ P = 'Missing updates';                       UAEIA = 'T3.3.2';         CBUAE = '8.6.6'; DFSA = 'GEN 5.5.11'; ADHICS = 'CO 8.1';  ISO27001 = 'A.8.8' }
    @{ P = 'Disk space*';                           UAEIA = 'T3.1.5';         CBUAE = '8.3';                        ADHICS = 'CO 3.1';  ISO27001 = 'A.8.6' }
    @{ P = 'Memory usage';                          UAEIA = 'T3.1.5';         CBUAE = '8.3';                        ADHICS = 'CO 3.1';  ISO27001 = 'A.8.6' }
    @{ P = 'CPU load';                              UAEIA = 'T3.1.5';         CBUAE = '8.3';                        ADHICS = 'CO 3.1';  ISO27001 = 'A.8.6' }
    @{ P = 'Auto-start services not running';       UAEIA = 'T3.1.5';         CBUAE = '8.3';                        ADHICS = 'CO 3.1';  ISO27001 = 'A.8.6' }
    @{ P = 'Antivirus';                             UAEIA = 'T3.1.6';         CBUAE = '8.5';   DFSA = 'GEN 5.5.6';  ADHICS = 'CO 4.1';  ISO27001 = 'A.8.7' }
    @{ P = 'Windows Firewall';                      UAEIA = 'T4.1.1';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.7';  ADHICS = 'CO 12.1'; ISO27001 = 'A.8.20' }
    @{ P = 'BitLocker*';                            UAEIA = 'T3.4.2, T1.5.1'; CBUAE = '8.3';   DFSA = 'GEN 5.5.12'; ADHICS = 'SA 3.1';  ISO27001 = 'A.8.24' }
    @{ P = 'Secure Boot';                           UAEIA = 'T1.5.1, T3.1.1'; CBUAE = '8.6.3';                      ADHICS = 'CO 2.1';  ISO27001 = 'A.8.9' }
    @{ P = 'Automatic screen lock';                 UAEIA = 'T1.5.1, T5.3.1'; CBUAE = '8.6.3';                      ADHICS = 'AC 6.1';  ISO27001 = 'A.8.1' }
    @{ P = 'User Account Control';                  UAEIA = 'T5.2.3, T3.1.1'; CBUAE = '8.6.3'; DFSA = 'GEN 5.5.8';  ADHICS = 'AC 2.2';  ISO27001 = 'A.8.2' }
    @{ P = 'SMBv1 protocol';                        UAEIA = 'T3.1.1';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.7';  ADHICS = 'CO 2.1';  ISO27001 = 'A.8.9' }
    @{ P = 'SMB signing';                           UAEIA = 'T3.1.1, T4.1.1'; CBUAE = '8.6.3'; DFSA = 'GEN 5.5.7';  ADHICS = 'CO 2.1';  ISO27001 = 'A.8.20' }
    @{ P = 'Remote Desktop';                        UAEIA = 'T5.3.3';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.9';  ADHICS = 'AC 5.3';  ISO27001 = 'A.8.5' }
    @{ P = 'PowerShell logging';                    UAEIA = 'T3.2.2';         CBUAE = '8.5';   DFSA = 'GEN 5.5.16'; ADHICS = 'CO 6.1';  ISO27001 = 'A.8.15' }
    @{ P = 'AutoRun / AutoPlay';                    UAEIA = 'T3.1.6, T1.4.1'; CBUAE = '8.6.3'; DFSA = 'GEN 5.5.6';  ADHICS = 'AM 4.2';  ISO27001 = 'A.7.10' }
    @{ P = 'Time synchronization';                  UAEIA = 'T3.2.4';         CBUAE = '8.5';   DFSA = 'GEN 5.5.16'; ADHICS = 'CO 6.3';  ISO27001 = 'A.8.17' }
    @{ P = 'WDigest cleartext passwords';           UAEIA = 'T5.4.3';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.9';  ADHICS = 'AC 2.3';  ISO27001 = 'A.5.17' }
    @{ P = 'LSA protection';                        UAEIA = 'T5.4.3, T3.1.1'; CBUAE = '8.6.3';                      ADHICS = 'AC 2.3';  ISO27001 = 'A.5.17' }
    @{ P = 'LLMNR';                                 UAEIA = 'T3.1.1, T4.1.1'; CBUAE = '8.6.3'; DFSA = 'GEN 5.5.7';  ADHICS = 'CO 2.1';  ISO27001 = 'A.8.20' }
    @{ P = 'NetBIOS over TCP/IP';                   UAEIA = 'T3.1.1, T4.1.1'; CBUAE = '8.6.3'; DFSA = 'GEN 5.5.7';  ADHICS = 'CO 2.1';  ISO27001 = 'A.8.20' }
    @{ P = 'Local Administrators group';            UAEIA = 'T5.2.3';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.8';  ADHICS = 'AC 2.2';  ISO27001 = 'A.8.2' }
    @{ P = 'Local admin password management*';      UAEIA = 'T5.2.3';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.8';  ADHICS = 'AC 2.3';  ISO27001 = 'A.8.2' }
    @{ P = 'Built-in Administrator';                UAEIA = 'T5.2.3';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.8';  ADHICS = 'AC 2.2';  ISO27001 = 'A.8.2' }
    @{ P = 'Guest account';                         UAEIA = 'T5.2.2';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.8';  ADHICS = 'AC 6.2';  ISO27001 = 'A.5.18' }
    @{ P = 'Accounts without password requirement'; UAEIA = 'T5.4.3';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.9';  ADHICS = 'AC 2.3';  ISO27001 = 'A.5.17' }
    @{ P = 'Passwords that never expire';           UAEIA = 'T5.4.3';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.9';  ADHICS = 'AC 2.3';  ISO27001 = 'A.5.17' }
    @{ P = 'Stale local accounts';                  UAEIA = 'T5.2.4';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.8';  ADHICS = 'AC 4.1';  ISO27001 = 'A.5.18' }
    @{ P = 'Minimum password length';               UAEIA = 'T5.4.3';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.9';  ADHICS = 'AC 6.2';  ISO27001 = 'A.5.17' }
    @{ P = 'Account lockout';                       UAEIA = 'T5.3.1';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.9';  ADHICS = 'AC 6.1';  ISO27001 = 'A.8.5' }
    @{ P = 'Maximum password age';                  UAEIA = 'T5.4.3';                                               ADHICS = 'AC 6.2';  ISO27001 = 'A.5.17' }
    @{ P = 'Listening ports';                       UAEIA = 'T4.1.1';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.7';  ADHICS = 'AC 5.3';  ISO27001 = 'A.8.20' }
    @{ P = 'Port *';                                UAEIA = 'T4.1.1';         CBUAE = '8.6.3'; DFSA = 'GEN 5.5.7';  ADHICS = 'AC 5.3';  ISO27001 = 'A.8.20' }
    @{ P = 'Startup programs';                      UAEIA = 'T3.1.8';         CBUAE = '8.5';   DFSA = 'GEN 5.5.16'; ADHICS = 'SA 4.1';  ISO27001 = 'A.8.19' }
    @{ P = 'Suspicious startup entries';            UAEIA = 'T3.1.8, T3.2.3'; CBUAE = '8.5';   DFSA = 'GEN 5.5.16'; ADHICS = 'SA 4.1';  ISO27001 = 'A.8.19' }
    @{ P = 'Non-Microsoft scheduled tasks';         UAEIA = 'T3.1.8';         CBUAE = '8.5';   DFSA = 'GEN 5.5.16'; ADHICS = 'SA 4.1';  ISO27001 = 'A.8.19' }
    @{ P = 'Suspicious scheduled tasks';            UAEIA = 'T3.1.8, T3.2.3'; CBUAE = '8.5';   DFSA = 'GEN 5.5.16'; ADHICS = 'SA 4.1';  ISO27001 = 'A.8.19' }
    @{ P = 'Failed logons';                         UAEIA = 'T3.2.3';         CBUAE = '8.5';   DFSA = 'GEN 5.5.16'; ADHICS = 'CO 6.1';  ISO27001 = 'A.8.16' }
    @{ P = 'Security log cleared';                  UAEIA = 'T3.2.2';         CBUAE = '8.5';   DFSA = 'GEN 5.5.16'; ADHICS = 'CO 6.2';  ISO27001 = 'A.8.15' }
    @{ P = 'System errors';                         UAEIA = 'T3.2.3';         CBUAE = '8.3';                        ADHICS = 'CO 6.1';  ISO27001 = 'A.8.16' }
    @{ P = 'Unexpected shutdowns';                  UAEIA = 'T3.2.3';         CBUAE = '8.3';                        ADHICS = 'CO 6.1';  ISO27001 = 'A.8.16' }
)

# Control titles (from the official texts; ISO titles are the Annex A control names)
$ControlTitles = @{
    'UAEIA|T1.4.1' = 'Management of Removable Storage Media'
    'UAEIA|T1.5.1' = 'Security of User Endpoint Devices'
    'UAEIA|T3.1.1' = 'Configuration Management'
    'UAEIA|T3.1.5' = 'Capacity Management'
    'UAEIA|T3.1.6' = 'Controls Against Malware'
    'UAEIA|T3.1.8' = 'Control of Operational Software'
    'UAEIA|T3.2.2' = 'Logging'
    'UAEIA|T3.2.3' = 'Monitoring System Use'
    'UAEIA|T3.2.4' = 'Clock Synchronization'
    'UAEIA|T3.3.2' = 'Management of Technical Vulnerabilities'
    'UAEIA|T3.4.2' = 'Data at Rest and in Motion'
    'UAEIA|T4.1.1' = 'Network Controls'
    'UAEIA|T5.2.2' = 'Access Rights'
    'UAEIA|T5.2.3' = 'Privileged Access Rights'
    'UAEIA|T5.2.4' = 'Review of User Access Rights'
    'UAEIA|T5.3.1' = 'Secure Authentication'
    'UAEIA|T5.3.3' = 'Remote Access'
    'UAEIA|T5.4.3' = 'User Credentials Management System'
    'CBUAE|8.3'    = 'ICT and cybersecurity infrastructure ensuring integrity, confidentiality and availability'
    'CBUAE|8.5'    = 'Protection, detection, response and recovery programmes'
    'CBUAE|8.6.3'  = 'ICT security measures (access control, identity, network security, vulnerability testing)'
    'CBUAE|8.6.6'  = 'ICT operations - change and patch management'
    'CBUAE|8.8'    = 'Renewal or discontinuation of obsolete and unsupported systems'
    'DFSA|GEN 5.5.6'  = 'Up-to-date anti-malware software'
    'DFSA|GEN 5.5.7'  = 'Network security controls and monitoring'
    'DFSA|GEN 5.5.8'  = 'Access rights and least privilege'
    'DFSA|GEN 5.5.9'  = 'Secure access: strong passwords, MFA, encryption'
    'DFSA|GEN 5.5.11' = 'Software update (patch) management'
    'DFSA|GEN 5.5.12' = 'Encryption'
    'DFSA|GEN 5.5.16' = 'Continuous monitoring and detection'
    'ADHICS|AC 2.2' = 'Restriction and control of privileges'
    'ADHICS|AC 2.3' = 'Management of security credentials'
    'ADHICS|AC 4.1' = 'Review of user access and privileges'
    'ADHICS|AC 5.3' = 'Control of diagnostic and configuration ports and services'
    'ADHICS|AC 6.1' = 'Secure log-on and log-off procedures'
    'ADHICS|AC 6.2' = 'Unique user IDs and authentication'
    'ADHICS|AM 4.2' = 'Management of removable media'
    'ADHICS|CO 2.1' = 'Baseline configuration and hardening'
    'ADHICS|CO 3.1' = 'Capacity management'
    'ADHICS|CO 4.1' = 'Malware prevention and detection'
    'ADHICS|CO 6.1' = 'Logging and monitoring procedures'
    'ADHICS|CO 6.2' = 'Centralised log management and protection'
    'ADHICS|CO 6.3' = 'Clock synchronisation'
    'ADHICS|CO 8.1' = 'Updating and patching procedures'
    'ADHICS|CO 12.1' = 'Network management and protection'
    'ADHICS|SA 3.1' = 'Cryptographic controls'
    'ADHICS|SA 4.1' = 'Control of software installation on operational systems'
    'ISO27001|A.5.17' = 'Authentication information'
    'ISO27001|A.5.18' = 'Access rights'
    'ISO27001|A.7.10' = 'Storage media'
    'ISO27001|A.8.1'  = 'User endpoint devices'
    'ISO27001|A.8.2'  = 'Privileged access rights'
    'ISO27001|A.8.5'  = 'Secure authentication'
    'ISO27001|A.8.6'  = 'Capacity management'
    'ISO27001|A.8.7'  = 'Protection against malware'
    'ISO27001|A.8.8'  = 'Management of technical vulnerabilities'
    'ISO27001|A.8.9'  = 'Configuration management'
    'ISO27001|A.8.15' = 'Logging'
    'ISO27001|A.8.16' = 'Monitoring activities'
    'ISO27001|A.8.17' = 'Clock synchronization'
    'ISO27001|A.8.19' = 'Installation of software on operational systems'
    'ISO27001|A.8.20' = 'Networks security'
    'ISO27001|A.8.24' = 'Use of cryptography'
}

function Get-ControlRefs {
    param([string]$CheckName)
    foreach ($m in $ControlMap) { if ($CheckName -like $m.P) { return $m } }
    return $null
}

# ----------------------------------------------------------------------------
#  Helpers
# ----------------------------------------------------------------------------
$script:Results = New-Object System.Collections.Generic.List[object]

function Add-Result {
    param(
        [string]$Category,
        [string]$Check,
        [ValidateSet('Pass', 'Warn', 'Fail', 'Info')][string]$Status,
        [string]$Detail,
        [string]$Fix = ''
    )
    $script:Results.Add([PSCustomObject]@{
        Category = $Category
        Check    = $Check
        Status   = $Status
        Detail   = $Detail
        Fix      = $Fix
    })
}

$script:Timings = New-Object System.Collections.Generic.List[object]
function Invoke-Check {
    param([string]$Category, [string]$Name, [scriptblock]$Script)
    Write-Host ("  [*] {0,-14} {1}" -f $Category, $Name) -ForegroundColor DarkGray
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try { & $Script }
    catch { Add-Result $Category $Name 'Info' ("Could not check: {0}" -f $_.Exception.Message) }
    $sw.Stop()
    $script:Timings.Add([PSCustomObject]@{ Check = $Name; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) })
    if ($sw.Elapsed.TotalSeconds -ge 5) { Write-Host ("      took {0:N1} s" -f $sw.Elapsed.TotalSeconds) -ForegroundColor Yellow }
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

function Enc { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }

# Patterns that often show up in malicious persistence
# Always suspicious: temp/public paths, encoded or download-cradle commands, LOLBin abuse
$SuspiciousPattern = '\\Temp\\|\\Users\\Public\\|\\ProgramData\\[^\\]+\.(exe|ps1|bat|vbs|js)|-enc\b|-EncodedCommand|FromBase64String|mshta|regsvr32.+/i:http|rundll32.+http|bitsadmin.+/transfer|certutil.+-urlcache|DownloadString|IEX\b|Invoke-Expression'

# Returns a reason string if a startup/task command looks suspicious, otherwise $null.
# Programs in user-writable AppData are only flagged when their binary is NOT validly signed,
# so normal per-user installs (Teams, Notion, Zoom, Docker...) are not reported.
function Get-SuspiciousReason {
    param([string]$Command)
    if (-not $Command) { return $null }
    if ($Command -match $SuspiciousPattern) { return 'temp/public path, encoded command or download cradle' }
    if ($Command -notmatch '\\AppData\\') { return $null }
    if ($Command -match '\\Microsoft\\WindowsApps\\') { return $null }   # Microsoft Store app alias
    $exe = if ($Command -match '^\s*"([^"]+)"') { $Matches[1] } elseif ($Command -match '^\s*(.+?\.(exe|com|bat|cmd|ps1|vbs|js))(\s|$)') { $Matches[1] } else { $null }
    if (-not $exe) { return 'runs from AppData (could not resolve binary)' }
    $exe = [Environment]::ExpandEnvironmentVariables($exe)
    if (-not (Test-Path -LiteralPath $exe)) { return 'runs from AppData; binary not found' }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
        if ($sig.Status -eq 'Valid') { return $null }
        return "unsigned binary in AppData ($($sig.Status))"
    } catch { return 'runs from AppData; signature could not be checked' }
}

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $OutputPath) {
    $dir = [Environment]::GetFolderPath('Desktop')
    if (-not $dir -or -not (Test-Path $dir)) { $dir = $env:TEMP }
    if (-not $dir) { $dir = (Get-Location).Path }
    $OutputPath = Join-Path $dir ("HealthCheck_{0}_{1}.html" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmm'))
}

Write-Host ''
Write-Host '  Windows Health & Security Check' -ForegroundColor Cyan
Write-Host ("  Host: {0}   Admin: {1}" -f $env:COMPUTERNAME, $IsAdmin) -ForegroundColor Cyan
if (-not $IsAdmin) {
    Write-Host '  Not running as Administrator - some checks will be skipped.' -ForegroundColor Yellow
}
Write-Host ''

# ----------------------------------------------------------------------------
#  System information (report header)
# ----------------------------------------------------------------------------
$Sys = [ordered]@{}
$os = $null; $isServer = $false; $isDC = $false
try {
    $os   = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $cs   = Get-CimInstance Win32_ComputerSystem  -ErrorAction Stop
    $bios = Get-CimInstance Win32_BIOS            -ErrorAction SilentlyContinue
    $cpu  = Get-CimInstance Win32_Processor       -ErrorAction SilentlyContinue | Select-Object -First 1
    $isServer = $os.ProductType -ne 1
    $isDC     = $os.ProductType -eq 2
    $up       = (Get-Date) - $os.LastBootUpTime

    $Sys['Hostname']     = $env:COMPUTERNAME
    $Sys['OS']           = "{0} (build {1})" -f $os.Caption, $os.BuildNumber
    $Sys['Role']         = if ($isDC) { 'Domain Controller' } elseif ($isServer) { 'Member Server' } else { 'Workstation' }
    $Sys['Domain']       = if ($cs.PartOfDomain) { $cs.Domain } else { "Workgroup ($($cs.Workgroup))" }
    $Sys['Model']        = "{0} {1}" -f $cs.Manufacturer, $cs.Model
    $Sys['Serial']       = $bios.SerialNumber
    $Sys['CPU']          = $cpu.Name
    $Sys['RAM']          = "{0:N1} GB" -f ($cs.TotalPhysicalMemory / 1GB)
    $Sys['Last boot']    = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')
    $Sys['Uptime']       = "{0}d {1}h {2}m" -f $up.Days, $up.Hours, $up.Minutes
    $Sys['IP addresses'] = (Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue |
                            ForEach-Object { $_.IPAddress | Where-Object { $_ -match '^\d+\.' } }) -join ', '
} catch {
    $Sys['Hostname'] = $env:COMPUTERNAME
    $Sys['Note']     = "System information unavailable: $($_.Exception.Message)"
}
$Sys['Run by']  = "{0}\{1}{2}" -f $env:USERDOMAIN, $env:USERNAME, $(if ($IsAdmin) { ' (Administrator)' } else { ' (standard user)' })
$Sys['Scanned'] = $StartTime.ToString('yyyy-MM-dd HH:mm')

# ============================================================================
#  1. SYSTEM HEALTH
# ============================================================================
$C = 'System'

Invoke-Check $C 'Operating system support' {
    if (-not $os) { throw 'OS information unavailable' }
    $cap = $os.Caption; $build = [int]$os.BuildNumber
    if ($cap -match 'Windows (7|8|XP|Vista)|Server 2003|Server 2008|Server 2012') {
        Add-Result $C 'Operating system support' 'Fail' "$cap is end of life and no longer receives security updates." 'Upgrade to a supported Windows version or isolate the machine.'
    } elseif ($cap -match 'Windows 10') {
        Add-Result $C 'Operating system support' 'Warn' "$cap reached end of support in October 2025 (security updates only with ESU)." 'Upgrade to Windows 11, or confirm the device is enrolled in Extended Security Updates.'
    } elseif ($cap -match 'Windows 11' -and $build -lt 26100) {
        Add-Result $C 'Operating system support' 'Warn' "$cap build $build is an older feature release that may be out of support." 'Update to the latest Windows 11 feature release (24H2 or later).'
    } elseif ($cap -match 'Server 2016') {
        Add-Result $C 'Operating system support' 'Warn' "$cap extended support ends January 2027." 'Plan migration to Windows Server 2022/2025.'
    } else {
        Add-Result $C 'Operating system support' 'Pass' "$cap (build $build)"
    }
}

Invoke-Check $C 'Uptime' {
    $up = (Get-Date) - $os.LastBootUpTime
    if ($up.TotalDays -gt 30) {
        Add-Result $C 'Uptime' 'Warn' ("Up for {0:N0} days. Patches often need a reboot to take effect." -f $up.TotalDays) 'Schedule a reboot during the next maintenance window.'
    } else {
        Add-Result $C 'Uptime' 'Pass' ("Up for {0:N1} days." -f $up.TotalDays)
    }
}

Invoke-Check $C 'Pending reboot' {
    $reasons = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reasons += 'Component servicing' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reasons += 'Windows Update' }
    if (Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations') { $reasons += 'Pending file rename' }
    if ($reasons) {
        Add-Result $C 'Pending reboot' 'Warn' ("Reboot pending: {0}" -f ($reasons -join ', ')) 'Reboot the machine to finish installing updates.'
    } else {
        Add-Result $C 'Pending reboot' 'Pass' 'No reboot pending.'
    }
}

Invoke-Check $C 'Disk space' {
    $disks = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop
    foreach ($d in $disks) {
        if (-not $d.Size) { continue }
        $pct  = [math]::Round(($d.FreeSpace / $d.Size) * 100, 1)
        $text = "{0} {1:N1} GB free of {2:N1} GB ({3}%)" -f $d.DeviceID, ($d.FreeSpace / 1GB), ($d.Size / 1GB), $pct
        if     ($pct -lt 10) { Add-Result $C "Disk space $($d.DeviceID)" 'Fail' $text 'Free space now: run Disk Cleanup, clear temp files and old logs, or extend the volume.' }
        elseif ($pct -lt 20) { Add-Result $C "Disk space $($d.DeviceID)" 'Warn' $text 'Plan clean-up or expansion before the disk fills.' }
        else                 { Add-Result $C "Disk space $($d.DeviceID)" 'Pass' $text }
    }
}

Invoke-Check $C 'Memory usage' {
    $freePct = [math]::Round(($os.FreePhysicalMemory / $os.TotalVisibleMemorySize) * 100, 1)
    $text = "{0}% of RAM free ({1:N1} GB of {2:N1} GB)" -f $freePct, ($os.FreePhysicalMemory / 1MB), ($os.TotalVisibleMemorySize / 1MB)
    if ($freePct -lt 10) {
        $top = Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 5 |
               ForEach-Object { "{0} ({1:N0} MB)" -f $_.ProcessName, ($_.WorkingSet64 / 1MB) }
        Add-Result $C 'Memory usage' 'Warn' ("$text. Top: " + ($top -join ', ')) 'Close or investigate the heaviest processes; consider adding RAM.'
    } else {
        Add-Result $C 'Memory usage' 'Pass' $text
    }
}

Invoke-Check $C 'CPU load' {
    $load = (Get-CimInstance Win32_Processor -ErrorAction Stop | Measure-Object LoadPercentage -Average).Average
    if ($load -gt 90) {
        $top = Get-Process | Sort-Object CPU -Descending | Select-Object -First 5 | ForEach-Object { $_.ProcessName }
        Add-Result $C 'CPU load' 'Warn' ("CPU at {0}%. Top by CPU time: {1}" -f $load, ($top -join ', ')) 'Check the busiest processes in Task Manager.'
    } else {
        Add-Result $C 'CPU load' 'Pass' ("CPU at {0}% (snapshot)." -f $load)
    }
}

Invoke-Check $C 'Auto-start services not running' {
    $ignore = @('gupdate','gupdatem','edgeupdate*','GoogleUpdater*','sppsvc','RemoteRegistry','MapsBroker','tiledatamodelsvc',
                'WbioSrvc','CDPSvc','BITS','ShellHWDetection','TrustedInstaller','wuauserv','UsoSvc','DoSvc','WaaSMedicSvc',
                'clr_optimization*','StateRepository','sedsvc','dbupdate*','MozillaMaintenance','AGSService','AdobeARMservice',
                'OneSyncSvc*','CDPUserSvc*','WpnUserService*','DiagTrack','Intel*','IntelAudioService','GISvc','ss_conn_service*',
                'brave*','*UpdateService*','*Updater*')
    # Get-Service reads the Service Control Manager directly; Win32_Service (WMI) can take minutes on some hosts
    $svc = Get-Service -ErrorAction SilentlyContinue | Where-Object { "$($_.StartType)" -eq 'Automatic' -and "$($_.Status)" -ne 'Running' } |
           Where-Object { $n = $_.Name; -not ($ignore | Where-Object { $n -like $_ }) } |
           Where-Object { -not (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)\TriggerInfo") }   # trigger-start services stop by design
    if ($svc) {
        $list = ($svc | Select-Object -First 15 | ForEach-Object { "$($_.DisplayName) [$($_.Name)]" }) -join '; '
        Add-Result $C 'Auto-start services not running' 'Warn' ("{0} service(s): {1}" -f @($svc).Count, $list) 'Check why these services stopped (System event log) and restart them if needed.'
    } else {
        Add-Result $C 'Auto-start services not running' 'Pass' 'All automatic services are running.'
    }
}

# ============================================================================
#  2. PATCHING
# ============================================================================
$C = 'Patching'

Invoke-Check $C 'Last update installed' {
    $hf = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if (-not $hf) { throw 'No hotfix install dates found' }
    $days = [int]((Get-Date) - $hf.InstalledOn).TotalDays
    $text = "Last update {0} installed {1:yyyy-MM-dd} ({2} days ago)." -f $hf.HotFixID, $hf.InstalledOn, $days
    if     ($days -gt 60) { Add-Result $C 'Last update installed' 'Fail' $text 'Machine is missing at least two Patch Tuesday cycles. Run Windows Update now.' }
    elseif ($days -gt 35) { Add-Result $C 'Last update installed' 'Warn' $text 'Missed the last monthly update. Run Windows Update.' }
    else                  { Add-Result $C 'Last update installed' 'Pass' $text }
}

if ($SkipUpdateScan) {
    Add-Result $C 'Missing updates' 'Info' 'Skipped (-SkipUpdateScan).'
} else {
    Invoke-Check $C 'Missing updates' {
        Write-Host '      Querying Windows Update (can take a few minutes)...' -ForegroundColor DarkGray
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $res = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $all = @(); foreach ($u in $res.Updates) { $all += $u }
        $crit = @($all | Where-Object { $_.MsrcSeverity -in @('Critical', 'Important') })
        if ($all.Count -eq 0) {
            Add-Result $C 'Missing updates' 'Pass' 'No missing updates reported by Windows Update.'
        } else {
            $list = ($all | Select-Object -First 10 | ForEach-Object { $_.Title }) -join '; '
            $status = if ($crit.Count -gt 0) { 'Fail' } else { 'Warn' }
            Add-Result $C 'Missing updates' $status ("{0} missing ({1} Critical/Important): {2}" -f $all.Count, $crit.Count, $list) 'Install the pending updates and reboot.'
        }
    }
}

# ============================================================================
#  3. ENDPOINT PROTECTION
# ============================================================================
$C = 'Protection'

$script:ThirdPartyAV = @()
Invoke-Check $C 'Security agents detected' {
    $edr = [ordered]@{
        'CrowdStrike Falcon'              = 'CSFalconService'
        'SentinelOne'                     = 'SentinelAgent'
        'Microsoft Defender for Endpoint' = 'Sense'
        'Sophos'                          = 'Sophos*'
        'Carbon Black'                    = 'CbDefense*'
        'Palo Alto Cortex XDR'            = 'cyserver'
        'Trend Micro'                     = 'ntrtscan*'
        'ESET'                            = 'ekrn'
        'Kaspersky'                       = 'AVP*'
        'Symantec / Broadcom'             = 'SepMasterService'
        'Trellix / McAfee'                = 'mfemms'
        'Bitdefender'                     = 'EPSecurityService'
        'Sangfor'                         = '*Sangfor*'
        'Wazuh'                           = 'WazuhSvc'
        'Elastic Agent'                   = 'Elastic Agent'
    }
    $services = Get-Service -ErrorAction Stop
    $found = foreach ($k in $edr.Keys) {
        $p = $edr[$k]
        $m = $services | Where-Object { $_.Name -like $p -or $_.DisplayName -like $p } | Select-Object -First 1
        if ($m) { "{0} ({1})" -f $k, $m.Status }
    }
    $script:ThirdPartyAV = @($found | Where-Object { $_ -match 'Running' -and $_ -notmatch 'Defender for Endpoint' })
    if ($found) { Add-Result $C 'Security agents detected' 'Info' ($found -join '; ') }
    else        { Add-Result $C 'Security agents detected' 'Info' 'No common third-party EDR/AV agents found.' }
}

Invoke-Check $C 'Antivirus' {
    $mp = $null; try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
    $sc = @()
    if (-not $isServer) {
        try {
            foreach ($p in Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop) {
                $hex = '{0:X6}' -f [int]$p.productState
                $sc += [PSCustomObject]@{
                    Name     = $p.displayName
                    Enabled  = $hex.Substring(2, 2) -in @('10', '11')
                    UpToDate = $hex.Substring(4, 2) -eq '00'
                }
            }
        } catch { }
    }
    $defOn = $mp -and $mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled
    $other = @($sc | Where-Object { $_.Enabled -and $_.Name -notmatch 'Defender' })

    if ($defOn) {
        $age = $mp.AntivirusSignatureAge
        if ($age -gt 3) {
            Add-Result $C 'Antivirus' 'Warn' "Microsoft Defender real-time protection is on, but signatures are $age days old." 'Update Defender signatures (Update-MpSignature) and check update connectivity.'
        } else {
            Add-Result $C 'Antivirus' 'Pass' "Microsoft Defender real-time protection on; signatures $age day(s) old."
        }
    } elseif ($other.Count -gt 0) {
        $stale = @($other | Where-Object { -not $_.UpToDate })
        if ($stale) { Add-Result $C 'Antivirus' 'Warn' ("Third-party AV enabled but reports out-of-date: {0}" -f (($stale.Name) -join ', ')) 'Check the AV console for update failures.' }
        else        { Add-Result $C 'Antivirus' 'Pass' ("Third-party AV enabled and up to date: {0}" -f (($other.Name) -join ', ')) }
    } elseif ($script:ThirdPartyAV.Count -gt 0) {
        Add-Result $C 'Antivirus' 'Pass' ("Defender inactive; third-party agent running: {0}" -f ($script:ThirdPartyAV -join ', ')) 'Confirm in the vendor console that the agent is healthy and in prevention mode.'
    } else {
        Add-Result $C 'Antivirus' 'Fail' 'No active antivirus / real-time protection found.' 'Enable Microsoft Defender real-time protection or install the company EDR agent.'
    }
}

Invoke-Check $C 'Windows Firewall' {
    $prof = Get-NetFirewallProfile -ErrorAction Stop
    $off  = @($prof | Where-Object { -not $_.Enabled })
    if ($off) {
        Add-Result $C 'Windows Firewall' 'Fail' ("Disabled profiles: {0}" -f (($off.Name) -join ', ')) 'Enable the firewall for all profiles (Domain, Private, Public); use rules instead of turning it off.'
    } else {
        Add-Result $C 'Windows Firewall' 'Pass' 'Enabled on Domain, Private and Public profiles.'
    }
}

Invoke-Check $C 'BitLocker (system drive)' {
    if (-not $IsAdmin) { Add-Result $C 'BitLocker (system drive)' 'Info' 'Requires Administrator.'; return }
    $state = $null
    try {
        $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        $state = "$($bl.ProtectionStatus)"; $method = "$($bl.EncryptionMethod)"; $pct = $bl.EncryptionPercentage
    } catch {
        $out = manage-bde -status $env:SystemDrive 2>$null
        if (-not $out) { throw 'BitLocker tools not available' }
        $state  = if ($out -match 'Protection On') { 'On' } else { 'Off' }
        $method = (($out | Select-String 'Encryption Method') -replace '.*:\s*', '')
        $pct    = (($out | Select-String 'Percentage Encrypted') -replace '.*:\s*', '')
    }
    if ($state -eq 'On') {
        Add-Result $C 'BitLocker (system drive)' 'Pass' "Protection on ($method, $pct% encrypted)."
    } else {
        $st = if ($isServer) { 'Warn' } else { 'Fail' }
        Add-Result $C 'BitLocker (system drive)' $st "System drive $env:SystemDrive is not protected by BitLocker." 'Enable BitLocker with TPM and back up the recovery key to AD/Entra ID.'
    }
}

Invoke-Check $C 'Secure Boot' {
    if (-not $IsAdmin) { Add-Result $C 'Secure Boot' 'Info' 'Requires Administrator.'; return }
    try {
        if (Confirm-SecureBootUEFI -ErrorAction Stop) { Add-Result $C 'Secure Boot' 'Pass' 'Secure Boot is enabled.' }
        else { Add-Result $C 'Secure Boot' 'Warn' 'UEFI present but Secure Boot is off.' 'Enable Secure Boot in the UEFI firmware settings.' }
    } catch {
        Add-Result $C 'Secure Boot' 'Warn' 'Secure Boot not supported (legacy BIOS mode or virtual machine without UEFI).' 'Convert to UEFI (mbr2gpt) and enable Secure Boot where possible.'
    }
}

# ============================================================================
#  4. HARDENING
# ============================================================================
$C = 'Hardening'

Invoke-Check $C 'User Account Control' {
    $lua    = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
    $prompt = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin'
    if ($lua -eq 0) {
        Add-Result $C 'User Account Control' 'Fail' 'UAC is disabled - every admin process runs fully elevated.' 'Set EnableLUA=1 (GPO: "User Account Control: Run all administrators in Admin Approval Mode") and reboot.'
    } elseif ($prompt -eq 0) {
        Add-Result $C 'User Account Control' 'Warn' 'UAC is on but admins are elevated without any prompt.' 'Set "Behavior of the elevation prompt for administrators" to "Prompt for consent".'
    } else {
        Add-Result $C 'User Account Control' 'Pass' 'UAC enabled with elevation prompt.'
    }
}

Invoke-Check $C 'SMBv1 protocol' {
    $cfg = Get-SmbServerConfiguration -ErrorAction Stop
    if ($cfg.EnableSMB1Protocol) {
        Add-Result $C 'SMBv1 protocol' 'Fail' 'SMBv1 server is enabled (WannaCry / EternalBlue era protocol).' 'Disable it: Set-SmbServerConfiguration -EnableSMB1Protocol $false'
    } else {
        Add-Result $C 'SMBv1 protocol' 'Pass' 'SMBv1 server disabled.'
    }
    if ($cfg.RequireSecuritySignature) {
        Add-Result $C 'SMB signing' 'Pass' 'SMB server requires signing.'
    } else {
        Add-Result $C 'SMB signing' 'Warn' 'SMB signing is not required - the host is exposed to NTLM relay attacks.' 'Enable "Microsoft network server: Digitally sign communications (always)" via GPO.'
    }
}

Invoke-Check $C 'Remote Desktop' {
    $deny = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    $nla  = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
    if ($deny -eq 1 -or $null -eq $deny) {
        Add-Result $C 'Remote Desktop' 'Pass' 'RDP is disabled.'
    } elseif ($nla -ne 1) {
        Add-Result $C 'Remote Desktop' 'Fail' 'RDP is enabled WITHOUT Network Level Authentication.' 'Require NLA, restrict RDP to admin subnets/VPN, and never expose 3389 to the internet.'
    } elseif ($isServer) {
        Add-Result $C 'Remote Desktop' 'Pass' 'RDP enabled with NLA (expected on servers - ensure access is restricted).'
    } else {
        Add-Result $C 'Remote Desktop' 'Warn' 'RDP enabled on a workstation (NLA on).' 'Disable RDP on workstations unless needed; restrict by firewall to IT subnets.'
    }
}

Invoke-Check $C 'PowerShell logging' {
    $sbl = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    if ($sbl -eq 1) { Add-Result $C 'PowerShell logging' 'Pass' 'Script block logging enabled.' }
    else { Add-Result $C 'PowerShell logging' 'Warn' 'PowerShell script block logging is off - attacker PowerShell activity will not be recorded.' 'Enable "Turn on PowerShell Script Block Logging" via GPO.' }
}

Invoke-Check $C 'AutoRun / AutoPlay' {
    $ar = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
    if ($ar -eq 255) { Add-Result $C 'AutoRun / AutoPlay' 'Pass' 'AutoRun disabled for all drives.' }
    else { Add-Result $C 'AutoRun / AutoPlay' 'Warn' 'AutoRun is not disabled for all drive types (USB malware risk).' 'Set NoDriveTypeAutoRun=255 via GPO ("Turn off AutoPlay: All drives").' }
}

Invoke-Check $C 'Automatic screen lock' {
    $mach = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs'
    $pol  = 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop'
    $usr  = 'HKCU:\Control Panel\Desktop'
    $ssActive = Get-RegValue $pol 'ScreenSaveActive';   if ($null -eq $ssActive) { $ssActive = Get-RegValue $usr 'ScreenSaveActive' }
    $ssSecure = Get-RegValue $pol 'ScreenSaverIsSecure'; if ($null -eq $ssSecure) { $ssSecure = Get-RegValue $usr 'ScreenSaverIsSecure' }
    $ssTime   = Get-RegValue $pol 'ScreenSaveTimeOut';  if ($null -eq $ssTime)   { $ssTime   = Get-RegValue $usr 'ScreenSaveTimeOut' }
    if ($mach -and [int]$mach -gt 0 -and [int]$mach -le 900) {
        Add-Result $C 'Automatic screen lock' 'Pass' "Machine inactivity limit locks the session after $mach seconds."
    } elseif ("$ssActive" -eq '1' -and "$ssSecure" -eq '1' -and $ssTime -and [int]$ssTime -le 900) {
        Add-Result $C 'Automatic screen lock' 'Pass' "Password-protected screen saver after $ssTime seconds (current user)."
    } else {
        $txt = if ($mach) { "Inactivity limit is $mach seconds (longer than 15 minutes)." } else { 'No enforced automatic lock found (no machine inactivity limit or secure screen saver of 15 minutes or less).' }
        Add-Result $C 'Automatic screen lock' 'Warn' $txt 'Set "Interactive logon: Machine inactivity limit" to 900 seconds or less via GPO.'
    }
}

Invoke-Check $C 'Time synchronization' {
    $svc = Get-Service -Name W32Time -ErrorAction SilentlyContinue
    if (-not $svc) { throw 'Windows Time service (W32Time) not found' }
    if ($svc.Status -ne 'Running') {
        $type = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' 'Type'
        $ntp  = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' 'NtpServer'
        Add-Result $C 'Time synchronization' 'Warn' "Windows Time service is $($svc.Status) (start type: $($svc.StartType)); configured source: $type $ntp. The clock is only synchronised when the service runs." 'Set W32Time to Automatic and confirm sync with: w32tm /resync, then w32tm /query /status.'
        return
    }
    $out = @(w32tm /query /status 2>&1 | ForEach-Object { "$_" })
    if (-not $out) { throw 'w32tm returned nothing' }
    $srcLine  = $out | Where-Object { $_ -match '^\s*Source:' } | Select-Object -First 1
    $lastLine = $out | Where-Object { $_ -match '^\s*Last Successful Sync Time:' } | Select-Object -First 1
    $src  = if ($srcLine)  { ("$srcLine" -replace '^\s*Source:\s*', '').Trim() } else { $null }
    $last = if ($lastLine) { ("$lastLine" -replace '^\s*Last Successful Sync Time:\s*', '').Trim() } else { 'unknown' }
    if (-not $src) { throw ("Could not parse w32tm output: " + (($out | Where-Object { $_.Trim() } | Select-Object -First 1) -as [string])) }
    if ($src -match 'Local CMOS Clock|Free-running') {
        Add-Result $C 'Time synchronization' 'Warn' "Clock is not synchronised to a time source (source: $src)." 'Point the host at the domain hierarchy or an approved NTP source; accurate time is needed for log correlation and Kerberos.'
    } else {
        Add-Result $C 'Time synchronization' 'Pass' "Synchronised with $src (last sync: $last)."
    }
}

# ============================================================================
#  5. CREDENTIAL PROTECTION
# ============================================================================
$C = 'Credentials'

Invoke-Check $C 'WDigest cleartext passwords' {
    $wd = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    if ($wd -eq 1) {
        Add-Result $C 'WDigest cleartext passwords' 'Fail' 'UseLogonCredential=1 - passwords are stored in cleartext in LSASS memory (Mimikatz).' 'Set UseLogonCredential to 0 and investigate who changed it (common attacker step).'
    } else {
        Add-Result $C 'WDigest cleartext passwords' 'Pass' 'WDigest does not cache cleartext credentials.'
    }
}

Invoke-Check $C 'LSA protection' {
    $ppl = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    if ($ppl -in 1, 2) { Add-Result $C 'LSA protection' 'Pass' 'LSASS runs as a protected process.' }
    else { Add-Result $C 'LSA protection' 'Warn' 'LSA protection (RunAsPPL) is off - credential dumping from LSASS is easier.' 'Enable RunAsPPL=1 (test drivers/plugins first) and reboot.' }
}

Invoke-Check $C 'LLMNR' {
    $ll = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
    if ($ll -eq 0) { Add-Result $C 'LLMNR' 'Pass' 'LLMNR disabled.' }
    else { Add-Result $C 'LLMNR' 'Warn' 'LLMNR is enabled - attackers can capture password hashes on the LAN (Responder).' 'Disable via GPO: "Turn off multicast name resolution" = Enabled.' }
}

Invoke-Check $C 'NetBIOS over TCP/IP' {
    $ad = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop
    $on = @($ad | Where-Object { $_.TcpipNetbiosOptions -ne 2 })
    if ($on) { Add-Result $C 'NetBIOS over TCP/IP' 'Warn' ("NetBIOS not disabled on: {0}" -f (($on.Description) -join '; ')) 'Disable NetBIOS over TCP/IP on adapters (or via DHCP option) to block NBT-NS poisoning.' }
    else     { Add-Result $C 'NetBIOS over TCP/IP' 'Pass' 'NetBIOS disabled on all active adapters.' }
}

# ============================================================================
#  6. ACCOUNTS
# ============================================================================
$C = 'Accounts'

Invoke-Check $C 'Local Administrators group' {
    $grpName = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $grp = [ADSI]"WinNT://$env:COMPUTERNAME/$grpName,group"
    $members = @($grp.Invoke('Members') | ForEach-Object {
        $path = $_.GetType().InvokeMember('AdsPath', 'GetProperty', $null, $_, $null)
        $parts = ($path -replace '^WinNT://', '') -split '/'
        if ($parts.Count -ge 3) { "$($parts[-2])\$($parts[-1])" } else { $parts -join '\' }
    })
    $text = "{0} member(s): {1}" -f $members.Count, ($members -join ', ')
    if ($members.Count -gt 4) { Add-Result $C 'Local Administrators group' 'Warn' $text 'Remove users who do not need admin rights; use LAPS for the local admin password.' }
    else                      { Add-Result $C 'Local Administrators group' 'Info' $text 'Review that every member still needs admin rights.' }
}

if (-not $isDC) {
    Invoke-Check $C 'Local admin password management (LAPS)' {
        $winLaps = @('HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS') |
                   ForEach-Object { Get-RegValue $_ 'BackupDirectory' } | Where-Object { $_ -in 1, 2 } | Select-Object -First 1
        $legacy  = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled'
        if ($winLaps) {
            $dest = if ($winLaps -eq 1) { 'Microsoft Entra ID' } else { 'Active Directory' }
            Add-Result $C 'Local admin password management (LAPS)' 'Pass' "Windows LAPS is configured (backup to $dest)."
        } elseif ($legacy -eq 1) {
            Add-Result $C 'Local admin password management (LAPS)' 'Pass' 'Legacy Microsoft LAPS (AdmPwd) is enabled.' 'Plan migration to Windows LAPS.'
        } else {
            $st = if ($Sys['Domain'] -like 'Workgroup*') { 'Info' } else { 'Warn' }
            Add-Result $C 'Local admin password management (LAPS)' $st 'No LAPS policy found - local administrator passwords may be identical across machines (pass-the-hash / lateral movement risk).' 'Deploy Windows LAPS via GPO or Intune so every machine has a unique, rotated local admin password.'
        }
    }

    Invoke-Check $C 'Built-in local accounts' {
        $users = Get-LocalUser -ErrorAction Stop
        $admin = $users | Where-Object { $_.SID -like 'S-1-5-*-500' }
        $guest = $users | Where-Object { $_.SID -like 'S-1-5-*-501' }
        if ($guest.Enabled) { Add-Result $C 'Guest account' 'Fail' "Guest account '$($guest.Name)' is enabled." 'Disable the Guest account.' }
        else                { Add-Result $C 'Guest account' 'Pass' 'Guest account disabled.' }
        if ($admin.Enabled) {
            $age = if ($admin.PasswordLastSet) { [int]((Get-Date) - $admin.PasswordLastSet).TotalDays } else { 'unknown' }
            Add-Result $C 'Built-in Administrator' 'Warn' "Built-in Administrator '$($admin.Name)' is enabled (password age: $age days)." 'Disable it, or rotate a unique password per machine with LAPS.'
        } else {
            Add-Result $C 'Built-in Administrator' 'Pass' 'Built-in Administrator disabled.'
        }

        $noPwd = @($users | Where-Object { $_.Enabled -and -not $_.PasswordRequired })
        if ($noPwd) { Add-Result $C 'Accounts without password requirement' 'Fail' ("Enabled accounts that may have a blank password: {0}" -f (($noPwd.Name) -join ', ')) 'Set a password and clear the "password not required" flag (net user <name> /passwordreq:yes).' }

        $never = @($users | Where-Object { $_.Enabled -and $null -eq $_.PasswordExpires })
        if ($never) { Add-Result $C 'Passwords that never expire' 'Warn' ("Enabled local accounts with non-expiring passwords: {0}" -f (($never.Name) -join ', ')) 'Rotate these passwords regularly or manage them with LAPS.' }

        $stale = @($users | Where-Object { $_.Enabled -and $_.LastLogon -and $_.LastLogon -lt (Get-Date).AddDays(-90) })
        if ($stale) { Add-Result $C 'Stale local accounts' 'Warn' ("Enabled but unused for 90+ days: {0}" -f (($stale.Name) -join ', ')) 'Disable or delete accounts that are no longer used.' }
    }
}

Invoke-Check $C 'Password and lockout policy' {
    $na = net accounts 2>$null
    if (-not $na) { throw 'net accounts returned nothing' }
    $get = { param($label) $l = $na | Where-Object { $_ -match "^\s*$([regex]::Escape($label))" } | Select-Object -First 1; if ($l) { ($l -split ':', 2)[1].Trim() } }
    $minLen  = & $get 'Minimum password length'
    $lockout = & $get 'Lockout threshold'
    $maxAge  = & $get 'Maximum password age'
    if ($null -eq $minLen) { throw 'Could not parse net accounts output (non-English Windows?)' }
    $scope = if ($Sys['Domain'] -notlike 'Workgroup*') { ' (local policy; domain accounts follow the domain policy)' } else { '' }

    $n = 0; [void][int]::TryParse($minLen, [ref]$n)
    if     ($n -lt 8)  { Add-Result $C 'Minimum password length' 'Fail' "Minimum length is $minLen$scope." 'Set minimum password length to at least 12 (14+ recommended).' }
    elseif ($n -lt 12) { Add-Result $C 'Minimum password length' 'Warn' "Minimum length is $minLen$scope." 'Raise the minimum password length to 12 or more.' }
    else               { Add-Result $C 'Minimum password length' 'Pass' "Minimum length is $minLen$scope." }

    if ($lockout -match 'Never' -or $lockout -eq '0') {
        Add-Result $C 'Account lockout' 'Warn' "No account lockout threshold$scope - unlimited password guessing." 'Set lockout threshold to 5-10 attempts with a 15-minute lockout.'
    } else {
        Add-Result $C 'Account lockout' 'Pass' "Lockout after $lockout failed attempts$scope."
    }
    Add-Result $C 'Maximum password age' 'Info' "$maxAge$scope"
}

# ============================================================================
#  7. NETWORK EXPOSURE
# ============================================================================
$C = 'Network'

Invoke-Check $C 'Listening ports' {
    $conns = Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1$)' }
    $procs = @{}; Get-Process | ForEach-Object { $procs[[int]$_.Id] = $_.ProcessName }
    $ports = $conns | Group-Object LocalPort | ForEach-Object {
        [PSCustomObject]@{
            Port    = [int]$_.Name
            Process = (($_.Group | ForEach-Object { $procs[[int]$_.OwningProcess] } | Select-Object -Unique) -join '/')
        }
    } | Sort-Object Port

    $low  = @($ports | Where-Object { $_.Port -lt 49152 })
    $high = @($ports | Where-Object { $_.Port -ge 49152 }).Count
    Add-Result $C 'Listening ports' 'Info' ((($low | ForEach-Object { "$($_.Port) ($($_.Process))" }) -join ', ') + $(if ($high) { " + $high dynamic RPC port(s)" } else { '' }))

    $risky = @{
        21   = @('FTP', 'Fail', 'Disable FTP or replace it with SFTP/FTPS.')
        23   = @('Telnet', 'Fail', 'Disable Telnet; use SSH.')
        5900 = @('VNC', 'Fail', 'Remove VNC or restrict it to admin hosts over VPN with strong authentication.')
        5901 = @('VNC', 'Fail', 'Remove VNC or restrict it to admin hosts over VPN with strong authentication.')
        3389 = @('RDP', 'Warn', 'Restrict RDP to admin subnets/VPN; enforce NLA and MFA.')
        5985 = @('WinRM HTTP', 'Warn', 'Restrict WinRM to management hosts; prefer HTTPS (5986).')
        1433 = @('MS SQL', 'Warn', 'Ensure SQL Server is reachable only from the application servers that need it.')
        3306 = @('MySQL', 'Warn', 'Restrict MySQL to the hosts that need it.')
        8080 = @('HTTP alt', 'Warn', 'Confirm this web service is expected and patched.')
        5432 = @('PostgreSQL', 'Warn', 'Bind PostgreSQL to localhost or restrict it to the hosts that need it.')
        6379 = @('Redis', 'Fail', 'Redis is often unauthenticated - bind it to localhost and require AUTH.')
        27017 = @('MongoDB', 'Fail', 'Bind MongoDB to localhost and enable authentication.')
        9200 = @('Elasticsearch', 'Warn', 'Restrict Elasticsearch and enable its security features.')
        6881 = @('BitTorrent', 'Warn', 'Peer-to-peer file sharing on a work device - remove it unless approved.')
    }
    foreach ($p in $ports) {
        if ($risky.ContainsKey($p.Port)) {
            $row = $risky[$p.Port]
            if ($row[0] -eq 'RDP' -or ($row[0] -like 'WinRM*' -and $isServer)) { continue }  # covered by RDP check / expected on servers
            Add-Result $C ("Port {0} {1}" -f $p.Port, $row[0]) $row[1] ("{0} is listening (process: {1})." -f $row[0], $p.Process) $row[2]
        }
    }
}

Invoke-Check $C 'DNS servers' {
    $dns = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.ServerAddresses } |
           ForEach-Object { "{0}: {1}" -f $_.InterfaceAlias, ($_.ServerAddresses -join ', ') }
    Add-Result $C 'DNS servers' 'Info' ($dns -join '; ') 'Domain machines should point only to internal DNS / domain controllers.'
}

Invoke-Check $C 'Internet connectivity' {
    $ok = Test-NetConnection -ComputerName 'www.microsoft.com' -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue
    if ($ok) { Add-Result $C 'Internet connectivity' 'Pass' 'HTTPS to www.microsoft.com works (DNS + outbound 443).' }
    else     { Add-Result $C 'Internet connectivity' 'Info' 'Could not reach www.microsoft.com:443 (expected on isolated servers; otherwise check DNS/proxy/firewall).' }
}

# ============================================================================
#  8. PERSISTENCE (startup items & scheduled tasks)
# ============================================================================
$C = 'Persistence'

Invoke-Check $C 'Startup programs' {
    $items = @(Get-CimInstance Win32_StartupCommand -ErrorAction Stop)
    $sus   = @(foreach ($i in $items) { $why = Get-SuspiciousReason $i.Command; if ($why) { "$($i.Name) [$why]: $($i.Command)" } })
    $list  = ($items | ForEach-Object { "$($_.Name) [$($_.User)]" }) -join '; '
    if ($sus) {
        Add-Result $C 'Suspicious startup entries' 'Warn' ($sus -join ' | ') 'Verify these entries - unsigned programs in user folders, temp paths and encoded commands are common malware persistence.'
    } else {
        Add-Result $C 'Suspicious startup entries' 'Pass' 'No startup entry runs from temp paths, unsigned user-folder binaries or encoded commands.'
    }
    Add-Result $C 'Startup programs' 'Info' ("{0} item(s): {1}" -f $items.Count, $list) 'Remove startup items that are not needed (Task Manager > Startup).'
}

Invoke-Check $C 'Non-Microsoft scheduled tasks' {
    $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })
    $rows = foreach ($t in $tasks) {
        $act = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' && '
        [PSCustomObject]@{ Name = $t.TaskName; RunAs = $t.Principal.UserId; Action = $act }
    }
    $sus = @(foreach ($r in $rows) { $why = Get-SuspiciousReason $r.Action; if ($why) { "$($r.Name) (as $($r.RunAs)) [$why]: $($r.Action)" } })
    if ($sus) {
        Add-Result $C 'Suspicious scheduled tasks' 'Warn' ($sus -join ' | ') 'Investigate these tasks - unsigned binaries in user folders and encoded PowerShell are common persistence techniques.'
    } else {
        Add-Result $C 'Suspicious scheduled tasks' 'Pass' 'No scheduled task runs from temp paths, unsigned user-folder binaries or encoded commands.'
    }
    $list = ($rows | Select-Object -First 25 | ForEach-Object { "$($_.Name) (as $($_.RunAs))" }) -join '; '
    Add-Result $C 'Non-Microsoft scheduled tasks' 'Info' ("{0} active task(s): {1}" -f $tasks.Count, $list) 'Review that each task is known and expected.'
}

# ============================================================================
#  9. EVENT LOGS
# ============================================================================
$C = 'Event logs'
$since = (Get-Date).AddHours(-$EventHours)

if ($IsAdmin) {
    Invoke-Check $C 'Failed logons' {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -ErrorAction SilentlyContinue)
        if ($ev.Count -eq 0) { Add-Result $C 'Failed logons' 'Pass' "No failed logons in the last $EventHours h."; return }
        $topUser = $ev | Group-Object { "$($_.Properties[6].Value)\$($_.Properties[5].Value)" } | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($($_.Count))" }
        $topIP   = $ev | Group-Object { $_.Properties[19].Value } | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($($_.Count))" }
        $text = "{0} failed logons in {1} h. Accounts: {2}. Sources: {3}" -f $ev.Count, $EventHours, ($topUser -join ', '), ($topIP -join ', ')
        if     ($ev.Count -ge 50) { Add-Result $C 'Failed logons' 'Fail' $text 'Possible brute force or password spraying - check the source IPs and lock down exposed services.' }
        elseif ($ev.Count -ge 10) { Add-Result $C 'Failed logons' 'Warn' $text 'Check whether these are users mistyping or a service using an old password.' }
        else                      { Add-Result $C 'Failed logons' 'Pass' $text }
    }

    Invoke-Check $C 'Security log cleared' {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102; StartTime = (Get-Date).AddDays(-30) } -ErrorAction SilentlyContinue)
        if ($ev) {
            $who = ($ev | ForEach-Object { "{0:yyyy-MM-dd HH:mm} by {1}" -f $_.TimeCreated, $_.Properties[1].Value }) -join '; '
            Add-Result $C 'Security log cleared' 'Fail' "The Security log was cleared in the last 30 days: $who" 'Confirm this was authorised - clearing logs is a classic attacker anti-forensics step.'
        } else {
            Add-Result $C 'Security log cleared' 'Pass' 'Security log not cleared in the last 30 days.'
        }
    }
} else {
    Add-Result $C 'Failed logons' 'Info' 'Requires Administrator (Security log).'
    Add-Result $C 'Security log cleared' 'Info' 'Requires Administrator (Security log).'
}

Invoke-Check $C 'System errors' {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2; StartTime = $since } -ErrorAction SilentlyContinue)
    if ($ev.Count -eq 0) { Add-Result $C 'System errors' 'Pass' "No critical/error events in the last $EventHours h."; return }
    $noise = @($ev | Where-Object { $_.ProviderName -eq 'Schannel' }).Count      # TLS handshake alerts - very common, rarely actionable
    $real  = @($ev | Where-Object { $_.ProviderName -ne 'Schannel' })
    $top  = $real | Group-Object ProviderName | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($($_.Count))" }
    $text = "{0} critical/error events in {1} h (excluding {2} Schannel TLS alerts). Top sources: {3}" -f $real.Count, $EventHours, $noise, $(if ($top) { $top -join ', ' } else { 'none' })
    if ($real.Count -ge 50) { Add-Result $C 'System errors' 'Warn' $text 'Review the top sources in Event Viewer > System.' }
    else                  { Add-Result $C 'System errors' 'Info' $text }
}

Invoke-Check $C 'Unexpected shutdowns' {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = (Get-Date).AddDays(-7) } -ErrorAction SilentlyContinue)
    if ($ev) {
        Add-Result $C 'Unexpected shutdowns' 'Warn' ("{0} unexpected shutdown(s)/crash(es) in 7 days. Latest: {1:yyyy-MM-dd HH:mm}" -f $ev.Count, $ev[0].TimeCreated) 'Check power supply/UPS, drivers and overheating; look for BugCheck (1001) events.'
    } else {
        Add-Result $C 'Unexpected shutdowns' 'Pass' 'No unexpected shutdowns in the last 7 days.'
    }
}

# ============================================================================
#  SCORE
# ============================================================================
$AllResults      = $script:Results

# Attach control references to every result
foreach ($res in $AllResults) {
    $map = Get-ControlRefs $res.Check
    foreach ($fw in $Frameworks.Keys) {
        $val = if ($map -and $map.ContainsKey($fw)) { $map[$fw] } else { '' }
        $res | Add-Member -NotePropertyName $fw -NotePropertyValue $val -Force
    }
}

# Build the per-framework compliance view: control -> worst status of the checks mapped to it
$Rank = @{ Fail = 3; Warn = 2; Pass = 1; Info = 0 }
$Compliance = [ordered]@{}
foreach ($fw in $SelectedFw) {
    $ctl = @{}
    foreach ($res in $AllResults) {
        if (-not $res.$fw) { continue }
        foreach ($ref in ($res.$fw -split ',\s*')) {
            if (-not $ctl.ContainsKey($ref)) { $ctl[$ref] = New-Object System.Collections.Generic.List[object] }
            $ctl[$ref].Add($res)
        }
    }
    $rows = foreach ($ref in $ctl.Keys) {
        $worst = ($ctl[$ref] | Sort-Object { $Rank[$_.Status] } -Descending | Select-Object -First 1).Status
        [PSCustomObject]@{
            Ref    = $ref
            Title  = $ControlTitles["$fw|$ref"]
            Status = $worst
            Checks = $ctl[$ref]
            Sort   = (($ref -replace '[^\d\.]', '') -split '\.' | Where-Object { $_ } | ForEach-Object { '{0:D3}' -f [int]$_ }) -join '.'
        }
    }
    $Compliance[$fw] = @($rows | Sort-Object { ($_.Ref -replace '[\d\.\s]', '') }, Sort)
}

$nPass  = @($AllResults | Where-Object Status -eq 'Pass').Count
$nWarn  = @($AllResults | Where-Object Status -eq 'Warn').Count
$nFail  = @($AllResults | Where-Object Status -eq 'Fail').Count
$nInfo  = @($AllResults | Where-Object Status -eq 'Info').Count
$scored = $nPass + $nWarn + $nFail
$Score  = if ($scored) { [int][math]::Round((($nPass + 0.5 * $nWarn) / $scored) * 100) } else { 0 }
$Grade  = if ($Score -ge 85) { 'Good' } elseif ($Score -ge 65) { 'Needs attention' } else { 'At risk' }
$GradeColor = if ($Score -ge 85) { '#1e8e3e' } elseif ($Score -ge 65) { '#e37400' } else { '#d93025' }
$Duration = [int]((Get-Date) - $StartTime).TotalSeconds

# ============================================================================
#  HTML REPORT
#  Design: an inspection document. Bahnschrift (built into Windows 10/11) for
#  headings and figures, Segoe UI for text; no web fonts are loaded. Status
#  colours are reserved and always paired with a glyph and a word.
# ============================================================================
$Glyph = @{ Fail = '&#10005;'; Warn = '!'; Pass = '&#10003;'; Info = 'i' }
$Word  = @{ Fail = 'Fail'; Warn = 'Warning'; Pass = 'Pass'; Info = 'Info' }
$Short = @{ UAEIA = 'UAE IA'; CBUAE = 'CBUAE'; DFSA = 'DFSA'; ADHICS = 'ADHICS'; ISO27001 = 'ISO 27001' }
$CtlWord = @{ Fail = 'Not met'; Warn = 'Partly met'; Pass = 'Met'; Info = 'Not assessed' }

function Get-Pill { param([string]$Status) "<span class='pill s-$Status'><span class='g' aria-hidden='true'>$($Glyph[$Status])</span>$($Word[$Status])</span>" }
function Get-CtlPill { param([string]$Status) "<span class='pill s-$Status'><span class='g' aria-hidden='true'>$($Glyph[$Status])</span>$($CtlWord[$Status])</span>" }
function Get-Anchor { param([string]$Fw, [string]$Ref) ('c-{0}-{1}' -f $Fw, ($Ref -replace '[^A-Za-z0-9]+', '-')).TrimEnd('-') }
function Get-RefChips {
    param($Res)
    $chips = foreach ($fw in $SelectedFw) {
        if ($Res.$fw) { "<span class='ref'><span class='fwn'>$(Enc $Short[$fw])</span> $(Enc $Res.$fw)</span>" }
    }
    if ($chips) { "<div class='refs'>$($chips -join '')</div>" } else { '' }
}
function Get-Plural { param([int]$N, [string]$One, [string]$Many) if ($N -eq 1) { "$N $One" } else { "$N $Many" } }

$css = @'
:root{
  --ink:#13262E;--ink2:#4B5B62;--ink3:#6F7C82;--rule:#DCE2E3;--tint:#F3F6F6;--petrol:#0B5563;--paper:#FFFFFF;
  --fail:#C8322F;--fail-bg:#FCEBEA;--warn:#E39A0B;--warn-bg:#FFF4DE;--warn-ink:#7A4F00;
  --pass:#1E8A3C;--pass-bg:#E7F4EA;--info:#6B777D;--info-bg:#F0F3F4;
  --display:"Bahnschrift","DIN Alternate","DIN 2014","Barlow Semi Condensed","Arial Narrow",sans-serif;
  --text:"Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif;
}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 var(--text);-webkit-font-smoothing:antialiased}
a{color:var(--petrol)}
:focus-visible{outline:3px solid var(--petrol);outline-offset:2px;border-radius:3px}
.band{height:6px;background:var(--petrol)}
.page{max-width:1120px;margin:0 auto;padding:0 32px 56px}

/* Hero */
.hero{display:grid;grid-template-columns:1fr auto;gap:40px;align-items:end;padding:44px 0 8px}
.kind{font:600 16px/1.2 var(--display);color:var(--petrol);margin:0 0 8px}
h1{font:700 clamp(40px,7vw,76px)/.92 var(--display);font-stretch:85%;letter-spacing:-.01em;margin:0;overflow-wrap:anywhere}
.meta{margin:14px 0 0;color:var(--ink2);font-size:14px;display:flex;flex-wrap:wrap;gap:4px 22px}
.meta b{color:var(--ink);font-weight:600}
.seal{display:flex;align-items:center;gap:16px}
.seal svg{width:132px;height:132px;display:block}
.seal .track{fill:none;stroke:var(--rule);stroke-width:10}
.seal .arc{fill:none;stroke-width:10;stroke-linecap:round}
.seal .num{font:700 44px var(--display);fill:var(--ink);text-anchor:middle}
.seal .of{font:500 13px var(--display);fill:var(--ink3);text-anchor:middle}
.grade{font:700 20px/1.1 var(--display);margin:0}
.grade small{display:block;font:400 13px/1.4 var(--text);color:var(--ink3);margin-top:4px;max-width:16ch}
.g-good{color:var(--pass);stroke:var(--pass)}.g-mid{color:#A86F00;stroke:var(--warn)}.g-bad{color:var(--fail);stroke:var(--fail)}
.verdict{font:500 clamp(19px,2.4vw,24px)/1.35 var(--display);max-width:52ch;margin:28px 0 40px}

/* Sections: label column + content */
.sec{display:grid;grid-template-columns:200px minmax(0,1fr);gap:32px;padding:34px 0;border-top:1px solid var(--rule)}
.sec>header h2{font:700 21px/1.15 var(--display);margin:0}
.sec>header p{margin:8px 0 0;color:var(--ink3);font-size:13px;line-height:1.5}

/* Status pill */
.pill{display:inline-flex;align-items:center;gap:6px;font:600 13px/1 var(--display);padding:3px 10px 3px 3px;border-radius:999px;white-space:nowrap}
.pill .g{width:19px;height:19px;border-radius:50%;display:grid;place-items:center;font:700 11px/1 var(--text);color:#fff}
.pill.s-Fail{background:var(--fail-bg);color:var(--fail)}.pill.s-Fail .g{background:var(--fail)}
.pill.s-Warn{background:var(--warn-bg);color:var(--warn-ink)}.pill.s-Warn .g{background:var(--warn);color:#2A1B00}
.pill.s-Pass{background:var(--pass-bg);color:var(--pass)}.pill.s-Pass .g{background:var(--pass)}
.pill.s-Info{background:var(--info-bg);color:var(--ink2)}.pill.s-Info .g{background:#fff;color:var(--info);border:1.5px dashed var(--info)}

/* Control strips (the signature element) */
.fw{margin:0 0 30px}.fw:last-child{margin-bottom:0}
.fw-head{display:flex;flex-wrap:wrap;align-items:baseline;gap:6px 18px;margin:0 0 12px}
.fw-head h3{font:700 18px/1.2 var(--display);margin:0}
.fw-head .tally{font-size:13px;color:var(--ink2)}
.fw-head .tally b{font-weight:600}
.strip{display:flex;flex-wrap:wrap;gap:8px 6px;margin:0;padding:0;list-style:none}
.cell{position:relative;display:flex;flex-direction:column;align-items:center;gap:5px;min-width:56px;padding:0 3px;text-decoration:none;color:var(--ink2)}
.cell .sq{width:44px;height:44px;border-radius:4px;display:grid;place-items:center;font:700 16px/1 var(--text);color:#fff}
.cell .id{font:500 12px/1.1 var(--display);font-variant-numeric:tabular-nums;text-align:center;white-space:nowrap}
.cell.s-Fail .sq{background:var(--fail)}.cell.s-Warn .sq{background:var(--warn);color:#2A1B00}
.cell.s-Pass .sq{background:var(--pass)}.cell.s-Info .sq{background:#fff;color:var(--info);border:2px dashed var(--info)}
.cell:hover .sq,.cell:focus-visible .sq{box-shadow:0 0 0 2px #fff,0 0 0 4px var(--ink)}
.cell .tip{position:absolute;left:50%;bottom:calc(100% + 8px);transform:translateX(-50%);width:max-content;max-width:260px;background:var(--ink);color:#fff;font:400 12.5px/1.4 var(--text);padding:8px 10px;border-radius:6px;pointer-events:none;opacity:0;visibility:hidden;z-index:5;text-align:left}
.cell .tip b{display:block;font:600 13px/1.3 var(--display)}
.cell:hover .tip,.cell:focus-visible .tip{opacity:1;visibility:visible}
.legend{display:flex;flex-wrap:wrap;gap:8px 18px;margin:0 0 24px;font-size:13px;color:var(--ink2)}
.legend span{display:inline-flex;align-items:center;gap:7px}
.legend i{width:16px;height:16px;border-radius:3px;display:inline-grid;place-items:center;font:700 10px/1 var(--text);font-style:normal;color:#fff}
.legend .s-Fail{background:var(--fail)}.legend .s-Warn{background:var(--warn);color:#2A1B00}.legend .s-Pass{background:var(--pass)}.legend .s-Info{background:#fff;color:var(--info);border:1.5px dashed var(--info)}

/* Fix first (a real sequence: priority order) */
ol.fixes{list-style:none;margin:0;padding:0;counter-reset:fx}
.fixes li{counter-increment:fx;display:grid;grid-template-columns:44px minmax(0,1fr);gap:4px 14px;padding:16px 0;border-bottom:1px solid var(--rule)}
.fixes li>*{grid-column:2}
.fixes li:first-child{padding-top:0}.fixes li:last-child{border-bottom:0}
.fixes li::before{content:counter(fx);font:700 26px/1 var(--display);color:var(--ink3);font-variant-numeric:tabular-nums;grid-column:1;grid-row:1 / span 4;padding-top:2px}
.fx-h{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px}
.fx-h b{font:600 17px/1.25 var(--display)}
.fx-d{margin:4px 0 0;color:var(--ink2);font-size:14px;max-width:80ch;overflow-wrap:anywhere}
.fx-do{margin:6px 0 0;font-size:14px;max-width:80ch}
.fx-do strong{font-weight:600}
.refs{display:flex;flex-wrap:wrap;gap:5px;margin-top:8px}
.ref{white-space:nowrap;font:500 12px/1 var(--display);font-variant-numeric:tabular-nums;color:var(--ink2);border:1px solid var(--rule);border-radius:4px;padding:4px 7px;background:#fff}
.ref .fwn{color:var(--petrol);font-weight:700}

/* Findings */
.filter{display:inline-flex;flex-wrap:wrap;border:1px solid var(--rule);border-radius:8px;padding:3px;margin:0 0 22px;gap:2px}
.filter button{font:600 14px/1 var(--display);border:0;background:transparent;color:var(--ink2);padding:8px 12px;border-radius:6px;cursor:pointer}
.filter button[aria-pressed="true"]{background:var(--ink);color:#fff}
.filter button:hover:not([aria-pressed="true"]){background:var(--tint)}
.area{margin:0 0 26px}.area:last-child{margin-bottom:0}
.area h3{font:700 17px/1.2 var(--display);margin:0 0 4px;color:var(--petrol)}
table{width:100%;border-collapse:collapse}
td,th{text-align:left;vertical-align:top;padding:11px 10px 11px 0;border-bottom:1px solid var(--rule);font-size:14px}
th{font:600 13px/1.2 var(--display);color:var(--ink3);padding-top:6px}
td.st{width:124px}td.ck{width:230px;font-weight:600}
td.dt{overflow-wrap:anywhere;color:var(--ink2)}
td.dt .do{color:var(--ink);margin-top:4px}
tr.hit td{background:#FFF7DB;transition:background .2s}
body[data-filter="Fail"] tr[data-s]:not([data-s="Fail"]),
body[data-filter="Warn"] tr[data-s]:not([data-s="Warn"]),
body[data-filter="Pass"] tr[data-s]:not([data-s="Pass"]),
body[data-filter="Info"] tr[data-s]:not([data-s="Info"]){display:none}

/* Compliance detail */
details.cd{border-top:1px solid var(--rule)}
details.cd:last-of-type{border-bottom:1px solid var(--rule)}
details.cd summary{cursor:pointer;list-style:none;display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 16px;padding:14px 0}
details.cd summary::-webkit-details-marker{display:none}
details.cd summary::before{content:"+";font:700 18px/1 var(--display);color:var(--petrol);width:14px}
details.cd[open] summary::before{content:"\2212"}
details.cd summary b{font:700 17px/1.2 var(--display)}
details.cd summary span{font-size:13px;color:var(--ink3)}
details.cd .inner{padding:0 0 18px 30px}
td.cid{width:96px;font:600 14px/1.3 var(--display);font-variant-numeric:tabular-nums;white-space:nowrap}
td.ev{color:var(--ink2);font-size:13.5px}
td.ev div{margin:2px 0}
.src{font-size:12.5px;color:var(--ink3);margin:10px 0 0}

/* System facts */
dl.facts{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:14px 28px;margin:0}
dl.facts div{border-left:2px solid var(--rule);padding-left:12px}
dl.facts dt{font:600 13px/1.2 var(--display);color:var(--ink3)}
dl.facts dd{margin:3px 0 0;font-size:14px;overflow-wrap:anywhere}

.note{font-size:13px;color:var(--ink3);max-width:80ch}
ul.srcs{margin:0;padding-left:18px;font-size:13.5px;color:var(--ink2)}
ul.srcs li{margin-bottom:6px}
footer{margin-top:8px;padding-top:20px;border-top:1px solid var(--rule);font-size:12.5px;color:var(--ink3);display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px}

@media (max-width:820px){
  .page{padding:0 18px 40px}
  .hero{grid-template-columns:1fr;gap:20px}
  .sec{grid-template-columns:1fr;gap:16px;padding:26px 0}
  td.ck{width:auto}
  table.findings thead{display:none}
  table.findings tr{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;padding:10px 0;border-bottom:1px solid var(--rule)}
  table.findings td{border:0;padding:0}
  table.findings td.dt{grid-column:1/-1}
  details.cd .inner{padding-left:0}
}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
@media print{
  .band{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .pill,.cell .sq,.legend i,.seal{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .filter,.cell .tip{display:none}
  .page{max-width:none;padding:0}
  .sec{break-inside:auto}
  .fixes li,tr,.fw{break-inside:avoid}
  details.cd summary::before{content:""}
  a{color:inherit;text-decoration:none}
}
@media (forced-colors:active){.cell .sq,.pill .g,.legend i{border:2px solid CanvasText}}
'@

$js = @'
(function(){
  function setFilter(f){
    document.body.setAttribute('data-filter', f);
    document.querySelectorAll('.filter button').forEach(function(b){ b.setAttribute('aria-pressed', b.getAttribute('data-f') === f ? 'true' : 'false'); });
    document.querySelectorAll('.area').forEach(function(a){ a.hidden = (f !== 'All' && !a.querySelector('tr[data-s="' + f + '"]')); });
  }
  document.addEventListener('click', function(e){
    var b = e.target.closest('.filter button');
    if (b) { setFilter(b.getAttribute('data-f')); return; }
    var c = e.target.closest('a.cell');
    if (c) {
      var t = document.getElementById(c.getAttribute('href').slice(1));
      if (t) { var d = t.closest('details'); if (d) d.open = true;
        t.classList.add('hit'); setTimeout(function(){ t.classList.remove('hit'); }, 1800); }
    }
  });
  window.addEventListener('beforeprint', function(){ document.querySelectorAll('details').forEach(function(d){ d.open = true; }); setFilter('All'); });
})();
'@

# ---- Hero -------------------------------------------------------------------
$gradeCls = if ($Score -ge 85) { 'g-good' } elseif ($Score -ge 65) { 'g-mid' } else { 'g-bad' }
$gradeTxt = switch ($gradeCls) { 'g-good' { 'Good' } 'g-mid' { 'Needs attention' } default { 'At risk' } }
$circ = [math]::Round(2 * [math]::PI * 56, 2)
$dash = [math]::Round($circ * $Score / 100, 2)
$sealHtml = @"
<div class="seal">
  <svg viewBox="0 0 140 140" role="img" aria-label="Score $Score out of 100, $gradeTxt">
    <circle class="track" cx="70" cy="70" r="56"/>
    <circle class="arc $gradeCls" cx="70" cy="70" r="56" stroke-dasharray="$dash $circ" transform="rotate(-90 70 70)"/>
    <text class="num" x="70" y="80">$Score</text><text class="of" x="70" y="101">of 100</text>
  </svg>
  <p class="grade $gradeCls">$gradeTxt<small>Warnings count half. Info items are not scored.</small></p>
</div>
"@

$verdict = if ($nFail -gt 0) {
    "{0} failed and {1} need attention. Fix the failures first, in the order below." -f (Get-Plural $nFail 'setting' 'settings'), $nWarn
} elseif ($nWarn -gt 0) {
    "Nothing failed. {0} need attention, listed in priority order below." -f (Get-Plural $nWarn 'setting' 'settings')
} else { 'Every scored check passed on this host.' }

$metaHtml = "<span><b>$(Enc $Sys['OS'])</b></span><span>$(Enc $Sys['Role']) in $(Enc $Sys['Domain'])</span><span>Scanned $(Enc $Sys['Scanned'])</span>"

# ---- Control strips ---------------------------------------------------------
$stripHtml = New-Object System.Text.StringBuilder
foreach ($fw in $Compliance.Keys) {
    $rows = $Compliance[$fw]
    $tally = @(
        foreach ($s in 'Fail', 'Warn', 'Pass', 'Info') {
            $n = @($rows | Where-Object Status -eq $s).Count
            if ($n) { "<b>$n</b> $($CtlWord[$s].ToLower())" }
        }
    ) -join ', '
    [void]$stripHtml.AppendLine("<div class='fw'><div class='fw-head'><h3>$(Enc $Frameworks[$fw].Name)</h3><span class='tally'>$tally</span></div><ul class='strip'>")
    foreach ($cr in $rows) {
        $ev = @($cr.Checks | Sort-Object { $Rank[$_.Status] } -Descending | Select-Object -First 3 | ForEach-Object { Enc $_.Check }) -join ', '
        $tip = "<b>$(Enc $cr.Ref) $(Enc $cr.Title)</b>$($CtlWord[$cr.Status]). Evidence: $ev"
        [void]$stripHtml.AppendLine("<li><a class='cell s-$($cr.Status)' href='#$(Get-Anchor $fw $cr.Ref)' aria-label='$(Enc $cr.Ref): $($CtlWord[$cr.Status])'><span class='sq' aria-hidden='true'>$($Glyph[$cr.Status])</span><span class='id'>$(Enc $cr.Ref)</span><span class='tip' role='tooltip'>$tip</span></a></li>")
    }
    [void]$stripHtml.AppendLine('</ul></div>')
}
$legendHtml = "<div class='legend'>" + (($('Fail','Warn','Pass','Info') | ForEach-Object { "<span><i class='s-$_' aria-hidden='true'>$($Glyph[$_])</i>$($CtlWord[$_])</span>" }) -join '') + "</div>"

# ---- Fix first --------------------------------------------------------------
$prio = @($AllResults | Where-Object { $_.Status -eq 'Fail' }) + @($AllResults | Where-Object { $_.Status -eq 'Warn' })
$fixHtml = if ($prio.Count) {
    "<ol class='fixes'>" + (($prio | ForEach-Object {
        "<li><div class='fx-h'>$(Get-Pill $_.Status)<b>$(Enc $_.Check)</b></div><p class='fx-d'>$(Enc $_.Detail)</p><p class='fx-do'><strong>Fix:</strong> $(Enc $_.Fix)</p>$(Get-RefChips $_)</li>"
    }) -join "`n") + '</ol>'
} else { "<p>No failures or warnings. Keep this report as a baseline and re-run after major changes.</p>" }

# ---- Findings by area -------------------------------------------------------
$findHtml = New-Object System.Text.StringBuilder
foreach ($cat in ($AllResults | Select-Object -ExpandProperty Category -Unique)) {
    [void]$findHtml.AppendLine("<div class='area'><h3>$(Enc $cat)</h3><table class='findings'><thead><tr><th>Status</th><th>Check</th><th>What was found</th></tr></thead><tbody>")
    foreach ($row in ($AllResults | Where-Object Category -eq $cat)) {
        $do = if ($row.Fix -and $row.Status -ne 'Pass') { "<div class='do'><strong>Fix:</strong> $(Enc $row.Fix)</div>" } else { '' }
        [void]$findHtml.AppendLine("<tr data-s='$($row.Status)'><td class='st'>$(Get-Pill $row.Status)</td><td class='ck'>$(Enc $row.Check)</td><td class='dt'>$(Enc $row.Detail)$do</td></tr>")
    }
    [void]$findHtml.AppendLine('</tbody></table></div>')
}
$filterHtml = "<div class='filter' role='group' aria-label='Show findings'>" +
    "<button type='button' data-f='All' aria-pressed='true'>All $($AllResults.Count)</button>" +
    "<button type='button' data-f='Fail' aria-pressed='false'>Fail $nFail</button>" +
    "<button type='button' data-f='Warn' aria-pressed='false'>Warning $nWarn</button>" +
    "<button type='button' data-f='Pass' aria-pressed='false'>Pass $nPass</button>" +
    "<button type='button' data-f='Info' aria-pressed='false'>Info $nInfo</button></div>"

# ---- Compliance detail ------------------------------------------------------
$compHtml = New-Object System.Text.StringBuilder
foreach ($fw in $Compliance.Keys) {
    $rows = $Compliance[$fw]
    $sum = @(foreach ($s in 'Fail', 'Warn', 'Pass', 'Info') { $n = @($rows | Where-Object Status -eq $s).Count; if ($n) { "$n $($CtlWord[$s].ToLower())" } }) -join ', '
    [void]$compHtml.AppendLine("<details class='cd'><summary><b>$(Enc $Frameworks[$fw].Name)</b><span>$($rows.Count) controls with evidence: $sum</span></summary><div class='inner'><table><thead><tr><th>Status</th><th>Control</th><th>Title</th><th>Evidence from checks</th></tr></thead><tbody>")
    foreach ($cr in $rows) {
        $ev = ($cr.Checks | Sort-Object { $Rank[$_.Status] } -Descending | ForEach-Object { "<div>$(Get-Pill $_.Status) $(Enc $_.Check)</div>" }) -join ''
        [void]$compHtml.AppendLine("<tr id='$(Get-Anchor $fw $cr.Ref)'><td class='st'>$(Get-CtlPill $cr.Status)</td><td class='cid'>$(Enc $cr.Ref)</td><td>$(Enc $cr.Title)</td><td class='ev'>$ev</td></tr>")
    }
    [void]$compHtml.AppendLine("</tbody></table><p class='src'>Source: $(Enc $Frameworks[$fw].Source)</p></div></details>")
}

# ---- System facts & references ---------------------------------------------
$factsHtml = "<dl class='facts'>" + (($Sys.Keys | ForEach-Object { "<div><dt>$(Enc $_)</dt><dd>$(Enc $Sys[$_])</dd></div>" }) -join '') + "</dl>"
$srcHtml = "<ul class='srcs'>" + (($Frameworks.Keys | ForEach-Object { "<li><b>$(Enc $Frameworks[$_].Name).</b> $(Enc $Frameworks[$_].Source)</li>" }) -join '') + "</ul>"

$html = @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security check: $(Enc $env:COMPUTERNAME) ($Score/100)</title>
<style>$css</style></head>
<body data-filter="All">
<div class="band"></div>
<div class="page">

<header class="hero">
  <div>
    <p class="kind">Windows security and compliance check</p>
    <h1>$(Enc $Sys['Hostname'])</h1>
    <p class="meta">$metaHtml</p>
  </div>
  $sealHtml
</header>
<p class="verdict">$(Enc $verdict)</p>

<section class="sec" aria-labelledby="h-ctl">
  <header><h2 id="h-ctl">Controls at a glance</h2><p>Each tile is a regulatory control this host provides evidence for. Select a tile to see the evidence.</p></header>
  <div>$legendHtml$($stripHtml.ToString())</div>
</section>

<section class="sec" aria-labelledby="h-fix">
  <header><h2 id="h-fix">Fix first</h2><p>Failures, then warnings. Each item lists the controls it affects.</p></header>
  <div>$fixHtml</div>
</section>

<section class="sec" aria-labelledby="h-all">
  <header><h2 id="h-all">All findings</h2><p>Every check that ran, grouped by area.</p></header>
  <div>$filterHtml$($findHtml.ToString())</div>
</section>

<section class="sec" aria-labelledby="h-comp">
  <header><h2 id="h-comp">Compliance detail</h2><p>Technical evidence from this host only. Policy, process and governance requirements need a separate assessment.</p></header>
  <div>$($compHtml.ToString())</div>
</section>

<section class="sec" aria-labelledby="h-sys">
  <header><h2 id="h-sys">This host</h2></header>
  <div>$factsHtml</div>
</section>

<section class="sec" aria-labelledby="h-ref">
  <header><h2 id="h-ref">References</h2></header>
  <div>$srcHtml<p class="note">Control mappings were built from the official published texts above. Validate them against your own audit scope before relying on them.</p></div>
</section>

<footer><span>Invoke-WinHealthCheck v$ScriptVersion. Read-only scan, completed in $Duration s.</span><span>$(if (-not $IsAdmin) { 'Run as Administrator for full coverage.' } else { 'Run with administrator rights.' })</span></footer>
</div>
<script>$js</script>
</body></html>
"@


try {
    $outDir = Split-Path -Parent $OutputPath
    if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
    $html | Out-File -FilePath $OutputPath -Encoding utf8 -Force
    if ($ExportCsv) { $AllResults | Export-Csv -Path ([IO.Path]::ChangeExtension($OutputPath, '.csv')) -NoTypeInformation -Encoding UTF8 }
} catch {
    Write-Host "  Could not write report: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# ============================================================================
#  CONSOLE SUMMARY
# ============================================================================
Write-Host ''
Write-Host ("  Score: {0}/100 ({1})" -f $Score, $Grade) -ForegroundColor $(if ($Score -ge 85) { 'Green' } elseif ($Score -ge 65) { 'Yellow' } else { 'Red' })
Write-Host ("  FAIL {0}   WARN {1}   PASS {2}   INFO {3}" -f $nFail, $nWarn, $nPass, $nInfo)
foreach ($p in ($AllResults | Where-Object Status -eq 'Fail')) { Write-Host ("   [FAIL] {0}: {1}" -f $p.Check, $p.Detail) -ForegroundColor Red }
Write-Host ''
Write-Host "  Report: $OutputPath" -ForegroundColor Cyan
if ($ExportCsv) { Write-Host "  CSV   : $([IO.Path]::ChangeExtension($OutputPath, '.csv'))" -ForegroundColor Cyan }
$slow = @($script:Timings | Sort-Object Seconds -Descending | Select-Object -First 3 | Where-Object { $_.Seconds -ge 2 })
if ($slow) { Write-Host ("  Slowest checks: {0}" -f (($slow | ForEach-Object { "$($_.Check) ($($_.Seconds) s)" }) -join ', ')) -ForegroundColor DarkGray }
Write-Host ''

if (-not $NoOpen) { try { Start-Process $OutputPath } catch { } }
