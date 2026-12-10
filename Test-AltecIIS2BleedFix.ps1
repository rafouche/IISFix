#Requires -Version 5.1
# GENERATED FILE. Edit src\ and run build\Build.ps1; do not edit this copy.

<#
.SYNOPSIS
    Altec check: is the December 8, 2026 Windows fix for CVE-2026-145705 (IIS2Bleed, HTTP.sys) in effect on this server?

.DESCRIPTION
    Read-only. Covers Windows Server 2019, 2022 and 2025, the server versions Microsoft lists as affected.
    Server 2016 and Server 23H2 are not on Microsoft's list and report OUT_OF_SCOPE. Stand-alone: downloads nothing.

    The fix ships in the December OS cumulative update. The .NET Framework updates for CVE-2026-142748
    (NemesIIS) do NOT include it, so a server that passed that check can fail this one.

      Server   Fixed OS build   KB
      2019     17763.9623       KB5134640
      2022     20348.6016       KB5133464
      2025     26100.34029      KB5134635  (hotpatched hosts: KB5134633, which shows a lower build)

    Evidence: the OS build at or above the fixed build (a later cumulative update also passes),
    the KB in the installed-updates list, and pending reboot.

    Also reported, without changing the result:
      - whether IIS is installed
      - HTTP/2 and HTTP/3 settings in HTTP.sys (the over-read needs one of them; HTTP/1.1 is not affected)
      - IIS applications whose web.config holds an explicit machineKey or a connection-string password.
        IIS2Bleed can leak web.config, and patching does not invalidate a key that already leaked.
        Key and password values are never printed.

    Result            Exit  Meaning
    PATCHED           0     OS build at or above the fixed build, no reboot pending
    NOT_PATCHED       1     OS build below the fixed build, December update not installed
    REBOOT_REQUIRED   2     update installed, restart needed before it is in effect
    OUT_OF_SCOPE      3     not Windows Server 2019-2025
    ERROR             4     the check could not finish
    REVIEW            5     KB listed as installed, no reboot pending, OS build still below the fixed build

.PARAMETER ResultField
    Optional. Name of a NinjaOne device custom field (text) that receives a one-line summary.
    NinjaOne script variable: resultField

.EXAMPLE
    .\Test-AltecIIS2BleedFix.ps1
.EXAMPLE
    .\Test-AltecIIS2BleedFix.ps1 -ResultField iisFixIis2bleed

.NOTES
    Altec Solutions Group. Version 1.1.0, 2026-12-10.
    Based on axoncs/IIS2heal Verify-CVE-2026-145705.ps1 1.0 (MIT).
    Settings resolve in this order: command-line parameter, NinjaOne script variable, default.
    Windows PowerShell 5.1, 32- or 64-bit host. ASCII only.
#>
[CmdletBinding()]
param(
    [string]$ResultField
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

#region Last-resort error guard. Not loaded by the self-test.

# An error that no try/catch below handles still ends with a RESULT line and exit 4 (ERROR).
# Without this, PowerShell would end the script with its own exit code 1, which means NOT_PATCHED here.
trap {
    Write-Output "RESULT: ERROR | Host: $env:COMPUTERNAME | unexpected error at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"
    exit 4
}

#endregion
#region Altec common helpers (shared by every script in this repository; edit in src/lib, then run build/Build.ps1)

# One exit code per result, the same in every script, so a NinjaOne condition means the same thing everywhere.
$AltecExitCodes = @{
    PATCHED         = 0    # fix in effect
    DONE            = 0    # action finished, nothing left to do
    COMPLETE        = 0    # all steps finished
    ALREADY_DONE    = 0    # keys were rotated on an earlier run
    REPORT_ONLY     = 0    # nothing found that needs action; nothing changed
    NOT_PATCHED     = 1    # vulnerable: a fix is missing and was not installed on this run
    REBOOT_REQUIRED = 2    # fix installed, restart needed before it is in effect
    OUT_OF_SCOPE    = 3    # this script does not cover this machine
    ERROR           = 4    # the script could not run
    REVIEW          = 5    # a result needs a person
    KEYS_TO_REVIEW  = 6    # patched, but web.config holds a machineKey or passwords; nothing changed
    FAILED          = 7    # a change was attempted and failed
    BLOCKED         = 8    # key rotation refused: fix not in effect yet
}

function Resolve-AltecSetting {
    # Altec standard order: command-line parameter, then NinjaOne script variable (environment variable), then default
    param([string]$Name, $Value, [string]$Default = '')
    if ($null -ne $Value -and ([string]$Value).Trim() -ne '') { return ([string]$Value).Trim() }
    $fromEnv = [Environment]::GetEnvironmentVariable($Name)
    if (-not [string]::IsNullOrWhiteSpace($fromEnv)) { return $fromEnv.Trim() }
    return $Default
}

function ConvertTo-AltecBool {
    param($Value)
    return (([string]$Value).Trim() -match '^(1|true|yes|y|on)$')
}

function ConvertTo-AltecInt {
    param($Value, [int]$Default)
    $n = 0
    if ([int]::TryParse(([string]$Value).Trim(), [ref]$n)) { return $n }
    return $Default
}

function Write-AltecStatus {
    # Timestamped progress line, so a long download or install does not look hung in the NinjaOne activity log
    param([string]$Text)
    Write-Host ('[{0:HH:mm}] {1}' -f (Get-Date), $Text)
}

function Get-AltecRegValue {
    # Always the 64-bit registry view, so a 32-bit host reads the real keys
    param([string]$Path, [string]$Name)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $key  = $base.OpenSubKey($Path)
    if ($null -eq $key) { return $null }
    try { return $key.GetValue($Name) } finally { $key.Close() }
}

function Test-AltecRegKey {
    param([string]$Path)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $key  = $base.OpenSubKey($Path)
    if ($null -eq $key) { return $false }
    $key.Close()
    return $true
}

function Test-AltecKBListed {
    param([string]$KB)
    if ([string]::IsNullOrWhiteSpace($KB)) { return $false }
    $hit = Get-CimInstance -ClassName Win32_QuickFixEngineering -Filter "HotFixID='$KB'" -ErrorAction SilentlyContinue
    return [bool]$hit
}

function Get-AltecSystemDir {
    # A 32-bit host on 64-bit Windows must reach the real System32 through Sysnative
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { return (Join-Path $env:windir 'Sysnative') }
    return (Join-Path $env:windir 'System32')
}

function Test-AltecAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal $id
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-AltecRebootFlags {
    $flags = New-Object System.Collections.Generic.List[string]
    if (Test-AltecRegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $flags.Add('servicing stack') }
    if (Test-AltecRegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $flags.Add('Windows Update') }
    return $flags.ToArray()
}

function Get-AltecOsName {
    param([int]$Build, [bool]$IsServer)
    if (-not $IsServer) { return "not Windows Server (build $Build)" }
    $names = @{ 14393 = 'Server 2016'; 17763 = 'Server 2019'; 20348 = 'Server 2022'; 25398 = 'Server 23H2'; 26100 = 'Server 2025' }
    if ($names.ContainsKey($Build)) { return $names[$Build] }
    return "Windows Server build $Build"
}

function Get-AltecFacts {
    # Everything the checks need to know about this machine. Read-only.
    $cv      = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build   = [int](Get-AltecRegValue $cv 'CurrentBuildNumber')
    $ubr     = [int](Get-AltecRegValue $cv 'UBR')
    $type    = [string](Get-AltecRegValue $cv 'InstallationType')   # Server, Server Core, Client
    $release = [int](Get-AltecRegValue 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' 'Release')
    $has35   = ((Get-AltecRegValue 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' 'Install') -eq 1)

    if     ($release -ge 533320) { $net4 = '4.8.1' }
    elseif ($release -ge 528040) { $net4 = '4.8' }
    elseif ($release -ge 394802) { $net4 = '4.7.2' }     # the 4.6.2 - 4.7.2 servicing line
    else                         { $net4 = 'unknown' }

    $lastBoot = $null
    try   { $lastBoot = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime }
    catch { $lastBoot = $null }

    $flags    = @(Get-AltecRebootFlags)
    $isServer = ($type -like 'Server*')
    return [pscustomobject]@{
        Build         = $build
        Ubr           = $ubr
        InstallType   = $type
        IsServer      = $isServer
        OsName        = (Get-AltecOsName -Build $build -IsServer $isServer)
        Net4Release   = $release
        Net4Line      = $net4
        Has35         = $has35
        RebootFlags   = $flags
        RebootPending = ($flags.Count -gt 0)
        LastBoot      = $lastBoot
    }
}

function Get-AltecRebootText {
    param($Facts)
    if ($Facts.RebootFlags.Count -gt 0) { return ($Facts.RebootFlags -join ', ') }
    return 'no'
}

function Request-AltecReboot {
    # Schedules a restart with a warning to signed-in users. Returns the shutdown.exe exit code.
    param([int]$DelaySeconds, [string]$Reason)
    $shutdown = Join-Path (Get-AltecSystemDir) 'shutdown.exe'
    $p = Start-Process -FilePath $shutdown -ArgumentList "/r /t $DelaySeconds /d p:2:17 /c `"$Reason`"" -Wait -PassThru -WindowStyle Hidden
    return $p.ExitCode
}

function Set-AltecNinjaField {
    # Optional: writes the result to a NinjaOne device custom field (text). Does nothing when no field name is given.
    param([string]$Field, [string]$Text)
    if ([string]::IsNullOrWhiteSpace($Field)) { return }
    if ($Text.Length -gt 200) { $Text = $Text.Substring(0, 200) }
    if (-not (Get-Command -Name 'Ninja-Property-Set' -ErrorAction SilentlyContinue)) {
        Write-Output "Custom field '$Field' not written: Ninja-Property-Set is only available when the NinjaOne agent starts the script."
        return
    }
    try {
        Ninja-Property-Set $Field $Text | Out-Null
        Write-Output "NinjaOne custom field '$Field': $Text"
    } catch {
        Write-Output "Could not write NinjaOne custom field '$Field': $($_.Exception.Message)"
    }
}

function Complete-AltecRun {
    # Last call in every script: writes the custom field, then exits with the code for the status.
    param([string]$Status, [string]$FieldText, [string]$ResultField)
    Set-AltecNinjaField -Field $ResultField -Text $FieldText
    $code = 4
    if ($AltecExitCodes.ContainsKey($Status)) { $code = $AltecExitCodes[$Status] }
    exit $code
}

#endregion
#region Altec patch data (the only block to edit when Microsoft changes a KB, build or download address)
# Sources: Microsoft CVE records for CVE-2026-142748 and CVE-2026-145705, the December 8, 2026 .NET Framework
# and Windows release notes, and the Microsoft Update Catalog. The 40 hex characters at the end of each file
# name are the SHA-1 the catalog publishes; every download is checked against it before it is installed.
# Checked against the MSRC Security Update Guide, support.microsoft.com and the Update Catalog on 2026-12-10:
# fixed versions, KB numbers, download addresses, SHA-1 values and sizes.

$AltecPatch = @{
    # Downloads are refused from any other host
    AllowedHosts = @('catalog.s.download.windowsupdate.com', 'catalog.sf.dl.delivery.mp.microsoft.com')

    # ---- CVE-2026-142748 (NemesIIS): first .NET Framework file version that contains the fix ----
    NetFixed = @{
        V4_481  = [version]'4.8.9366.0'
        V4_48   = [version]'4.8.4813.0'
        V4_47   = [version]'4.7.4152.0'
        V2_2022 = [version]'2.0.50727.9192'   # .NET 3.5 on Server 2022 and 2025 (with 4.8 and with 4.8.1)
        V2_2019 = [version]'2.0.50727.9077'   # .NET 3.5 on Server 2019
        V2_2016 = [version]'2.0.50727.8990'   # .NET 3.5 on Server 2016
    }
    Net2016LcuKB  = 'KB5134786'     # Server 2016: .NET 3.5 and 4.6.2-4.7.2 are fixed by the OS cumulative update
    Net2016LcuUbr = 9782            # = OS build 14393.9782

    # Packages per OS build, in install order.
    #   Net        package is only for servers on that .NET 4.x line
    #   MinUBR     OS update: already in when the OS build revision is at or above this
    #   SkipAtUBR  prerequisite: not needed when the OS build revision is at or above this
    #   NeedsUBR   Microsoft's stated prerequisite: the package cannot be installed below this OS build revision
    #              (the July 8, 2025 cumulative update). Older servers must be brought up to date first.
    #   SizeMB     download size from the Update Catalog, for the progress line only
    NetPackages = @{
        26100 = @(
            @{ KB = 'KB5137282'; What = '.NET 3.5 + 4.8.1'; Net = '4.8.1'; SizeMB = 93
               Url = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/940be41d-b818-4d89-8567-4d27a94b54c4/public/windows11.0-kb5137282-x64-ndp481_bbcebf76a7279994641423104869a95bfff81be6.msu' }
        )
        20348 = @(
            @{ KB = 'KB5137284'; What = '.NET 3.5 + 4.8.1'; Net = '4.8.1'; SizeMB = 92
               Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137284-x64-ndp481_5c0042077c156198fe75e13ab56d5e8fdb854723.msu' }
            @{ KB = 'KB5137287'; What = '.NET 3.5 + 4.8'; Net = '4.8'; SizeMB = 77
               Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137287-x64-ndp48_f158b8233dc919e1e05eee762672afcd5d8b2904.msu' }
        )
        17763 = @(
            @{ KB = 'KB5137290'; What = '.NET 3.5 + 4.7.2'; Net = '4.7.2'; SizeMB = 87
               Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137290-x64_b2bf6dc14335be77b22e703848812954a6cdca6c.msu' }
            @{ KB = 'KB5137289'; What = '.NET 3.5 + 4.8'; Net = '4.8'; SizeMB = 92
               Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137289-x64-ndp48_5d3b4f017d57280abb45c0854871a2cf447a75b4.msu' }
        )
        14393 = @(   # order matters: servicing stack first
            @{ KB = 'KB5134638'; What = 'Servicing stack update'; SkipAtUBR = 9782; SizeMB = 12
               Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu' }
            @{ KB = 'KB5134786'; What = 'OS cumulative update (.NET 3.5, 4.6.2-4.7.2)'; MinUBR = 9782; NeedsUBR = 8246; SizeMB = 1655
               Url = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2026/12/windows10.0-kb5134786-x64_1498fc079b1f3c70dc69653c435792a33b606c28.msu' }
            @{ KB = 'KB5137295'; What = '.NET 4.8'; Net = '4.8'; SizeMB = 61
               Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137295-x64-ndp48_eb1ccfedc79b8ab6da4e1084f3139ee6e71c2205.msu' }
        )
    }
    NetNeedFreeGB = @{ 26100 = 1; 20348 = 1; 17763 = 1; 14393 = 6 }

    # ---- CVE-2026-145705 (IIS2Bleed): first OS build that contains the fix ----
    OsFixed = @{
        17763 = @{ UBR = 9623;  KB = 'KB5134640'; HotpatchKB = '' }
        20348 = @{ UBR = 6016;  KB = 'KB5133464'; HotpatchKB = '' }
        26100 = @{ UBR = 34029; KB = 'KB5134635'; HotpatchKB = 'KB5134633' }   # hotpatched hosts show a lower build
    }
    OsNotListed = @(14393, 25398)   # Server 2016 and 23H2: not on Microsoft's affected list for this CVE

    OsPackages = @{
        26100 = @(   # order matters: checkpoint first
            @{ KB = 'KB5043080'; What = 'Checkpoint cumulative update (prerequisite)'; MinUBR = 1742; Checkpoint = $true; SizeMB = 509
               Url = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/d8b7f92b-bd35-4b4c-96e5-46ce984b31e0/public/windows11.0-kb5043080-x64_953449672073f8fb99badb4cc6d5d7849b9c83e8.msu' }
            @{ KB = 'KB5134635'; What = 'December 2026 cumulative update'; MinUBR = 34029; HotpatchKB = 'KB5134633'; SizeMB = 1983
               Url = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/f321f7a8-2097-4fbd-8270-d2160a7f4f31/public/windows11.0-kb5134635-x64_39198a99115deedebc29b7aa44bd3746df594696.msu' }
        )
        20348 = @(
            @{ KB = 'KB5133464'; What = 'December 2026 cumulative update'; MinUBR = 6016; NeedsUBR = 3932; SizeMB = 589
               Url = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2026/12/windows10.0-kb5133464-x64_03280fdd4419915e875b858fd85926b3b376d546.msu' }
        )
        17763 = @(
            @{ KB = 'KB5134640'; What = 'December 2026 cumulative update'; MinUBR = 9623; NeedsUBR = 7558; SizeMB = 865
               Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5134640-x64_9d1428622b27678313a588b26212f593d05aa4da.msu' }
        )
    }
    OsNeedFreeGB = @{ 26100 = 10; 20348 = 5; 17763 = 6 }
}

#endregion
#region IIS configuration scan (machine keys and connection-string passwords). Read-only. Never returns key or password values.

function Read-AltecXml {
    param([string]$Path)
    # Read through a file stream: XmlDocument.Load(path) treats the path as a web address, which goes wrong
    # for folder names with # or % in them. No resolver, so the file cannot pull in anything from outside.
    # XmlTextReader (not XmlReader.Create) on purpose: it leaves line endings alone, so a file that is saved
    # again keeps its Windows line endings and only the changed attributes differ.
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.XmlResolver = $null
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $reader = New-Object System.Xml.XmlTextReader -ArgumentList $stream
        $reader.XmlResolver = $null
        try { $doc.Load($reader) } finally { $reader.Close() }
    } finally {
        $stream.Dispose()
    }
    return , $doc   # the comma stops PowerShell unrolling the document into its child nodes
}

function Get-AltecAppHostConfig {
    # applicationHost.config as XML, or $null when IIS is not installed
    $path = Join-Path (Get-AltecSystemDir) 'inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    return , (Read-AltecXml $path)
}

function Get-AltecConfigFileList {
    # web.config path of every IIS site, application and virtual directory, plus the machine-wide web.config files.
    # Returns paths whether or not the files exist. No system access beyond the XML it is given.
    param($AppHost)
    $files = New-Object System.Collections.Generic.List[string]
    if ($null -ne $AppHost) {
        foreach ($vd in $AppHost.SelectNodes('//sites/site/application/virtualDirectory')) {
            $pp = $vd.GetAttribute('physicalPath')
            if (-not $pp) { continue }
            # Plain text join: Join-Path throws when the drive in physicalPath does not exist on this server
            $wc = ([Environment]::ExpandEnvironmentVariables($pp)).TrimEnd('\', '/') + '\web.config'
            if (-not $files.Contains($wc)) { $files.Add($wc) }
        }
    }
    $fw = "$env:windir\Microsoft.NET"
    foreach ($f in @("$fw\Framework64\v4.0.30319\Config\web.config", "$fw\Framework\v4.0.30319\Config\web.config",
                     "$fw\Framework64\v2.0.50727\CONFIG\web.config", "$fw\Framework\v2.0.50727\CONFIG\web.config")) {
        if (-not $files.Contains($f)) { $files.Add($f) }
    }
    return $files.ToArray()
}

function Test-AltecExplicitKey {
    # True when a machineKey attribute holds a real key (not empty, not AutoGenerate)
    param([string]$Value)
    return ([bool]$Value -and $Value -notlike 'AutoGenerate*')
}

function Get-AltecKeyFinding {
    # Findings in one parsed config file. No system access.
    #   Kind: explicit (machineKey written into the file), encrypted (protected section),
    #         external (section kept in another file through configSource), password (connection string)
    param([string]$File, $Doc)
    $out = New-Object System.Collections.Generic.List[object]
    # local-name() also matches old web.config files that declare a namespace
    foreach ($mk in $Doc.SelectNodes("//*[local-name()='machineKey']")) {
        if ($mk.GetAttribute('configProtectionProvider')) {
            $out.Add([pscustomobject]@{ File = $File; Kind = 'encrypted'; Detail = 'encrypted machineKey section; rotate by hand' })
        }
        elseif ($mk.GetAttribute('configSource')) {
            $out.Add([pscustomobject]@{ File = $File; Kind = 'external'; Detail = "machineKey is kept in another file ($($mk.GetAttribute('configSource'))); check and rotate by hand" })
        }
        elseif ((Test-AltecExplicitKey $mk.GetAttribute('validationKey')) -or (Test-AltecExplicitKey $mk.GetAttribute('decryptionKey'))) {
            $out.Add([pscustomobject]@{ File = $File; Kind = 'explicit'; Detail = 'machineKey written into the file' })
        }
    }
    foreach ($cs in $Doc.SelectNodes("//*[local-name()='connectionStrings']")) {
        if ($cs.GetAttribute('configProtectionProvider')) {
            $out.Add([pscustomobject]@{ File = $File; Kind = 'password'; Detail = 'encrypted connectionStrings section; check for passwords by hand' })
            continue
        }
        if ($cs.GetAttribute('configSource')) {
            $out.Add([pscustomobject]@{ File = $File; Kind = 'password'; Detail = "connection strings are kept in another file ($($cs.GetAttribute('configSource'))); check for passwords by hand" })
            continue
        }
        foreach ($add in $cs.SelectNodes("*[local-name()='add']")) {
            if ($add.GetAttribute('connectionString') -match '(?i)(^|;)\s*(password|pwd)\s*=') {
                $out.Add([pscustomobject]@{ File = $File; Kind = 'password'; Detail = "connection string '$($add.GetAttribute('name'))' contains a password" })
            }
        }
    }
    return $out.ToArray()
}

function Get-AltecKeyInventory {
    # One row per finding across all IIS and machine-wide config files
    param($AppHost)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($f in @(Get-AltecConfigFileList $AppHost)) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        try {
            $doc = Read-AltecXml $f
            foreach ($row in @(Get-AltecKeyFinding -File $f -Doc $doc)) { $out.Add($row) }
        } catch {
            $out.Add([pscustomobject]@{ File = $f; Kind = 'unreadable'; Detail = 'could not read or parse; check by hand' })
        }
    }
    return $out.ToArray()
}

function Get-AltecHttpState {
    # HTTP.sys protocol switches. Absent values mean the Windows default.
    $p     = 'SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $tls   = Get-AltecRegValue $p 'EnableHttp2Tls'
    $clear = Get-AltecRegValue $p 'EnableHttp2Cleartext'
    $h3    = Get-AltecRegValue $p 'EnableHttp3'

    if     ($null -eq $tls)   { $tlsText = 'on (default)' } elseif ($tls -eq 0)   { $tlsText = 'off' }   else { $tlsText = 'on' }
    if     ($null -eq $clear) { $clearText = 'not set' }    elseif ($clear -eq 0) { $clearText = 'off' } else { $clearText = 'on' }
    if     ($null -eq $h3)    { $h3Text = 'not set' }       elseif ($h3 -eq 0)    { $h3Text = 'off' }    else { $h3Text = 'on' }

    return [pscustomobject]@{ Http2Tls = $tlsText; Http2Cleartext = $clearText; Http3 = $h3Text }
}

#endregion
#region IIS2Bleed check (CVE-2026-145705, HTTP.sys). Read-only.

function Resolve-AltecOsState {
    # Decides the state of the OS fix from the evidence. No system access.
    param([int]$Ubr, [int]$FixUbr, [bool]$Hotpatched, [string]$HotpatchKB, [bool]$KBListed, [bool]$RebootPending)
    if ($Ubr -ge $FixUbr)               { return 'OK' }
    if ($Hotpatched)                    { return "OK (hotpatch $HotpatchKB)" }
    if ($KBListed -and $RebootPending)  { return 'NEEDS_REBOOT' }
    if ($KBListed)                      { return 'REVIEW' }
    return 'MISSING'
}

function Resolve-AltecOsStatus {
    # Overall result from the state. No system access.
    param([string]$State, [bool]$RebootPending)
    if ($State -eq 'MISSING') { return 'NOT_PATCHED' }
    if ($State -eq 'REVIEW')  { return 'REVIEW' }
    if ($State -eq 'NEEDS_REBOOT' -or $RebootPending) { return 'REBOOT_REQUIRED' }
    return 'PATCHED'
}

function Get-AltecOsStatus {
    # Runs the whole IIS2Bleed check. Read-only.
    #   -SkipExposure leaves out the IIS, HTTP/2 and machineKey report (used when only the patch state is needed)
    param($Facts, [switch]$SkipExposure)
    $build  = $Facts.Build
    $checks = @()
    $note   = ''
    $covered = $false

    if (-not $Facts.IsServer) {
        $status = 'OUT_OF_SCOPE'
        $note   = 'This check covers Windows Server 2019, 2022 and 2025.'
    }
    elseif (-not $AltecPatch.OsFixed.ContainsKey($build)) {
        $status = 'OUT_OF_SCOPE'
        if ($AltecPatch.OsNotListed -contains $build) { $note = "Microsoft does not list $($Facts.OsName) as affected by CVE-2026-145705. Not listed is not the same as proven safe." }
        else                                          { $note = "Windows Server build $build is not covered by this check." }
    }
    else {
        $covered  = $true
        $f        = $AltecPatch.OsFixed[$build]
        $kbListed = Test-AltecKBListed $f.KB
        $hotpatch = Test-AltecKBListed $f.HotpatchKB
        $state    = Resolve-AltecOsState -Ubr $Facts.Ubr -FixUbr $f.UBR -Hotpatched $hotpatch -HotpatchKB $f.HotpatchKB -KBListed $kbListed -RebootPending $Facts.RebootPending
        $status   = Resolve-AltecOsStatus -State $state -RebootPending $Facts.RebootPending
        $checks   = @([pscustomobject]@{
            Component = 'OS cumulative update'
            KB        = $f.KB
            State     = $state
            Found     = "$build.$($Facts.Ubr)"
            FixedText = "$build.$($f.UBR)"
            KBListed  = $kbListed
        })
    }

    $iis   = [bool](Get-Service -Name W3SVC -ErrorAction SilentlyContinue)
    $http  = $null
    $items = @()
    if (-not $SkipExposure) {
        $http = Get-AltecHttpState
        try   { $items = @(Get-AltecKeyInventory (Get-AltecAppHostConfig)) }
        catch { $items = @([pscustomobject]@{ File = 'applicationHost.config'; Kind = 'unreadable'; Detail = "scan failed: $($_.Exception.Message)" }) }
    }

    return [pscustomobject]@{
        Status   = $status
        Covered  = $covered
        Checks   = $checks
        Note     = $note
        IIS      = $iis
        Http     = $http
        KeyItems = $items
        KeyCount = @($items | Where-Object { $_.Kind -eq 'explicit' }).Count
        PwdCount = @($items | Where-Object { $_.Kind -eq 'password' }).Count
    }
}

function Get-AltecOsLine {
    param($Facts, $Os)
    $format = 'RESULT: {0} | Host: {1} | IIS2Bleed CVE-2026-145705 | {2} ({3}.{4}) | reboot pending: {5} | last boot {6:yyyy-MM-dd HH:mm}'
    return ($format -f $Os.Status, $env:COMPUTERNAME, $Facts.OsName, $Facts.Build, $Facts.Ubr, (Get-AltecRebootText $Facts), $Facts.LastBoot)
}

function Show-AltecOsStatus {
    param($Os)
    if ($Os.Note) { Write-Output $Os.Note }
    if ($Os.Checks.Count -gt 0) {
        $Os.Checks |
            Format-Table Component, KB, State,
                @{ n = 'Found';     e = { $_.Found } },
                @{ n = 'Fixed in';  e = { $_.FixedText } },
                @{ n = 'KB listed'; e = { if ($_.KBListed) { 'yes' } else { 'no' } } } -AutoSize |
            Out-String -Width 250 | Write-Output
    }
    if ($null -eq $Os.Http) { return }

    if ($Os.IIS) { $iisText = 'yes' } else { $iisText = 'no' }
    Write-Output ('Exposure: IIS installed: {0} | HTTP/2 over TLS: {1} | HTTP/2 cleartext: {2} | HTTP/3: {3}' -f $iisText, $Os.Http.Http2Tls, $Os.Http.Http2Cleartext, $Os.Http.Http3)

    $keyRows = @($Os.KeyItems | Where-Object { $_.Kind -ne 'password' })
    $pwdRows = @($Os.KeyItems | Where-Object { $_.Kind -eq 'password' })
    if ($keyRows.Count -gt 0) {
        Write-Output 'machineKey settings found (rotate after patching if this server was reachable from the internet while unpatched):'
        $keyRows | Format-Table File, Detail -AutoSize | Out-String -Width 250 | Write-Output
    } else {
        Write-Output 'machineKey: no explicit machineKey found in IIS site or machine-wide web.config files.'
    }
    if ($pwdRows.Count -gt 0) {
        Write-Output 'Connection strings with passwords (IIS2Bleed can expose web.config; change these passwords if the server was exposed):'
        $pwdRows | Format-Table File, Detail -AutoSize | Out-String -Width 250 | Write-Output
    }
}

#endregion

# ---------------- main ----------------
$cfg = @{
    ResultField = Resolve-AltecSetting -Name 'ResultField' -Value $ResultField -Default ''
}

$final     = 'ERROR'
$fieldText = ''
try {
    $facts = Get-AltecFacts
    $os    = Get-AltecOsStatus -Facts $facts
    $final = $os.Status

    Write-Output (Get-AltecOsLine $facts $os)
    Show-AltecOsStatus $os

    $kbText = 'n/a'
    if ($os.Checks.Count -gt 0) { $kbText = "$($os.Checks[0].KB) $($os.Checks[0].State)" }
    if ($os.IIS) { $iisText = 'yes' } else { $iisText = 'no' }
    $fieldText = '{0} | {1} {2}.{3} | {4} | IIS {5} | machineKey files {6} | passwords {7} | checked {8:yyyy-MM-dd HH:mm}' -f $final, $facts.OsName, $facts.Build, $facts.Ubr, $kbText, $iisText, $os.KeyCount, $os.PwdCount, (Get-Date)
} catch {
    $final     = 'ERROR'
    $fieldText = 'ERROR | {0} | checked {1:yyyy-MM-dd HH:mm}' -f $_.Exception.Message, (Get-Date)
    Write-Output "RESULT: ERROR | Host: $env:COMPUTERNAME | IIS2Bleed CVE-2026-145705 | $($_.Exception.Message)"
}

Complete-AltecRun -Status $final -FieldText $fieldText -ResultField $cfg.ResultField
