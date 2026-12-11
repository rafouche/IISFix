#Requires -Version 5.1
<#
.SYNOPSIS
    Altec: the one script for the December 2026 IIS flaws on Windows Server.
    NemesIIS (CVE-2026-142748, .NET Framework) and IIS2Bleed (CVE-2026-145705, HTTP.sys).

.DESCRIPTION
    REPORT ONLY BY DEFAULT. Run it once to see what a server needs, then run it again with a Mode that
    allows the change. Every run writes a one-line summary to a NinjaOne custom field.

    Mode              What the script may do
    Report (default)  Nothing. Checks both fixes and lists machine keys and passwords in web.config.
    Patch             Install the Microsoft updates this server is missing. No restart.
    PatchAndRestart   The same, then schedule a restart (with a warning to signed-in users) if one is needed.
    RotateKeys        Rotate ASP.NET machine keys. Only works once both fixes are in effect.
    Any other Mode stops the script before anything runs.

    Normal use:
      1. Run with Mode = Report on every server. Read the custom field.
      2. NOT_PATCHED: run again with Mode = Patch (or PatchAndRestart inside a maintenance window).
      3. REBOOT_REQUIRED: restart, then run Report again.
      4. KEYS_TO_REVIEW: decide with the senior engineer, then run with Mode = RotateKeys.
      5. COMPLETE: done.

    Result            Exit  Meaning / next step
    COMPLETE          0     all fixes in effect; nothing in web.config left to deal with
    REBOOT_REQUIRED   2     restart (or wait for the scheduled restart), then run this again
    OUT_OF_SCOPE      3     not Windows Server 2016, 2019, 2022 or 2025
    ERROR             4     could not run (not administrator, unknown Mode, disk space, unexpected error)
    REVIEW            5     a result needs a person; read the output
    KEYS_TO_REVIEW    6     all fixes in effect; web.config holds a machineKey or passwords
    FAILED            7     an install or the rotation failed; read the output
    NOT_PATCHED       10    a fix is missing; run again with Mode = Patch
    Exit 1 is never used: it is what PowerShell returns when the script itself could not start.

    What Patch installs, from the Microsoft Update Catalog only (HTTPS, SHA-1 checked, then wusa):
      Server 2016  KB5134638 (servicing stack), KB5134786 (OS update), KB5137295 (only with .NET 4.8)
      Server 2019  KB5137289 (.NET 4.8) or KB5137290 (.NET 4.7.2), and KB5134640 (OS update)
      Server 2022  KB5137284 (.NET 4.8.1) or KB5137287 (.NET 4.8), and KB5133464 (OS update)
      Server 2025  KB5137282 (.NET 4.8.1), and KB5134635 (OS update; checkpoint KB5043080 first if needed)
    Server 2016 is not affected by IIS2Bleed. A server that is not yet at the July 2025 update cannot take
    the December OS update: the result is REVIEW and nothing is installed.
    Nothing is installed while a restart is already pending: restart first.

    What RotateKeys does: backs up each web.config it changes and each key it removes to
    <WorkDir>\KeyBackup\<date-time> (Administrators and SYSTEM only), sets machine keys written into
    web.config to auto-generate (KeyMode = Remove) or to new random keys (KeyMode = Replace), stops IIS,
    deletes every application pool's auto-generated keys, starts IIS, and records the rotation under
    HKLM\SOFTWARE\Altec\IISFix. Everyone signed in to the sites is signed out. It never prints a key or
    a password, never changes a connection-string password, and refuses on SharePoint and Exchange servers.

.PARAMETER Mode
    Report (default), Patch, PatchAndRestart or RotateKeys. NinjaOne script variable: mode
.PARAMETER ResultField
    NinjaOne device custom field (text) for the one-line summary. Default iisFixStatus.
    NinjaOne script variable: resultField
.PARAMETER RebootDelaySeconds
    Warning time before a restart. Default 300. NinjaOne script variable: rebootDelaySeconds
.PARAMETER KeyMode
    Remove (default) or Replace. Only used by RotateKeys. NinjaOne script variable: keyMode
.PARAMETER Force
    true rotates keys again after an earlier rotation, or on Server 2016. NinjaOne script variable: force
.PARAMETER WorkDir
    Folder for downloads, logs and key backups. Default C:\ProgramData\Altec\IISFix. NinjaOne script variable: workDir

.EXAMPLE
    .\Invoke-AltecIISFix.ps1
    Report only.
.EXAMPLE
    .\Invoke-AltecIISFix.ps1 -Mode Patch
.EXAMPLE
    .\Invoke-AltecIISFix.ps1 -Mode PatchAndRestart -RebootDelaySeconds 600

.NOTES
    Altec Solutions Group. Version 2.0.0, 2026-12-11.
    Based on axoncs/IIS2heal (MIT, see LICENSE-IIS2heal.txt). Unlike the original, this script does not
    download other scripts at run time.
    Settings resolve in this order: command-line parameter, NinjaOne script variable, default.
    Windows PowerShell 5.1, run as administrator or SYSTEM. ASCII only.
    NinjaOne script timeout: at least 180 minutes for Patch and PatchAndRestart.
    To change a KB, build or download address, edit the "Patch data" block and nothing else.
#>
[CmdletBinding()]
param(
    [string]$Mode,
    [string]$ResultField,
    [string]$RebootDelaySeconds,
    [string]$KeyMode,
    [string]$Force,
    [string]$WorkDir
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# An error that nothing below handles still ends with a RESULT line and exit 4 (ERROR)
trap {
    Write-Output "RESULT: ERROR | Host: $env:COMPUTERNAME | unexpected error at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"
    exit 4
}

#region Common helpers

# One exit code per result, for NinjaOne conditions. 1 is left unused on purpose: it is what PowerShell
# itself returns when a script cannot be read or crashes, so it must never mean a real result.
$AltecExitCodes = @{
    COMPLETE        = 0    # all fixes in effect; nothing left to do
    REBOOT_REQUIRED = 2    # a restart is needed before anything else
    OUT_OF_SCOPE    = 3    # this script does not cover this machine
    ERROR           = 4    # the script could not run
    REVIEW          = 5    # a result needs a person
    KEYS_TO_REVIEW  = 6    # patched, but web.config holds a machineKey or passwords; nothing changed
    FAILED          = 7    # a change was attempted and failed
    NOT_PATCHED     = 10   # vulnerable: a fix is missing. Run again with Mode = Patch
}

# The only things this script can change, and the Mode that allows each. Report allows nothing.
$AltecModes = @{
    Report          = @()
    Patch           = @('InstallNetFix', 'InstallOsFix')
    PatchAndRestart = @('InstallNetFix', 'InstallOsFix', 'Reboot')
    RotateKeys      = @('RotateKeys')
}

function ConvertTo-AltecActionList {
    # Mode name to the list of allowed actions. An unknown Mode stops the script before anything runs.
    param([string]$Mode)
    $name = ([string]$Mode).Trim()
    foreach ($k in $AltecModes.Keys) {
        if ($k -eq $name) { return [pscustomobject]@{ Mode = $k; Actions = @($AltecModes[$k]) } }
    }
    throw "Unknown Mode '$name'. Use one of: Report, Patch, PatchAndRestart, RotateKeys."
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
        Write-Output "Custom field '$Field' not written: this run was not started by the NinjaOne agent."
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
    # Last call of the script: writes the custom field, prints the RESULT line last, exits with the code for the status.
    param([string]$Status, [string]$Line, [string]$FieldText, [string]$ResultField)
    Write-Output ''
    Set-AltecNinjaField -Field $ResultField -Text $FieldText
    Write-Output $Line
    $code = 4
    if ($AltecExitCodes.ContainsKey($Status)) { $code = $AltecExitCodes[$Status] }
    exit $code
}

#endregion
#region Altec patch data (the only block to edit when Microsoft changes a KB, build or download address)
# Sources: Microsoft CVE records for CVE-2026-142748 and CVE-2026-145705, the December 8, 2026 .NET Framework
# and Windows release notes, and the Microsoft Update Catalog. The 40 hex characters at the end of each file
# name are the SHA-1 the catalog publishes; every download is checked against it before it is installed.
# Checked against the MSRC Security Update Guide, support.microsoft.com and the Update Catalog on 2026-12-11:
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
    Net2016LcuKB  = 'KB5143581'     # Server 2016: .NET 3.5 and 4.6.2-4.7.2 are fixed by the OS cumulative update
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
            @{ KB = 'KB5143581'; What = 'OS cumulative update (.NET 3.5, 4.6.2-4.7.2)'; MinUBR = 9782; NeedsUBR = 8246; SizeMB = 1655
               Url = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2026/12/windows10.0-kb5143581-x64_a44a2f58c9a7b0d1d7a623987553c969d24fec47.msu' }
            @{ KB = 'KB5137295'; What = '.NET 4.8'; Net = '4.8'; SizeMB = 61
               Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137295-x64-ndp48_eb1ccfedc79b8ab6da4e1084f3139ee6e71c2205.msu' }
        )
    }
    NetNeedFreeGB = @{ 26100 = 1; 20348 = 1; 17763 = 1; 14393 = 6 }

    # ---- Windows cumulative update: first OS build that contains both fixes ----
    #   CVE-2026-145705 (IIS2Bleed, HTTP.sys)      fixed by the December 8, 2026 update
    #   CVE-2026-105519 (IIS access bypass)        fixed by the December 10, 2026 out-of-band update
    # The out-of-band update is cumulative and holds both, so it is the only OS update installed.
    OsFixed = @{
        14393 = @{ UBR = 9784;  KB = 'KB5143581'; HotpatchKB = '' }
        17763 = @{ UBR = 9625;  KB = 'KB5143582'; HotpatchKB = '' }
        20348 = @{ UBR = 6019;  KB = 'KB5143584'; HotpatchKB = '' }
        26100 = @{ UBR = 34034; KB = 'KB5143580'; HotpatchKB = 'KB5143588' }   # hotpatched hosts show a lower build
    }
    OsNotListed = @(25398)                  # Server 23H2: not on Microsoft's affected list
    OsBleedBuilds = @(17763, 20348, 26100)  # IIS2Bleed (the reason for key rotation) does not affect Server 2016

    OsPackages = @{
        26100 = @(   # order matters: checkpoint first
            @{ KB = 'KB5043080'; What = 'Checkpoint cumulative update (prerequisite)'; MinUBR = 1742; Checkpoint = $true; SizeMB = 509
               Url = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/d8b7f92b-bd35-4b4c-96e5-46ce984b31e0/public/windows11.0-kb5043080-x64_953449672073f8fb99badb4cc6d5d7849b9c83e8.msu' }
            @{ KB = 'KB5143580'; What = 'December 2026 out-of-band cumulative update'; MinUBR = 34034; HotpatchKB = 'KB5143588'; SizeMB = 1983
               Url = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/14a355fc-81e3-421e-8c24-4a900824512a/public/windows11.0-kb5143580-x64_bb20f6fca5282bdfa7e60318a930a73da82e53e8.msu' }
        )
        20348 = @(
            @{ KB = 'KB5143584'; What = 'December 2026 out-of-band cumulative update'; MinUBR = 6019; NeedsUBR = 3932; SizeMB = 590
               Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143584-x64_435762a5ca9b4dacca31e05e72690ae41b3b19c0.msu' }
        )
        17763 = @(
            @{ KB = 'KB5143582'; What = 'December 2026 out-of-band cumulative update'; MinUBR = 9625; NeedsUBR = 7558; SizeMB = 869
               Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143582-x64_a3fdd1b89a3ac5080ad6cf1168696b93db34c5fc.msu' }
        )
        14393 = @(   # order matters: servicing stack first
            @{ KB = 'KB5134638'; What = 'Servicing stack update'; SkipAtUBR = 9782; SizeMB = 12
               Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu' }
            @{ KB = 'KB5143581'; What = 'December 2026 out-of-band cumulative update'; MinUBR = 9784; NeedsUBR = 8246; SizeMB = 1655
               Url = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2026/12/windows10.0-kb5143581-x64_a44a2f58c9a7b0d1d7a623987553c969d24fec47.msu' }
        )
    }
    OsNeedFreeGB = @{ 26100 = 10; 20348 = 5; 17763 = 6; 14393 = 6 }
}

#endregion
#region NemesIIS check (CVE-2026-142748, .NET Framework). Read-only.

function New-AltecCheckItem {
    param([string]$Component, [string]$KB, [string]$Kind, $Fixed)
    return [pscustomobject]@{ Component = $Component; KB = $KB; Kind = $Kind; Fixed = $Fixed; FixedText = "$Fixed"; Found = ''; KBListed = $false; State = '' }
}

function Get-AltecNetPlan {
    # What this server should have, given its OS build and installed .NET versions. No system access.
    param([int]$Build, [string]$Net4Line, [bool]$Has35)
    $fix   = $AltecPatch.NetFixed
    $lcu   = $AltecPatch.Net2016LcuKB
    $items = New-Object System.Collections.Generic.List[object]

    if ($Build -eq 26100) {
        $items.Add((New-AltecCheckItem '.NET 4.8.1' 'KB5137282' 'v4' $fix.V4_481))
        if ($Has35) { $items.Add((New-AltecCheckItem '.NET 3.5' 'KB5137282' 'v2' $fix.V2_2022)) }
    }
    elseif ($Build -eq 20348) {
        if ($Net4Line -eq '4.8.1') {
            $items.Add((New-AltecCheckItem '.NET 4.8.1' 'KB5137284' 'v4' $fix.V4_481))
            if ($Has35) { $items.Add((New-AltecCheckItem '.NET 3.5' 'KB5137284' 'v2' $fix.V2_2022)) }
        } else {
            $items.Add((New-AltecCheckItem '.NET 4.8' 'KB5137287' 'v4' $fix.V4_48))
            if ($Has35) { $items.Add((New-AltecCheckItem '.NET 3.5' 'KB5137287' 'v2' $fix.V2_2022)) }
        }
    }
    elseif ($Build -eq 17763) {
        if ($Net4Line -eq '4.8' -or $Net4Line -eq '4.8.1') {
            $items.Add((New-AltecCheckItem '.NET 4.8' 'KB5137289' 'v4' $fix.V4_48))
            if ($Has35) { $items.Add((New-AltecCheckItem '.NET 3.5' 'KB5137289' 'v2' $fix.V2_2019)) }
        } else {
            $items.Add((New-AltecCheckItem '.NET 4.7.2' 'KB5137290' 'v4' $fix.V4_47))
            if ($Has35) { $items.Add((New-AltecCheckItem '.NET 3.5' 'KB5137290' 'v2' $fix.V2_2019)) }
        }
    }
    elseif ($Build -eq 14393) {
        $items.Add((New-AltecCheckItem 'OS cumulative update' $lcu 'ubr' $null))
        if ($Net4Line -eq '4.8') { $items.Add((New-AltecCheckItem '.NET 4.8' 'KB5137295' 'v4' $fix.V4_48)) }
        else                     { $items.Add((New-AltecCheckItem '.NET 4.6.2-4.7.2' $lcu 'v4' $fix.V4_47)) }
        if ($Has35)              { $items.Add((New-AltecCheckItem '.NET 3.5' $lcu 'v2' $fix.V2_2016)) }
    }
    return $items.ToArray()
}

function Resolve-AltecNetItemState {
    # Decides one item's state from the evidence. No system access.
    #   $FoundVersion  highest .NET file version found on disk for the item's servicing line, or $null
    param($Item, $FoundVersion, [int]$Ubr, [bool]$RebootPending)
    $lcuUbr = $AltecPatch.Net2016LcuUbr
    $ok     = $null

    if ($Item.Kind -eq 'ubr') {
        $ok             = ($Ubr -ge $lcuUbr)
        $Item.Found     = "14393.$Ubr"
        $Item.FixedText = "14393.$lcuUbr"
    }
    elseif ($null -ne $FoundVersion) {
        $Item.Found = "$FoundVersion"
        $ok         = ($FoundVersion -ge $Item.Fixed)
    }
    elseif ($Item.KB -eq $AltecPatch.Net2016LcuKB) {
        # Server 2016: this .NET line is serviced by the OS cumulative update, so the OS build is the proof
        $Item.Found = "no $($Item.Fixed.Major).$($Item.Fixed.Minor) files; OS build 14393.$Ubr"
        $ok         = ($Ubr -ge $lcuUbr)
    }
    else {
        $Item.Found = "no $($Item.Fixed.Major).$($Item.Fixed.Minor) files found"
    }

    if     ($ok -eq $true)                           { $Item.State = 'OK' }
    elseif ($ok -eq $false -and -not $Item.KBListed) { $Item.State = 'MISSING' }
    elseif ($ok -eq $false -and $RebootPending)      { $Item.State = 'NEEDS_REBOOT' }
    elseif ($ok -eq $false)                          { $Item.State = 'REVIEW' }
    elseif ($Item.KBListed)                          { $Item.State = 'OK (KB only)' }
    else                                             { $Item.State = 'MISSING' }
    return $Item
}

function Resolve-AltecNetStatus {
    # Overall result from the item states. No system access.
    param([string[]]$States, [bool]$RebootPending)
    if (-not $States -or $States.Count -eq 0) { return 'OUT_OF_SCOPE' }
    if ($States -contains 'MISSING')          { return 'NOT_PATCHED' }
    if ($States -contains 'REVIEW')           { return 'REVIEW' }
    # A restart that is pending for some other reason does not make a fixed server unfixed
    if ($States -contains 'NEEDS_REBOOT')     { return 'REBOOT_REQUIRED' }
    return 'PATCHED'
}

function Get-AltecMaxFrameworkFileVersion {
    # Highest file version among .NET Framework binaries on one servicing line:
    # same major.minor as $Line, and build 50727 for the 2.0/3.5 line.
    param([version]$Line, [string[]]$Folders, [string[]]$GacFolders)
    $files = New-Object System.Collections.Generic.List[object]
    foreach ($d in $Folders) {
        if ($d -and (Test-Path -LiteralPath $d)) {
            foreach ($f in @(Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue)) { $files.Add($f) }
        }
    }
    foreach ($d in $GacFolders) {
        if ($d -and (Test-Path -LiteralPath $d)) {
            foreach ($f in @(Get-ChildItem -LiteralPath $d -File -Recurse -ErrorAction SilentlyContinue)) { $files.Add($f) }
        }
    }
    $gacRoot = "$env:windir\Microsoft.NET\assembly\"
    $best    = $null
    foreach ($f in $files) {
        if ($f.Extension -ne '.dll' -and $f.Extension -ne '.exe') { continue }
        try { $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($f.FullName) } catch { continue }
        if ($vi.FileMajorPart -ne $Line.Major -or $vi.FileMinorPart -ne $Line.Minor) { continue }
        if ($Line.Major -eq 2 -and $vi.FileBuildPart -ne 50727) { continue }
        # The GAC also holds other products' assemblies (Exchange, SQL...); count only .NET Framework's own
        if ($f.FullName.StartsWith($gacRoot, [StringComparison]::OrdinalIgnoreCase) -and $vi.ProductName -notlike '*.NET Framework*') { continue }
        $v = New-Object System.Version $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
        if ($null -eq $best -or $v -gt $best) { $best = $v }
    }
    return $best
}

function Get-AltecNemesIISIndicator {
    # Rapid7 (December 9, 2026) saw attackers write stolen machine keys to %windir%\Temp\o_*.txt.
    # A hit is a reason to investigate, not proof. No hit does not mean the server is clean.
    $temp = Join-Path $env:windir 'Temp'
    return @(Get-ChildItem -Path $temp -Filter 'o_*.txt' -File -ErrorAction SilentlyContinue)
}

function Get-AltecNetStatus {
    # Runs the whole NemesIIS check. Read-only.
    param($Facts)
    $plan = @()
    if ($Facts.IsServer) { $plan = @(Get-AltecNetPlan -Build $Facts.Build -Net4Line $Facts.Net4Line -Has35 $Facts.Has35) }

    $fw        = "$env:windir\Microsoft.NET"
    $v4Folders = @("$fw\Framework64\v4.0.30319", "$fw\Framework64\v4.0.30319\WPF", "$fw\Framework\v4.0.30319", "$fw\Framework\v4.0.30319\WPF")
    $v4Gac     = @("$fw\assembly\GAC_64", "$fw\assembly\GAC_32", "$fw\assembly\GAC_MSIL")
    $v2Folders = @("$fw\Framework64\v2.0.50727", "$fw\Framework\v2.0.50727")

    foreach ($item in $plan) {
        $item.KBListed = Test-AltecKBListed $item.KB
        $found = $null
        if     ($item.Kind -eq 'v4') { $found = Get-AltecMaxFrameworkFileVersion -Line $item.Fixed -Folders $v4Folders -GacFolders $v4Gac }
        elseif ($item.Kind -eq 'v2') { $found = Get-AltecMaxFrameworkFileVersion -Line $item.Fixed -Folders $v2Folders -GacFolders @() }
        $null = Resolve-AltecNetItemState -Item $item -FoundVersion $found -Ubr $Facts.Ubr -RebootPending $Facts.RebootPending
    }

    $states = @($plan | ForEach-Object { $_.State })
    $netText = ".NET $($Facts.Net4Line)"
    if ($Facts.Has35) { $netText += ' + 3.5' }

    return [pscustomobject]@{
        Status     = (Resolve-AltecNetStatus -States $states -RebootPending $Facts.RebootPending)
        Checks     = $plan
        NetText    = $netText
        Indicators = @(Get-AltecNemesIISIndicator)
    }
}

function Get-AltecNetLine {
    param($Facts, $Net)
    $format = 'RESULT: {0} | Host: {1} | NemesIIS CVE-2026-142748 | {2} ({3}.{4}) | {5} | reboot pending: {6} | last boot {7:yyyy-MM-dd HH:mm}'
    return ($format -f $Net.Status, $env:COMPUTERNAME, $Facts.OsName, $Facts.Build, $Facts.Ubr, $Net.NetText, (Get-AltecRebootText $Facts), $Facts.LastBoot)
}

function Show-AltecNetStatus {
    param($Net)
    if ($Net.Status -eq 'OUT_OF_SCOPE') {
        Write-Output 'This script covers Windows Server 2016, 2019, 2022 and 2025.'
    }
    if ($Net.Checks.Count -gt 0) {
        $Net.Checks |
            Format-Table Component, KB, State,
                @{ n = 'Found';     e = { $_.Found } },
                @{ n = 'Fixed in';  e = { $_.FixedText } },
                @{ n = 'KB listed'; e = { if ($_.KBListed) { 'yes' } else { 'no' } } } -AutoSize |
            Out-String -Width 250 | Write-Output
    }
    if ($Net.Indicators.Count -gt 0) {
        Write-Output "WARNING: $($Net.Indicators.Count) file(s) match the published NemesIIS attack pattern (%windir%\Temp\o_*.txt). Investigate before closing this out:"
        $Net.Indicators | Format-Table Name, Length, LastWriteTime -AutoSize | Out-String -Width 250 | Write-Output
    }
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
    if ($State -eq 'NEEDS_REBOOT') { return 'REBOOT_REQUIRED' }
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
        $note   = 'This check covers Windows Server 2016, 2019, 2022 and 2025.'
    }
    elseif (-not $AltecPatch.OsFixed.ContainsKey($build)) {
        $status = 'OUT_OF_SCOPE'
        if ($AltecPatch.OsNotListed -contains $build) { $note = "Microsoft does not list $($Facts.OsName) as affected by CVE-2026-145705 or CVE-2026-105519. Not listed is not the same as proven safe." }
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
        BleedApplies = ($covered -and ($AltecPatch.OsBleedBuilds -contains $build))
        Checks   = $checks
        Note     = $note
        IIS      = $iis
        Http     = $http
        KeyItems = $items
        KeyCount = @($items | Where-Object { $_.Kind -eq 'explicit' }).Count
        ManualKeyCount = @($items | Where-Object { $_.Kind -eq 'encrypted' -or $_.Kind -eq 'external' }).Count
        PwdCount = @($items | Where-Object { $_.Kind -eq 'password' }).Count
    }
}

function Get-AltecOsLine {
    param($Facts, $Os)
    $format = 'RESULT: {0} | Host: {1} | Windows update CVE-2026-145705 CVE-2026-105519 | {2} ({3}.{4}) | reboot pending: {5} | last boot {6:yyyy-MM-dd HH:mm}'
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
#region Update installer (download from the Microsoft Update Catalog, verify, install with wusa)

$AltecWusaHints = @{
    '80070422' = 'Windows Update service is disabled'
    '80240016' = 'another install is in progress; try again later'
    '800F0823' = 'needs a newer servicing stack'
    '80073712' = 'component store is damaged; run DISM /Online /Cleanup-Image /RestoreHealth'
    '800F081F' = 'source files missing; run DISM /Online /Cleanup-Image /RestoreHealth'
    '800F0922' = 'install failed during servicing; check CBS.log'
    '80070070' = 'disk full'
}

function Get-AltecPackageDecision {
    # Decides what to do with one package. No system access.
    #   Action: Skip (nothing to do), Install, Fail (needs a person). NeedReboot is set when a restart is pending for it.
    param($Package, [int]$Ubr, [string]$Net4Line, [bool]$KBListed, [bool]$HotpatchListed, [bool]$RebootPending, [int]$Build)
    $d = [pscustomobject]@{ Action = 'Install'; Text = ''; NeedReboot = $false }

    $skipUbr = 0
    if ($Package.MinUBR)    { $skipUbr = [int]$Package.MinUBR }
    if ($Package.SkipAtUBR) { $skipUbr = [int]$Package.SkipAtUBR }

    if ($skipUbr -gt 0 -and $Ubr -ge $skipUbr) {
        $d.Action = 'Skip'; $d.Text = "Already in (OS build $Build.$Ubr)"
    }
    elseif ($HotpatchListed) {
        $d.Action = 'Skip'; $d.Text = "Already in (hotpatch $($Package.HotpatchKB))"
    }
    elseif ($KBListed -and $Package.MinUBR) {
        if ($RebootPending) { $d.Action = 'Skip'; $d.Text = 'Already installed, reboot pending'; $d.NeedReboot = $true }
        else                { $d.Action = 'Fail'; $d.Text = 'Listed as installed, but the OS build is still below the fix and no reboot is pending; check by hand' }
    }
    elseif ($KBListed) {
        $d.Action = 'Skip'; $d.Text = 'Already installed'
    }
    elseif ($Package.Net -and $Net4Line -ne 'unknown' -and $Package.Net -ne $Net4Line) {
        $d.Action = 'Skip'; $d.Text = "Not needed (this server has .NET $Net4Line)"
    }
    elseif ($Package.NeedsUBR -and $Ubr -lt [int]$Package.NeedsUBR) {
        # Microsoft: the July 8, 2025 cumulative update (or later) must be in before this package installs
        $d.Action = 'Fail'
        $d.Text   = "OS build $Build.$Ubr is too old for this package; Microsoft requires $Build.$($Package.NeedsUBR) (July 2025) or later first. Update the server through NinjaOne patching, then run this again"
    }
    return $d
}

function ConvertTo-AltecWusaResult {
    # Turns a wusa.exe exit code into a result. No system access.
    param([int]$ExitCode, $Package)
    $r   = [pscustomobject]@{ Ok = $true; NeedReboot = $false; Text = '' }
    $hex = '{0:X8}' -f $ExitCode
    if     ($hex -eq '00000000') { $r.Text = 'Installed' }
    elseif ($hex -eq '00000BC2') { $r.Text = 'Installed, reboot required'; $r.NeedReboot = $true }     # 3010
    elseif ($hex -eq '00240006') { $r.Text = 'Already installed' }
    elseif ($hex -eq '80240017') {
        if     ($Package.Checkpoint) { $r.Text = 'Not needed (already part of this build)' }
        elseif ($Package.Net)        { $r.Text = "Not applicable (package is for .NET $($Package.Net))" }
        else {
            $r.Ok   = $false
            $r.Text = 'NOT APPLICABLE - unexpected here (unless a newer update is already in); see the wusa log'
        }
    }
    else {
        $r.Ok   = $false
        $r.Text = "FAILED 0x$hex"
        if ($AltecWusaHints.ContainsKey($hex)) { $r.Text += " - $($AltecWusaHints[$hex])" }
    }
    return $r
}

function Get-AltecUrlSha1 {
    # The SHA-1 the Microsoft Update Catalog puts at the end of the file name
    param([string]$Url)
    return [regex]::Match($Url, '_([0-9a-fA-F]{40})\.msu$').Groups[1].Value
}

function Test-AltecDownloadUrl {
    # Only HTTPS, only the Microsoft Update Catalog hosts, only a file name that carries its SHA-1
    param([string]$Url)
    $uri = $null
    if (-not [uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri)) { return $false }
    if ($uri.Scheme -ne 'https') { return $false }
    if ($AltecPatch.AllowedHosts -notcontains $uri.Host) { return $false }
    return [bool](Get-AltecUrlSha1 $Url)
}

function Get-AltecFileLength {
    # Current size of a file another process is still writing, or -1 when it cannot be read.
    # Asked through an open handle: the size in the folder listing can lag behind while a file is being written.
    param([string]$File)
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($File, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        return [long]$fs.Length
    } catch {
        return [long]-1
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

function Save-AltecDownload {
    # Downloads with a progress line every 30 seconds. Throws when the download fails, or when no data
    # arrives for $StallSeconds (WebClient has no timeout of its own once a download has started).
    param([string]$Url, [string]$File, [string]$KB, [int]$SizeMB, [int]$StallSeconds = 600)
    $of = ''
    if ($SizeMB -gt 0) { $of = " of ~$SizeMB" }
    Write-AltecStatus "Downloading $KB"
    if (Test-Path -LiteralPath $File) { Remove-Item -LiteralPath $File -Force }
    $wc = New-Object System.Net.WebClient
    try {
        $task  = $wc.DownloadFileTaskAsync([uri]$Url, $File)
        $last  = Get-Date
        $moved = Get-Date      # last time the file grew
        $bytes = [long]0
        while (-not $task.IsCompleted) {
            Start-Sleep -Seconds 2
            $now = Get-AltecFileLength $File
            if ($now -lt 0 -or $now -ne $bytes) {
                # growing, or the size cannot be read (then the stall check is off rather than guessing)
                if ($now -ge 0) { $bytes = $now }
                $moved = Get-Date
            }
            elseif (((Get-Date) - $moved).TotalSeconds -ge $StallSeconds) {
                $wc.CancelAsync()
                throw "no data received for $StallSeconds seconds; download stopped"
            }
            if (((Get-Date) - $last).TotalSeconds -ge 30) {
                $last = Get-Date
                Write-AltecStatus ('  downloading {0}: {1}{2} MB' -f $KB, [math]::Round($bytes / 1MB), $of)
            }
        }
        if ($task.IsFaulted)  { throw $task.Exception.GetBaseException().Message }
        if ($task.IsCanceled) { throw 'the download was cancelled' }
    } finally {
        $wc.Dispose()
    }
}

function Test-AltecPackageSignature {
    # Returns '' when the file may be installed, otherwise the reason it is refused.
    # wusa.exe does its own signature validation; this is an extra check before the file is handed to it.
    param([string]$File)
    $sig = Get-AuthenticodeSignature -LiteralPath $File
    $status = [string]$sig.Status
    if ($status -eq 'Valid') {
        if ($sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { return "signed by someone other than Microsoft: $($sig.SignerCertificate.Subject)" }
        return ''
    }
    if ($status -eq 'HashMismatch' -or $status -eq 'NotTrusted') { return "signature check failed: $status" }
    # NotSigned / UnknownError: this PowerShell cannot read the signature of this package format. wusa still validates it.
    Write-AltecStatus "  note: signature could not be read here ($status); relying on the SHA-1 match and on wusa's own validation"
    return ''
}

function Invoke-AltecWusa {
    # Runs wusa and prints a line every 2 minutes until it finishes. Returns the exit code.
    param([string]$File, [string]$Log, [string]$KB, [string]$Expect)
    $wusa = Join-Path (Get-AltecSystemDir) 'wusa.exe'
    Write-AltecStatus "Installing $KB ($Expect). Windows shows no progress; a line appears here every 2 minutes."
    $proc  = Start-Process -FilePath $wusa -ArgumentList "`"$File`" /quiet /norestart /log:`"$Log`"" -PassThru
    $null  = $proc.Handle   # keeps ExitCode readable after the process ends (Windows PowerShell quirk)
    $start = Get-Date
    while (-not $proc.WaitForExit(120000)) {
        Write-AltecStatus ('  still installing {0} ({1:N0} min so far)' -f $KB, ((Get-Date) - $start).TotalMinutes)
    }
    $proc.WaitForExit()
    Write-AltecStatus ('{0}: wusa finished after {1:N0} min' -f $KB, ((Get-Date) - $start).TotalMinutes)
    return $proc.ExitCode
}

function Install-AltecUpdateSet {
    # Works through one package list in order.
    #   -Apply $false  lists what would be installed and changes nothing (status NOT_PATCHED when something is due)
    #   -Apply $true   downloads, verifies and installs
    # Status: DONE, REBOOT_REQUIRED, NOT_PATCHED (report only), FAILED, ERROR
    param([object[]]$Packages, $Facts, [bool]$Apply, [string]$WorkDir, [double]$NeedFreeGB)

    $out = [pscustomobject]@{ Status = ''; Detail = ''; Results = (New-Object System.Collections.Generic.List[object]); ServiceChanged = $false; LogDir = $WorkDir }
    $needReboot = $false
    $failed     = $false
    $review     = $false
    $reviewText = ''
    $pending    = 0
    $fatal      = ''
    $todo       = New-Object System.Collections.Generic.List[object]

    # ---- decide ----
    foreach ($pkg in $Packages) {
        $row = [pscustomobject]@{ KB = $pkg.KB; What = $pkg.What; Result = '' }
        $out.Results.Add($row)
        if (-not (Test-AltecDownloadUrl $pkg.Url)) {
            $row.Result = 'REFUSED: bad download address'
            $fatal = "$($pkg.KB): the download address is not an HTTPS Microsoft Update Catalog address with a SHA-1 in the file name"
            break
        }
        $decision = @{
            Package        = $pkg
            Ubr            = $Facts.Ubr
            Build          = $Facts.Build
            Net4Line       = $Facts.Net4Line
            KBListed       = (Test-AltecKBListed $pkg.KB)
            HotpatchListed = (Test-AltecKBListed $pkg.HotpatchKB)
            RebootPending  = $Facts.RebootPending
        }
        $d = Get-AltecPackageDecision @decision
        if ($d.NeedReboot) { $needReboot = $true }
        if ($d.Action -eq 'Skip') { $row.Result = $d.Text }
        elseif ($d.Action -eq 'Fail') { $row.Result = $d.Text; $review = $true; $reviewText = "$($pkg.KB): $($d.Text)"; break }
        else {
            $pending++
            if ($Apply) { $todo.Add([pscustomobject]@{ Package = $pkg; Row = $row }) }
            else        { $row.Result = 'Would install (not installed: report only)' }
        }
    }

    # ---- install ----
    if ($Apply -and -not $review -and -not $fatal -and $todo.Count -gt 0) {
        try {
            $free = (Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'" -ErrorAction Stop).FreeSpace
            if ($free -lt ($NeedFreeGB * 1GB)) {
                throw ('Only {0:N1} GB free on {1}; need {2:N0} GB.' -f ($free / 1GB), $env:SystemDrive, $NeedFreeGB)
            }
            New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

            # The Windows Update service must be startable for wusa. If it is disabled, enable it for the install only.
            $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='wuauserv'" -ErrorAction Stop
            if ($svc.StartMode -eq 'Disabled') {
                Set-Service -Name wuauserv -StartupType Manual
                $out.ServiceChanged = $true
            }

            foreach ($item in $todo) {
                $pkg  = $item.Package
                $row  = $item.Row
                $file = Join-Path $WorkDir (($pkg.Url -split '/')[-1])
                $want = Get-AltecUrlSha1 $pkg.Url

                $got = ''
                foreach ($attempt in 1, 2) {
                    try {
                        Save-AltecDownload -Url $pkg.Url -File $file -KB $pkg.KB -SizeMB ([int]$pkg.SizeMB)
                        $got = (Get-FileHash -LiteralPath $file -Algorithm SHA1).Hash
                        if ($got -eq $want) { break }
                        $row.Result = "FAILED hash check (got $got)"
                    } catch {
                        $got = ''
                        $row.Result = "FAILED download: $($_.Exception.Message)"
                    }
                }
                if ($got -ne $want) {
                    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
                    $failed = $true
                    break
                }
                $row.Result = ''

                $refused = Test-AltecPackageSignature $file
                if ($refused) {
                    $row.Result = "REFUSED: $refused"
                    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
                    $failed = $true
                    break
                }

                if ($pkg.MinUBR) { $expect = 'OS cumulative update: 30-90 minutes' } else { $expect = 'usually a few minutes' }
                $exit = Invoke-AltecWusa -File $file -Log (Join-Path $WorkDir "$($pkg.KB).evtx") -KB $pkg.KB -Expect $expect
                $w    = ConvertTo-AltecWusaResult -ExitCode $exit -Package $pkg
                $row.Result = $w.Text
                if ($w.NeedReboot) { $needReboot = $true }
                Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
                if (-not $w.Ok) { $failed = $true; break }   # later packages depend on earlier ones
                if ($w.NeedReboot -and $pkg.Checkpoint) {
                    # A checkpoint update must be in effect before the update that builds on it: restart, then run again
                    Write-AltecStatus "$($pkg.KB) is a checkpoint update and needs a restart before the next update can be installed."
                    break
                }
            }
        } catch {
            $fatal = $_.Exception.Message
        } finally {
            if ($out.ServiceChanged) {
                Stop-Service -Name wuauserv -Force -ErrorAction SilentlyContinue
                Set-Service  -Name wuauserv -StartupType Disabled -ErrorAction SilentlyContinue
            }
        }
    }

    if (@(Get-AltecRebootFlags).Count -gt 0) { $needReboot = $true }

    if ($fatal) {
        $out.Status = 'ERROR';           $out.Detail = $fatal
    } elseif ($failed) {
        $out.Status = 'FAILED';          $out.Detail = "see the package results; wusa logs are in $WorkDir"
    } elseif ($review) {
        $out.Status = 'REVIEW';          $out.Detail = $reviewText
    } elseif (-not $Apply -and $pending -gt 0) {
        $out.Status = 'NOT_PATCHED';     $out.Detail = "$pending update(s) due; nothing installed (report only)"
    } elseif ($needReboot) {
        $out.Status = 'REBOOT_REQUIRED'; $out.Detail = 'restart needed, then run the check'
    } else {
        $out.Status = 'DONE';            $out.Detail = 'nothing left to install'
    }
    return $out
}

function Show-AltecInstallResult {
    param($Install)
    if ($Install.Results.Count -gt 0) { $Install.Results | Format-Table KB, What, Result -AutoSize | Out-String -Width 250 | Write-Output }
    if ($Install.ServiceChanged)      { Write-Output 'Windows Update service was disabled: set to Manual for the install, disabled again afterwards.' }
}

#endregion
#region ASP.NET machine key rotation. Changes the server only when called with -Apply $true.

$AltecMarkerKey = 'SOFTWARE\Altec\IISFix'

function Get-AltecAppPoolAccount {
    # Application pools and the SID of the account each one runs as
    param($AppHost)
    $defType = 'ApplicationPoolIdentity'
    $defUser = ''
    $def = $AppHost.SelectSingleNode('//applicationPools/applicationPoolDefaults/processModel')
    if ($null -ne $def) {
        if ($def.GetAttribute('identityType')) { $defType = $def.GetAttribute('identityType') }
        $defUser = $def.GetAttribute('userName')
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($p in $AppHost.SelectNodes('//applicationPools/add')) {
        $name = $p.GetAttribute('name')
        $pm   = $p.SelectSingleNode('processModel')
        $type = $defType
        $user = $defUser
        if ($null -ne $pm -and $pm.GetAttribute('identityType')) { $type = $pm.GetAttribute('identityType') }
        if ($null -ne $pm -and $pm.GetAttribute('userName'))     { $user = $pm.GetAttribute('userName') }

        $sid  = ''
        $acct = ''
        if     ($type -eq 'LocalSystem')    { $sid = 'S-1-5-18' }
        elseif ($type -eq 'LocalService')   { $sid = 'S-1-5-19' }
        elseif ($type -eq 'NetworkService') { $sid = 'S-1-5-20' }
        elseif ($type -eq 'SpecificUser')   { $acct = $user }
        else                                { $acct = "IIS APPPOOL\$name" }
        if (-not $sid -and $acct) {
            try   { $sid = (New-Object System.Security.Principal.NTAccount $acct).Translate([System.Security.Principal.SecurityIdentifier]).Value }
            catch { $sid = '' }
        }
        $out.Add([pscustomobject]@{ Pool = $name; Identity = $type; Sid = $sid; KeysFound = ''; Cleared = '' })
    }
    return $out.ToArray()
}

function Invoke-AltecAutoGenValue {
    # Counts the AutoGenKey* values under one registry key. With -Delete $true, records them in $Backup and removes them.
    #   $RecordAs  the key path written to the backup, when it differs from the path the key is opened under
    param($Root, [string]$SubKey, [bool]$Delete, $Backup, [string]$Source, [string]$RecordAs)
    if (-not $RecordAs) { $RecordAs = $SubKey }
    $k = $Root.OpenSubKey($SubKey, $Delete)
    if ($null -eq $k) { return 0 }
    try {
        $names = @($k.GetValueNames() | Where-Object { $_ -like 'AutoGenKey*' })
        if ($Delete) {
            foreach ($v in $names) {
                if ($null -ne $Backup) {
                    $data = $k.GetValue($v)
                    if ($data -is [byte[]]) { $text = [Convert]::ToBase64String($data) } else { $text = [string]$data }
                    $Backup.Add([pscustomobject]@{ Source = $Source; SubKey = $RecordAs; Name = $v; Kind = [string]$k.GetValueKind($v); Data = $text })
                }
                $k.DeleteValue($v)
            }
        }
        return $names.Count
    } finally {
        $k.Close()
    }
}

function Invoke-AltecAutoGenKey {
    # Counts, or with -Delete $true removes, the auto-generated machine keys stored for one account SID
    # (HKLM AutoGenKeys and the account's own profile, .NET 2.0 and 4.x, 32- and 64-bit).
    # With -Delete, an unloaded profile hive is loaded from disk so its stored key is not reused later.
    param([string]$Sid, [bool]$Delete, $Backup)
    $n        = 0
    $sysDir   = Get-AltecSystemDir
    $reg      = Join-Path $sysDir 'reg.exe'
    $versions = @('4.0.30319.0', '2.0.50727.0')

    foreach ($view in @('Registry64', 'Registry32')) {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        foreach ($ver in $versions) {
            $n += Invoke-AltecAutoGenValue -Root $hklm -SubKey "SOFTWARE\Microsoft\ASP.NET\$ver\AutoGenKeys\$Sid" -Delete $Delete -Backup $Backup -Source "HKLM ($view)"
        }
    }

    $hku    = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users', 'Registry64')
    $root   = ''
    $loaded = ''
    $probe  = $hku.OpenSubKey($Sid)
    if ($null -ne $probe) {
        $probe.Close()
        $root = $Sid
    }
    elseif ($Delete) {
        $prof = Get-AltecRegValue "SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" 'ProfileImagePath'
        if ($prof) {
            $hive = Join-Path ([Environment]::ExpandEnvironmentVariables($prof)) 'NTUSER.DAT'
            if (Test-Path -LiteralPath $hive) {
                $tmp = 'AltecIISFix_' + ($Sid -replace '-', '_')
                $p = Start-Process -FilePath $reg -ArgumentList "load `"HKU\$tmp`" `"$hive`"" -Wait -PassThru -WindowStyle Hidden
                # Not loaded = the key stored in this profile was not removed. Say so instead of reporting success.
                if ($p.ExitCode -ne 0) { throw "could not load the profile registry of $Sid (reg load exit $($p.ExitCode)); its stored key was not removed" }
                $root = $tmp; $loaded = $tmp
            }
        }
    }

    if ($root) {
        try {
            foreach ($ver in $versions) {
                foreach ($sw in @('Software', 'Software\WOW6432Node')) {
                    $n += Invoke-AltecAutoGenValue -Root $hku -SubKey "$root\$sw\Microsoft\ASP.NET\$ver" -Delete $Delete -Backup $Backup -Source "HKU profile of $Sid" -RecordAs "$Sid\$sw\Microsoft\ASP.NET\$ver"
                }
            }
        } finally {
            if ($loaded) {
                [GC]::Collect()
                [GC]::WaitForPendingFinalizers()
                $unloaded = $false
                foreach ($i in 1..3) {
                    $p = Start-Process -FilePath $reg -ArgumentList "unload `"HKU\$loaded`"" -Wait -PassThru -WindowStyle Hidden
                    if ($p.ExitCode -eq 0) { $unloaded = $true; break }
                    Start-Sleep -Seconds 2
                }
                # A hive left loaded keeps the profile locked, and the application pool would start with a temporary profile
                if (-not $unloaded) { throw "the profile registry of $Sid is still loaded as HKU\$loaded; run: reg unload HKU\$loaded" }
            }
        }
    }
    return $n
}

function New-AltecHexKey {
    param([int]$Bytes)
    $b   = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    return (-join ($b | ForEach-Object { $_.ToString('X2') }))
}

function Update-AltecMachineKeyDoc {
    # Rewrites every explicit machineKey in one parsed config file. Returns how many elements changed. No system access.
    #   Remove   validationKey / decryptionKey become AutoGenerate,IsolateApps
    #   Replace  new random keys; $KeyMap keeps files that shared a key sharing the new one
    param($Doc, [string]$KeyMode, [hashtable]$KeyMap)
    $changed = 0
    foreach ($mk in $Doc.SelectNodes("//*[local-name()='machineKey']")) {
        if ($mk.GetAttribute('configProtectionProvider')) { continue }
        $v    = $mk.GetAttribute('validationKey')
        $d    = $mk.GetAttribute('decryptionKey')
        $vSet = Test-AltecExplicitKey $v
        $dSet = Test-AltecExplicitKey $d
        if (-not ($vSet -or $dSet)) { continue }

        if ($KeyMode -eq 'Replace') {
            $tag = "$v|$d"
            if (-not $KeyMap.ContainsKey($tag)) {
                $alg    = $mk.GetAttribute('decryption')
                $dBytes = 32
                if     ($alg -match '^\s*3DES\s*$') { $dBytes = 24 }
                elseif ($alg -match '^\s*DES\s*$')  { $dBytes = 8 }
                $KeyMap[$tag] = @{ V = (New-AltecHexKey 64); D = (New-AltecHexKey $dBytes) }
            }
            # keep a modifier the old key carried, such as ,IsolateApps
            $vTail = [regex]::Match($v, ',.*$').Value
            $dTail = [regex]::Match($d, ',.*$').Value
            if ($vSet) { $mk.SetAttribute('validationKey', $KeyMap[$tag].V + $vTail) }
            if ($dSet) { $mk.SetAttribute('decryptionKey', $KeyMap[$tag].D + $dTail) }
        } else {
            if ($vSet) { $mk.SetAttribute('validationKey', 'AutoGenerate,IsolateApps') }
            if ($dSet) { $mk.SetAttribute('decryptionKey', 'AutoGenerate,IsolateApps') }
        }
        $changed++
    }
    return $changed
}

function Invoke-AltecKeyRotation {
    # Reports, and with -Apply $true rotates, the ASP.NET machine keys on this server.
    # Status: DONE, ALREADY_DONE, REPORT_ONLY, KEYS_TO_REVIEW, BLOCKED, OUT_OF_SCOPE, FAILED
    param($Facts, [bool]$Apply, [string]$KeyMode, [bool]$Force, [string]$BackupRoot)
    $r = [pscustomobject]@{ Status = ''; Detail = ''; Gate = ''; KeyMode = $KeyMode; Items = @(); Pools = @(); Backup = ''; KeyCount = 0; ManualKeyCount = 0; PwdCount = 0 }

    if (-not $Facts.IsServer) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'not Windows Server'; return $r
    }
    if (-not (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'IIS is not installed; nothing to rotate'; return $r
    }
    if (Get-Service -Name SPTimerV4 -ErrorAction SilentlyContinue) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'SharePoint server: use the SharePoint machine key procedure, not this script'; return $r
    }
    if (Get-Service -Name MSExchangeServiceHost -ErrorAction SilentlyContinue) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'Exchange server: follow the Microsoft Exchange guidance, not this script'; return $r
    }

    # Gate: both fixes must be in effect. A key rotated while a hole is open can be stolen again.
    $os     = Get-AltecOsStatus -Facts $Facts -SkipExposure
    $net    = Get-AltecNetStatus -Facts $Facts
    $r.Gate = "Windows update: $($os.Status), NemesIIS fix: $($net.Status)"
    if (-not $os.BleedApplies -and -not $Force) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'IIS2Bleed does not affect this Windows version; Force = true rotates anyway'; return $r
    }

    $appHost = Get-AltecAppHostConfig
    if ($null -eq $appHost) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'applicationHost.config not found; nothing to rotate'; return $r
    }
    $r.Items    = @(Get-AltecKeyInventory $appHost)
    $r.Pools    = @(Get-AltecAppPoolAccount $appHost)
    $r.KeyCount = @($r.Items | Where-Object { $_.Kind -eq 'explicit' }).Count
    # Encrypted sections and sections kept in another file cannot be rotated here; they need a person
    $r.ManualKeyCount = @($r.Items | Where-Object { $_.Kind -eq 'encrypted' -or $_.Kind -eq 'external' }).Count
    $r.PwdCount = @($r.Items | Where-Object { $_.Kind -eq 'password' }).Count
    foreach ($pool in $r.Pools) {
        if (-not $pool.Sid) { $pool.KeysFound = 'account not found'; continue }
        try   { $pool.KeysFound = [string](Invoke-AltecAutoGenKey -Sid $pool.Sid -Delete $false -Backup $null) }
        catch { $pool.KeysFound = 'could not read' }
    }
    $explicitFiles = @($r.Items | Where-Object { $_.Kind -eq 'explicit' } | Select-Object -ExpandProperty File -Unique)

    $marker = Get-AltecRegValue $AltecMarkerKey 'KeysRotatedAt'
    if ($marker -and -not $Force) {
        $r.Status = 'ALREADY_DONE'; $r.Detail = "keys rotated $marker; Force = true rotates again"; return $r
    }
    $osReady  = ((-not $os.Covered) -or $os.Status -eq 'PATCHED')
    $netReady = ($net.Status -eq 'PATCHED' -or $net.Status -eq 'OUT_OF_SCOPE')
    if (-not ($osReady -and $netReady)) {
        $r.Status = 'BLOCKED'
        if ($Facts.RebootPending) { $r.Detail = 'a restart is pending; restart, run the checks, then rotate' }
        else                      { $r.Detail = 'both fixes must be in effect before keys are rotated; patch and restart first' }
        return $r
    }
    if (-not $Apply) {
        $found = 'machine keys in {0} file(s), {1} more to rotate by hand, passwords in {2} connection string(s), {3} app pool(s); not rotated' -f $explicitFiles.Count, $r.ManualKeyCount, $r.PwdCount, $r.Pools.Count
        if ($r.KeyCount -gt 0 -or $r.ManualKeyCount -gt 0 -or $r.PwdCount -gt 0) { $r.Status = 'KEYS_TO_REVIEW' } else { $r.Status = 'REPORT_ONLY' }
        $r.Detail = $found
        return $r
    }

    # ---- rotate ----
    $sysDir   = Get-AltecSystemDir
    $iisreset = Join-Path $sysDir 'iisreset.exe'
    $r.Backup = Join-Path $BackupRoot (Get-Date -Format 'yyyyMMdd-HHmmss')
    New-Item -ItemType Directory -Path $r.Backup -Force | Out-Null
    # Backups hold the old keys: Administrators and SYSTEM only
    $acl = "`"$($r.Backup)`" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F"
    $p = Start-Process -FilePath (Join-Path $sysDir 'icacls.exe') -ArgumentList $acl -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -ne 0) {
        # Without this the old keys would sit in a folder other accounts can read. Stop before anything is changed.
        $r.Status = 'FAILED'; $r.Detail = "could not restrict the backup folder (icacls exit $($p.ExitCode)); nothing was changed"; return $r
    }

    $keyMap    = @{}
    $regBackup = New-Object System.Collections.Generic.List[object]
    $stopped   = $false
    $problem   = ''
    try {
        foreach ($f in $explicitFiles) {
            Copy-Item -LiteralPath $f -Destination (Join-Path $r.Backup ($f -replace '[:\\/]', '_')) -Force
            $doc = Read-AltecXml $f
            $null = Update-AltecMachineKeyDoc -Doc $doc -KeyMode $KeyMode -KeyMap $keyMap
            $doc.Save($f)
            if ($KeyMode -eq 'Replace') { $how = 'replaced' } else { $how = 'now auto-generated' }
            foreach ($i in $r.Items) { if ($i.File -eq $f -and $i.Kind -eq 'explicit') { $i.Detail = "machineKey written into the file: $how" } }
        }

        $stopped = $true   # set before the call: a stop that fails half way must still be followed by a start
        $p = Start-Process -FilePath $iisreset -ArgumentList '/stop' -Wait -PassThru -WindowStyle Hidden
        if ($p.ExitCode -ne 0) { throw "iisreset /stop failed (exit $($p.ExitCode)); keys in web.config were changed, auto-generated keys were not cleared" }

        foreach ($pool in $r.Pools) {
            if (-not $pool.Sid) { $pool.Cleared = 'account not found'; $problem = 'one or more app pool accounts could not be resolved'; continue }
            try   { $null = Invoke-AltecAutoGenKey -Sid $pool.Sid -Delete $true -Backup $regBackup; $pool.Cleared = 'yes' }
            catch { $pool.Cleared = "FAILED: $($_.Exception.Message)"; $problem = 'could not clear every auto-generated key' }
        }
    } catch {
        $problem = $_.Exception.Message
    } finally {
        if ($regBackup.Count -gt 0) {
            try   { ConvertTo-Json -InputObject $regBackup.ToArray() -Depth 3 | Set-Content -LiteralPath (Join-Path $r.Backup 'AutoGenKeys.json') -Encoding ASCII }
            catch { $problem = "could not save the auto-generated key backup: $($_.Exception.Message)" }
        }
        if ($stopped) {
            $p = Start-Process -FilePath $iisreset -ArgumentList '/start' -Wait -PassThru -WindowStyle Hidden
            if ($p.ExitCode -ne 0) { $problem = "IIS did not start again (iisreset /start exit $($p.ExitCode)); start it by hand. $problem" }
        }
    }

    if ($problem) {
        $r.Status = 'FAILED'; $r.Detail = $problem
        return $r
    }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $key  = $base.CreateSubKey($AltecMarkerKey)
    $key.SetValue('KeysRotatedAt', (Get-Date -Format 'yyyy-MM-dd HH:mm'), [Microsoft.Win32.RegistryValueKind]::String)
    $key.SetValue('KeyMode', $KeyMode, [Microsoft.Win32.RegistryValueKind]::String)
    $key.SetValue('BackupFolder', $r.Backup, [Microsoft.Win32.RegistryValueKind]::String)
    $key.Close()
    $r.Status = 'DONE'
    $r.Detail = '{0} config file(s) changed ({1}), auto-generated keys cleared for {2} app pool(s); users must sign in again' -f $explicitFiles.Count, $KeyMode, $r.Pools.Count
    if ($r.ManualKeyCount -gt 0) { $r.Detail += "; $($r.ManualKeyCount) machineKey section(s) are encrypted or in another file: rotate those by hand" }
    return $r
}

function Get-AltecRotationLine {
    param($Rotation)
    $gate = 'n/a'
    if ($Rotation.Gate) { $gate = $Rotation.Gate }
    return ('RESULT: {0} | Host: {1} | key rotation | {2} | key mode {3} | {4}' -f $Rotation.Status, $env:COMPUTERNAME, $gate, $Rotation.KeyMode, $Rotation.Detail)
}

function Show-AltecRotation {
    param($Rotation)
    $keyItems  = @($Rotation.Items | Where-Object { $_.Kind -ne 'password' })
    $passItems = @($Rotation.Items | Where-Object { $_.Kind -eq 'password' })
    if ($keyItems.Count -gt 0) {
        Write-Output 'Config files with machine keys:'
        $keyItems | Format-Table File, Detail -AutoSize | Out-String -Width 250 | Write-Output
    } elseif ($Rotation.Status -ne 'OUT_OF_SCOPE') {
        Write-Output 'Config files: no machineKey written into any IIS site or machine-wide web.config.'
    }
    if ($Rotation.Pools.Count -gt 0) {
        Write-Output 'Application pools (auto-generated keys):'
        $Rotation.Pools |
            Format-Table Pool, Identity, @{ n = 'Keys found'; e = { $_.KeysFound } }, @{ n = 'Cleared'; e = { $_.Cleared } } -AutoSize |
            Out-String -Width 250 | Write-Output
    }
    if ($passItems.Count -gt 0) {
        Write-Output 'Connection strings with passwords (not changed; change each password on the database side and in web.config together):'
        $passItems | Format-Table File, Detail -AutoSize | Out-String -Width 250 | Write-Output
    }
    if ($Rotation.Backup) { Write-Output "Backups of changed files and removed keys (Administrators and SYSTEM only): $($Rotation.Backup)" }
}

#endregion

# ---------------- main ----------------
$cfg = @{
    Mode        = Resolve-AltecSetting -Name 'Mode' -Value $Mode -Default 'Report'
    ResultField = Resolve-AltecSetting -Name 'ResultField' -Value $ResultField -Default 'iisFixStatus'
    RebootDelay = ConvertTo-AltecInt (Resolve-AltecSetting -Name 'RebootDelaySeconds' -Value $RebootDelaySeconds -Default '300') 300
    KeyMode     = Resolve-AltecSetting -Name 'KeyMode' -Value $KeyMode -Default 'Remove'
    Force       = ConvertTo-AltecBool (Resolve-AltecSetting -Name 'Force' -Value $Force -Default 'false')
    WorkDir     = Resolve-AltecSetting -Name 'WorkDir' -Value $WorkDir -Default "$env:ProgramData\Altec\IISFix"
}

$allowed    = @()
$state      = [ordered]@{ NemesIIS = '-'; Windows = '-'; Keys = '-' }
$osKbStaged = $false     # Server 2016: step 1 already installed the OS update in this run
$final      = 'ERROR'
$detail     = ''
$osText     = ''
$needReboot = $false
$notDone    = $false     # a fix is missing and this run did not install it

try {
    # ---- settings ----
    $picked   = ConvertTo-AltecActionList $cfg.Mode
    $cfg.Mode = $picked.Mode
    $allowed  = @($picked.Actions)
    if     ($cfg.KeyMode -match '^\s*replace\s*$') { $cfg.KeyMode = 'Replace' }
    elseif ($cfg.KeyMode -match '^\s*remove\s*$')  { $cfg.KeyMode = 'Remove' }
    else   { throw "KeyMode must be Remove or Replace (got '$($cfg.KeyMode)')." }
    if (-not (Test-AltecAdmin)) { throw 'Run as administrator or SYSTEM.' }

    if ($allowed.Count -gt 0) { $modeText = "$($cfg.Mode) (may do: $($allowed -join ', '))" } else { $modeText = 'Report (changes nothing)' }
    Write-AltecStatus "Altec IIS fix, December 2026. Mode: $modeText"

    $facts  = Get-AltecFacts
    $osText = "$($facts.OsName) $($facts.Build).$($facts.Ubr)"
    # Nothing is installed on top of a restart that is already waiting: an update may be half applied
    $pendingAtStart = $facts.RebootPending

    do {
        # ---- 1. NemesIIS ----
        Write-Output ''
        Write-AltecStatus 'Step 1: NemesIIS fix (.NET Framework, CVE-2026-142748)'
        $net = Get-AltecNetStatus -Facts $facts
        # Step lines start with CHECK: so that only the last line of a run starts with RESULT:
        Write-Output ((Get-AltecNetLine $facts $net) -replace '^RESULT:', 'CHECK:')
        Show-AltecNetStatus $net
        $state.NemesIIS = $net.Status

        if ($net.Status -eq 'OUT_OF_SCOPE') { $final = 'OUT_OF_SCOPE'; $detail = 'not Windows Server 2016, 2019, 2022 or 2025'; break }
        if ($net.Status -eq 'REVIEW')       { $final = 'REVIEW'; $detail = 'NemesIIS: an update is listed as installed but its files are still old'; break }
        if ($net.Status -eq 'REBOOT_REQUIRED') { $needReboot = $true }
        if ($net.Status -eq 'NOT_PATCHED') {
            if ($pendingAtStart) {
                $needReboot = $true
            }
            elseif ($allowed -contains 'InstallNetFix') {
                $need = [double]$AltecPatch.NetNeedFreeGB[$facts.Build]
                if ($facts.Build -eq 14393 -and $facts.Ubr -ge $AltecPatch.Net2016LcuUbr) { $need = 1 }   # OS update already in
                Write-AltecStatus 'Installing the NemesIIS fix: usually a few minutes, up to 90 on Server 2016'
                $install = Install-AltecUpdateSet -Packages $AltecPatch.NetPackages[$facts.Build] -Facts $facts -Apply $true -WorkDir "$($cfg.WorkDir)\NemesIIS" -NeedFreeGB $need
                Show-AltecInstallResult $install
                $state.NemesIIS = "fix $($install.Status)"
                $osKb = ''
                if ($AltecPatch.OsFixed.ContainsKey($facts.Build)) { $osKb = $AltecPatch.OsFixed[$facts.Build].KB }
                if (@($install.Results | Where-Object { $_.KB -eq $osKb -and $_.Result -like 'Installed*' }).Count -gt 0) { $osKbStaged = $true }
                $facts = Get-AltecFacts

                if ($install.Status -eq 'FAILED' -or $install.Status -eq 'ERROR' -or $install.Status -eq 'REVIEW') {
                    $final = $install.Status; $detail = "NemesIIS fix: $($install.Detail)"; break
                }
                if ($install.Status -eq 'REBOOT_REQUIRED') { $needReboot = $true }
                else {
                    $net = Get-AltecNetStatus -Facts $facts
                    $state.NemesIIS = $net.Status
                    if     ($net.Status -eq 'REBOOT_REQUIRED') { $needReboot = $true }
                    elseif ($net.Status -ne 'PATCHED') { $final = 'REVIEW'; $detail = "NemesIIS still $($net.Status) after the fix"; break }
                }
            } else {
                $notDone = $true
            }
        }

        # ---- 2. Windows cumulative update ----
        Write-Output ''
        Write-AltecStatus 'Step 2: Windows cumulative update (IIS2Bleed CVE-2026-145705, IIS access bypass CVE-2026-105519)'
        $os = Get-AltecOsStatus -Facts $facts
        Write-Output ((Get-AltecOsLine $facts $os) -replace '^RESULT:', 'CHECK:')
        Show-AltecOsStatus $os
        $state.Windows = $os.Status
        if (-not $os.Covered) { $state.Windows = 'not affected' }
        $bleedApplies = $os.BleedApplies

        if ($os.Status -eq 'REVIEW') { $final = 'REVIEW'; $detail = 'Windows update: the update is listed as installed but the OS build is still old'; break }
        if ($os.Status -eq 'REBOOT_REQUIRED') { $needReboot = $true }
        if ($os.Status -eq 'NOT_PATCHED') {
            if ($pendingAtStart) {
                $needReboot = $true
            }
            elseif ($osKbStaged) {
                $needReboot = $true; $state.Windows = 'fix REBOOT_REQUIRED'
            }
            elseif ($allowed -contains 'InstallOsFix') {
                $need = [double]$AltecPatch.OsNeedFreeGB[$facts.Build]
                Write-AltecStatus 'Installing the Windows update: download, then 30-90 minutes to install'
                $install = Install-AltecUpdateSet -Packages $AltecPatch.OsPackages[$facts.Build] -Facts $facts -Apply $true -WorkDir "$($cfg.WorkDir)\IIS2Bleed" -NeedFreeGB $need
                Show-AltecInstallResult $install
                $state.Windows = "fix $($install.Status)"
                $facts = Get-AltecFacts

                if ($install.Status -eq 'FAILED' -or $install.Status -eq 'ERROR' -or $install.Status -eq 'REVIEW') {
                    $final = $install.Status; $detail = "Windows update: $($install.Detail)"; break
                }
                elseif ($install.Status -eq 'REBOOT_REQUIRED') { $needReboot = $true }
                else {
                    $os = Get-AltecOsStatus -Facts $facts -SkipExposure
                    $state.Windows = $os.Status
                    if     ($os.Status -eq 'REBOOT_REQUIRED') { $needReboot = $true }
                    elseif ($os.Status -ne 'PATCHED') { $final = 'REVIEW'; $detail = "Windows update still $($os.Status) after the install"; break }
                }
            } else {
                $notDone = $true
            }
        }

        # ---- 3. Restart ----
        if ($needReboot) {
            $final = 'REBOOT_REQUIRED'
            if ($pendingAtStart) { $why = 'a restart was already pending, so nothing was installed' } else { $why = 'a restart is needed to finish the update' }
            if ($allowed -contains 'Reboot') {
                $code = Request-AltecReboot -DelaySeconds $cfg.RebootDelay -Reason 'Altec: restarting to finish the December 2026 IIS security updates.'
                if ($code -eq 0) { $detail = "$why; restart scheduled in $($cfg.RebootDelay) seconds (cancel: shutdown /a). Run this again after it is back" }
                else             { $detail = "$why; shutdown.exe returned $code (a restart may already be scheduled)" }
            } else {
                $detail = "$why; restart the server, then run this again"
            }
            break
        }
        if ($notDone) {
            $final  = 'NOT_PATCHED'
            $detail = 'a fix is missing; run again with Mode = Patch'
            break
        }

        # ---- 4. Machine keys ----
        if (-not $bleedApplies -and -not $cfg.Force) {
            $state.Keys = 'not needed'
            $final      = 'COMPLETE'
            $detail     = 'fixes in effect; IIS2Bleed does not affect this Windows version, so no key rotation (Force = true rotates anyway)'
            break
        }
        Write-Output ''
        Write-AltecStatus 'Step 3: ASP.NET machine keys'
        $rotation = Invoke-AltecKeyRotation -Facts $facts -Apply ($allowed -contains 'RotateKeys') -KeyMode $cfg.KeyMode -Force $cfg.Force -BackupRoot "$($cfg.WorkDir)\KeyBackup"
        Write-Output ((Get-AltecRotationLine $rotation) -replace '^RESULT:', 'CHECK:')
        Show-AltecRotation $rotation

        if ($rotation.Status -eq 'DONE') {
            $state.Keys = 'rotated'
            $final = 'COMPLETE'; $detail = "all fixes in effect; $($rotation.Detail)"
        }
        elseif ($rotation.Status -eq 'ALREADY_DONE') {
            $state.Keys = 'rotated earlier'
            $final = 'COMPLETE'; $detail = "all fixes in effect; $($rotation.Detail)"
        }
        elseif ($rotation.Status -eq 'REPORT_ONLY') {
            $state.Keys = 'none found'
            $final  = 'COMPLETE'
            $detail = 'all fixes in effect; no machineKey or password in web.config'
        }
        elseif ($rotation.Status -eq 'KEYS_TO_REVIEW') {
            $state.Keys = 'not rotated'
            $final  = 'KEYS_TO_REVIEW'
            $detail = "all fixes in effect; web.config holds $($rotation.KeyCount + $rotation.ManualKeyCount) machineKey(s) and $($rotation.PwdCount) password(s). If this server faced the internet while unpatched, run again with Mode = RotateKeys and change the passwords by hand"
        }
        elseif ($rotation.Status -eq 'OUT_OF_SCOPE') {
            $state.Keys = 'not applicable'
            $final = 'COMPLETE'; $detail = "all fixes in effect; no key rotation: $($rotation.Detail)"
        }
        elseif ($rotation.Status -eq 'BLOCKED') {
            $state.Keys = 'blocked'
            $final = 'REVIEW'; $detail = "checks passed but the rotation refused: $($rotation.Detail)"
        }
        else {
            $state.Keys = 'rotation failed'
            $final = 'FAILED'; $detail = "key rotation: $($rotation.Detail)"
        }
    } while ($false)
} catch {
    $final  = 'ERROR'
    $detail = $_.Exception.Message
}

$line = 'RESULT: {0} | Host: {1} | NemesIIS: {2} | Windows: {3} | keys: {4} | {5}' -f $final, $env:COMPUTERNAME, $state.NemesIIS, $state.Windows, $state.Keys, $detail
# Custom field: the result first so a NinjaOne filter on "starts with" or "contains" works, the detail last (it may be cut at 200 characters)
$fieldText = '{0} | {1} | NemesIIS: {2} | Windows: {3} | keys: {4} | {5:yyyy-MM-dd HH:mm} | {6}' -f $final, $osText, $state.NemesIIS, $state.Windows, $state.Keys, (Get-Date), $detail
Complete-AltecRun -Status $final -Line $line -FieldText $fieldText -ResultField $cfg.ResultField
