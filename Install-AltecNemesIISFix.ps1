#Requires -Version 5.1
# GENERATED FILE. Edit src\ and run build\Build.ps1; do not edit this copy.

<#
.SYNOPSIS
    Altec fix: installs the December 8, 2026 .NET Framework update for CVE-2026-142748 (NemesIIS)
    on Windows Server 2016, 2019, 2022 and 2025.

.DESCRIPTION
    REPORT ONLY BY DEFAULT. Without Apply = true it runs the check, lists what it would install, and changes nothing.

    With Apply = true it runs the check first and stops if the fix is already in effect. Otherwise, for each
    update this server needs, in order:
      1. Download the MSU from the Microsoft Update Catalog (HTTPS, Microsoft hosts only).
      2. Compare its SHA-1 with the hash in the catalog file name; check the Microsoft signature.
      3. Install with wusa /quiet /norestart, then delete the download.
    Then it runs the check again and reports that result.

      Server 2025  KB5137282  .NET 3.5 + 4.8.1
      Server 2022  KB5137284  .NET 3.5 + 4.8.1     or  KB5137287  .NET 3.5 + 4.8
      Server 2019  KB5137289  .NET 3.5 + 4.8       or  KB5137290  .NET 3.5 + 4.7.2
      Server 2016  KB5134638  servicing stack update, installed first
                   KB5134786  OS cumulative update, 1655 MB (carries the .NET 3.5 and 4.6.2-4.7.2 fix).
                              Microsoft requires OS build 14393.8246 (July 8, 2025) or later first; an older
                              server reports REVIEW and nothing is installed.
                   KB5137295  .NET 4.8, only when .NET 4.8 is installed

    Only the package for the .NET version the server has is downloaded.

    The only changes this script can make:
      - install the Microsoft updates listed above
      - set the Windows Update service from Disabled to Manual for the install, then back to Disabled
      - schedule a restart, only when RebootAfter = true and a restart is needed

    Result            Exit  Meaning
    PATCHED           0     fix in effect
    NOT_PATCHED       1     fix missing and nothing installed (report only; set Apply = true)
    REBOOT_REQUIRED   2     installed; restart needed, then run the check
    OUT_OF_SCOPE      3     not Windows Server 2016-2025
    ERROR             4     could not run: not administrator, not enough disk space, bad download address
    REVIEW            5     an update is listed as installed but is not in effect, still not patched after the
                            install, or Server 2016 is too far behind for the OS update (see above)
    FAILED            7     a download, verification or install failed

.PARAMETER Apply
    true installs. Anything else reports only. NinjaOne script variable: apply
.PARAMETER RebootAfter
    true schedules a restart when one is needed (only with Apply = true). NinjaOne script variable: rebootAfter
.PARAMETER RebootDelaySeconds
    Warning time before the restart. Default 300. NinjaOne script variable: rebootDelaySeconds
.PARAMETER MinFreeGB
    Free space required on the system drive. Default: 1 GB, or 6 GB on Server 2016 when the OS update is due.
    NinjaOne script variable: minFreeGB
.PARAMETER WorkDir
    Folder for downloads and wusa logs. Default C:\ProgramData\Altec\IISFix. NinjaOne script variable: workDir
.PARAMETER ResultField
    Optional NinjaOne device custom field (text) for a one-line summary. NinjaOne script variable: resultField

.EXAMPLE
    .\Install-AltecNemesIISFix.ps1
    Report only.
.EXAMPLE
    .\Install-AltecNemesIISFix.ps1 -Apply true -RebootAfter true

.NOTES
    Altec Solutions Group. Version 1.1.0, 2026-12-10.
    Based on axoncs/IIS2heal Remediate-CVE-2026-142748.ps1 2.2 (MIT).
    Settings resolve in this order: command-line parameter, NinjaOne script variable, default.
    Windows PowerShell 5.1, run as administrator or SYSTEM. ASCII only.
    NinjaOne script timeout: 30 minutes, 120 minutes on Server 2016.
#>
[CmdletBinding()]
param(
    [string]$Apply,
    [string]$RebootAfter,
    [string]$RebootDelaySeconds,
    [string]$MinFreeGB,
    [string]$WorkDir,
    [string]$ResultField
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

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
    if (($States -contains 'NEEDS_REBOOT') -or $RebootPending) { return 'REBOOT_REQUIRED' }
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
        Write-Output 'This check covers Windows Server 2016, 2019, 2022 and 2025.'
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
    #   -Apply $false  reports what would be installed and changes nothing (status NOT_PATCHED when something is due)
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

# ---------------- main ----------------
$cfg = @{
    Apply        = ConvertTo-AltecBool (Resolve-AltecSetting -Name 'Apply' -Value $Apply -Default 'false')
    RebootAfter  = ConvertTo-AltecBool (Resolve-AltecSetting -Name 'RebootAfter' -Value $RebootAfter -Default 'false')
    RebootDelay  = ConvertTo-AltecInt (Resolve-AltecSetting -Name 'RebootDelaySeconds' -Value $RebootDelaySeconds -Default '300') 300
    MinFreeGB    = ConvertTo-AltecInt (Resolve-AltecSetting -Name 'MinFreeGB' -Value $MinFreeGB -Default '0') 0
    WorkDir      = Resolve-AltecSetting -Name 'WorkDir' -Value $WorkDir -Default (Join-Path $env:ProgramData 'Altec\IISFix')
    ResultField  = Resolve-AltecSetting -Name 'ResultField' -Value $ResultField -Default ''
}

$final  = 'ERROR'
$detail = ''
try {
    if ($cfg.Apply -and -not (Test-AltecAdmin)) { throw 'Run as administrator or SYSTEM.' }
    if ($cfg.Apply) { $mode = 'APPLY' } else { $mode = 'REPORT ONLY (set Apply = true to install)' }
    Write-AltecStatus "NemesIIS fix (CVE-2026-142748). Mode: $mode"

    $facts = Get-AltecFacts
    $net   = Get-AltecNetStatus -Facts $facts
    Write-Output ((Get-AltecNetLine $facts $net) -replace '^RESULT:', 'CHECK:')   # only the last line of a run starts with RESULT:
    Show-AltecNetStatus $net
    $final = $net.Status

    if ($final -eq 'OUT_OF_SCOPE') {
        $detail = 'not Windows Server 2016-2025; nothing to install'
    }
    elseif ($final -eq 'PATCHED') {
        $detail = 'fix already in effect; nothing installed'
    }
    elseif ($final -eq 'REBOOT_REQUIRED') {
        $detail = 'nothing to install; a restart is pending'
    }
    elseif ($final -eq 'REVIEW') {
        $detail = 'an update is listed as installed but is not in effect; check by hand'
    }
    else {
        $need = [double]$AltecPatch.NetNeedFreeGB[$facts.Build]
        if ($facts.Build -eq 14393 -and $facts.Ubr -ge $AltecPatch.Net2016LcuUbr) { $need = 1 }   # OS update already in: no 1.6 GB download
        if ($cfg.MinFreeGB -gt 0) { $need = [double]$cfg.MinFreeGB }

        $install = Install-AltecUpdateSet -Packages $AltecPatch.NetPackages[$facts.Build] -Facts $facts -Apply $cfg.Apply -WorkDir (Join-Path $cfg.WorkDir 'NemesIIS') -NeedFreeGB $need
        Show-AltecInstallResult $install
        $final  = $install.Status
        $detail = $install.Detail

        if ($final -eq 'DONE') {
            # Nothing left to install: the check decides the result
            $facts = Get-AltecFacts
            $net   = Get-AltecNetStatus -Facts $facts
            Show-AltecNetStatus $net
            $final = $net.Status
            if     ($final -eq 'PATCHED')     { $detail = 'fix in effect' }
            elseif ($final -eq 'NOT_PATCHED') { $final = 'REVIEW'; $detail = 'still not patched although nothing is left to install; check by hand' }
            else                              { $detail = 'see the check above' }
        }
    }

    if ($final -eq 'REBOOT_REQUIRED' -and $cfg.Apply -and $cfg.RebootAfter) {
        $code = Request-AltecReboot -DelaySeconds $cfg.RebootDelay -Reason 'Altec: restarting to finish a .NET security update (CVE-2026-142748).'
        if ($code -eq 0) { $detail = "restart scheduled in $($cfg.RebootDelay) seconds (cancel: shutdown /a); run the check after it is back" }
        else             { $detail = "restart needed; shutdown.exe returned $code (one may already be scheduled)" }
    }
} catch {
    $final  = 'ERROR'
    $detail = $_.Exception.Message
}

$line = 'RESULT: {0} | Host: {1} | NemesIIS fix CVE-2026-142748 | {2}' -f $final, $env:COMPUTERNAME, $detail
Write-Output ''
Write-Output $line
$fieldText = '{0} | NemesIIS fix | {1} | {2:yyyy-MM-dd HH:mm}' -f $final, $detail, (Get-Date)
Complete-AltecRun -Status $final -FieldText $fieldText -ResultField $cfg.ResultField
