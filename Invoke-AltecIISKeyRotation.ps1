#Requires -Version 5.1
# GENERATED FILE. Edit src\ and run build\Build.ps1; do not edit this copy.

<#
.SYNOPSIS
    Altec: reports ASP.NET machine keys and connection-string passwords on an IIS server, and rotates the
    machine keys when told to. For use after the December 2026 IIS fixes (CVE-2026-145705, CVE-2026-142748).

.DESCRIPTION
    REPORT ONLY BY DEFAULT. Without Apply = true it lists what it found and changes nothing.

    Why: IIS2Bleed can leak web.config, including an explicit machineKey, and NemesIIS attackers were seen
    stealing auto-generated keys. Patching does not invalidate a key that already leaked.

    Who needs it:
      - servers that faced the internet before they were patched AND hold a machineKey (or passwords) in web.config
      - any server where attacker code ran: rotate everything, auto-generated keys included

    With Apply = true:
      1. Refuses (BLOCKED) unless both fixes are in effect and no restart is pending.
         A key rotated while a hole is open can be stolen again.
      2. Backs up each config file it changes, and every auto-generated key it removes, to
         <BackupDir>\<date-time> (Administrators and SYSTEM only). The backups hold the old keys, for rollback.
      3. Keys written into web.config (site, application and machine-wide files):
           KeyMode = Remove (default)  sets validationKey and decryptionKey to AutoGenerate,IsolateApps
           KeyMode = Replace           writes new random keys. Files that shared a key get the same new key.
                                       Web farms need the SAME key on every server: set those by hand.
      4. Stops IIS, deletes the auto-generated keys of every application pool account, starts IIS.
         ASP.NET makes new keys on the next request. IIS is down for a few seconds.
      5. Records the rotation in HKLM\SOFTWARE\Altec\IISFix, so a later run does not rotate again.

    Never prints key or password values. Does not change connection-string passwords: change each one on
    the database side and in web.config together.

    Side effects: everyone signed in to these sites is signed out. Data an application encrypted with the
    machine key may become unreadable: check with the application vendor first.
    Refuses to run on SharePoint and Exchange servers, which have their own procedures.

    The only changes this script can make (all only with Apply = true):
      - edit machineKey attributes in web.config files, after backing them up
      - delete AutoGenKey* registry values for application pool accounts, after backing them up
      - iisreset /stop and iisreset /start
      - write HKLM\SOFTWARE\Altec\IISFix

    Result            Exit  Meaning
    DONE              0     keys rotated on this run
    ALREADY_DONE      0     rotated on an earlier run (Force = true rotates again)
    REPORT_ONLY       0     nothing in web.config that IIS2Bleed could expose; nothing changed
    OUT_OF_SCOPE      3     not Windows Server, IIS not installed, SharePoint, Exchange, or a Windows version
                            IIS2Bleed does not affect (Server 2016, 23H2; Force = true rotates anyway)
    ERROR             4     could not run
    KEYS_TO_REVIEW    6     web.config holds a machineKey or passwords; nothing changed. Decide, then Apply = true
    FAILED            7     rotation started but a step failed; IIS is started again either way
    BLOCKED           8     a fix is not in effect yet, or a restart is pending

.PARAMETER Apply
    true rotates. Anything else reports only. NinjaOne script variable: apply
.PARAMETER KeyMode
    Remove (default) or Replace. NinjaOne script variable: keyMode
.PARAMETER Force
    true rotates again after an earlier rotation, or on Server 2016 / 23H2. NinjaOne script variable: force
.PARAMETER BackupDir
    Default C:\ProgramData\Altec\IISFix\KeyBackup. NinjaOne script variable: backupDir
.PARAMETER ResultField
    Optional NinjaOne device custom field (text) for a one-line summary. NinjaOne script variable: resultField

.EXAMPLE
    .\Invoke-AltecIISKeyRotation.ps1
    Report only.
.EXAMPLE
    .\Invoke-AltecIISKeyRotation.ps1 -Apply true -KeyMode Remove

.NOTES
    Altec Solutions Group. Version 1.1.0, 2026-12-10.
    Based on axoncs/IIS2heal Rotate-IISMachineKey.ps1 1.1 (MIT).
    Settings resolve in this order: command-line parameter, NinjaOne script variable, default.
    Windows PowerShell 5.1, run as administrator or SYSTEM. ASCII only.
#>
[CmdletBinding()]
param(
    [string]$Apply,
    [string]$KeyMode,
    [string]$Force,
    [string]$BackupDir,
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
    param($Root, [string]$SubKey, [bool]$Delete, $Backup, [string]$Source)
    $k = $Root.OpenSubKey($SubKey, $Delete)
    if ($null -eq $k) { return 0 }
    try {
        $names = @($k.GetValueNames() | Where-Object { $_ -like 'AutoGenKey*' })
        if ($Delete) {
            foreach ($v in $names) {
                if ($null -ne $Backup) {
                    $data = $k.GetValue($v)
                    if ($data -is [byte[]]) { $text = [Convert]::ToBase64String($data) } else { $text = [string]$data }
                    $Backup.Add([pscustomobject]@{ Source = $Source; SubKey = $SubKey; Name = $v; Kind = [string]$k.GetValueKind($v); Data = $text })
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
                    $n += Invoke-AltecAutoGenValue -Root $hku -SubKey "$root\$sw\Microsoft\ASP.NET\$ver" -Delete $Delete -Backup $Backup -Source "HKU profile of $Sid"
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
            if ($vSet) { $mk.SetAttribute('validationKey', $KeyMap[$tag].V) }
            if ($dSet) { $mk.SetAttribute('decryptionKey', $KeyMap[$tag].D) }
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
    $r = [pscustomobject]@{ Status = ''; Detail = ''; Gate = ''; KeyMode = $KeyMode; Items = @(); Pools = @(); Backup = ''; KeyCount = 0; PwdCount = 0 }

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
    $r.Gate = "IIS2Bleed fix: $($os.Status), NemesIIS fix: $($net.Status)"
    if (-not $os.Covered -and -not $Force) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'IIS2Bleed does not affect this Windows version; Force = true rotates anyway'; return $r
    }

    $appHost = Get-AltecAppHostConfig
    if ($null -eq $appHost) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'applicationHost.config not found; nothing to rotate'; return $r
    }
    $r.Items    = @(Get-AltecKeyInventory $appHost)
    $r.Pools    = @(Get-AltecAppPoolAccount $appHost)
    $r.KeyCount = @($r.Items | Where-Object { $_.Kind -eq 'explicit' }).Count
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
        $found = 'explicit keys in {0} file(s), passwords in {1} connection string(s), {2} app pool(s); not rotated' -f $explicitFiles.Count, $r.PwdCount, $r.Pools.Count
        if ($r.KeyCount -gt 0 -or $r.PwdCount -gt 0) { $r.Status = 'KEYS_TO_REVIEW' } else { $r.Status = 'REPORT_ONLY' }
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
    Apply       = ConvertTo-AltecBool (Resolve-AltecSetting -Name 'Apply' -Value $Apply -Default 'false')
    KeyMode     = Resolve-AltecSetting -Name 'KeyMode' -Value $KeyMode -Default 'Remove'
    Force       = ConvertTo-AltecBool (Resolve-AltecSetting -Name 'Force' -Value $Force -Default 'false')
    BackupDir   = Resolve-AltecSetting -Name 'BackupDir' -Value $BackupDir -Default (Join-Path $env:ProgramData 'Altec\IISFix\KeyBackup')
    ResultField = Resolve-AltecSetting -Name 'ResultField' -Value $ResultField -Default ''
}

$final = 'ERROR'
$line  = ''
try {
    if     ($cfg.KeyMode -match '^\s*replace\s*$') { $cfg.KeyMode = 'Replace' }
    elseif ($cfg.KeyMode -match '^\s*remove\s*$')  { $cfg.KeyMode = 'Remove' }
    else   { throw "KeyMode must be Remove or Replace (got '$($cfg.KeyMode)')." }
    if (-not (Test-AltecAdmin)) { throw 'Run as administrator or SYSTEM.' }

    if ($cfg.Apply) { $mode = 'APPLY' } else { $mode = 'REPORT ONLY (set Apply = true to rotate)' }
    Write-AltecStatus "ASP.NET machine key rotation. Mode: $mode"

    $facts    = Get-AltecFacts
    $rotation = Invoke-AltecKeyRotation -Facts $facts -Apply $cfg.Apply -KeyMode $cfg.KeyMode -Force $cfg.Force -BackupRoot $cfg.BackupDir
    $final    = $rotation.Status
    $line     = Get-AltecRotationLine $rotation
    Write-Output $line
    Show-AltecRotation $rotation
} catch {
    $final = 'ERROR'
    $line  = "RESULT: ERROR | Host: $env:COMPUTERNAME | key rotation | $($_.Exception.Message)"
    Write-Output $line
}

$fieldText = ($line -replace '^RESULT: ', '') + (' | {0:yyyy-MM-dd HH:mm}' -f (Get-Date))
Complete-AltecRun -Status $final -FieldText $fieldText -ResultField $cfg.ResultField
