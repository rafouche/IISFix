#Requires -Version 5.1
<#
.SYNOPSIS
    Altec: read-only check for the December 2026 IIS flaws on Windows Server.

.DESCRIPTION
    CHANGES NOTHING. It installs nothing, restarts nothing and edits no file. The only thing it writes is a
    one-line summary to a NinjaOne device custom field. Install the updates with NinjaOne patch management.

    What it checks:
      CVE-2026-142748  NemesIIS, .NET Framework     fixed by the December 8, 2026 .NET Framework update
      CVE-2026-145705  IIS2Bleed, HTTP.sys          fixed by the December 2026 Windows cumulative update
      CVE-2026-105519  IIS access bypass            fixed by the December 10, 2026 out-of-band Windows update
    The out-of-band Windows update is cumulative and holds both Windows fixes.

    Updates to approve in NinjaOne:
      Server 2016  KB5143581 (Windows), and KB5137295 only where .NET 4.8 is installed
      Server 2019  KB5143582 (Windows), and KB5137289 (.NET 4.8) or KB5137290 (.NET 4.7.2)
      Server 2022  KB5143584 (Windows), and KB5137287 (.NET 4.8) or KB5137284 (.NET 4.8.1)
      Server 2025  KB5143580 (Windows), and KB5137282 (.NET)

    Result            Exit  Meaning
    PATCHED           0     every fix is in effect
    REBOOT_REQUIRED   2     the updates are installed; restart the server to finish
    OUT_OF_SCOPE      3     not Windows Server 2016, 2019, 2022 or 2025
    ERROR             4     the script could not run
    REVIEW            5     an update is listed as installed but the files or OS build are still old
    NOT_PATCHED       10    vulnerable: an update is missing (the KB numbers are in the result line)
    Exit code 1 is never used: it is what PowerShell returns when a script crashes.

    The output also lists web.config files that hold a machineKey or a connection-string password (never the
    values). That list is information only and does not change the result.

.PARAMETER ResultField
    NinjaOne device custom field (Text) for the summary. Default iisFixStatus. NinjaOne script variable: resultField

.EXAMPLE
    .\Test-AltecIISFix.ps1

.NOTES
    Altec Solutions Group. Version 3.0.0, 2026-12-11.
    Based on axoncs/IIS2heal (MIT, see LICENSE-IIS2heal.txt).
    Settings resolve in this order: command-line parameter, NinjaOne script variable, default.
    Windows PowerShell 5.1, run as administrator or SYSTEM. ASCII only. Runs in a few minutes.
    To change a KB or fixed build, edit the "Patch data" block and nothing else.
#>
[CmdletBinding()]
param(
    [string]$ResultField
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

# An error that nothing below handles still ends with a RESULT line and exit 4 (ERROR)
trap {
    Write-Output "RESULT: ERROR | Host: $env:COMPUTERNAME | unexpected error at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"
    exit 4
}

#region Common helpers

# One exit code per result, for NinjaOne conditions. 1 is left unused on purpose: it is what PowerShell
# itself returns when a script cannot be read or crashes, so it must never mean a real result.
$AltecExitCodes = @{
    PATCHED         = 0    # every fix is in effect
    REBOOT_REQUIRED = 2    # updates installed, restart needed
    OUT_OF_SCOPE    = 3    # this script does not cover this machine
    ERROR           = 4    # the script could not run
    REVIEW          = 5    # a result needs a person
    NOT_PATCHED     = 10   # vulnerable: an update is missing
}

function Resolve-AltecSetting {
    # Altec standard order: command-line parameter, then NinjaOne script variable (environment variable), then default
    param([string]$Name, $Value, [string]$Default = '')
    if ($null -ne $Value -and ([string]$Value).Trim() -ne '') { return ([string]$Value).Trim() }
    $fromEnv = [Environment]::GetEnvironmentVariable($Name)
    if (-not [string]::IsNullOrWhiteSpace($fromEnv)) { return $fromEnv.Trim() }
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
#region Altec patch data (the only block to edit when Microsoft changes a KB or fixed build)
# Checked against the MSRC Security Update Guide and support.microsoft.com on 2026-12-11.

$AltecPatch = @{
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
    Net2016LcuUbr = 9782            # = OS build 14393.9782 (December 8 update; the out-of-band update is 9784)

    # ---- Windows cumulative update: first OS build that contains both Windows fixes ----
    #   CVE-2026-145705 (IIS2Bleed)          fixed by the December 8, 2026 update
    #   CVE-2026-105519 (IIS access bypass)  fixed by the December 10, 2026 out-of-band update (cumulative)
    OsFixed = @{
        14393 = @{ UBR = 9784;  KB = 'KB5143581'; HotpatchKB = '' }
        17763 = @{ UBR = 9625;  KB = 'KB5143582'; HotpatchKB = '' }
        20348 = @{ UBR = 6019;  KB = 'KB5143584'; HotpatchKB = '' }
        26100 = @{ UBR = 34034; KB = 'KB5143580'; HotpatchKB = 'KB5143588' }   # hotpatched hosts show a lower build
    }
    OsNotListed = @(25398)          # Server 23H2: not on Microsoft's affected list
}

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
        Write-Output 'machineKey settings found (replace these keys if this server was reachable from the internet while unpatched):'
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
$field    = Resolve-AltecSetting -Name 'ResultField' -Value $ResultField -Default 'iisFixStatus'
$state    = [ordered]@{ NemesIIS = '-'; Windows = '-' }
$final    = 'ERROR'
$detail   = ''
$osText   = ''

try {
    if (-not (Test-AltecAdmin)) { throw 'Run as administrator or SYSTEM.' }
    Write-AltecStatus 'Altec IIS vulnerability check, December 2026. Read-only: nothing is changed.'

    $facts  = Get-AltecFacts
    $osText = "$($facts.OsName) $($facts.Build).$($facts.Ubr)"

    # ---- 1. .NET Framework ----
    Write-Output ''
    Write-AltecStatus 'Check 1: .NET Framework update (NemesIIS, CVE-2026-142748)'
    $net = Get-AltecNetStatus -Facts $facts
    # Step lines start with CHECK: so that only the last line of a run starts with RESULT:
    Write-Output ((Get-AltecNetLine $facts $net) -replace '^RESULT:', 'CHECK:')
    Show-AltecNetStatus $net
    $state.NemesIIS = $net.Status

    # ---- 2. Windows cumulative update ----
    Write-Output ''
    Write-AltecStatus 'Check 2: Windows cumulative update (IIS2Bleed CVE-2026-145705, IIS access bypass CVE-2026-105519)'
    $os = Get-AltecOsStatus -Facts $facts
    Write-Output ((Get-AltecOsLine $facts $os) -replace '^RESULT:', 'CHECK:')
    Show-AltecOsStatus $os
    $state.Windows = $os.Status

    # ---- result ----
    $all     = @($net.Status, $os.Status)
    $missing = @(@($net.Checks) + @($os.Checks) | Where-Object { $_.State -eq 'MISSING' } | ForEach-Object { $_.KB } | Select-Object -Unique)
    if ($net.Status -eq 'OUT_OF_SCOPE' -and $os.Status -eq 'OUT_OF_SCOPE') {
        $final = 'OUT_OF_SCOPE'; $detail = 'not Windows Server 2016, 2019, 2022 or 2025'
    }
    elseif ($all -contains 'NOT_PATCHED') {
        $final = 'NOT_PATCHED'; $detail = "missing: $($missing -join ', '); install with NinjaOne patching, then restart"
    }
    elseif ($all -contains 'REVIEW') {
        $final = 'REVIEW'; $detail = 'an update is listed as installed but the files or OS build are still old; restart the server and run this again'
    }
    elseif ($all -contains 'REBOOT_REQUIRED') {
        $final = 'REBOOT_REQUIRED'; $detail = 'updates are installed; restart the server to finish'
    }
    elseif ($all -contains 'OUT_OF_SCOPE') {
        $final = 'REVIEW'; $detail = 'one check does not cover this Windows version; check by hand'
    }
    else {
        $final  = 'PATCHED'
        $detail = 'every fix is in effect'
        if (($os.KeyCount + $os.ManualKeyCount + $os.PwdCount) -gt 0) {
            $detail = "every fix is in effect; web.config holds $($os.KeyCount + $os.ManualKeyCount) machineKey(s) and $($os.PwdCount) password(s), see the list above"
        }
    }
} catch {
    $final  = 'ERROR'
    $detail = $_.Exception.Message
}

$line = 'RESULT: {0} | Host: {1} | NemesIIS: {2} | Windows: {3} | {4}' -f $final, $env:COMPUTERNAME, $state.NemesIIS, $state.Windows, $detail
# Custom field: the result first so a NinjaOne filter on "starts with" or "contains" works
$fieldText = '{0} | {1} | NemesIIS: {2} | Windows: {3} | {4:yyyy-MM-dd HH:mm} | {5}' -f $final, $osText, $state.NemesIIS, $state.Windows, (Get-Date), $detail
Complete-AltecRun -Status $final -Line $line -FieldText $fieldText -ResultField $field
