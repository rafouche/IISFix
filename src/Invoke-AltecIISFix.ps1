#Requires -Version 5.1
<#
.SYNOPSIS
    Altec: one script for the December 2026 IIS flaws. Checks the NemesIIS (CVE-2026-142748) and IIS2Bleed
    (CVE-2026-145705) fixes, installs them when allowed, then reports on ASP.NET machine keys and rotates
    them when allowed. Run it again after each restart until it reports COMPLETE.

.DESCRIPTION
    REPORT ONLY BY DEFAULT. It changes nothing unless an action is named in AllowedActions.
    Stand-alone: everything it needs is in this one file. The only downloads are Microsoft update packages
    from the Microsoft Update Catalog, and only when an install action is allowed.

    AllowedActions is a comma-separated list. These are the only actions the script can take:
      InstallNetFix   install the .NET Framework update for NemesIIS
      InstallOsFix    install the Windows cumulative update for IIS2Bleed
      Reboot          schedule a restart (with a warning to signed-in users) when an update needs one
      RotateKeys      rotate ASP.NET machine keys once both fixes are in effect
    Empty or None = report only. An unknown name stops the script before anything runs.

    Each run does the next step that is due, then stops:
      1. NemesIIS: check; if not patched and InstallNetFix is allowed, install and check again.
      2. IIS2Bleed: check; if not patched and InstallOsFix is allowed, install and check again.
         Server 2016 and 23H2 are not affected by IIS2Bleed; the step passes there.
      3. Restart: if a fix needs one, schedule it when Reboot is allowed; otherwise report REBOOT_REQUIRED.
      4. Machine keys: once both fixes are in effect, report what is in web.config. Rotate only when
         RotateKeys is allowed. See Invoke-AltecIISKeyRotation.ps1 for what rotation does and its side effects.

    Result            Exit  Meaning / next step
    COMPLETE          0     both fixes in effect; keys rotated, or nothing in web.config that needs it
    NOT_PATCHED       1     a fix is missing and its install action is not allowed
    REBOOT_REQUIRED   2     restart (or wait for the scheduled restart), then run this again
    OUT_OF_SCOPE      3     not Windows Server 2016-2025
    ERROR             4     could not run (not administrator, unknown action, disk space, bad setting)
    REVIEW            5     a result needs a person
    KEYS_TO_REVIEW    6     both fixes in effect; web.config holds a machineKey or passwords. Allow RotateKeys
                            if the server faced the internet while unpatched; change the passwords by hand
    FAILED            7     an install or the rotation failed; see the step output

.PARAMETER AllowedActions
    Comma-separated: InstallNetFix, InstallOsFix, Reboot, RotateKeys. Default: none (report only).
    NinjaOne script variable: allowedActions
.PARAMETER RebootDelaySeconds
    Warning time before a restart. Default 300. NinjaOne script variable: rebootDelaySeconds
.PARAMETER KeyMode
    Remove (default) or Replace. Passed to the key rotation. NinjaOne script variable: keyMode
.PARAMETER Force
    true rotates keys again after an earlier rotation, or on Server 2016 / 23H2. NinjaOne script variable: force
.PARAMETER MinFreeGB
    Overrides the free space required on the system drive before an install. NinjaOne script variable: minFreeGB
.PARAMETER WorkDir
    Folder for downloads, logs and key backups. Default C:\ProgramData\Altec\IISFix. NinjaOne script variable: workDir
.PARAMETER ResultField
    Optional NinjaOne device custom field (text) for a one-line summary. NinjaOne script variable: resultField

.EXAMPLE
    .\Invoke-AltecIISFix.ps1
    Report only.
.EXAMPLE
    .\Invoke-AltecIISFix.ps1 -AllowedActions 'InstallNetFix,InstallOsFix' -ResultField iisFixStatus
    Patch, but leave the restart and the keys to a person.
.EXAMPLE
    .\Invoke-AltecIISFix.ps1 -AllowedActions 'InstallNetFix,InstallOsFix,Reboot' -RebootDelaySeconds 600

.NOTES
    Altec Solutions Group. Version 1.1.0, 2026-12-10.
    Based on axoncs/IIS2heal Secure-IISServer.ps1 1.4 (MIT). Unlike the original, this script does not
    download other scripts at run time.
    Settings resolve in this order: command-line parameter, NinjaOne script variable, default.
    Windows PowerShell 5.1, run as administrator or SYSTEM. ASCII only.
    NinjaOne script timeout: at least 180 minutes when an install action is allowed.
#>
[CmdletBinding()]
param(
    [string]$AllowedActions,
    [string]$RebootDelaySeconds,
    [string]$KeyMode,
    [string]$Force,
    [string]$MinFreeGB,
    [string]$WorkDir,
    [string]$ResultField
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

#include lib/Guard.ps1
#include lib/Common.ps1
#include lib/PatchData.ps1
#include lib/NetCheck.ps1
#include lib/ConfigScan.ps1
#include lib/OsCheck.ps1
#include lib/Installer.ps1
#include lib/KeyRotation.ps1

# ---------------- main ----------------
$cfg = @{
    AllowedActions = Resolve-AltecSetting -Name 'AllowedActions' -Value $AllowedActions -Default ''
    RebootDelay    = ConvertTo-AltecInt (Resolve-AltecSetting -Name 'RebootDelaySeconds' -Value $RebootDelaySeconds -Default '300') 300
    KeyMode        = Resolve-AltecSetting -Name 'KeyMode' -Value $KeyMode -Default 'Remove'
    Force          = ConvertTo-AltecBool (Resolve-AltecSetting -Name 'Force' -Value $Force -Default 'false')
    MinFreeGB      = ConvertTo-AltecInt (Resolve-AltecSetting -Name 'MinFreeGB' -Value $MinFreeGB -Default '0') 0
    WorkDir        = Resolve-AltecSetting -Name 'WorkDir' -Value $WorkDir -Default (Join-Path $env:ProgramData 'Altec\IISFix')
    ResultField    = Resolve-AltecSetting -Name 'ResultField' -Value $ResultField -Default ''
}

$knownActions = @('InstallNetFix', 'InstallOsFix', 'Reboot', 'RotateKeys')
$allowed      = New-Object System.Collections.Generic.List[string]
$missing      = New-Object System.Collections.Generic.List[string]
$state        = [ordered]@{ NemesIIS = '-'; IIS2Bleed = '-'; Keys = '-' }
$final        = 'ERROR'
$detail       = ''
$needReboot   = $false

try {
    # ---- settings ----
    foreach ($name in ($cfg.AllowedActions -split '[,;\s]+')) {
        if (-not $name -or $name -eq 'None') { continue }
        $hit = @($knownActions | Where-Object { $_ -eq $name })
        if ($hit.Count -eq 0) { throw "Unknown action '$name' in AllowedActions. Allowed: $($knownActions -join ', ')." }
        if (-not $allowed.Contains($hit[0])) { $allowed.Add($hit[0]) }
    }
    if     ($cfg.KeyMode -match '^\s*replace\s*$') { $cfg.KeyMode = 'Replace' }
    elseif ($cfg.KeyMode -match '^\s*remove\s*$')  { $cfg.KeyMode = 'Remove' }
    else   { throw "KeyMode must be Remove or Replace (got '$($cfg.KeyMode)')." }
    if (-not (Test-AltecAdmin)) { throw 'Run as administrator or SYSTEM.' }

    if ($allowed.Count -gt 0) { $mode = 'allowed actions: ' + ($allowed -join ', ') } else { $mode = 'REPORT ONLY (no actions allowed)' }
    Write-AltecStatus "Altec IIS fix, December 2026. Mode: $mode"

    $facts = Get-AltecFacts

    do {
        # ---- 1. NemesIIS ----
        Write-Output ''
        Write-AltecStatus 'Step 1: NemesIIS fix (.NET Framework, CVE-2026-142748)'
        $net = Get-AltecNetStatus -Facts $facts
        # Step lines start with CHECK: so that only the last line of a run starts with RESULT:
        Write-Output ((Get-AltecNetLine $facts $net) -replace '^RESULT:', 'CHECK:')
        Show-AltecNetStatus $net
        $state.NemesIIS = $net.Status

        if ($net.Status -eq 'OUT_OF_SCOPE') { $final = 'OUT_OF_SCOPE'; $detail = 'not Windows Server 2016-2025'; break }
        if ($net.Status -eq 'REVIEW')       { $final = 'REVIEW'; $detail = 'NemesIIS check says REVIEW'; break }
        if ($net.Status -eq 'REBOOT_REQUIRED') { $needReboot = $true }
        if ($net.Status -eq 'NOT_PATCHED') {
            if ($allowed.Contains('InstallNetFix')) {
                $need = [double]$AltecPatch.NetNeedFreeGB[$facts.Build]
                if ($facts.Build -eq 14393 -and $facts.Ubr -ge $AltecPatch.Net2016LcuUbr) { $need = 1 }
                if ($cfg.MinFreeGB -gt 0) { $need = [double]$cfg.MinFreeGB }
                Write-AltecStatus 'Installing the NemesIIS fix: usually a few minutes, up to 90 on Server 2016'
                $install = Install-AltecUpdateSet -Packages $AltecPatch.NetPackages[$facts.Build] -Facts $facts -Apply $true -WorkDir (Join-Path $cfg.WorkDir 'NemesIIS') -NeedFreeGB $need
                Show-AltecInstallResult $install
                $state.NemesIIS = "fix $($install.Status)"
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
                $missing.Add('InstallNetFix')
            }
        }

        # ---- 2. IIS2Bleed ----
        Write-Output ''
        Write-AltecStatus 'Step 2: IIS2Bleed fix (Windows cumulative update, CVE-2026-145705)'
        $os = Get-AltecOsStatus -Facts $facts
        Write-Output ((Get-AltecOsLine $facts $os) -replace '^RESULT:', 'CHECK:')
        Show-AltecOsStatus $os
        $state.IIS2Bleed = $os.Status
        $bleedApplies    = $os.Covered

        if ($os.Status -eq 'REVIEW') { $final = 'REVIEW'; $detail = 'IIS2Bleed check says REVIEW'; break }
        if ($os.Status -eq 'REBOOT_REQUIRED') { $needReboot = $true }
        if ($os.Status -eq 'NOT_PATCHED') {
            if ($allowed.Contains('InstallOsFix')) {
                $need = [double]$AltecPatch.OsNeedFreeGB[$facts.Build]
                if ($cfg.MinFreeGB -gt 0) { $need = [double]$cfg.MinFreeGB }
                Write-AltecStatus 'Installing the IIS2Bleed fix: download, then 30-90 minutes to install'
                $install = Install-AltecUpdateSet -Packages $AltecPatch.OsPackages[$facts.Build] -Facts $facts -Apply $true -WorkDir (Join-Path $cfg.WorkDir 'IIS2Bleed') -NeedFreeGB $need
                Show-AltecInstallResult $install
                $state.IIS2Bleed = "fix $($install.Status)"
                $facts = Get-AltecFacts

                if ($install.Status -eq 'FAILED' -or $install.Status -eq 'ERROR' -or $install.Status -eq 'REVIEW') {
                    # With a restart already pending (for example from the .NET fix), retry after the restart before calling it failed
                    if ($needReboot) { $state.IIS2Bleed = "fix $($install.Status), retry after restart" }
                    else             { $final = $install.Status; $detail = "IIS2Bleed fix: $($install.Detail)"; break }
                }
                elseif ($install.Status -eq 'REBOOT_REQUIRED') { $needReboot = $true }
                else {
                    $os = Get-AltecOsStatus -Facts $facts -SkipExposure
                    $state.IIS2Bleed = $os.Status
                    if     ($os.Status -eq 'REBOOT_REQUIRED') { $needReboot = $true }
                    elseif ($os.Status -ne 'PATCHED') { $final = 'REVIEW'; $detail = "IIS2Bleed still $($os.Status) after the fix"; break }
                }
            } else {
                $missing.Add('InstallOsFix')
            }
        }

        # ---- 3. Restart ----
        if ($needReboot) {
            if ($missing.Count -gt 0) { $final = 'NOT_PATCHED' } else { $final = 'REBOOT_REQUIRED' }
            if ($allowed.Contains('Reboot')) {
                $code = Request-AltecReboot -DelaySeconds $cfg.RebootDelay -Reason 'Altec: restarting to finish the December 2026 IIS security updates.'
                if ($code -eq 0) { $detail = "restart scheduled in $($cfg.RebootDelay) seconds (cancel: shutdown /a); run this again after it is back" }
                else             { $detail = "a restart is needed; shutdown.exe returned $code (one may already be scheduled)" }
            } else {
                $detail = 'restart the server, then run this again'
            }
            if ($missing.Count -gt 0) { $detail += '; not allowed on this run: ' + ($missing -join ', ') }
            break
        }
        if ($missing.Count -gt 0) {
            $final  = 'NOT_PATCHED'
            $detail = 'a fix is missing; add to AllowedActions to install: ' + ($missing -join ', ')
            break
        }

        # ---- 4. Machine keys ----
        if (-not $bleedApplies -and -not $cfg.Force) {
            $state.Keys = 'not needed'
            $final      = 'COMPLETE'
            $detail     = 'NemesIIS fix in effect; IIS2Bleed does not affect this Windows version, so no key rotation (Force = true rotates anyway)'
            break
        }
        Write-Output ''
        Write-AltecStatus 'Step 3: ASP.NET machine keys'
        $rotation = Invoke-AltecKeyRotation -Facts $facts -Apply ($allowed.Contains('RotateKeys')) -KeyMode $cfg.KeyMode -Force $cfg.Force -BackupRoot (Join-Path $cfg.WorkDir 'KeyBackup')
        Write-Output ((Get-AltecRotationLine $rotation) -replace '^RESULT:', 'CHECK:')
        Show-AltecRotation $rotation
        $state.Keys = $rotation.Status

        if ($rotation.Status -eq 'DONE' -or $rotation.Status -eq 'ALREADY_DONE') {
            $final = 'COMPLETE'; $detail = 'both fixes in effect; machine keys rotated'
        }
        elseif ($rotation.Status -eq 'REPORT_ONLY') {
            $state.Keys = 'not rotated'
            $final  = 'COMPLETE'
            $detail = 'both fixes in effect; no machineKey or password in web.config (allow RotateKeys only if attacker code ran on this server)'
        }
        elseif ($rotation.Status -eq 'KEYS_TO_REVIEW') {
            $state.Keys = 'not rotated'
            $final  = 'KEYS_TO_REVIEW'
            $detail = "both fixes in effect; web.config holds $($rotation.KeyCount) machineKey entr(ies) and $($rotation.PwdCount) password(s). Allow RotateKeys if this server faced the internet while unpatched"
        }
        elseif ($rotation.Status -eq 'OUT_OF_SCOPE') {
            $final = 'COMPLETE'; $detail = "both fixes in effect; rotation not run: $($rotation.Detail)"
        }
        elseif ($rotation.Status -eq 'BLOCKED') {
            $final = 'REVIEW'; $detail = "checks passed but the rotation says BLOCKED: $($rotation.Detail)"
        }
        else {
            $final = 'FAILED'; $detail = "key rotation $($rotation.Status): $($rotation.Detail)"
        }
    } while ($false)
} catch {
    $final  = 'ERROR'
    $detail = $_.Exception.Message
}

$line = 'RESULT: {0} | Host: {1} | NemesIIS: {2} | IIS2Bleed: {3} | keys: {4} | {5}' -f $final, $env:COMPUTERNAME, $state.NemesIIS, $state.IIS2Bleed, $state.Keys, $detail
Write-Output ''
Write-Output $line
$fieldText = ($line -replace '^RESULT: ', '') + (' | {0:yyyy-MM-dd HH:mm}' -f (Get-Date))
Complete-AltecRun -Status $final -FieldText $fieldText -ResultField $cfg.ResultField
