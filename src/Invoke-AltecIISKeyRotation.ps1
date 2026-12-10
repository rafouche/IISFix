#Requires -Version 5.1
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

#include lib/Guard.ps1
#include lib/Common.ps1
#include lib/PatchData.ps1
#include lib/NetCheck.ps1
#include lib/ConfigScan.ps1
#include lib/OsCheck.ps1
#include lib/KeyRotation.ps1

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
