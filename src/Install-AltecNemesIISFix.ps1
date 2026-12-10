#Requires -Version 5.1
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

#include lib/Guard.ps1
#include lib/Common.ps1
#include lib/PatchData.ps1
#include lib/NetCheck.ps1
#include lib/Installer.ps1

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
