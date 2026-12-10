#Requires -Version 5.1
<#
.SYNOPSIS
    Altec fix: installs the December 8, 2026 Windows cumulative update that fixes CVE-2026-145705
    (IIS2Bleed, HTTP.sys) on Windows Server 2019, 2022 and 2025.

.DESCRIPTION
    REPORT ONLY BY DEFAULT. Without Apply = true it runs the check, lists what it would install, and changes nothing.

    The fix is in the OS cumulative update. The .NET updates for CVE-2026-142748 (NemesIIS) do not include it.

      Server 2019  KB5134640  865 MB    fixed build 17763.9623
      Server 2022  KB5133464  589 MB    fixed build 20348.6016
      Server 2025  KB5043080  509 MB    checkpoint update (September 2024), only if the server is below 26100.1742.
                                        It needs a restart of its own; run this script again afterwards.
                   KB5134635  1983 MB   fixed build 26100.34029

    Microsoft requires the July 8, 2025 cumulative update or later before the December update installs
    (2019: build 17763.7558, 2022: build 20348.3932). An older server reports REVIEW and nothing is installed:
    bring it up to date through NinjaOne patching first.

    Server 2016 and Server 23H2 are not on Microsoft's affected list for this CVE; the script reports OUT_OF_SCOPE.

    With Apply = true it runs the check first and stops if the fix is already in effect. Otherwise, for each
    update this server needs, in order:
      1. Download the MSU from the Microsoft Update Catalog (HTTPS, Microsoft hosts only).
      2. Compare its SHA-1 with the hash in the catalog file name; check the Microsoft signature.
      3. Install with wusa /quiet /norestart, then delete the download.

    A cumulative update always needs a restart. No restart happens unless RebootAfter = true.
    After the restart, run Test-AltecIIS2BleedFix.ps1.

    After patching, rotate any explicit ASP.NET machineKey on servers that were reachable from the internet
    while unpatched (Invoke-AltecIISKeyRotation.ps1). Patching does not invalidate a key that already leaked.

    The only changes this script can make:
      - install the Microsoft updates listed above
      - set the Windows Update service from Disabled to Manual for the install, then back to Disabled
      - schedule a restart, only when RebootAfter = true and a restart is needed

    Result            Exit  Meaning
    PATCHED           0     fix in effect
    NOT_PATCHED       1     fix missing and nothing installed (report only; set Apply = true)
    REBOOT_REQUIRED   2     installed; restart needed, then run the check
    OUT_OF_SCOPE      3     not Windows Server 2019-2025
    ERROR             4     could not run: not administrator, not enough disk space, bad download address
    REVIEW            5     the update is listed as installed but is not in effect, or the server is too far
                            behind for this update (see above); check by hand
    FAILED            7     a download, verification or install failed

.PARAMETER Apply
    true installs. Anything else reports only. NinjaOne script variable: apply
.PARAMETER RebootAfter
    true schedules a restart when one is needed (only with Apply = true). NinjaOne script variable: rebootAfter
.PARAMETER RebootDelaySeconds
    Warning time before the restart. Default 300. NinjaOne script variable: rebootDelaySeconds
.PARAMETER MinFreeGB
    Free space required on the system drive. Default: 6 GB on 2019, 5 GB on 2022, 10 GB on 2025.
    NinjaOne script variable: minFreeGB
.PARAMETER WorkDir
    Folder for downloads and wusa logs. Default C:\ProgramData\Altec\IISFix. NinjaOne script variable: workDir
.PARAMETER ResultField
    Optional NinjaOne device custom field (text) for a one-line summary. NinjaOne script variable: resultField

.EXAMPLE
    .\Install-AltecIIS2BleedFix.ps1
    Report only.
.EXAMPLE
    .\Install-AltecIIS2BleedFix.ps1 -Apply true -RebootAfter true -RebootDelaySeconds 600

.NOTES
    Altec Solutions Group. Version 1.1.0, 2026-12-10.
    Based on axoncs/IIS2heal Remediate-CVE-2026-145705.ps1 1.1 (MIT).
    Settings resolve in this order: command-line parameter, NinjaOne script variable, default.
    Windows PowerShell 5.1, run as administrator or SYSTEM. ASCII only.
    NinjaOne script timeout: at least 120 minutes. A cumulative update can take 30-90 minutes to install.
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
#include lib/ConfigScan.ps1
#include lib/OsCheck.ps1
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
    Write-AltecStatus "IIS2Bleed fix (CVE-2026-145705). Mode: $mode"

    $facts = Get-AltecFacts
    $os    = Get-AltecOsStatus -Facts $facts -SkipExposure
    Write-Output ((Get-AltecOsLine $facts $os) -replace '^RESULT:', 'CHECK:')   # only the last line of a run starts with RESULT:
    Show-AltecOsStatus $os
    $final = $os.Status

    if ($final -eq 'OUT_OF_SCOPE') {
        $detail = 'this Windows version is not covered; nothing to install'
    }
    elseif ($final -eq 'PATCHED') {
        $detail = 'fix already in effect; nothing installed'
    }
    elseif ($final -eq 'REBOOT_REQUIRED') {
        $detail = 'nothing to install; a restart is pending'
    }
    elseif ($final -eq 'REVIEW') {
        $detail = 'the update is listed as installed but is not in effect; check by hand'
    }
    else {
        $need = [double]$AltecPatch.OsNeedFreeGB[$facts.Build]
        if ($cfg.MinFreeGB -gt 0) { $need = [double]$cfg.MinFreeGB }

        $install = Install-AltecUpdateSet -Packages $AltecPatch.OsPackages[$facts.Build] -Facts $facts -Apply $cfg.Apply -WorkDir (Join-Path $cfg.WorkDir 'IIS2Bleed') -NeedFreeGB $need
        Show-AltecInstallResult $install
        $final  = $install.Status
        $detail = $install.Detail

        if ($final -eq 'DONE') {
            # Nothing left to install: the check decides the result
            $facts = Get-AltecFacts
            $os    = Get-AltecOsStatus -Facts $facts -SkipExposure
            Show-AltecOsStatus $os
            $final = $os.Status
            if     ($final -eq 'PATCHED')     { $detail = 'fix in effect' }
            elseif ($final -eq 'NOT_PATCHED') { $final = 'REVIEW'; $detail = 'still not patched although nothing is left to install; check by hand' }
            else                              { $detail = 'see the check above' }
        }
    }

    if ($final -eq 'REBOOT_REQUIRED' -and $cfg.Apply -and $cfg.RebootAfter) {
        $code = Request-AltecReboot -DelaySeconds $cfg.RebootDelay -Reason 'Altec: restarting to finish a Windows security update (CVE-2026-145705).'
        if ($code -eq 0) { $detail = "restart scheduled in $($cfg.RebootDelay) seconds (cancel: shutdown /a); run the check after it is back" }
        else             { $detail = "restart needed; shutdown.exe returned $code (one may already be scheduled)" }
    }
} catch {
    $final  = 'ERROR'
    $detail = $_.Exception.Message
}

$line = 'RESULT: {0} | Host: {1} | IIS2Bleed fix CVE-2026-145705 | {2}' -f $final, $env:COMPUTERNAME, $detail
Write-Output ''
Write-Output $line
$fieldText = '{0} | IIS2Bleed fix | {1} | {2:yyyy-MM-dd HH:mm}' -f $final, $detail, (Get-Date)
Complete-AltecRun -Status $final -FieldText $fieldText -ResultField $cfg.ResultField
