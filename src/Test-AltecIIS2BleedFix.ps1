#Requires -Version 5.1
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

#include lib/Guard.ps1
#include lib/Common.ps1
#include lib/PatchData.ps1
#include lib/ConfigScan.ps1
#include lib/OsCheck.ps1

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
